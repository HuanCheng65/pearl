#!/usr/bin/env python3
"""Runs a real host and guest against each other across two kernel NATs.

    cargo build --release -p pearl-cli && (cd pearl-signal && pnpm install)
    scripts/nat-lab.py HOST_NAT GUEST_NAT [--skew MS] [--blackout S] [--binb OLD_PEARL]

Everything lives in unprivileged Linux namespaces: two home routers, a local
signaling service, four STUN servers and the hops between them. Nothing leaves
the machine and nothing needs root. Prints one JSON line; logs go to --out.

NAT kinds:
  cone   one public port per local port, drops what it did not ask for
  open   as cone, but records unsolicited packets instead of dropping them
  adf    as cone, but any port of an address already written to may answer
  full   everything that arrives is forwarded
  sym    a random public port per destination, drops what it did not ask for
  inc    as sym, but every new mapping takes the next port of one counter
  block  as sym, but the ports come from a block of 1024
  symadf as sym, but a port opened towards an address lets in anything from it

--skew delays signaling towards the guest, which is what decides whose packets
arrive first. Without it both sides start within milliseconds of each other and
the failures that ordering causes never show.
"""

import argparse, json, os, re, signal, socket, struct, subprocess, sys, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
p = argparse.ArgumentParser()
p.add_argument("a")
p.add_argument("b")
p.add_argument("--bin", default=f"{ROOT}/target/release/pearl")
p.add_argument("--binb")
p.add_argument("--binc", help="the binary the third player runs")
p.add_argument("--seconds", type=float, default=45)
p.add_argument("--delay", type=int, default=20)
p.add_argument("--loss", type=float, default=0)
p.add_argument("--skew", type=int, default=0, help="extra one-way ms on signaling to B")
p.add_argument(
    "--blackout",
    type=float,
    default=0,
    help="drop all peer UDP for this long after the join starts",
)
p.add_argument("--carrier", metavar="NAT", help="a third player who could carry for the guest")
p.add_argument(
    "--carrier-after",
    type=float,
    help="the third player joins this long after the guest instead of before",
)
p.add_argument("--stay", type=float, default=0, help="keep watching this long after connecting")
p.add_argument("--out", default=None)
p.add_argument("--drop", default="")
p.add_argument("--log", default="pearl_core=info")
a = p.parse_args()
if os.environ.get("INLAB") != "1":
    os.environ["INLAB"] = "1"
    os.execvp(
        "unshare",
        ["unshare", "-Urnm", "--pid", "--fork", "--mount-proc", "--kill-child", sys.executable]
        + sys.argv,
    )
for k in list(os.environ):
    if k.lower().endswith("_proxy"):
        del os.environ[k]
out = (
    a.out or f"{ROOT}/target/nat-lab/{a.a}-{a.b}-{os.getpid()}-{int(time.time() * 1000) % 1000000}"
)
os.makedirs(out, exist_ok=True)


def sh(c, ok=False):
    r = subprocess.run(c, shell=True, capture_output=True, text=True)
    if r.returncode and not ok:
        print("FAIL", c, r.stderr, file=sys.stderr)
        sys.exit(2)
    return r.stdout


def ns(n, c, **k):
    return sh(f"ip netns exec {n} sh -c '{c}'", **k)


sh(
    "mount -t tmpfs t /run; ip link set lo up; ip link add name br0 type bridge; ip link set br0 up; ip addr add 11.9.9.9/8 dev br0; ip addr add 11.9.9.1/8 dev br0; ip addr add 11.9.8.2/8 dev br0; ip addr add 11.9.7.3/8 dev br0; ip addr add 11.9.6.4/8 dev br0"
)


def site(n, wan, lan, kind):
    sh(
        f"ip netns add r{n}; ip netns add h{n}; ip link add name w{n} type veth peer name wan netns r{n}; ip link set w{n} master br0 up"
    )
    sh(f"ip -n r{n} link add name lan type veth peer name eth0 netns h{n}")
    ns(
        f"r{n}",
        f"ip link set lo up; ip addr add {wan}/8 dev wan; ip addr add {lan}.1/24 dev lan; ip link set wan up; ip link set lan up; echo 1 >/proc/sys/net/ipv4/ip_forward; tc qdisc add dev wan root netem delay {a.delay // 2}ms loss {a.loss}% limit 10000; tc qdisc add dev lan root netem delay {a.delay // 2}ms limit 10000",
    )
    ns(
        f"h{n}",
        f"ip link set lo up; ip addr add {lan}.2/24 dev eth0; ip link set eth0 up; ip route add default via {lan}.1",
    )
    # Another start per router, so that nothing works because they agree.
    source = {
        "inc": f"snat to {wan} : numgen inc mod 20000 map {{ "
        + ", ".join(f"{i} : {i + 3000 + 7919 * ord(n) % 9000}" for i in range(20000))
        + " }",
        "block": f"masquerade to :{1024 * (ord(n) - 77)}-{1024 * (ord(n) - 76) - 1} fully-random",
    }.get(kind)
    rnd = " fully-random" if kind in ("sym", "symadf") else ""
    # The port each mapping was given, and the local port behind it. Read after
    # source NAT has run, which is the only place both are visible.
    held = 'type filter hook postrouting priority 300; oifname "wan" meta l4proto udp update @held { udp sport . ip daddr : ct original proto-src };'
    rules = f"""table ip n {{
 set seen {{ type ipv4_addr; flags dynamic,timeout; timeout 60s; }}
 map held {{ type inet_service . ipv4_addr : inet_service; flags dynamic,timeout; timeout 60s; }}
 chain c_held {{ {held if kind == "symadf" else ""} }}
 chain c_post {{ type nat hook postrouting priority 100; oifname "wan" meta l4proto udp {source or "masquerade" + rnd}; oifname "wan" masquerade; }}
 chain c_pre {{ type nat hook prerouting priority -100;
  {'iifname "wan" meta l4proto udp dnat to ' + lan + ".2;" if kind == "full" else ""}
  {'iifname "wan" meta l4proto udp ip saddr @seen dnat to ' + lan + ".2;" if kind == "adf" else ""}
  {'iifname "wan" meta l4proto udp dnat to ' + lan + ".2 : udp dport . ip saddr map @held;" if kind == "symadf" else ""}
 }}
 chain c_fwd {{ type filter hook forward priority 0; {'iifname "lan" meta l4proto udp update @seen { ip daddr };' if kind == "adf" else ""} iifname "wan" ct status dnat accept; iifname "wan" ct state new drop; {a.drop} }}
 chain c_inp {{ type filter hook input priority 0; {"" if kind == "open" else 'iifname "wan" ct state new drop;'} }}
}}"""
    open(f"{out}/{n}.nft", "w").write(rules)
    ns(f"r{n}", f"nft -f {out}/{n}.nft")



open(f"{out}/br.nft", "w").write(
    "table bridge t { chain f { type filter hook forward priority 0; ip protocol udp ip ttl < 9 drop; }; }"
)
sh(f"nft -f {out}/br.nft")
site("a", "11.1.0.1", "192.168.1", a.a)
site("b", "11.2.0.1", "192.168.2", a.b)
if a.carrier:
    site("c", "11.3.0.1", "192.168.3", a.carrier)
if a.skew:
    sh(
        f"tc qdisc add dev wb root handle 1: prio; tc qdisc add dev wb parent 1:3 handle 30: netem delay {a.skew}ms limit 10000; tc filter add dev wb parent 1: protocol ip prio 1 u32 match ip src 11.9.9.9/32 flowid 1:3; tc filter add dev wb parent 1: protocol ip prio 99 u32 match u32 0 0 flowid 1:1"
    )


STUN = ("11.9.9.1", "11.9.8.2", "11.9.7.3", "11.9.6.4")


def stun(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 3478))
    while True:
        d, (h, pt) = s.recvfrom(2048)
        if len(d) < 20:
            continue
        v = struct.pack(
            "!BBHI", 0, 1, pt ^ 0x2112, struct.unpack("!I", socket.inet_aton(h))[0] ^ 0x2112A442
        )
        s.sendto(
            struct.pack("!HH", 0x0101, 4 + len(v)) + d[4:20] + struct.pack("!HH", 0x20, len(v)) + v,
            (h, pt),
        )


for ip in STUN:
    threading.Thread(target=stun, args=(ip,), daemon=True).start()
sig = subprocess.Popen(
    [
        "node_modules/.bin/wrangler",
        "dev",
        "--ip",
        "11.9.9.9",
        "--port",
        "8787",
        "--persist-to",
        f"{out}/state",
        "--show-interactive-dev-session=false",
    ],
    cwd=f"{ROOT}/pearl-signal",
    stdout=open(f"{out}/signal.log", "w"),
    stderr=subprocess.STDOUT,
    env={
        **os.environ,
        "WRANGLER_SEND_METRICS": "false",
        "XDG_CONFIG_HOME": f"{out}/wc",
        "CI": "1",
        "WRANGLER_REGISTRY_PATH": f"{out}/reg",
    },
)
for _ in range(300):
    try:
        socket.create_connection(("11.9.9.9", 8787), 1).close()
        break
    except OSError:
        time.sleep(0.1)
else:
    print(json.dumps({"a": a.a, "b": a.b, "error": "signal"}))
    sys.exit(1)
echo = """import socket,threading
s=socket.create_server(("127.0.0.1",25565))
def f(c):
    while (d:=c.recv(4096)): c.sendall(d)
while True: threading.Thread(target=f,args=(s.accept()[0],),daemon=True).start()"""
subprocess.Popen(["ip", "netns", "exec", "ha", sys.executable, "-c", echo])


def pearl(n, args, binary):
    env = {
        **os.environ,
        "RUST_LOG": a.log,
        "XDG_CONFIG_HOME": f"{out}/c{n}",
        "HOME": f"{out}/c{n}",
        "NO_COLOR": "1",
    }
    os.makedirs(f"{out}/c{n}", exist_ok=True)
    port = {"a": 25600, "b": 25700, "c": 25800}[n]
    return subprocess.Popen(
        ["ip", "netns", "exec", f"h{n}", binary]
        + args
        + [
            "--signal",
            "http://11.9.9.9:8787",
            "--no-ipv6",
            "--no-port-mapping",
            "--udp-port",
            str(port),
            *(word for ip in STUN for word in ("--stun", f"{ip}:3478")),
            "--name",
            n,
        ],
        stdin=subprocess.DEVNULL,
        stdout=open(f"{out}/{n}.out", "w"),
        stderr=open(f"{out}/{n}.log", "w"),
        env=env,
    )


h = pearl("a", ["host", "--mc-port", "25565"], a.bin)
inv = None
for _ in range(200):
    m = re.search(r"(\d{6})[ /]+(\d{6})", open(f"{out}/a.out").read())
    if m:
        inv = m.group(1) + " " + m.group(2)
        break
    time.sleep(0.1)
if not inv:
    print(json.dumps({"a": a.a, "b": a.b, "error": "no invite", "out": out}))
    sys.exit(1)
if a.blackout:
    sh(
        'nft add chain bridge t x "{ type filter hook forward priority 1; }"; nft add rule bridge t x ip saddr 11.1.0.1 ip daddr 11.2.0.1 udp dport 1-65535 drop; nft add rule bridge t x ip saddr 11.2.0.1 ip daddr 11.1.0.1 udp dport 1-65535 drop'
    )
    threading.Timer(a.blackout, lambda: sh("nft flush chain bridge t x")).start()


def carrier():
    pearl("c", ["join", inv, "--local-port", "25567"], a.binc or a.bin)


if a.carrier and a.carrier_after is None:
    carrier()
    for _ in range(300):
        if "GuestProxyReady" in (seen := open(f"{out}/c.out").read()) or "25567" in seen:
            break
        time.sleep(0.1)
elif a.carrier:
    threading.Timer(a.carrier_after, carrier).start()
t0 = time.monotonic()
g = pearl("b", ["join", inv, "--local-port", "25566"], a.binb or a.bin)
check = """import socket,sys
s=socket.create_connection(("127.0.0.1",25566),1); s.settimeout(3); s.sendall(b"hi"); sys.exit(0 if s.recv(9)==b"hi" else 1)"""
ok = None
died = None
while time.monotonic() - t0 < a.seconds:
    if g.poll() is not None:
        died = round(time.monotonic() - t0, 1)
        break
    if (
        subprocess.run(
            ["ip", "netns", "exec", "hb", sys.executable, "-c", check], capture_output=True
        ).returncode
        == 0
    ):
        ok = round(time.monotonic() - t0, 1)
        break
    time.sleep(0.2)
if ok is not None and a.stay:
    time.sleep(a.stay)
path = re.findall(
    r"(?:selected direct path|Path ready|Relayed path)[^\n]*",
    open(f"{out}/b.log").read() + open(f"{out}/b.out").read(),
)
print(
    json.dumps(
        {
            "a": a.a,
            "b": a.b,
            "ok": ok,
            "guest_exit": died,
            "carrier": a.carrier,
            "switches": re.findall(
                r"switching paths.*?kind=(\w+).*?previous=(?:Some\()?(\w+)", open(f"{out}/b.log").read()
            ),
            "path": path[-1][-90:] if path else None,
            "out": out,
        },
        ensure_ascii=False,
    )
)
sys.stdout.flush()
os._exit(0)
