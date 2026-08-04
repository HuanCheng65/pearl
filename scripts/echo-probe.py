#!/usr/bin/env python3
"""Reproduces what a punch does, against a machine that can count.

Run `echo-server.py` on something with a public address first. Then run this
from either end of a pair that will not connect. Each mode copies the shape of
one phase of a real punch, so what happens to it is what happens to that phase.

    python3 echo-probe.py <server-ip> spray      [--count 3072] [--window 6]
    python3 echo-probe.py <server-ip> mappings   [--sockets 256]
    python3 echo-probe.py <server-ip> filtering
    python3 echo-probe.py <server-ip> repeat     [--rounds 10] [--gap 30]

What each one settles:

  spray      A guessing phase sends thousands of packets to one address
             across as many ports, paced a couple of milliseconds apart. Four
             field runs sent 3072 and landed none, where uniform chance
             predicts a dozen. Compare the count this prints with the count
             the server prints: they separate a spray that never left the
             building from replies that never came back.
  mappings   A mapping phase opens hundreds of sockets at once. Every reply
             says what address this machine wore, so this is the NAT's real
             behaviour toward a peer. Everything known about that so far was
             measured toward STUN servers, and whether the two match has never
             been checked.
  filtering  Sends to one port, then has the server answer from another. It
             arrives only if this NAT filters on address rather than on
             address and port — the difference that decides whether a
             symmetric peer can be heard at all.
  repeat     The spray, over and over. Connections here are all-or-nothing
             rather than unreliable: the same pair, minutes apart, goes from
             every packet lost to the first one answered. This is what turns
             that into a rate.
"""

import argparse
import os
import random
import selectors
import socket
import sys
import time

BASE_PORT = 40_000
PORT_COUNT = 2_048
# The paced schedule a punch uses. Bursts are what got the traffic mistaken
# for a scan in the first place, so the copy has to be paced too.
BATCH = 8


def run_id() -> str:
    return os.urandom(4).hex()


def probe(run: str, kind: str, seq: int) -> bytes:
    return f"PEARL-PROBE {run} {kind} {seq}".encode()


def collect(sock: socket.socket, deadline: float) -> list[bytes]:
    """Drains replies until `deadline`, without blocking the sender."""
    replies = []
    while time.monotonic() < deadline:
        sock.settimeout(max(0.01, deadline - time.monotonic()))
        try:
            replies.append(sock.recv(1024))
        except (TimeoutError, OSError):
            break
    return replies


def spray(server: str, count: int, window: float, quiet: bool = False) -> tuple[int, int]:
    """One packet at each of `count` ports, paced across `window` seconds."""
    run = run_id()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))
    sock.setblocking(False)

    ports = [BASE_PORT + (index % PORT_COUNT) for index in range(count)]
    random.shuffle(ports)

    started = time.monotonic()
    pace = window / max(count, 1)
    sent = 0
    replies = set()
    selector = selectors.DefaultSelector()
    selector.register(sock, selectors.EVENT_READ)

    while sent < count:
        due = started + pace * sent
        now = time.monotonic()
        if now < due:
            for key, _ in selector.select(timeout=min(due - now, 0.05)):
                try:
                    replies.add(key.fileobj.recv(1024).split()[2])
                except (OSError, IndexError):
                    pass
            continue
        for _ in range(BATCH):
            if sent >= count:
                break
            try:
                sock.sendto(probe(run, "spray", sent), (server, ports[sent]))
            except OSError as error:
                print(f"send failed after {sent}: {error}", file=sys.stderr)
                return sent, len(replies)
            sent += 1

    # Replies trail the last packet by a round trip, plus whatever the server
    # waits before summarizing.
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        for key, _ in selector.select(timeout=0.2):
            try:
                replies.add(key.fileobj.recv(1024).split()[2])
            except (OSError, IndexError):
                pass
    sock.close()

    if not quiet:
        print(f"run {run}")
        print(f"  sent               {sent}")
        print(f"  echoes back        {len(replies)}")
        print("\nCompare with what the server printed for this run. Fewer arrivals")
        print("there than sent here means the spray died on the way out; fewer")
        print("echoes here than arrivals there means the replies died coming back.")
    return sent, len(replies)


def mappings(server: str, count: int) -> None:
    """Many sockets at once, one destination — a mapping phase."""
    run = run_id()
    sockets = []
    for _ in range(count):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind(("0.0.0.0", 0))
        except OSError as error:
            print(f"could not open socket {len(sockets)}: {error}", file=sys.stderr)
            break
        sock.setblocking(False)
        sockets.append(sock)

    # Every socket sends before any reply is read, so the mappings are all
    # alive at the same moment, which is what a punch needs of them.
    for index, sock in enumerate(sockets):
        try:
            sock.sendto(probe(run, "mappings", index), (server, BASE_PORT))
        except OSError as error:
            print(f"send failed on socket {index}: {error}", file=sys.stderr)

    selector = selectors.DefaultSelector()
    for sock in sockets:
        selector.register(sock, selectors.EVENT_READ)

    observed = {}
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and len(observed) < len(sockets):
        for key, _ in selector.select(timeout=0.2):
            try:
                parts = key.fileobj.recv(1024).split()
                observed[int(parts[2])] = parts[3].decode()
            except (OSError, IndexError, ValueError):
                pass
    for sock in sockets:
        sock.close()

    addresses = {value.rsplit(":", 1)[0] for value in observed.values()}
    ports = sorted(int(value.rsplit(":", 1)[1]) for value in observed.values())
    print(f"run {run}")
    print(f"  sockets opened     {len(sockets)}")
    print(f"  answered           {len(observed)}")
    print(f"  public addresses   {len(addresses)}  {', '.join(sorted(addresses))}")
    if len(addresses) > 1:
        print("  A peer aiming at the address it was told about cannot reach the")
        print("  mappings made on the others, whatever the port hit rate is.")
    if len(ports) < 2:
        return

    gaps = [b - a for a, b in zip(ports, ports[1:])]
    stretches, current = [], 1
    for gap in gaps:
        if gap == 1:
            current += 1
        else:
            stretches.append(current)
            current = 1
    stretches.append(current)
    stretches.sort(reverse=True)
    print(f"  port range         {ports[0]} - {ports[-1]}")
    print(f"  consecutive runs   {len(stretches)}, longest {stretches[0]}, top five {stretches[:5]}")
    print(f"  span occupied      {ports[-1] - ports[0] + 1} ports for {len(ports)} mappings")
    print("\nCompare the longest run with what the STUN survey measured. If they")
    print("differ, everything concluded from that survey describes the route to a")
    print("STUN server rather than the route to a peer.")


def filtering(server: str) -> None:
    """Asks the server to answer from a port this socket never wrote to."""
    run = run_id()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))

    sock.settimeout(3.0)
    sock.sendto(probe(run, "filtering", 0), (server, BASE_PORT))
    try:
        seen = sock.recv(1024).split()[3].decode()
    except (TimeoutError, OSError, IndexError):
        print("no echo at all: this machine cannot reach the server, so nothing")
        print("below would mean anything. Check the port range is open.")
        return
    print(f"this machine is seen at {seen}")

    sock.sendto(f"PEARL-POKE {run} filtering 1".encode(), (server, BASE_PORT))
    try:
        sock.recv(1024)
    except (TimeoutError, OSError):
        print("\nno answer from the other port.")
        print("This NAT filters on address AND port: a packet is only let in from")
        print("somewhere this socket has already written to. A symmetric peer's")
        print("probes arrive from a port nobody was told about, so they can never")
        print("get through, and no amount of guessing changes that.")
        return
    print("\nthe other port got through.")
    print("This NAT filters on address alone: having written to that machine is")
    print("enough for anything there to answer. A symmetric peer's probes can")
    print("arrive, so a failing punch is not being stopped here.")


def repeat(server: str, rounds: int, gap: float, count: int, window: float) -> None:
    """The same spray over and over, to turn all-or-nothing into a rate."""
    print(f"{'round':>5}  {'sent':>6}  {'echoed':>7}")
    results = []
    for index in range(rounds):
        sent, echoed = spray(server, count, window, quiet=True)
        results.append(echoed)
        print(f"{index + 1:>5}  {sent:>6}  {echoed:>7}", flush=True)
        if index + 1 < rounds:
            time.sleep(gap)
    worked = sum(1 for echoed in results if echoed > 0)
    print(f"\nrounds with anything at all: {worked}/{rounds}")
    if worked in (0, rounds):
        print("Consistent, so whatever decides this is not changing between rounds.")
    else:
        print("It changes between rounds, which rules out anything fixed about")
        print("either machine and leaves the state of something in between.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", help="public address running echo-server.py")
    parser.add_argument("mode", choices=["spray", "mappings", "filtering", "repeat"])
    parser.add_argument("--count", type=int, default=3_072, help="packets per spray")
    parser.add_argument("--window", type=float, default=6.0, help="seconds to spread a spray over")
    parser.add_argument("--sockets", type=int, default=256, help="sockets for the mapping probe")
    parser.add_argument("--rounds", type=int, default=10, help="sprays for repeat mode")
    parser.add_argument("--gap", type=float, default=30.0, help="seconds between repeat rounds")
    args = parser.parse_args()

    if args.mode == "spray":
        spray(args.server, args.count, args.window)
    elif args.mode == "mappings":
        mappings(args.server, args.sockets)
    elif args.mode == "filtering":
        filtering(args.server)
    else:
        repeat(args.server, args.rounds, args.gap, args.count, args.window)
