#!/usr/bin/env python3
"""Does this NAT allocate ports from one counter, or one per destination?

Port prediction only works if a port observed toward one address tells you
anything about the port that will be used toward another. Two shapes of
symmetric NAT look identical to a single STUN query and behave oppositely:

  one global counter   -- every new mapping takes the next port, whoever it is
                          for. An observation toward a STUN server predicts the
                          mapping toward a peer, so a narrow guess window works.
  per-destination band -- each destination gets its own region of the port
                          space. The observation predicts nothing about a
                          different peer, and a narrow window aimed at it would
                          miss everything a uniform spray would have found.

Alternating queries between two STUN servers separates them. Under one counter
the ports interleave in issue order regardless of which server was asked; under
per-destination bands they separate into two runs that do not interleave.
"""

import os
import socket
import struct
import sys
import time

COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
XOR_MAPPED_ADDRESS = 0x0020


def mapped(payload: bytes) -> tuple[str, int] | None:
    if len(payload) < 20:
        return None
    length = struct.unpack("!H", payload[2:4])[0]
    body, offset = payload[20 : 20 + length], 0
    while offset + 4 <= len(body):
        kind, size = struct.unpack("!HH", body[offset : offset + 4])
        value = body[offset + 4 : offset + 4 + size]
        if kind == XOR_MAPPED_ADDRESS and len(value) >= 8 and value[1] == 0x01:
            port = struct.unpack("!H", value[2:4])[0] ^ (COOKIE >> 16)
            host = socket.inet_ntoa(
                struct.pack("!I", struct.unpack("!I", value[4:8])[0] ^ COOKIE)
            )
            return host, port
        offset += 4 + size + (-size % 4)
    return None


def ask(server: tuple[str, int]) -> tuple[str, int] | None:
    """One query from a fresh socket, so each answer is a fresh mapping."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.5)
    try:
        sock.sendto(struct.pack("!HHI", BINDING_REQUEST, 0, COOKIE) + os.urandom(12), server)
        return mapped(sock.recv(1024))
    except OSError:
        return None
    finally:
        sock.close()


def main(rounds: int, names: list[str]) -> None:
    servers = []
    for name in names:
        host, _, port = name.partition(":")
        servers.append((name, (socket.gethostbyname(host), int(port or 3478))))

    print(f"alternating {rounds} rounds between {len(servers)} servers\n")
    print(f"{'round':>5}  {'server':<30} {'public address':<22} {'step'}")

    # Recorded per round rather than as one stream: a dropped answer must not
    # shift everything after it into the wrong comparison.
    trace: list[dict[str, int]] = []
    addresses: set[str] = set()
    for index in range(rounds):
        seen: dict[str, int] = {}
        for name, address in servers:
            answer = ask(address)
            if answer is None:
                print(f"{index:>5}  {name:<30} no answer")
                continue
            host, port = answer
            addresses.add(host)
            previous = trace[-1].get(name) if trace else None
            step = "" if previous is None else f"{port - previous:+d}"
            print(f"{index:>5}  {name:<30} {host + ':' + str(port):<22} {step}")
            seen[name] = port
        trace.append(seen)
        time.sleep(0.05)

    if sum(len(round_ports) for round_ports in trace) < 4:
        print("\nToo few answers to say anything.")
        return
    if len(addresses) > 1:
        print(f"\nThe public address itself varies: {', '.join(sorted(addresses))}.")
        print("Peers aiming at one announced address cannot reach mappings made")
        print("on another, whatever the ports do.")

    # The queries alternate, so no two adjacent entries share a server. Compare
    # each server's own sequence against the gap between servers instead: a
    # single counter interleaves the two into one rising run, so both numbers
    # come out the same size. Separate counters make each server's own step
    # tiny while the gap between them stays large and constant.
    own_steps: dict[str, list[int]] = {}
    for name, _ in servers:
        ports = [round_ports[name] for round_ports in trace if name in round_ports]
        steps = [b - a for a, b in zip(ports, ports[1:])]
        if steps:
            own_steps[name] = steps

    # Only ports observed in the same round are compared, so a gap never
    # reflects two measurements taken at different times.
    gaps = [
        abs(round_ports[servers[0][0]] - round_ports[servers[1][0]])
        for round_ports in trace
        if servers[0][0] in round_ports and servers[1][0] in round_ports
    ]
    if not gaps or not own_steps:
        print("\nNot enough paired rounds to compare the two servers.")
        return

    print()
    for name, steps in own_steps.items():
        print(f"step per new mapping, {name:<30} {min(steps)}..{max(steps)}")
    own = max(max(abs(step) for step in steps) for steps in own_steps.values())
    print(f"gap between the two servers' ports    {min(gaps)}..{max(gaps)}")
    print()

    if min(gaps) > max(own, 1) * 64:
        print("PER-DESTINATION BANDS, each allocated sequentially.")
        print("Predictable within one destination and useless across them: the")
        print("port seen toward a STUN server says nothing about the mapping")
        print("toward a peer, and the peer's band cannot be learned without a")
        print("packet already getting through. Narrowing the guess window at an")
        print("observed port would aim at the wrong region entirely. Spray")
        print("uniformly, and put the effort into port mapping instead.")
    else:
        print("ONE COUNTER shared across destinations.")
        print("A port observed toward any address predicts the next mapping, so")
        print("guessing belongs in a narrow window just above the peer's")
        print("observed port rather than sprayed across 64k.")


if __name__ == "__main__":
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    names = sys.argv[2:] or ["stun.miwifi.com:3478", "stun.chat.bilibili.com:3478"]
    main(rounds, names)
