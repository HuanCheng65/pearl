#!/usr/bin/env python3
"""How many concurrent UDP mappings will this machine's NAT actually give out?

Pearl's birthday hole punching assumes the symmetric side can hold 256 live
mappings at once. Carrier NAT often caps sessions per subscriber well below
that, and evicts the oldest to make room, so the guessing side is aiming at a
target that is both smaller and moving. This opens N sockets, asks one STUN
server for the public address of each, and reports what came back.

    python3 nat-mapping-survey.py [count] [stun_host:port]

Read the output as:
  distinct ports  -- how many mappings existed at once. Well under `count`
                     means the NAT is the limit, and the guessing side cannot
                     win however long it tries.
  no answer       -- sockets whose mapping was never created or was evicted
                     before the reply came back.
  spacing         -- "sequential" NATs allocate predictably, which is worth
                     far more than random guessing.
"""

import os
import random
import socket
import struct
import sys
import time

COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
XOR_MAPPED_ADDRESS = 0x0020


def request() -> bytes:
    return struct.pack("!HHI", BINDING_REQUEST, 0, COOKIE) + os.urandom(12)


def mapped_address(payload: bytes) -> tuple[str, int] | None:
    """The address from XOR-MAPPED-ADDRESS, or None if the reply lacks it.

    The IP matters as much as the port: carrier NAT that maps a subscriber
    across a pool of public addresses puts the mappings somewhere the guessing
    side is not even aiming, however many ports it tries.
    """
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


def survey(count: int, server: tuple[str, int]) -> None:
    sockets = []
    for _ in range(count):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", 0))
        sock.setblocking(False)
        sockets.append(sock)

    # Send from every socket before reading any reply: the point is to have all
    # the mappings alive at the same moment, which is what the punch does.
    for sock in sockets:
        try:
            sock.sendto(request(), server)
        except OSError as error:
            print(f"send failed: {error}", file=sys.stderr)

    seen, deadline = {}, time.monotonic() + 3.0
    while time.monotonic() < deadline and len(seen) < len(sockets):
        for index, sock in enumerate(sockets):
            if index in seen:
                continue
            try:
                payload = sock.recv(1024)
            except BlockingIOError:
                continue
            except OSError:
                continue
            address = mapped_address(payload)
            if address is not None:
                seen[index] = address
        time.sleep(0.01)

    for sock in sockets:
        sock.close()

    answered = sorted(seen.values())
    addresses = sorted({host for host, _ in answered})
    distinct = sorted({port for _, port in answered})
    print(f"sockets opened   {count}")
    print(f"answered         {len(answered)}")
    print(f"public addresses {len(addresses)}  {', '.join(addresses[:4])}")
    print(f"distinct ports   {len(distinct)}")
    if not distinct:
        print("\nNothing came back. UDP to the STUN server may be blocked.")
        return
    if len(addresses) > 1:
        print("\nThe mappings are spread across several public addresses. A peer")
        print("guessing ports at one announced address cannot reach the rest,")
        print("whatever the port hit rate is.")

    print(f"port range       {distinct[0]} - {distinct[-1]}")
    gaps = [b - a for a, b in zip(distinct, distinct[1:])]
    if gaps:
        sequential = sum(1 for gap in gaps if gap == 1)
        print(f"adjacent pairs   {sequential}/{len(gaps)} differ by exactly 1")
        print(f"median gap       {sorted(gaps)[len(gaps) // 2]}")

    # The runs are what decide whether a peer has to guess at all. Scanning
    # every S-th port is certain to land inside any run of S or more
    # consecutive ports, so the longest run sets how few probes it takes to be
    # sure of a hit — no probability involved. A set that is one long run is
    # the best case; one broken into short runs is barely better than random.
    runs, current = [], 1
    for gap in gaps:
        if gap == 1:
            current += 1
        else:
            runs.append(current)
            current = 1
    runs.append(current)
    runs.sort(reverse=True)
    span = distinct[-1] - distinct[0] + 1
    print(f"\nruns of consecutive ports  {len(runs)}")
    print(f"longest run                {runs[0]}")
    print(f"run lengths (top 5)        {runs[:5]}")
    print(f"span occupied              {span} ports for {len(distinct)} mappings")

    scannable = 65535 - 1024 + 1
    print()
    if runs[0] >= 2:
        probes = -(-scannable // runs[0])
        print(f"A peer scanning every {runs[0]}th port is CERTAIN to hit one of")
        print(f"these, and needs {probes} probes to do it.")
        random_expected = 3072 * len(distinct) / scannable
        print(f"Random spraying needs 3072 probes for {random_expected:.0f} expected hits.")
        if probes < 3072:
            print(f"So the scan is {3072 / probes:.0f}x cheaper AND certain instead of likely.")
        else:
            print("So the scan costs more than spraying and buys certainty for it.")
    else:
        print("No two mappings are adjacent, so there is no run to scan for.")
        print("Only random spraying applies here.")


if __name__ == "__main__":
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 256
    host, _, port = (sys.argv[2] if len(sys.argv) > 2 else "stun.miwifi.com:3478").partition(":")
    address = (socket.gethostbyname(host), int(port or 3478))
    print(f"asking {host} ({address[0]}:{address[1]}) from {count} sockets\n")
    survey(count, address)
