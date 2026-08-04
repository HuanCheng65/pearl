#!/usr/bin/env python3
"""Can this machine's NAT be asked what it lets back in?

Hole punching cares about filtering, not just mapping. A NAT that only
accepts a reply from the exact address and port it was sent to will drop
every probe from a symmetric peer, because that peer's probes leave from a
different port than the one it published. Nothing about the number of probes
or the timing changes that, so knowing it in advance is the difference
between reporting "cannot work, here is what to change" and spending twenty
seconds in silence.

RFC 5780 measures it with CHANGE-REQUEST: ask the server to answer from
another address, or another port, and see what arrives. It needs a server
with a second address, which most public ones do not have, and there is no
point writing the client half before knowing whether anything will answer.
This reports, per server:

  other-address   whether the server advertises a second address at all,
                  which is the prerequisite for either test
  changed IP+port EIF if a reply arrives: anybody can reach us
  changed port    ADF if a reply arrives but the first test got none
  neither         APDF, or the server does not implement CHANGE-REQUEST —
                  which this cannot tell apart, hence the first column

    python3 nat-filtering-probe.py [server:port ...]
"""

import os
import socket
import struct
import sys
import time

COOKIE = 0x2112A442
BINDING_REQUEST = 0x0001
CHANGE_REQUEST = 0x0003
XOR_MAPPED_ADDRESS = 0x0020
RESPONSE_ORIGIN = 0x802B
OTHER_ADDRESS = 0x802C

CHANGE_IP = 0x04
CHANGE_PORT = 0x02

DEFAULT_SERVERS = [
    "stun.miwifi.com:3478",
    "stun.chat.bilibili.com:3478",
    "stun.douyucdn.cn:18000",
    "stun.hitv.com:3478",
    "stun.cloudflare.com:3478",
]


def request(change: int = 0) -> bytes:
    body = b""
    if change:
        body = struct.pack("!HHI", CHANGE_REQUEST, 4, change)
    return struct.pack("!HHI", BINDING_REQUEST, len(body), COOKIE) + os.urandom(12) + body


def attributes(payload: bytes) -> dict[int, bytes]:
    if len(payload) < 20:
        return {}
    length = struct.unpack("!H", payload[2:4])[0]
    body, offset, found = payload[20 : 20 + length], 0, {}
    while offset + 4 <= len(body):
        kind, size = struct.unpack("!HH", body[offset : offset + 4])
        found[kind] = body[offset + 4 : offset + 4 + size]
        offset += 4 + size + (-size % 4)
    return found


def address(value: bytes, xor: bool) -> tuple[str, int] | None:
    """A STUN address attribute. XOR-MAPPED-ADDRESS is masked, the rest are not."""
    if len(value) < 8 or value[1] != 0x01:
        return None
    port = struct.unpack("!H", value[2:4])[0]
    host = struct.unpack("!I", value[4:8])[0]
    if xor:
        port ^= COOKIE >> 16
        host ^= COOKIE
    return socket.inet_ntoa(struct.pack("!I", host)), port


def ask(sock: socket.socket, server: tuple[str, int], change: int, wait: float):
    """Sends one request and returns (source, attributes) for the first reply.

    The source matters as much as the body: the whole point of CHANGE-REQUEST
    is that a reply arriving from somewhere else proves the NAT let in a
    packet from an address this socket never wrote to.
    """
    sock.sendto(request(change), server)
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        sock.settimeout(max(0.05, deadline - time.monotonic()))
        try:
            payload, source = sock.recvfrom(1024)
        except (socket.timeout, OSError):
            continue
        return source, attributes(payload)
    return None, {}


def probe(name: str, server: tuple[str, int]) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 0))
    try:
        _, first = ask(sock, server, 0, 2.0)
        if not first:
            print(f"{name:<32} no answer")
            return

        mapped = first.get(XOR_MAPPED_ADDRESS)
        seen = address(mapped, xor=True) if mapped else None
        other = first.get(OTHER_ADDRESS)
        alternate = address(other, xor=False) if other else None
        origin = first.get(RESPONSE_ORIGIN)
        origin = address(origin, xor=False) if origin else None

        if alternate is None:
            print(f"{name:<32} mapped {seen[0]}:{seen[1]}   no OTHER-ADDRESS, cannot test")
            return

        # A reply from the alternate address and port proves the NAT accepts a
        # packet from somewhere this socket has never sent to.
        source, _ = ask(sock, server, CHANGE_IP | CHANGE_PORT, 3.0)
        if source is not None and source[0] != server[0]:
            print(
                f"{name:<32} mapped {seen[0]}:{seen[1]}   alt {alternate[0]}:{alternate[1]}"
                f"   EIF (answered from {source[0]}:{source[1]})"
            )
            return

        source, _ = ask(sock, server, CHANGE_PORT, 3.0)
        if source is not None and source[1] != server[1]:
            print(
                f"{name:<32} mapped {seen[0]}:{seen[1]}   alt {alternate[0]}:{alternate[1]}"
                f"   ADF (answered from port {source[1]})"
            )
            return

        print(
            f"{name:<32} mapped {seen[0]}:{seen[1]}   alt {alternate[0]}:{alternate[1]}"
            f"   APDF (neither change answered)"
        )
    finally:
        sock.close()


if __name__ == "__main__":
    servers = sys.argv[1:] or DEFAULT_SERVERS
    print(f"{'server':<32} result\n")
    for entry in servers:
        host, _, port = entry.partition(":")
        try:
            resolved = socket.gethostbyname(host)
        except OSError as error:
            print(f"{entry:<32} {error}")
            continue
        probe(entry, (resolved, int(port or 3478)))
