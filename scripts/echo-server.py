#!/usr/bin/env python3
"""The vantage point outside everybody's NAT.

Both ends of a failing punch sit behind carrier NAT, so neither can tell a
packet that was never sent from one that was dropped on the way. Every
measurement so far has had to infer what happened between them from what
arrived, which is exactly the thing that did not arrive. A machine with a
public address can count both.

Run this there. It answers, and tallies, three separate probes from
`echo-probe.py`:

  spray      One packet at each of many ports, the shape of a guessing
             phase. The tally here is how many left the far network; the
             probe's own tally is how many came back. Two numbers, so a
             missing packet can be blamed on the right direction.
  mappings   Many sockets, one port, the shape of a mapping phase. Every
             reply carries the source address as seen from out here, which
             is what the NAT actually did toward a real peer rather than
             toward a STUN server.
  poke       An unsolicited packet from a port the prober never wrote to,
             which is the difference between a NAT that filters on address
             and one that filters on address and port.

    python3 echo-server.py [--base 40000] [--ports 2048]

Every port in the range has to be reachable, so open them in whatever
firewall or security group is in front of this machine. Binding thousands of
sockets also needs the open-file limit raised: `ulimit -n 8192`.
"""

import argparse
import selectors
import socket
import sys
import time
from collections import defaultdict

# Long enough that a paced spray does not look like two runs, short enough
# that a summary appears while the person who started it is still watching.
QUIET_SECONDS = 3.0

PROBE = b"PEARL-PROBE"
POKE = b"PEARL-POKE"


class Run:
    """What one probe run has sent us so far."""

    def __init__(self, kind: str) -> None:
        self.kind = kind
        self.first = time.monotonic()
        self.last = self.first
        self.seen: set[int] = set()
        self.duplicates = 0
        self.sources: dict[int, tuple[str, int]] = {}
        self.source_ips: set[str] = set()

    def record(self, seq: int, source: tuple[str, int]) -> None:
        self.last = time.monotonic()
        if seq in self.seen:
            self.duplicates += 1
        self.seen.add(seq)
        self.sources[seq] = source
        self.source_ips.add(source[0])


def summarize(run_id: str, run: Run) -> None:
    span = run.last - run.first
    print(f"\nrun {run_id} ({run.kind})")
    print(f"  arrived            {len(run.seen)}")
    if run.duplicates:
        print(f"  duplicates         {run.duplicates}")
    print(f"  spread over        {span:.2f}s")
    print(f"  source addresses   {len(run.source_ips)}  {', '.join(sorted(run.source_ips))}")

    ports = sorted({port for _, port in run.sources.values()})
    if len(ports) < 2:
        return

    # The same analysis as the STUN survey, so the two are comparable: what
    # matters for a peer guessing at these is how long the consecutive stretches
    # are, not how many mappings exist.
    gaps = [b - a for a, b in zip(ports, ports[1:])]
    runs, current = [], 1
    for gap in gaps:
        if gap == 1:
            current += 1
        else:
            runs.append(current)
            current = 1
    runs.append(current)
    runs.sort(reverse=True)
    print(f"  distinct ports     {len(ports)}  ({ports[0]} - {ports[-1]})")
    print(f"  consecutive runs   {len(runs)}, longest {runs[0]}, top five {runs[:5]}")
    print(f"  span occupied      {ports[-1] - ports[0] + 1} ports")
    if len(run.source_ips) > 1:
        print("  NOTE: more than one public address. A peer aiming at the one it")
        print("        was told about cannot reach mappings made on the others.")


def poke(sockets: list[socket.socket], target: tuple[str, int], written_to: int) -> None:
    """Answers from a port this prober has never written to.

    A NAT that filters on address alone lets this in, because the prober has
    just sent to this machine. One that filters on address *and* port drops
    it. That is the whole distinction, and it decides whether a symmetric
    peer's probes — which always arrive from a port nobody was told about —
    can ever get through.
    """
    for sock in sockets:
        if sock.getsockname()[1] != written_to:
            sock.sendto(b"PEARL-POKE-REPLY", target)
            return


def serve(base: int, count: int) -> None:
    # This runs for as long as somebody is testing, and what it prints is only
    # useful while they are still watching. Redirected to a file it would
    # otherwise say nothing until it was stopped.
    sys.stdout.reconfigure(line_buffering=True)
    selector = selectors.DefaultSelector()
    sockets = []
    for offset in range(count):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind(("0.0.0.0", base + offset))
        except OSError as error:
            print(f"could not bind {base + offset}: {error}", file=sys.stderr)
            if not sockets:
                sys.exit(1)
            break
        sock.setblocking(False)
        selector.register(sock, selectors.EVENT_READ)
        sockets.append(sock)

    print(f"listening on {base}-{base + len(sockets) - 1} ({len(sockets)} ports)")
    print("waiting for probes; Ctrl-C to stop\n")

    runs: dict[str, Run] = {}
    reported: set[str] = set()
    while True:
        for key, _ in selector.select(timeout=1.0):
            sock = key.fileobj
            try:
                payload, source = sock.recvfrom(1024)
            except OSError:
                continue

            parts = payload.split()
            if not parts or parts[0] not in (PROBE, POKE):
                continue
            # PEARL-PROBE <run> <kind> <seq>
            if len(parts) < 4:
                continue
            run_id, kind, seq = parts[1].decode(), parts[2].decode(), int(parts[3])

            if parts[0] == POKE:
                poke(sockets, source, sock.getsockname()[1])
                continue

            run = runs.get(run_id)
            if run is None:
                run = runs[run_id] = Run(kind)
                print(f"run {run_id} ({kind}) started from {source[0]}")
            run.record(seq, source)

            # The reply carries the address as seen from out here, which is
            # the only way the prober learns what its NAT did.
            reply = f"PEARL-ECHO {run_id} {seq} {source[0]}:{source[1]}".encode()
            try:
                sock.sendto(reply, source)
            except OSError:
                pass

        now = time.monotonic()
        for run_id, run in list(runs.items()):
            if run_id not in reported and now - run.last > QUIET_SECONDS:
                summarize(run_id, run)
                reported.add(run_id)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=int, default=40_000, help="first port to bind")
    parser.add_argument("--ports", type=int, default=2_048, help="how many ports to bind")
    args = parser.parse_args()
    try:
        serve(args.base, args.ports)
    except KeyboardInterrupt:
        print("\nstopped")
