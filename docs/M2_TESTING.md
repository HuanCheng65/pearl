# M2a Two-Machine Test

This checklist validates the v0.3 secure direct path before M2b path switching work begins.

## Prepare

Use the same Pearl build and signaling URL on both machines. Place the machines on different networks for the primary run, such as home broadband and a phone hotspot.

Record these fields from `pearl probe --json` on both machines:

- `nat.class`
- `nat.ip6`
- `nat.udp_blocked`
- successful STUN servers and mapped addresses

Allow the Pearl binary through each operating system firewall for private and public UDP networks.

Where both machines have working IPv6 the direct v6 path wins every time, and the hole punching that most players depend on never runs. Run each network pair twice: once as the machines are, and once with `--no-ipv6` on **both** ends to force the punch. The `Path ready` line says which path was actually taken, so use it to confirm the run tested what it was meant to. Do not read anything into the time to connect on runs where only one end passed the flag: the other end still advertises v6 candidates and pays a probe timeout for each.

Run both sides with diagnostics enabled and keep the stderr output with the result record:

```bash
RUST_LOG=pearl_core=debug pearl host ... 2> pearl-host.log
RUST_LOG=pearl_core=debug pearl join ... 2> pearl-guest.log
```

## Host

Open the Minecraft Java world to LAN and copy the port printed by the game log:

```bash
pearl host \
  --mc-port 52731 \
  --signal https://signal.example.com \
  --name Steve
```

Read the twelve digits on the `Invitation` line to the guest, or send the `Or send` link. Keep the host process running.

## Guest

Pass the twelve digits as one quoted argument. The spoken form, one run of
digits, and the link are all accepted:

```bash
pearl join '483920 517304' \
  --signal https://signal.example.com \
  --name Alex \
  --local-port 25566
```

Pearl should print these stages in order:

1. `Network`
2. `Hole punching`
3. `Path ready ... LAN | direct IPv6 | UDP punched`
4. `Connected`
5. `Minecraft connect to 127.0.0.1:25566`

Join `127.0.0.1:25566` from Minecraft Direct Connection and play for at least ten minutes.

## Acceptance

- The secure invitation connects successfully.
- The host and guest each show a selected path and a plausible RTT.
- On a machine that has both a local network route to the peer and working IPv6, the selected path is `LAN` on repeated runs rather than alternating with `direct IPv6`.
- Minecraft login, chunk loading, movement, chat, and inventory actions work in both directions.
- The connection stays active across at least three 20-second keepalive intervals.
- A single wrong digit in the password is refused, and the guest is told the password did not match rather than seeing a bare connection error.
- Eight wrong passwords lock the room: the host prints `Room locked`, further guests are turned away, and guests already playing are unaffected.
- The rejected guest does not end the host session: the host logs the rejection and the correct invitation still connects afterwards.
- A second guest joining while the first is playing gets its own `Path ready` and `Connected` lines on the host, and both guests can play at the same time.
- Closing one guest prints `Disconnected` on the host and leaves the other guest's game untouched.
- A guest turned away for a bad invitation reports the reason it was given, not a bare connection error.
- `pearl host --mc-log <path to latest.log>` connects without `--mc-port`: open the world to LAN after Pearl has started and the tunnel picks up the printed port. Closing and reopening the world moves to the new port without restarting Pearl.
- The room appears in Minecraft's multiplayer screen on the guest's machine, named after the host, without using Direct Connection.
- Interrupting the network between the host and the signaling service leaves connected guests playing, and the host prints `Signaling connected` once it is back. A guest that joins afterwards still connects, which is what proves the host re-published its candidates.
- Stopping the Minecraft server while the tunnel is up produces a `tunnel stream failed` warning naming the unreachable port rather than silence.
- With the guest on Wi-Fi and a wired route to the host also available, unplugging or disabling one of them prints `Path switched` and **the player stays in the world** — no kick, no rejoin, no chat disconnect message. This is the point of the whole path layer; a player being thrown out is a failure even if it reconnects.
- After that switch, the guest prints a `Switch cost` line. Record the numbers **separately for `(same class)` and `(across classes)` switches** — the line says which it was. They decide opposite things, so averaging them together answers neither question:
  - *Same class* (one local address to another, one punched mapping to another): the old estimates still describe a similar link. Loss here means the carried state hurts even between alike paths, which would be surprising.
  - *Across classes* (local ↔ punched ↔ relayed): the only case where discarding the estimates could be worth it. Single-digit lost packets means leave it alone; tens or hundreds is the evidence for resetting the congestion state on this kind of switch and not the other.
- Killing the active path outright (blocking the peer's address at the firewall) prints `Path lost` and then either a `Path switched` to something else or, after ten seconds, a clean failure — not a hang.
- Where the router forwards a port, `Path ready` says `forwarded port` and the run connects without any guessing. Check both machines with `pearl probe`: a `Mapped` candidate means the gateway answered. Compare against a run with `--no-port-mapping` on both ends to see what the rest of the path layer manages alone. A router with UPnP, NAT-PMP and PCP all disabled — the common default — produces no `Mapped` candidate and no error, which is the expected outcome rather than a failure.
- Behind a home router that is itself inside a carrier NAT, `Forwarded` reads `router only · a second NAT is in the way` rather than reporting nothing. There is no `Mapped` candidate and there should not be — the address the router hands out is on the carrier's private network. The mapping is still held, because it makes the router accept packets on that port from senders it has not seen before, which is what a punch needs from it. Worth timing a punch on such a network against one with `--no-port-mapping`: the difference, if any, is that effect alone.
- A guest whose direct path fails starts looking for a carrier about two and a half seconds in, not after the punch runs out. Time from `Hole punching` to `Relayed path` on a pair that cannot connect directly: it should be a few seconds, not the twenty-odd the full punch takes to give up.
- With three players where two cannot reach each other, the third carries: the stuck player prints `Relayed path`, the carrying player logs `carrying packets between two peers`, and the game works. Force this with `--relay-only` on the stuck player when the networks are too cooperative to reproduce it naturally.
- The carrying player's own game is unaffected while forwarding, and closing the carried player's session leaves the carrier playing.

## Result Record

Capture the following for each network pair:

```text
Date:
Pearl version:
Host network / NAT / IPv6:
Guest network / NAT / IPv6:
Selected path:
RTT:
Time to connect:
Session duration:
Path switches, same class (lost / congestion events / RTT before → after):
Path switches, across classes (lost / congestion events / RTT before → after):
Carried by another player:
Result:
Error and diagnostics:
```

Run at least these pairs when available: home broadband to phone hotspot, two different home ISPs, campus network to home broadband, and two phone hotspots.
