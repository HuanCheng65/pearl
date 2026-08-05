# Pearl

Pearl provides P2P connectivity for Minecraft launchers. The current implementation covers the M1 signaling/probing foundation and the v0.3 M2a secure direct-tunnel flow from [docs/DESIGN.md](docs/DESIGN.md).

## Implemented

- `pearl-core`: the library — RFC 5389 STUN client, interface candidate collection, UDP reachability probe, EIM/EDM NAT classification, path layer, QUIC transport, and TCP tunnel.
- `pearl-cli`: the `pearl` binary that drives `pearl-core` from the command line. Launcher integrations link the library instead.
- `pearl-ui`: the desktop application — Tauri and Svelte over `pearl-core`, currently the multiplayer screen. See [pearl-ui/README.md](pearl-ui/README.md).
- `pearl-signal`: Cloudflare Worker and Durable Object room service using WebSocket Hibernation, persisted room metadata, compact socket attachments, and alarm-driven expiry.
- Room lifecycle: six-digit codes, hashed host tokens, host reconnect grace, empty-room expiry, member snapshots, and peer events.
- Connection coordination: endpoint exchange, synchronized `punch_go`, client-owned `path_report`, and forwarding capability announcements. The service acts as a message board and performs no path arbitration.
- Direct path: NodeID-bound UDP probe frames, LAN/IPv6/IPv4 punching priority, RTT measurement, 20-second QUIC keepalive, and a fixed 1200-byte UDP payload ceiling.
- Magic socket: QUIC rides on both address families at once, so a peer is answered on whichever family it selected rather than only the one this side ranked highest.
- End-to-end authentication: persistent Ed25519 identities, secure `pearl://` invitations carrying a 128-bit room secret and host fingerprint, TLS fingerprint verification, and an HMAC proof inside the encrypted channel.
- TCP tunnel: one local TCP connection per QUIC bidirectional stream, with clean connection shutdown handling.
- CLI workflow: `pearl host` and `pearl join '<INVITE>'` complete a host/guest session.
- Abuse controls: Cloudflare rate-limit binding, room size limit, message validation, and host-auth backoff.

A host serves several guests at once, each with its own path and tunnel.
Joining takes twelve digits, authenticated with a password key exchange bound
to the QUIC connection. Signaling reconnects on its own and re-announces
candidates when the machine changes network. The host hears the game announce
the world it opened and needs to be told nothing about it, guests see the room
in Minecraft's own multiplayer list, and
a launcher can drive the whole thing over JSON-RPC.

Probing carries on after a connection is up. Every peer gets one stable address
that QUIC uses for the whole session, and the path underneath it can change
without the connection, its streams or the game's TCP sockets noticing — so a
player whose network changes is not thrown out of the world. A better path has
to answer three consecutive probes before traffic moves to it; a failed one is
replaced at once.

When nothing direct works, another player in the room can carry the packets.
Routes are opened over connections that already proved the room password, the
data travels as QUIC datagrams on them, and the player in the middle only ever
sees ciphertext. Forwarded paths rank last, so they are used only when they are
the only thing that works.

Still to come: M4 covers field tuning of the birthday-paradox punching already
implemented, and failure diagnostics.

## Probe The Network

Requirements: Rust 1.87 or newer.

```bash
cargo run -p pearl-cli -- probe
cargo run -p pearl-cli -- probe --json
```

Pearl queries the default STUN pool until it receives two valid mappings. Repeated `--stun` flags replace the pool and query every supplied server:

```bash
cargo run -p pearl-cli -- probe --json \
  --stun stun.miwifi.com:3478 \
  --stun stun.cloudflare.com:3478
```

The preferred UDP port is `25585`. Pearl selects an ephemeral port when that port is occupied and says so, because a router forward or firewall rule written for the preferred port stops applying the moment that happens.

Pearl also asks the router to forward that port, over PCP, NAT-PMP or UPnP IGD, whichever answers. A router that does turns the hardest NAT case into no NAT at all, and only one of the two players needs it to work. Nothing is forwarded on a router with all three disabled, which is the common default; Pearl falls back to hole punching and says so.

Two flags exist for measuring what the rest of the path layer manages on its own, and both ends have to pass them:

- `--no-ipv6` ignores IPv6 and connects over IPv4 only. Where both players have working IPv6 the direct v6 path always wins, so this is how you exercise the hole punching everyone else depends on.
- `--no-port-mapping` skips asking the router.

## Run The Signal Service

Requirements: Node.js 24 and pnpm 10. The lockfile is `pnpm-lock.yaml`; `npm` and `yarn` are not supported.

```bash
cd pearl-signal
pnpm install
pnpm test
pnpm run typecheck
pnpm run dev
```

The local Worker listens at `http://localhost:8787`. With the server running, execute the full host/guest WebSocket flow:

```bash
pnpm run smoke
```

Create a room with an Ed25519 NodeID encoded as 52 lowercase base32 characters:

```bash
curl -X POST http://localhost:8787/rooms \
  -H 'content-type: application/json' \
  -d '{"node_id":"pearl1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'
```

The response contains `code` and `host_token`. Connect to `/rooms/{code}/ws`, then send `hello` as the first WebSocket message.

### Deploy the signaling service

Two machines on different networks cannot both reach a local `wrangler dev`, so
a real test needs the Worker deployed. The free tier covers it.

```bash
cd pearl-signal
pnpm install
pnpm exec wrangler login
pnpm exec wrangler deploy
```

Wrangler prints the URL it published to, ending in `workers.dev`. Check it and
keep it:

```bash
export PEARL_SIGNAL=https://pearl-signal.<your-subdomain>.workers.dev
curl -i -A pearl/0.1.3 "$PEARL_SIGNAL/health"
```

A `workers.dev` subdomain is not inside a zone you own, so none of the rules
below apply to it. They are only needed when the service is put on a custom
hostname — which is what the service Pearl ships pointed at, `PEARL_SIGNAL`
being how anything else is reached:

```
https://pearl.huanchengfly.top
```

A `workers.dev` subdomain was not enough for that one. Reaching it from
mainland China works sometimes and not others, and a room code that depends on
whose network it is asked from is worse than one that never worked.

### Cloudflare security rules

The signaling hostname serves a machine-to-machine API. Cloudflare Challenge Pages return HTML and interrupt the JSON and WebSocket protocols. Configure the dedicated signaling hostname as follows:

1. Create a Configuration Rule matching `(http.host eq "pearl.huanchengfly.top" and starts_with(http.user_agent, "pearl/"))` and set **Under Attack Mode** to **Off**.
2. Create a WAF Custom Rule with the same expression, choose **Skip**, and select remaining custom rules, managed rules, rate limiting rules, Super Bot Fight Mode rules, Browser Integrity Check, and Security Level.
3. Keep the Worker's `ROOM_RATE_LIMITER` binding enabled. Cloudflare network and application-layer DDoS protections remain active.

Free-plan Bot Fight Mode applies zone-wide. Turn it off for a zone containing machine API clients, or use Super Bot Fight Mode with the hostname skip rule. Confirm the result with:

```bash
curl -i -A pearl/0.1.3 https://pearl.huanchengfly.top/health
```

The expected response is HTTP 200 with `{"status":"ok","service":"pearl-signal",...}`.
An HTML page titled "Just a moment..." means one of these rules is missing: a
challenge is being served to a client that cannot answer one, and every room on
that hostname is unreachable until it stops.

## Run A Direct Tunnel

Start the local signal service first, then run the host. Nothing has to be said
about the game: opening a world to LAN makes it announce itself on the network,
and Pearl listens for that. It follows the world if it is closed and reopened on
a different port, and works whichever launcher started the game.

```bash
cargo run -p pearl-cli -- host \
  --signal http://127.0.0.1:8787 \
  --name Steve
```

Pass `--mc-port 52731` to forward to a port that was read off the chat line
instead — a dedicated server announces nothing, so that is the way to reach one.
A launcher that knows where the game's log is can point Pearl at it, which picks
up the port the game prints and follows a reopened world the same way:

```bash
cargo run -p pearl-cli -- host \
  --mc-log ~/.minecraft/logs/latest.log \
  --signal http://127.0.0.1:8787 \
  --name Steve
```

Pearl prints twelve digits — a room code and a room password:

```bash
Room code        483920
Invitation       483920 517304
Or send          pearl://483920/517304
```

Read the twelve digits to the guest, or send the link. Both carry the same two
numbers and are equally secure; the link only saves typing. The password never
reaches the signaling service — it is what the two machines authenticate each
other with:

```bash
cargo run -p pearl-cli -- join '483920 517304' \
  --signal http://127.0.0.1:8787 \
  --name Alex
```

The guest command prints a loopback address such as `127.0.0.1:25566`, and announces the room to the game on this machine so it appears in Minecraft's multiplayer screen by itself. That announcement is sent to loopback rather than multicast, because the address the game lists is the one the announcement came from: a multicast beacon leaves through whichever interface the routing table picks, which on a machine running a VPN or a proxy in tunnel mode is the tunnel adapter, and the room would be listed at an address the tunnel does not answer. Direct Connection with the printed address works too. The announcement carries a mark after the part the game reads, so a host watching for a world on the same machine can tell a guest's tunnel from a game's world; without it, running both here would have the host forward into its own tunnel. Use `--local-port 25566` to request a stable guest port. Both commands accept repeated `--stun host:port` flags, `--udp-port`, `--stun-timeout-ms`, and `--identity <PATH>` for development and network testing.

### Drive Pearl From A Launcher

`pearl serve` speaks newline-delimited JSON-RPC so a launcher can start and stop
sessions instead of a person running commands. Over stdin and stdout it needs no
credentials — whoever spawned the process holds the pipes:

```bash
cargo run -p pearl-cli -- serve --signal http://127.0.0.1:8787
```

```jsonc
{"id":1,"method":"host_start","params":{"mc_log":"/home/steve/.minecraft/logs/latest.log"}}
{"id":1,"ok":true,"result":{"started":"host"}}
{"event":"room_created","code":"483920","invite":"pearl://483920#..."}
{"event":"peer_state","node_id":"pearl1...","state":"lan","rtt_ms":12}
```

Methods are `host_start`, `join`, `host_stop`, `leave`, and `status`. Events
arrive unprompted on the same stream, and the recent ones are replayed to a
launcher that attaches part-way through a session.

`--listen 127.0.0.1:PORT` serves the same protocol over a loopback socket
instead. Any program on the machine can open that socket, so a session there
must first send `{"method":"authenticate","params":{"token":"..."}}` with the
token from the configuration directory; nothing else is answered until it does.
`--print-token` writes it to stdout for a launcher to read at startup. Pearl
refuses to listen on anything but loopback.

### Diagnostics

Status lines go to stdout; diagnostics go to stderr through `tracing`, filtered by `RUST_LOG`:

```bash
RUST_LOG=pearl_core=debug cargo run -p pearl-cli -- join '<INVITE>'
```

`pearl_core=info` (the default) reports the selected path, birthday-punch rounds, guests admitted and turned away, and any tunnel stream that fails — including a Minecraft port that refuses connections, which otherwise looks exactly like a healthy tunnel. `pearl_core=debug` adds one line per candidate that answers a probe. `RUST_LOG=debug` also includes quinn's own logs.

Use [docs/M2_TESTING.md](docs/M2_TESTING.md) for the two-machine acceptance procedure and result template.

Two scripts measure what a network will actually do, which the logs cannot tell you. `scripts/nat-mapping-survey.py` reports how many concurrent mappings the NAT hands out, whether they share one public address, and how they are laid out in the port space. `scripts/nat-alloc-pattern.py` reports whether ports come from one counter or one per destination, which decides whether a peer can predict them at all. Run both on a machine before reading anything into a hole punch that did not connect. [docs/TRAVERSAL_PLAN.md](docs/TRAVERSAL_PLAN.md) records what they have already established and what is planned on top of it.

## Release

The version lives in one place: `version` under `[workspace.package]` in the
root `Cargo.toml`. The signaling Worker is told its version when it is
deployed, so there is nothing to keep in step:

```bash
scripts/deploy-signal.sh
```

A Worker answering `/health` with `"version": "dev"` was started locally rather
than deployed, which is worth being able to tell apart. Deploying stays manual:
it is a running service, and releasing binaries is not by itself a decision to
replace it.

To release, set the version, commit, and push the tag:

```bash
# edit version = "..." under [workspace.package] in Cargo.toml
cargo update --workspace
git commit -a -m "chore: release 0.2.0"
git tag v0.2.0
git push origin main --tags
```

The tag runs the full test suite first, then builds and attaches:

| Archive | Platform |
| --- | --- |
| `pearl-<version>-linux-x86_64.tar.gz` | Linux x86-64, statically linked against musl |
| `pearl-<version>-linux-aarch64.tar.gz` | Linux ARM64, statically linked against musl |
| `pearl-<version>-windows-x86_64.zip` | Windows x86-64, native MSVC toolchain |
| `pearl-<version>-windows-aarch64.zip` | Windows ARM64, native MSVC toolchain |
| `pearl-<version>-macos-universal.tar.gz` | macOS, both architectures in one binary, ad-hoc signed |

`SHA256SUMS` covers every archive. A tag whose name does not match the version
in the tree fails the build rather than publishing archives that contradict
their own release.

**Release binaries** can also be run by hand. With a tag, it rebuilds that tag
and attaches the results, which is what to use when one platform failed and
only that needs retrying. Without one, it builds the current branch and
publishes nothing — the way to get binaries for testing, or to check a platform
still compiles, without spending a version number.

Choosing the version and writing the changelog are still manual. release-plz
was tried and does not work here: it identifies which commits belong to which
crate by running `cargo package`, and `cargo package` cannot run on a workspace
whose binary depends on a library that was never published. The failure only
appears once a release exists to compare against, so the first release would
have succeeded and every one after it failed.

### Building locally

The packaging script compiles one target and writes an archive and its checksum
under `dist/`:

```bash
bash scripts/package-release.sh
cd dist
sha256sum --check pearl-0.1.3-linux-x86_64.tar.gz.sha256
```

`cross` builds the three local test targets in one command:

```bash
cargo install cross --locked
PEARL_CARGO=cross bash scripts/package-all.sh
cd dist
sha256sum --check SHA256SUMS
```

`PEARL_TARGETS` accepts a space-separated `rust-target:archive-label` list when
a smaller target set is useful.

## Verify

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace
cd pearl-signal
pnpm test
pnpm run typecheck
pnpm exec wrangler deploy --dry-run
```

See [docs/STUN_SERVERS.md](docs/STUN_SERVERS.md) for the default pool, provenance, and health policy.
