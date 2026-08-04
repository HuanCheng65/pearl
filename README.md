# Pearl

Pearl provides P2P connectivity for Minecraft launchers. The current implementation covers the M1 signaling/probing foundation and the v0.3 M2a secure direct-tunnel flow from [docs/DESIGN.md](docs/DESIGN.md).

## Implemented

- `pearl-core`: the library — RFC 5389 STUN client, interface candidate collection, UDP reachability probe, EIM/EDM NAT classification, path layer, QUIC transport, and TCP tunnel.
- `pearl-cli`: the `pearl` binary that drives `pearl-core` from the command line. Launcher integrations link the library instead.
- `pearl-signal`: Cloudflare Worker and Durable Object room service using WebSocket Hibernation, persisted room metadata, compact socket attachments, and alarm-driven expiry.
- Room lifecycle: six-digit codes, hashed host tokens, host reconnect grace, empty-room expiry, member snapshots, and peer events.
- Connection coordination: endpoint exchange, synchronized `punch_go`, client-owned `path_report`, and forwarding capability announcements. The service acts as a message board and performs no path arbitration.
- Direct path: NodeID-bound UDP probe frames, LAN/IPv6/IPv4 punching priority, RTT measurement, 20-second QUIC keepalive, and a fixed 1200-byte UDP payload ceiling.
- Magic socket: QUIC rides on both address families at once, so a peer is answered on whichever family it selected rather than only the one this side ranked highest.
- End-to-end authentication: persistent Ed25519 identities, secure `pearl://` invitations carrying a 128-bit room secret and host fingerprint, TLS fingerprint verification, and an HMAC proof inside the encrypted channel.
- TCP tunnel: one local TCP connection per QUIC bidirectional stream, with clean connection shutdown handling.
- CLI workflow: `pearl host --mc-port <PORT>` and `pearl join '<INVITE>'` complete a host/guest session.
- Abuse controls: Cloudflare rate-limit binding, room size limit, message validation, and host-auth backoff.

A host serves several guests at once, each with its own path and tunnel.
Joining takes twelve digits, authenticated with a password key exchange bound
to the QUIC connection. Signaling reconnects on its own and re-announces
candidates when the machine changes network. The host can read its LAN port out
of the game's log, guests see the room in Minecraft's own multiplayer list, and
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

The preferred UDP port is `41641`. Pearl selects an ephemeral port when that port is occupied.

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
hostname.

### Cloudflare security rules

The signaling hostname serves a machine-to-machine API. Cloudflare Challenge Pages return HTML and interrupt the JSON and WebSocket protocols. Configure the dedicated signaling hostname as follows:

1. Create a Configuration Rule matching `(http.host eq "signal.example.com" and starts_with(http.user_agent, "pearl/"))` and set **Under Attack Mode** to **Off**.
2. Create a WAF Custom Rule with the same expression, choose **Skip**, and select remaining custom rules, managed rules, rate limiting rules, Super Bot Fight Mode rules, Browser Integrity Check, and Security Level.
3. Keep the Worker's `ROOM_RATE_LIMITER` binding enabled. Cloudflare network and application-layer DDoS protections remain active.

Free-plan Bot Fight Mode applies zone-wide. Turn it off for a zone containing machine API clients, or use Super Bot Fight Mode with the hostname skip rule. Confirm the result with:

```bash
curl -i -A pearl/0.1.3 https://signal.example.com/health
```

The expected response is HTTP 200 with `{"status":"ok","service":"pearl-signal",...}`.

## Run A Direct Tunnel

Start the local signal service first. After Minecraft prints its LAN port, run the host:

```bash
cargo run -p pearl-cli -- host \
  --mc-port 52731 \
  --signal http://127.0.0.1:8787 \
  --name Steve
```

Or point Pearl at the game's log and skip reading the port off the chat line — it
picks up the port when the world is opened to LAN, and follows it if the world is
closed and reopened:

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

The guest command prints a loopback address such as `127.0.0.1:25566`, and announces the room on the local network so it appears in Minecraft's multiplayer screen by itself. Direct Connection with that address works too, for machines where multicast is blocked. Use `--local-port 25566` to request a stable guest port. Both commands accept repeated `--stun host:port` flags, `--udp-port`, `--stun-timeout-ms`, and `--identity <PATH>` for development and network testing.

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

## Release Binaries

The `Release binaries` GitHub Actions workflow builds these archives:

- Linux x86_64 and ARM64, statically linked with MUSL.
- Windows x86_64 and ARM64, built with the native MSVC toolchain.
- macOS Universal, containing Intel and Apple Silicon slices with ad-hoc signing.

Run the workflow manually to download artifacts from GitHub Actions. Pushing a `v*` tag also creates a GitHub Release with all archives and `SHA256SUMS`:

```bash
git tag v0.1.3
git push origin v0.1.3
```

For a local Unix build, the packaging script compiles the selected Rust target and creates an archive plus its checksum under `dist/`:

```bash
bash scripts/package-release.sh
cd dist
sha256sum --check pearl-0.1.3-linux-x86_64.tar.gz.sha256
```

Build the three local test targets in one command with `cross`:

```bash
cargo install cross --locked
PEARL_CARGO=cross bash scripts/package-all.sh
cd dist
sha256sum --check SHA256SUMS
```

`PEARL_TARGETS` accepts a space-separated `rust-target:archive-label` list when a smaller target set is useful.

## Release

The version number is not chosen by hand. Commits on `main` follow
[Conventional Commits](https://www.conventionalcommits.org/), and
[release-plz](https://release-plz.dev/) reads them to work out which part of
the version they move, writes `CHANGELOG.md`, and opens a pull request titled
`chore: release <version>`. That pull request is rewritten on every push until
it is merged, so what is pending is always current.

**Merging that pull request is the release.** It tags the commit, opens the
GitHub release with the changelog as its notes, and then builds and attaches:

| Archive | Platform |
| --- | --- |
| `pearl-<version>-linux-x86_64.tar.gz` | Linux x86-64, statically linked against musl |
| `pearl-<version>-linux-aarch64.tar.gz` | Linux ARM64, statically linked against musl |
| `pearl-<version>-windows-x86_64.zip` | Windows x86-64 |
| `pearl-<version>-windows-aarch64.zip` | Windows ARM64 |
| `pearl-<version>-macos-universal.tar.gz` | macOS, both architectures in one binary |

`SHA256SUMS` covers every archive. Nothing is built until the same checks a
pull request faces have passed.

### One-time setup

A tag pushed with a workflow's own `GITHUB_TOKEN` cannot start another
workflow, so release-plz needs a token that is not it — otherwise the tag
appears and the binaries never build. Create a GitHub App for the repository
with **Contents: read and write** and **Pull requests: read and write**,
install it on the repository, and store two secrets:

| Secret | Value |
| --- | --- |
| `RELEASE_APP_ID` | The App's ID |
| `RELEASE_APP_PRIVATE_KEY` | The private key generated in the App's settings |

A fine-grained personal access token with the same two permissions works as
well; swap the `actions/create-github-app-token` step for the secret holding
it. The App is preferred only because its tokens are short-lived and belong to
the repository rather than to a person.

The version lives only in the workspace `Cargo.toml`. The signaling Worker is
told its version when it is deployed:

```bash
scripts/deploy-signal.sh
```

A Worker that answers `/health` with `"version": "dev"` was started locally
rather than deployed, which is worth being able to tell apart. Deploying stays
manual: it is a running service, and releasing the binaries is not by itself a
decision to replace it.

**Release binaries** can also be run by hand. With a tag, it rebuilds that tag
and attaches the results — which is what to use when one platform failed and
only that needs retrying. Without one, it builds the current branch and
publishes nothing, which is how to check that a platform still compiles without
spending a version number on it.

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
