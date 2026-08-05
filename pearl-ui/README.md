# pearl-ui

Pearl's own interface. Tauri v2 for the shell, Svelte 5 for the interface,
`pearl-core` linked in directly.

The design it is built to is [docs/UI_DESIGN.md](../docs/UI_DESIGN.md);
[docs/launcher-prototype.html](../docs/launcher-prototype.html) is the visual
reference. Only the multiplayer scene exists so far.

## Two ways to run it

The interface runs in an ordinary browser against a demo backend, and as a
desktop window against the real one. The split is not only for convenience:
the demo backend replays a session on the real timings, so the states that
involve waiting — probing the network, waiting for a world to be opened, a
hole punch in progress — can be looked at and designed for without arranging
two machines and a game.

```bash
pnpm install
pnpm dev            # http://127.0.0.1:5173, demo backend
```

Append `?demo=host` or `?demo=join` to open straight into either state.

For the real thing:

```bash
pnpm tauri dev
```

That needs the platform WebView development libraries. On Debian and Ubuntu:

```bash
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev \
  libayatana-appindicator3-dev libsoup-3.0-dev build-essential
```

Windows needs nothing — WebView2 ships with Windows 10 and 11 — and macOS
needs only the Xcode command line tools.

The room service it talks to by default is `https://pearl.huanchengfly.top`.
`PEARL_SIGNAL` overrides it, which is how it is pointed at a local
`wrangler dev`:

```bash
PEARL_SIGNAL=http://127.0.0.1:8787 pnpm tauri dev
```

## Why the crate is not in the root workspace

Building `src-tauri` needs those WebView libraries. As a workspace member it
would break `cargo test --workspace` on every machine that has not installed
them, for people who were not working on the interface. It has its own
`[workspace]` and is built by name instead.

## Where things are

| | |
| --- | --- |
| `src/lib/biome.ts` | the generative background, ported from the prototype |
| `src/lib/backend.ts` | the seam between the interface and a session: Tauri, or the demo |
| `src/lib/session.svelte.ts` | folds the event stream into what the screen shows |
| `src/lib/types.ts` | the event vocabulary, field for field the sidecar's |
| `src/components/Backdrop.svelte` | the four background layers |
| `src-tauri/src/lib.rs` | the commands, and the one running session |

The event names are the sidecar protocol's (DESIGN §8) rather than something
of the interface's own. Pearl's interface and somebody else's launcher then
describe a session in the same words, and the protocol has a user who would
notice it going wrong.

## What CI builds

`.github/workflows/release.yml` packages the interface for three platforms
alongside the command line's archives. Its `workflow_dispatch` builds
everything and publishes nothing when the tag input is left empty, which is how
a packaging change is tried without spending a version number on it.

| Platform | File |
| --- | --- |
| Windows | `pearl-desktop-<version>-windows-x86_64.exe` |
| macOS | `pearl-desktop-<version>-macos-universal.dmg` |
| Linux | `pearl-desktop-<version>-linux-x86_64.AppImage`, `.deb` |

Windows gets one executable rather than an installer. The interface's assets
are compiled into the binary, so the file runs from wherever it is put — but
"self-contained" stops at the WebView2 runtime, which it does not carry and
Windows 10 and 11 already have.

Nothing is signed. Windows will show a SmartScreen warning on first run, and
macOS needs the disk image opened past Gatekeeper. Fixing either means a
certificate, which is a decision about money and an identity rather than about
the build.

## Icon

`src-tauri/icon-source.png` is the master. After editing it:

```bash
pnpm tauri icon src-tauri/icon-source.png
rm -rf src-tauri/icons/android src-tauri/icons/ios   # desktop only
```
