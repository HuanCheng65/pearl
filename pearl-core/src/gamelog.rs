//! Learning the Minecraft port by watching the game's log.
//!
//! Opening a world to LAN picks a random port and prints it, once, in a chat
//! line and in the log. Asking a player to read that number back and pass it
//! to `--mc-port` is the kind of friction that decides whether people use the
//! thing, and it has to be redone every session because the port changes.
//!
//! The log is polled rather than watched through an OS notification API: the
//! game appends to it constantly, half a second of latency is invisible next
//! to the time it takes to load a world, and polling behaves the same on every
//! platform and every filesystem, including the network shares some launchers
//! put game directories on.

use std::io::SeekFrom;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader};
use tokio::sync::watch;

const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// What the game prints when a world is opened to LAN. The wording differs
/// between the chat line and the server log, and between game versions.
const PORT_MARKERS: &[&str] = &[
    "Local game hosted on port ",
    "Started serving on ",
    "Started on ",
];

/// Where guest traffic should be forwarded to.
///
/// The port may not be known when a guest arrives — a friend can be waiting in
/// the room before the world is open — so this is a value that arrives rather
/// than one that is passed in. Streams wait for it instead of failing.
#[derive(Debug, Clone)]
pub struct MinecraftTarget {
    receiver: watch::Receiver<Option<SocketAddr>>,
    /// Held so a fixed target's channel never reports itself closed. A watched
    /// log keeps its sender in the watcher task instead.
    _sender: Option<Arc<watch::Sender<Option<SocketAddr>>>>,
}

impl MinecraftTarget {
    pub fn fixed(address: SocketAddr) -> Self {
        let (sender, receiver) = watch::channel(Some(address));
        Self {
            receiver,
            _sender: Some(Arc::new(sender)),
        }
    }

    /// A target fed by a channel somebody else owns.
    ///
    /// The log is not the only way the game says where it is — it also
    /// announces itself on the network, which is the way that needs no path to
    /// a file — and a target has to be able to come from either.
    pub fn from_watch(receiver: watch::Receiver<Option<SocketAddr>>) -> Self {
        Self {
            receiver,
            _sender: None,
        }
    }

    pub fn current(&self) -> Option<SocketAddr> {
        *self.receiver.borrow()
    }

    /// The channel behind this target, for composing it with another source.
    ///
    /// The session merges a port the player typed over whatever the game
    /// announces, and a merge needs to hear both sides move.
    pub fn watch(&self) -> watch::Receiver<Option<SocketAddr>> {
        self.receiver.clone()
    }

    /// Waits until the game has announced a port.
    pub async fn resolve(&mut self) -> Result<SocketAddr> {
        if let Some(address) = *self.receiver.borrow_and_update() {
            return Ok(address);
        }
        loop {
            self.receiver
                .changed()
                .await
                .context("the Minecraft log watcher stopped before announcing a port")?;
            if let Some(address) = *self.receiver.borrow_and_update() {
                return Ok(address);
            }
        }
    }
}

/// Follows `path`, reporting the LAN port every time the game announces one.
///
/// The returned target starts empty and fills in when the world is opened; if
/// the world is closed and reopened on a different port, it follows.
pub fn watch_log(path: PathBuf) -> (MinecraftTarget, tokio::task::JoinHandle<()>) {
    let (sender, receiver) = watch::channel(None);
    // Where the log already ends is read here rather than inside the task.
    // Everything before this point belongs to an earlier session, and "before"
    // has to mean when watching was asked for, not whenever the task happens
    // to be scheduled — a line written in between would land behind the
    // starting position and never be seen at all. One stat call is cheap
    // enough to pay on the caller's thread to make that ordering exact.
    let start = std::fs::metadata(&path).map(|file| file.len()).unwrap_or(0);
    let handle = tokio::spawn(async move {
        if let Err(error) = follow(&path, start, &sender).await {
            tracing::warn!(path = %path.display(), "stopped watching the Minecraft log: {error:#}");
        }
    });
    (
        MinecraftTarget {
            receiver,
            _sender: None,
        },
        handle,
    )
}

/// Follows the log from `position`, which is where it ended when watching
/// started: a port from an earlier session is not the port this one will use,
/// and forwarding to it would look like a working tunnel to a dead server.
async fn follow(
    path: &Path,
    mut position: u64,
    sender: &watch::Sender<Option<SocketAddr>>,
) -> Result<()> {
    let mut missing_logged = false;

    loop {
        match read_from(path, position).await {
            Ok((lines, next)) => {
                missing_logged = false;
                position = next;
                for line in lines {
                    if let Some(port) = parse_port(&line) {
                        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                        if sender.borrow().is_none_or(|current| current != address) {
                            tracing::info!(%address, "the game announced its LAN port");
                            let _ = sender.send(Some(address));
                        }
                    }
                }
            }
            Err(error) => {
                if !missing_logged {
                    tracing::debug!(path = %path.display(), "waiting for the Minecraft log: {error}");
                    missing_logged = true;
                }
            }
        }
        // A dropped receiver means the session is over.
        if sender.is_closed() {
            return Ok(());
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Reads whatever was appended since `position`.
async fn read_from(path: &Path, position: u64) -> Result<(Vec<String>, u64)> {
    let length = tokio::fs::metadata(path).await?.len();
    // A launcher that rotates or truncates the log leaves the cursor past the
    // end; reading from there would skip everything written afterwards.
    let start = if length < position { 0 } else { position };
    if length == start {
        return Ok((Vec::new(), start));
    }

    let mut file = File::open(path).await?;
    file.seek(SeekFrom::Start(start)).await?;
    let mut reader = BufReader::new(file);
    let mut lines = Vec::new();
    let mut consumed = start;
    let mut buffer = String::new();
    loop {
        buffer.clear();
        let read = reader.read_line(&mut buffer).await?;
        if read == 0 {
            break;
        }
        // Only whole lines count: a partial write must be re-read next time,
        // or a port could be split across two polls and never seen.
        if !buffer.ends_with('\n') {
            break;
        }
        consumed += read as u64;
        lines.push(buffer.clone());
    }
    Ok((lines, consumed))
}

fn parse_port(line: &str) -> Option<u16> {
    for marker in PORT_MARKERS {
        if let Some(rest) = line.find(marker).map(|at| &line[at + marker.len()..]) {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            match digits.parse::<u16>() {
                Ok(port) if port != 0 => return Some(port),
                _ => {}
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_port_out_of_the_lines_the_game_prints() {
        assert_eq!(
            parse_port("[13:24:51] [Server thread/INFO]: Started serving on 52731"),
            Some(52_731),
        );
        assert_eq!(parse_port("Local game hosted on port 25566"), Some(25_566));
        // Some versions append punctuation or further text.
        assert_eq!(parse_port("Started serving on 41641."), Some(41_641));
    }

    #[test]
    fn ignores_lines_that_only_look_related() {
        assert_eq!(
            parse_port("[INFO]: Starting minecraft server version"),
            None
        );
        assert_eq!(parse_port("Local game hosted on port unknown"), None);
        assert_eq!(parse_port("Started serving on 0"), None);
        assert_eq!(parse_port(""), None);
    }

    #[tokio::test]
    async fn a_fixed_target_resolves_immediately() {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 52_731));
        let mut target = MinecraftTarget::fixed(address);
        assert_eq!(target.resolve().await.unwrap(), address);
        assert_eq!(target.current(), Some(address));
    }

    /// A guest can be waiting before the world is opened, so the target has to
    /// stay pending rather than fail.
    #[tokio::test]
    async fn follows_the_log_and_picks_up_a_reopened_world() {
        let directory = tempdir();
        let path = directory.join("latest.log");
        // A port from an earlier session is already in the log. Forwarding to
        // it would look like a working tunnel to a server that is gone.
        tokio::fs::write(
            &path,
            "[INFO]: loading world\n[12:01:03] [Server thread/INFO]: Started serving on 12345\n",
        )
        .await
        .unwrap();

        let (mut target, watcher) = watch_log(path.clone());
        assert_eq!(target.current(), None, "no port before the world is open");

        // Written with no await in between, which is the ordering that matters:
        // where the log already ended has to be fixed by the call above rather
        // than by whenever the watching task first gets to run, or this line
        // lands behind the starting position and is never seen.
        append(
            &path,
            "[13:24:51] [Server thread/INFO]: Started serving on 52731\n",
        )
        .await;
        let first = tokio::time::timeout(Duration::from_secs(5), target.resolve())
            .await
            .expect("the watcher notices the announcement")
            .unwrap();
        assert_eq!(first.port(), 52_731);

        // Closing and reopening the world picks a new port.
        append(
            &path,
            "[13:31:02] [Server thread/INFO]: Started serving on 41641\n",
        )
        .await;
        let second = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let address = target.resolve().await.unwrap();
                if address.port() != 52_731 {
                    return address;
                }
                target.receiver.changed().await.unwrap();
            }
        })
        .await
        .expect("the watcher follows the new port");
        assert_eq!(second.port(), 41_641);

        drop(target);
        let _ = tokio::time::timeout(Duration::from_secs(5), watcher).await;
        tokio::fs::remove_dir_all(directory).await.unwrap();
    }

    async fn append(path: &Path, line: &str) {
        use tokio::io::AsyncWriteExt;
        let mut file = tokio::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .await
            .unwrap();
        file.write_all(line.as_bytes()).await.unwrap();
        file.flush().await.unwrap();
    }

    fn tempdir() -> PathBuf {
        let path = std::env::temp_dir().join(format!("pearl-log-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&path).unwrap();
        path
    }
}
