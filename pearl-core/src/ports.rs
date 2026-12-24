//! What a symmetric NAT's port numbers give away, and how to use it.
//!
//! A symmetric NAT hands out a new public port for every destination, so the
//! port a peer has to aim at is never one anybody has seen. How those ports are
//! picked differs from one NAT to the next, and two of the ways leave less to
//! guess than the whole range:
//!
//! * One counter for everything. The next port is a little above the last one,
//!   so measuring just before the punch says where to aim. Both sides being
//!   like that is the one case of two strict symmetric NATs that connects
//!   reliably.
//! * A block of ports per subscriber. A peer inside a block of a thousand is
//!   sixty times easier to hit than one that may be anywhere.
//!
//! A counter that starts somewhere random for every destination — common in
//! carrier equipment — looks sequential from one server and says nothing about
//! the port a peer will see. That is why only ports observed at *different*
//! servers count as evidence here.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep, timeout_at};

use crate::identity::NodeId;
use crate::probe::{Candidate, CandidateKind, PORT_SAMPLES};
use crate::signal::Endpoint;
use crate::stun;

pub(crate) const MIN_PORT: u16 = 1_024;
/// Ports this close together at different servers come from one counter.
const SEQUENTIAL_SPREAD: u16 = 64;
/// The widest range of observed ports that is taken for a block.
///
/// Four ports drawn from the whole range fall this close together less than
/// once in a hundred times, and being wrong costs half of the guesses.
const BLOCK_SPREAD: u16 = 8_192;
const BLOCK_SAMPLES: usize = 4;
/// The signaling service refuses an endpoint with more than this.
const MAX_CANDIDATES: usize = 16;

/// The pause between the two measurements of a sample.
///
/// Both sides know it, so the distance between the two ports also tells the
/// peer how fast other subscribers are moving the counter.
const SAMPLE_GAP: Duration = Duration::from_millis(200);
const SAMPLE_TIMEOUT: Duration = Duration::from_millis(700);
/// A sample older than this describes a counter that has moved on.
const SAMPLE_LIFETIME: Duration = Duration::from_secs(4);
/// How far past a quiet counter to aim. The peer opens a few mappings of its
/// own between measuring and punching.
const AIM_AHEAD: u16 = 48;
/// About how many sample gaps pass between measuring and punching.
const GAPS_UNTIL_PUNCH: u16 = 5;

/// How a symmetric NAT appears to pick ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Allocation {
    /// One counter, whatever the destination.
    Sequential,
    /// From a block that holds at least these ports.
    ///
    /// The block itself is wider. Its ends do not have to be known: a guess
    /// anywhere inside it is as good as any other, while one past the end is
    /// lost.
    Block(RangeInclusive<u16>),
    /// Nothing to go on.
    Anywhere,
}

fn stun_ports(candidates: &[Candidate]) -> Vec<u16> {
    let mut address = None;
    let mut ports = Vec::new();
    for candidate in candidates {
        if candidate.kind != CandidateKind::Stun || !candidate.addr.is_ipv4() {
            continue;
        }
        // Another public address is another set of ports.
        if *address.get_or_insert(candidate.addr.ip()) == candidate.addr.ip() {
            ports.push(candidate.addr.port());
        }
    }
    ports
}

/// Reads the allocation of a symmetric NAT off the ports it was observed at.
pub(crate) fn allocation(candidates: &[Candidate]) -> Allocation {
    // Anything after these is a measurement taken in the middle of a punch.
    let mut ports = stun_ports(candidates);
    ports.truncate(PORT_SAMPLES);
    let (Some(low), Some(high)) = (ports.iter().min(), ports.iter().max()) else {
        return Allocation::Anywhere;
    };
    let spread = high - low;
    if ports.len() >= 2 && (1..=SEQUENTIAL_SPREAD).contains(&spread) {
        return Allocation::Sequential;
    }
    if ports.len() >= BLOCK_SAMPLES && (1..=BLOCK_SPREAD).contains(&spread) {
        return Allocation::Block(*low..=*high);
    }
    Allocation::Anywhere
}

/// How many mappings a machine in such a block can open at once without taking
/// the ports its other traffic needs.
pub(crate) fn capacity(block: &RangeInclusive<u16>) -> usize {
    // On average, that many samples span this much of what they are drawn from.
    block.len() * (BLOCK_SAMPLES + 1) / (BLOCK_SAMPLES - 1)
}

/// Whether two symmetric NATs leave little enough to guess that trying again
/// is worth it.
pub(crate) fn can_meet(own: &Allocation, peer: &Allocation) -> bool {
    matches!(
        (own, peer),
        (Allocation::Sequential, Allocation::Sequential)
            | (Allocation::Block(_), Allocation::Block(_))
    )
}

/// Distinct ports of `range`, each as far as possible from those before it.
///
/// No different from random against a NAT that scatters its ports. Many hand
/// out consecutive ones for a single destination, though, and then a run of
/// open ports cannot be missed for long: no gap is left between guesses wide
/// enough to hold it.
pub(crate) fn spread(range: RangeInclusive<u16>, count: usize) -> Vec<u16> {
    let low = u32::from(*range.start());
    let span = u32::from(*range.end()).saturating_sub(low) + 1;
    let gcd = |mut a: u32, mut b: u32| {
        while b != 0 {
            (a, b) = (b, a % b);
        }
        a
    };
    // The golden section, moved to the nearest step that visits every port.
    let mut step = (f64::from(span) * 0.618_034) as u32;
    step = step.max(1);
    while gcd(step, span) != 1 {
        step += 1;
    }
    let start = rand::random::<u32>() % span;
    (0..count.min(span as usize) as u64)
        .map(|index| {
            let offset = (u64::from(start) + index * u64::from(step)) % u64::from(span);
            u16::try_from(low + offset as u32).unwrap_or(u16::MAX)
        })
        .collect()
}

/// The ports to try at a peer with this allocation, in order.
///
/// `certain` says that guesses outside a block would be wasted. Otherwise half
/// of them go there, in case the block was a coincidence.
pub(crate) fn guesses(allocation: &Allocation, count: usize, certain: bool) -> Vec<u16> {
    let Allocation::Block(block) = allocation else {
        return spread(MIN_PORT..=u16::MAX, count);
    };
    let inside = if certain { count } else { count / 2 };
    // More guesses than ports is no waste: each comes from another mapping.
    let width = block.len();
    let mut near = Vec::with_capacity(inside);
    while near.len() < inside {
        near.extend(spread(block.clone(), width.min(inside - near.len())));
    }
    let far = spread(MIN_PORT..=u16::MAX, count - inside);
    let mut ports = Vec::with_capacity(count);
    let (mut near, mut far) = (near.into_iter(), far.into_iter());
    loop {
        match (near.next(), far.next()) {
            (None, None) => return ports,
            (near, far) => ports.extend(near.into_iter().chain(far)),
        }
    }
}

/// Where to aim at a peer that just measured its counter.
fn aim(sample: &[SocketAddr]) -> Option<SocketAddr> {
    let (first, last) = (sample.first()?, sample.last()?);
    // Some NATs count down.
    let down = last.port() < first.port();
    let moved = last.port().abs_diff(first.port());
    let foreign = if sample.len() > 1 {
        moved.saturating_sub(1).min(SEQUENTIAL_SPREAD)
    } else {
        0
    };
    let ahead = AIM_AHEAD + foreign * GAPS_UNTIL_PUNCH;
    let port = if down {
        last.port().checked_sub(ahead)?
    } else {
        last.port().checked_add(ahead)?
    };
    (port >= MIN_PORT).then(|| SocketAddr::new(last.ip(), port))
}

/// What to publish with a fresh measurement in it.
///
/// The room keeps the last endpoint it was given and hands it out at every
/// later pairing. Two ports that are apart only because a punch was under way
/// would there make a counting NAT look like a random one, so the ports it was
/// recognised by stay in front and the measurement follows them.
fn with_sample(own: &[Candidate], sample: [SocketAddr; 2]) -> Vec<Candidate> {
    let (ports, mut candidates): (Vec<_>, Vec<_>) = own
        .iter()
        .cloned()
        .partition(|candidate| candidate.kind == CandidateKind::Stun);
    candidates.truncate(MAX_CANDIDATES - PORT_SAMPLES - sample.len());
    // Always as many, so that the measurement is found by where it stands.
    candidates.extend(ports.into_iter().cycle().take(PORT_SAMPLES));
    candidates.extend(sample.map(|addr| Candidate {
        kind: CandidateKind::Stun,
        addr,
    }));
    candidates
}

/// What the room last said about a peer's ports.
#[derive(Debug, Clone)]
pub(crate) struct Heard {
    /// Counts what was heard, so one sample is not taken for the next.
    pub(crate) count: u64,
    pub(crate) at: Instant,
    pub(crate) candidates: Vec<Candidate>,
}

/// The room's side of a port exchange: what to publish, and what was heard.
#[derive(Debug, Clone)]
pub struct PortRoom {
    pub(crate) publish: mpsc::Sender<Endpoint>,
    pub(crate) heard: watch::Receiver<HashMap<NodeId, Heard>>,
}

/// Lets two punching peers tell each other where their counters are.
///
/// It uses the ordinary endpoint message, so the signaling service needs no
/// knowledge of it and a peer that does not take part merely sees an update.
#[derive(Debug, Clone)]
pub struct PortExchange {
    pub(crate) room: PortRoom,
    /// What this machine otherwise tells the room.
    pub(crate) own: Endpoint,
    pub(crate) stun_servers: Vec<String>,
    /// Whether to speak only once the peer has.
    ///
    /// The room pairs the host with every guest again whenever the host
    /// publishes, and a guest of an earlier version that is waiting for a
    /// carrier gives up on it when that happens. So the host measures only for
    /// a peer that has shown it takes part.
    pub(crate) answers: bool,
}

impl PortExchange {
    pub(crate) fn own_allocation(&self) -> Allocation {
        allocation(&self.own.candidates)
    }

    /// Measures where this side's counter is and tells the room.
    async fn announce(&self) -> bool {
        let Some(sample) = self.sample().await else {
            return false;
        };
        tracing::debug!(?sample, "telling the peer where the port counter is");
        let endpoint = Endpoint {
            candidates: with_sample(&self.own.candidates, sample),
            nat: self.own.nat.clone(),
        };
        self.room.publish.try_send(endpoint).is_ok()
    }

    async fn sample(&self) -> Option<[SocketAddr; 2]> {
        // One socket per measurement: a repeated query from the same one would
        // be shown the mapping it already has.
        for server in &self.stun_servers {
            let first = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
            let Ok(before) = stun::query(&mut &first, server, SAMPLE_TIMEOUT).await else {
                continue;
            };
            sleep(SAMPLE_GAP).await;
            let second = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
            return match stun::query(&mut &second, server, SAMPLE_TIMEOUT).await {
                Ok(after) if after.ip() == before.ip() && after != before => Some([before, after]),
                _ => Some([before, before]),
            };
        }
        None
    }

    /// Trades measurements with `peer` and says where to aim.
    ///
    /// Waiting for the peer's is also what keeps the two sides in step.
    /// `used` is the last measurement already acted on.
    pub(crate) async fn trade(
        &mut self,
        peer: NodeId,
        used: &mut u64,
        patience: Duration,
    ) -> Option<SocketAddr> {
        let give_up = Instant::now() + patience;
        if !self.answers && !self.announce().await {
            return None;
        }
        let target = loop {
            let heard = self.room.heard.borrow_and_update().get(&peer).cloned();
            if let Some(heard) = heard
                && heard.count > *used
                && heard.at.elapsed() < SAMPLE_LIFETIME
            {
                *used = heard.count;
                let sample: Vec<_> = heard
                    .candidates
                    .iter()
                    .filter(|candidate| {
                        candidate.kind == CandidateKind::Stun && candidate.addr.is_ipv4()
                    })
                    .map(|candidate| candidate.addr)
                    .collect();
                break aim(sample.get(PORT_SAMPLES..).unwrap_or(&sample))?;
            }
            timeout_at(give_up, self.room.heard.changed())
                .await
                .ok()?
                .ok()?;
        };
        if self.answers && !self.announce().await {
            return None;
        }
        Some(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(ports: &[u16]) -> Vec<Candidate> {
        ports
            .iter()
            .map(|port| Candidate {
                kind: CandidateKind::Stun,
                addr: SocketAddr::from(([203, 0, 113, 7], *port)),
            })
            .collect()
    }

    #[test]
    fn ports_that_move_together_are_told_from_ports_that_do_not() {
        assert_eq!(
            allocation(&seen(&[40_001, 40_002, 40_005])),
            Allocation::Sequential
        );
        // The carrier NAT this was measured on: a counter per destination.
        assert_eq!(
            allocation(&seen(&[45_194, 41_268, 11_754, 43_864])),
            Allocation::Anywhere
        );
        assert_eq!(
            allocation(&seen(&[20_100, 20_900, 20_400, 20_700])),
            Allocation::Block(20_100..=20_900)
        );
        // Three ports are too few to tell a block from a coincidence.
        assert_eq!(
            allocation(&seen(&[20_100, 20_900, 20_400])),
            Allocation::Anywhere
        );
        assert_eq!(allocation(&[]), Allocation::Anywhere);
    }

    /// What the room was last told is what the next pairing is judged by.
    #[test]
    fn a_measurement_does_not_hide_how_the_ports_were_recognised() {
        let own = seen(&[40_001, 40_002]);
        let sample = [40_300, 40_420].map(|port| SocketAddr::from(([203, 0, 113, 7], port)));
        let published = with_sample(&own, sample);
        assert_eq!(allocation(&published), Allocation::Sequential);
        assert_eq!(stun_ports(&published)[PORT_SAMPLES..], [40_300, 40_420]);

        let lan = Candidate {
            kind: CandidateKind::Lan,
            addr: SocketAddr::from(([192, 168, 1, 2], 25_600)),
        };
        let crowded = [vec![lan; 14], own].concat();
        assert_eq!(with_sample(&crowded, sample).len(), MAX_CANDIDATES);
    }

    #[test]
    fn a_run_of_open_ports_is_found_within_a_few_hundred_guesses() {
        for _ in 0..50 {
            let ports = spread(MIN_PORT..=u16::MAX, 450);
            let run = MIN_PORT + rand::random::<u16>() % (u16::MAX - MIN_PORT - 256);
            assert!(
                ports.iter().any(|port| (run..run + 256).contains(port)),
                "missed the 256 ports from {run}"
            );
        }
        let mut all = spread(5_000..=5_999, 5_000);
        all.sort_unstable();
        assert_eq!(all, (5_000..=5_999).collect::<Vec<_>>());
    }

    #[test]
    fn a_block_gets_its_share_of_the_guesses() {
        let block = Allocation::Block(20_000..=20_511);
        let inside = |ports: &[u16]| {
            ports
                .iter()
                .filter(|port| (20_000..=20_511).contains(*port))
                .count()
        };
        let hedged = guesses(&block, 1_000, false);
        assert_eq!(hedged.len(), 1_000);
        assert!(inside(&hedged) >= 500);
        assert!(inside(&hedged[..100]) >= 50, "from the first ones on");
        let certain = guesses(&block, 1_000, true);
        assert_eq!((certain.len(), inside(&certain)), (1_000, 1_000));
    }

    #[test]
    fn the_aim_follows_the_counter_and_the_traffic_on_it() {
        let at = |port| SocketAddr::from(([203, 0, 113, 7], port));
        assert_eq!(aim(&[at(40_000), at(40_001)]), Some(at(40_049)));
        assert_eq!(aim(&[at(40_000), at(40_011)]), Some(at(40_109)));
        assert_eq!(aim(&[at(40_001), at(40_000)]), Some(at(39_952)));
        assert_eq!(aim(&[at(40_000)]), Some(at(40_048)));
        assert_eq!(aim(&[at(65_500), at(65_501)]), None);
        assert_eq!(aim(&[]), None);
    }
}
