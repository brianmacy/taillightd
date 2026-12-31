//! Packets between the tailnet and the TUN device.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::Relaxed},
};

use std::mem::MaybeUninit;

use anyhow::Context;
use bytes::BufMut;
use tailscale::{PacketMut, PacketReceiver, PacketSender};
use tokio::sync::watch;

use crate::{
    firewall::Destinations,
    offload::{Buffers, Fill, Writes},
    tun::{OffloadCounters, Tun},
};

/// Packets read from the TUN device at once, as Go's TUN reader batches them.
const BATCH: usize = 64;

#[derive(Default)]
pub struct Counters {
    pub to_tailnet: AtomicU64,
    pub from_tailnet: AtomicU64,
    /// From the tailnet, dropped for where they went: what the firewall table drops too.
    pub unreachable: AtomicU64,
    pub write_errors: AtomicU64,
    pub offload: OffloadCounters,
    /// Each TUN queue's packets, by its number.
    pub queues: [QueueCounters; MOST_QUEUES],
    /// Wakes [`bound_queue`] when packets come while it sleeps (`bound_asleep`).
    pub bound_wake: tokio::sync::Notify,
    pub bound_asleep: std::sync::atomic::AtomicBool,
    /// What [`bound_queue`] saw in its last window, for `status`.
    pub bound: BoundCounters,
}

/// The TUN's queue as [`bound_queue`] last saw it, in the kernel's packets (with offload, joined
/// ones). All 0 until it has bounded the queue.
#[derive(Default)]
pub struct BoundCounters {
    /// The queue's length now.
    pub limit: AtomicU64,
    /// The length it isn't shortened below, from the drops it saw.
    pub floor: AtomicU64,
    /// The most packets one queue handed over between two reads that found it empty, in the
    /// last window: more than it ever held at once (packets came in meanwhile). The kernel
    /// doesn't say how full it is; a read that takes its whole batch says only that more waited.
    pub longest_run: AtomicU64,
    /// Whether a queue stood in the last window: its reader rarely emptied it.
    pub standing: std::sync::atomic::AtomicBool,
}

/// The most TUN queues that are opened.
pub const MOST_QUEUES: usize = 16;

#[derive(Default)]
pub struct QueueCounters {
    /// Packets read from the queue, after cutting.
    pub read: AtomicU64,
    /// Packets that the kernel handed over from the queue, before cutting: what its ring counts.
    pub handed: AtomicU64,
    /// Packets handed to the queue's writer, before joining.
    pub written: AtomicU64,
    /// Batches read from the queue.
    pub reads: AtomicU64,
    /// Batches after which the reader found the queue empty. A read that fills its batch found
    /// more than a batch waiting: a queue that few reads empty stands.
    pub emptied: AtomicU64,
    /// The most packets handed over between two reads that emptied the queue, since
    /// [`bound_queue`] last took it.
    pub longest_run: AtomicU64,
}

/// From the internet (through the kernel's NAT) into the tailnet. Ends with an error only when
/// the device has shut down or the TUN device failed.
pub async fn tun_to_tailnet(
    queue: usize,
    tun: Arc<Tun>,
    sender: PacketSender,
    mtu: usize,
    counters: Arc<Counters>,
) -> anyhow::Result<()> {
    // What an offloaded read lands in, kept between batches.
    let mut big = Vec::new();
    let mut buffers = Room(sender);
    // Packets handed over since the queue was last found empty.
    let mut run = 0u64;
    loop {
        // Each batch is handed over, with its packets, to be sealed where they are. Reading stops
        // at BATCH packets, and the last read may add a whole cut packet's segments.
        let mut batch = Vec::with_capacity(BATCH + crate::offload::MOST_SEGMENTS);
        let read = tun
            .read_batch(
                &mut buffers,
                &mut batch,
                BATCH,
                mtu,
                &counters.offload,
                &mut big,
            )
            .await?;
        let counted = &counters.queues[queue];
        counted.handed.fetch_add(read.handed as u64, Relaxed);
        counted.reads.fetch_add(1, Relaxed);
        run += read.handed as u64;
        if read.emptied {
            counted.emptied.fetch_add(1, Relaxed);
            counted.longest_run.fetch_max(run, Relaxed);
            run = 0;
        }
        counters.to_tailnet.fetch_add(batch.len() as u64, Relaxed);
        counted.read.fetch_add(batch.len() as u64, Relaxed);
        if counters.bound_asleep.load(Relaxed) && counters.bound_asleep.swap(false, Relaxed) {
            counters.bound_wake.notify_one();
        }
        buffers.0.send_packets(batch).await?;
    }
}

/// From the tailnet to the kernel, which forwards and NATs them, on queue `number`. The device
/// hands each flow's packets to one receiver, and so to one queue: the kernel then reads the
/// flow's replies from that queue too, and both directions of a flow stay on one core. What
/// `destinations` doesn't allow is dropped first, as the firewall table would; a change to it
/// counts from the next batch. Ends with an error only when the device has shut down.
pub async fn tailnet_to_tun(
    number: usize,
    tun: Arc<Tun>,
    mut receiver: PacketReceiver,
    mut destinations: watch::Receiver<Arc<Destinations>>,
    counters: Arc<Counters>,
) -> anyhow::Result<()> {
    let mut writes = Writes::new();
    let mut allowed = destinations.borrow_and_update().clone();
    while let Some(mut batch) = receiver.recv_packets().await {
        counters.from_tailnet.fetch_add(batch.len() as u64, Relaxed);
        // One load while nothing changes. Once the sender is gone, the last ones stay.
        if destinations.has_changed().unwrap_or(false) {
            allowed = destinations.borrow_and_update().clone();
        }
        let before = batch.len();
        batch.retain(|packet| allowed.allows(packet.as_ref()));
        if batch.len() < before {
            counters
                .unreachable
                .fetch_add((before - batch.len()) as u64, Relaxed);
        }
        write_batch(number, &tun, &mut batch, &mut writes, &counters).await;
    }
    anyhow::bail!("the device stopped delivering packets");
}

/// The most packets joined and written before other tasks get a turn: a large batch, such as a
/// sender's many tiny segments, holds up no one for long.
const WRITE_TURN: usize = 1024;

/// Writes `batch`, emptying it, `WRITE_TURN` packets at a time.
pub async fn write_batch<P: AsRef<[u8]> + AsMut<[u8]>>(
    number: usize,
    tun: &Tun,
    batch: &mut Vec<P>,
    writes: &mut Writes<P>,
    counters: &Counters,
) {
    counters.queues[number]
        .written
        .fetch_add(batch.len() as u64, Relaxed);
    let mut packets = batch.drain(..);
    loop {
        tun.prepare(packets.by_ref().take(WRITE_TURN), writes, &counters.offload);
        for (hdr, parts) in writes.iter() {
            // A packet the kernel refuses (no route, a bad header) is dropped, as a router
            // would; the next one may well pass.
            if let Err(e) = tun.write(hdr, parts).await
                && counters.write_errors.fetch_add(1, Relaxed) == 0
            {
                tracing::warn!(error = %e, "the kernel refused a packet; counting the rest");
            }
        }
        // The packets go back to the tunnel's pool.
        writes.clear();
        if packets.len() == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
}

/// The tunnel's buffers, with room in front of the packet for its header and behind it for its
/// tag, so that it is sealed where it was read.
struct Room(PacketSender);

impl Buffers for Room {
    type Packet = PacketMut;

    fn get(&mut self, len: usize) -> PacketMut {
        self.0.buffer(len)
    }
}

impl Fill for PacketMut {
    fn room(&mut self) -> &mut [MaybeUninit<u8>] {
        // SAFETY: only bytes are written to it, never uninitialized memory.
        unsafe { self.chunk_mut().as_uninit_slice_mut() }
    }

    unsafe fn took(&mut self, n: usize) {
        // SAFETY: the caller wrote them, within the room that `room` showed.
        unsafe { self.advance_mut(n) };
    }
}

/// The shortest queue that [`queue_len`] sets: a burst of small packets still fits while the rate
/// is found again.
const SHORTEST_QUEUE: u32 = 16;

/// How long the queues are watched before their length follows what was seen.
const QUEUE_WINDOW: std::time::Duration = std::time::Duration::from_millis(250);

/// Windows without drops before a queue is shortened again, so that a load near the reader's
/// capacity doesn't swing it between the two.
const QUEUE_CALM: u32 = 8;

/// Windows without drops for which the floor that drops set is kept.
const FLOOR_KEPT: u32 = 40;

/// A queue stands where fewer than one in this many of its reads emptied it: the others found
/// more than a batch waiting. Under overload a reader still empties its queue now and then.
const STANDING_READS: u64 = 4;

/// The length of the TUN device's queue to a reader that takes `per_second` packets from it:
/// what it reads in `wait`, so that a packet waits that long at most, from [`SHORTEST_QUEUE`] to
/// `longest`, the length the device was made with.
pub fn queue_len(per_second: f64, wait: std::time::Duration, longest: u32) -> u32 {
    let len = (per_second * wait.as_secs_f64()).ceil();
    // Saturating, as a float's `as` is.
    (len as u32).clamp(SHORTEST_QUEUE.min(longest), longest)
}

/// What one window saw of the TUN's queues.
#[derive(Debug, Clone, Copy, Default)]
pub struct QueueWindow {
    /// Whether any queue handed packets over.
    pub busy: bool,
    /// The rate of the busiest queue that stood in the window (its reader rarely emptied it),
    /// packets a second: the rate is then what the reader can take.
    pub standing: Option<f64>,
    /// Packets the device dropped, its queue being full.
    pub dropped: u64,
}

/// The TUN's queue length, as the windows show it should be (ADR 0001, the TUN's queue): as CoDel
/// does, only a standing queue is shortened, to what its reader takes in the time allowed, but
/// never so that it drops. A window with drops doubles the length at once, standing or not, and
/// sets a floor of twice the length that overflowed: the bursts that come need that much. The floor
/// is kept for [`FLOOR_KEPT`] windows without drops; the length is shortened only after
/// [`QUEUE_CALM`] windows without drops, by a quarter at most each window. A queue that is emptied
/// without drops, or idle, is the device's own length again.
#[derive(Debug)]
pub struct QueueBound {
    pub now: u32,
    pub floor: u32,
    longest: u32,
    wait: std::time::Duration,
    standing: u32,
    /// Windows since the last drop.
    calm: u32,
}

impl QueueBound {
    pub fn new(longest: u32, wait: std::time::Duration) -> Self {
        Self {
            now: longest,
            floor: 0,
            longest,
            wait,
            standing: 0,
            calm: u32::MAX,
        }
    }

    /// The length after `window`, if it changes.
    pub fn next(&mut self, window: QueueWindow) -> Option<u32> {
        if window.busy && window.dropped > 0 {
            self.calm = 0;
            let grown = self.now.saturating_mul(2).min(self.longest);
            self.floor = self.floor.max(grown);
        } else {
            self.calm = self.calm.saturating_add(1);
            if self.calm > FLOOR_KEPT {
                self.floor = 0;
            }
        }
        let want = match window.standing {
            _ if self.calm == 0 => {
                self.standing = u32::from(window.standing.is_some());
                self.floor
            }
            Some(rate) if window.busy => {
                self.standing += 1;
                let want = queue_len(rate, self.wait, self.longest).max(self.floor);
                if want >= self.now {
                    // A faster reader at once.
                    want
                } else if self.standing < 2 || self.calm < QUEUE_CALM {
                    self.now
                } else {
                    want.max(self.now - self.now / 4)
                }
            }
            _ => {
                self.standing = 0;
                self.longest
            }
        };
        (want != self.now).then(|| {
            self.now = want;
            want
        })
    }
}

/// Keeps the TUN device `name`'s queue as [`QueueBound`] says, from what its `queues` handed
/// over and the device's drops: the kernel counts it in packets, and with offload each may be a
/// joined 64 KiB, so that a count fit for single packets holds many times the time. It sleeps
/// while no packets come. It never ends: where the length can't be read or set, it warns once and
/// leaves it.
pub async fn bound_queue(
    name: String,
    queues: usize,
    wait: std::time::Duration,
    counters: Arc<Counters>,
) -> anyhow::Result<()> {
    let leave = |what: &str, e: &dyn std::fmt::Display| {
        tracing::warn!(error = %e, "{what} the TUN's queue length: leaving it as it is");
    };
    let longest = match crate::tun::Tun::queue_len(&name) {
        Ok(longest) => longest,
        Err(e) => {
            leave("reading", &e);
            return std::future::pending().await;
        }
    };
    let drops = format!("/sys/class/net/{name}/statistics/tx_dropped");
    let dropped = || -> anyhow::Result<u64> {
        let text = std::fs::read_to_string(&drops).with_context(|| format!("reading {drops}"))?;
        Ok(text.trim().parse()?)
    };
    if let Err(e) = dropped() {
        leave("not bounding", &e);
        return std::future::pending().await;
    }
    let mut bound = QueueBound::new(longest, wait);
    let counts = || -> Vec<[u64; 3]> {
        counters.queues[..queues]
            .iter()
            .map(|q| [&q.handed, &q.reads, &q.emptied].map(|counter| counter.load(Relaxed)))
            .collect()
    };
    let longest_run = || {
        counters.queues[..queues]
            .iter()
            .map(|q| q.longest_run.swap(0, Relaxed))
            .max()
            .unwrap_or_default()
    };
    counters.bound.limit.store(longest.into(), Relaxed);
    loop {
        // Asleep until a reader takes packets.
        counters.bound_asleep.store(true, Relaxed);
        counters.bound_wake.notified().await;
        let (mut before, mut dropped_before) = (counts(), dropped().unwrap_or_default());
        let mut at = tokio::time::Instant::now();
        loop {
            tokio::time::sleep(QUEUE_WINDOW).await;
            let secs = at.elapsed().as_secs_f64().max(1e-3);
            at = tokio::time::Instant::now();
            let (after, dropped_after) = (counts(), dropped().unwrap_or(dropped_before));
            let mut window = QueueWindow {
                dropped: dropped_after.saturating_sub(dropped_before),
                ..QueueWindow::default()
            };
            for (was, is) in before.iter().zip(&after) {
                let [handed, reads, emptied] = [0, 1, 2].map(|i| is[i] - was[i]);
                window.busy |= handed > 0;
                if handed > 0 && emptied * STANDING_READS < reads {
                    let rate = handed as f64 / secs;
                    window.standing = Some(window.standing.map_or(rate, |r: f64| r.max(rate)));
                }
            }
            (before, dropped_before) = (after, dropped_after);
            let run = longest_run();
            if let Some(want) = bound.next(window) {
                if let Err(e) = crate::tun::Tun::set_queue_len(&name, want) {
                    leave("setting", &e);
                    return std::future::pending().await;
                }
                tracing::debug!(
                    to = want,
                    floor = bound.floor,
                    run,
                    ?window,
                    "the TUN's queue length"
                );
            }
            let shown = &counters.bound;
            shown.limit.store(bound.now.into(), Relaxed);
            shown.floor.store(bound.floor.into(), Relaxed);
            shown.longest_run.store(run, Relaxed);
            shown.standing.store(window.standing.is_some(), Relaxed);
            if !window.busy {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{QueueBound, QueueWindow, queue_len};

    /// What the readers take in the time allowed, from the shortest queue to the device's own.
    #[test]
    fn the_queue_holds_what_is_read_in_its_time() {
        let five = Duration::from_millis(5);
        // Joined UDP at about 5 Gbit/s: 10 000 packets of up to 64 KiB a second.
        assert_eq!(queue_len(10_000.0, five, 500), 50);
        // Single packets at a higher rate than the device's length holds in that time.
        assert_eq!(queue_len(400_000.0, five, 500), 500);
        assert_eq!(queue_len(0.0, five, 500), 16, "idle: the shortest");
        assert_eq!(
            queue_len(10_000.0, five, 10),
            10,
            "never more than the device's"
        );
        assert_eq!(queue_len(f64::INFINITY, five, 500), 500);
    }

    fn standing(rate: f64, dropped: u64) -> QueueWindow {
        QueueWindow {
            busy: true,
            standing: Some(rate),
            dropped,
        }
    }

    fn emptied(dropped: u64) -> QueueWindow {
        QueueWindow {
            busy: true,
            standing: None,
            dropped,
        }
    }

    /// Only a queue that stood for two windows is shortened, by a quarter a window at most, down
    /// to what its reader takes in the time allowed; emptied without drops, or idle, it is the
    /// device's own.
    #[test]
    fn only_a_standing_queue_is_shortened() {
        let mut bound = QueueBound::new(500, Duration::from_millis(5));
        assert_eq!(
            bound.next(QueueWindow::default()),
            None,
            "idle stays as made"
        );
        assert_eq!(
            bound.next(emptied(0)),
            None,
            "a burst that the reader empties"
        );
        assert_eq!(
            bound.next(standing(10_000.0, 0)),
            None,
            "one window is no standing queue"
        );
        let shortened: Vec<_> = (0..12)
            .filter_map(|_| bound.next(standing(10_000.0, 0)))
            .collect();
        assert_eq!(shortened, [375, 282, 212, 159, 120, 90, 68, 51, 50]);
        assert_eq!(
            bound.next(standing(40_000.0, 0)),
            Some(200),
            "a faster reader at once"
        );
        assert_eq!(
            bound.next(emptied(0)),
            Some(500),
            "emptied, nothing dropped"
        );
        assert_eq!(
            bound.next(QueueWindow::default()),
            None,
            "idle: the device's own"
        );
    }

    /// Drops grow the queue at once, also while it stands, and set a floor that holds for a while;
    /// only then, and slowly, is it shortened again.
    #[test]
    fn drops_grow_the_queue_at_once_and_set_its_floor() {
        let mut bound = QueueBound::new(500, Duration::from_millis(5));
        for _ in 0..20 {
            bound.next(standing(10_000.0, 0));
        }
        assert_eq!(bound.now, 50);
        assert_eq!(
            bound.next(standing(10_000.0, 30)),
            Some(100),
            "standing, but it drops"
        );
        assert_eq!(bound.next(standing(10_000.0, 900)), Some(200));
        assert_eq!(bound.floor, 200);
        let kept = (0..super::FLOOR_KEPT)
            .filter_map(|_| bound.next(standing(10_000.0, 0)))
            .count();
        assert_eq!(kept, 0, "the floor holds");
        assert_eq!(
            bound.next(standing(10_000.0, 0)),
            Some(150),
            "then a quarter a window"
        );
        assert_eq!(bound.floor, 0);
        assert_eq!(
            bound.next(emptied(12)),
            Some(300),
            "emptied with drops: too short"
        );
        let held = (0..super::QUEUE_CALM)
            .filter_map(|_| bound.next(standing(10_000.0, 0)))
            .count();
        assert_eq!(held, 0, "not shortened just after it dropped");
    }

    /// Growing stops at the device's own length.
    #[test]
    fn a_queue_grows_to_the_device_s_length_at_most() {
        let mut bound = QueueBound::new(500, Duration::from_millis(5));
        for _ in 0..40 {
            bound.next(standing(3_200.0, 0));
        }
        assert_eq!(bound.now, 16);
        let grown: Vec<_> = (0..8)
            .filter_map(|_| bound.next(standing(3_200.0, 5)))
            .collect();
        assert_eq!(grown, [32, 64, 128, 256, 500]);
    }
}
