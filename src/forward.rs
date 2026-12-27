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
    loop {
        // Each batch is handed over, with its packets, to be sealed where they are. Reading stops
        // at BATCH packets, and the last read may add a whole cut packet's segments.
        let mut batch = Vec::with_capacity(BATCH + crate::offload::MOST_SEGMENTS);
        let handed = tun
            .read_batch(
                &mut buffers,
                &mut batch,
                BATCH,
                mtu,
                &counters.offload,
                &mut big,
            )
            .await?;
        counters.queues[queue]
            .handed
            .fetch_add(handed as u64, Relaxed);
        counters.to_tailnet.fetch_add(batch.len() as u64, Relaxed);
        counters.queues[queue]
            .read
            .fetch_add(batch.len() as u64, Relaxed);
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

/// How long the readers' rate is measured before the queue's length follows it.
const QUEUE_WINDOW: std::time::Duration = std::time::Duration::from_millis(250);

/// The length of the TUN device's queue to a reader that takes `per_second` packets from it:
/// what it reads in `wait`, so that a packet waits that long at most, from [`SHORTEST_QUEUE`] to
/// `longest`, the length the device was made with.
pub fn queue_len(per_second: f64, wait: std::time::Duration, longest: u32) -> u32 {
    let len = (per_second * wait.as_secs_f64()).ceil();
    // Saturating, as a float's `as` is.
    (len as u32).clamp(SHORTEST_QUEUE.min(longest), longest)
}

/// Keeps the TUN device `name`'s queue to its readers as long as `wait` at their rate (ADR 0001,
/// the TUN's queue): the kernel counts it in packets, and with offload each may be a joined
/// 64 KiB, so that a count fit for single packets holds many times the time. The busiest of the
/// `queues` sets it, as an idle one holds nothing. A length that changes by a quarter or less
/// stays.
pub async fn bound_queue(
    name: String,
    queues: usize,
    wait: std::time::Duration,
    counters: Arc<Counters>,
) -> anyhow::Result<()> {
    let longest = crate::tun::Tun::queue_len(&name)
        .with_context(|| format!("reading {name}'s queue length"))?;
    let mut now = longest;
    let mut before = vec![0u64; queues];
    let mut every = tokio::time::interval(QUEUE_WINDOW);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut at = tokio::time::Instant::now();
    loop {
        every.tick().await;
        let secs = at.elapsed().as_secs_f64();
        at = tokio::time::Instant::now();
        let mut busiest = 0u64;
        for (queue, before) in before.iter_mut().enumerate() {
            let handed = counters.queues[queue].handed.load(Relaxed);
            busiest = busiest.max(handed - *before);
            *before = handed;
        }
        let want = queue_len(busiest as f64 / secs.max(1e-3), wait, longest);
        if want.abs_diff(now) * 4 > now {
            crate::tun::Tun::set_queue_len(&name, want)
                .with_context(|| format!("setting {name}'s queue length"))?;
            tracing::debug!(from = now, to = want, "the TUN's queue length");
            now = want;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::queue_len;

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
}
