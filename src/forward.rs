//! Packets between the tailnet and the TUN device.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::Relaxed},
};

use std::mem::MaybeUninit;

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
        tun.read_batch(
            &mut buffers,
            &mut batch,
            BATCH,
            mtu,
            &counters.offload,
            &mut big,
        )
        .await?;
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
