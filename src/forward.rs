//! Packets between the tailnet and the TUN device.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering::Relaxed},
};

use std::mem::MaybeUninit;

use anyhow::Context;
use bytes::BufMut;
use tailscale::{PacketMut, PacketReceiver, PacketSender};
use tokio::sync::Notify;

use crate::{
    offload::{Buffers, Fill, Writes},
    tun::{OffloadCounters, Tun},
};

/// Packets read from the TUN device at once, as Go's TUN reader batches them.
const BATCH: usize = 64;

#[derive(Default)]
pub struct Counters {
    pub to_tailnet: AtomicU64,
    pub from_tailnet: AtomicU64,
    pub write_errors: AtomicU64,
    /// Packets from the tailnet dropped because their queue's writer was behind.
    pub queue_full: AtomicU64,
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

/// What may wait for the queues' writers, all queues together, in the measure of the tunnel's
/// own queue to here (tailscale-rs's `TRAFFIC_LIMIT`): each packet's bytes and `PACKET_COST`.
const WAITING: usize = 4 << 20;
const PACKET_COST: usize = 128;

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

/// From the tailnet to the kernel, which forwards and NATs them. With several queues, each
/// flow's packets are written on one of them, by a task of the queue's own: the kernel then reads
/// the flow's replies from that queue too, and both directions of a flow stay on one core.
pub async fn tailnet_to_tun(
    tun: Vec<Arc<Tun>>,
    mut receiver: PacketReceiver,
    counters: Arc<Counters>,
) -> anyhow::Result<()> {
    if let [tun] = &tun[..] {
        let mut writes = Writes::new();
        while let Some(mut batch) = receiver.recv_packets().await {
            counters.from_tailnet.fetch_add(batch.len() as u64, Relaxed);
            write_batch(0, tun, &mut batch, &mut writes, &counters).await;
        }
        anyhow::bail!("the device stopped delivering packets");
    }
    let (mut spread, queues) = Spread::new(tun.len());
    // Dropped with this task, which aborts the writers.
    let mut writers = tokio::task::JoinSet::new();
    for (number, (tun, queue)) in tun.into_iter().zip(queues).enumerate() {
        writers.spawn(write_queue(number, tun, queue, counters.clone()));
    }
    loop {
        tokio::select! {
            batch = receiver.recv_packets() => {
                let Some(batch) = batch else {
                    anyhow::bail!("the device stopped delivering packets");
                };
                counters.from_tailnet.fetch_add(batch.len() as u64, Relaxed);
                spread.send(batch, &counters);
            }
            Some(ended) = writers.join_next() => {
                ended.context("a TUN queue's writer")?;
                anyhow::bail!("a TUN queue's writer stopped");
            }
        }
    }
}

/// Writes what is waiting for one queue, all of it at once, until the spreading side is gone.
pub async fn write_queue<P: AsRef<[u8]> + AsMut<[u8]>>(
    number: usize,
    tun: Arc<Tun>,
    queue: Arc<Queue<P>>,
    counters: Arc<Counters>,
) {
    let (mut batch, mut writes) = (Vec::new(), Writes::new());
    while queue.take(&mut batch).await {
        write_batch(number, &tun, &mut batch, &mut writes, &counters).await;
    }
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

/// The packets waiting for one queue's writer.
pub struct Queue<P> {
    waiting: Mutex<Waiting<P>>,
    ready: Notify,
    /// How much may wait, in bytes and `PACKET_COST` per packet.
    room: usize,
}

struct Waiting<P> {
    packets: Vec<P>,
    cost: usize,
    /// The spreading side is gone.
    closed: bool,
}

impl<P> Queue<P> {
    /// Waits for packets, and takes all that wait into `into`, which must be empty: the two
    /// buffers change places, so neither is made again. False once the spreading side is gone
    /// and nothing waits.
    pub async fn take(&self, into: &mut Vec<P>) -> bool {
        loop {
            {
                let mut waiting = self.waiting.lock().unwrap();
                if !waiting.packets.is_empty() {
                    std::mem::swap(&mut waiting.packets, into);
                    waiting.cost = 0;
                    return true;
                }
                if waiting.closed {
                    return false;
                }
            }
            self.ready.notified().await;
        }
    }
}

/// Hands each packet to a queue's writer by its flow, so that a flow's packets keep their order
/// and are joined as before. A writer that is behind gets all that waited at once, and joins more
/// of it; past its room, a queue loses what it is given, counted, and holds up nothing else.
pub struct Spread<P> {
    queues: Vec<Arc<Queue<P>>>,
    /// Each queue's part of a batch, kept between batches.
    each: Vec<Vec<P>>,
}

impl<P> Spread<P> {
    pub fn new(queues: usize) -> (Self, Vec<Arc<Queue<P>>>) {
        let all: Vec<_> = (0..queues)
            .map(|_| {
                Arc::new(Queue {
                    waiting: Mutex::new(Waiting {
                        packets: Vec::new(),
                        cost: 0,
                        closed: false,
                    }),
                    ready: Notify::new(),
                    room: WAITING / queues,
                })
            })
            .collect();
        let each = (0..queues).map(|_| Vec::new()).collect();
        (
            Self {
                queues: all.clone(),
                each,
            },
            all,
        )
    }
}

impl<P: AsRef<[u8]>> Spread<P> {
    pub fn send(&mut self, batch: Vec<P>, counters: &Counters) {
        let n = self.queues.len() as u64;
        for packet in batch {
            self.each[(flow_hash(packet.as_ref()) % n) as usize].push(packet);
        }
        for (queue, packets) in self.queues.iter().zip(&mut self.each) {
            if packets.is_empty() {
                continue;
            }
            let mut lost = 0;
            {
                let mut waiting = queue.waiting.lock().unwrap();
                for packet in packets.drain(..) {
                    let cost = packet.as_ref().len() + PACKET_COST;
                    if waiting.cost + cost > queue.room {
                        lost += 1;
                    } else {
                        waiting.cost += cost;
                        waiting.packets.push(packet);
                    }
                }
            }
            queue.ready.notify_one();
            if lost > 0 && counters.queue_full.fetch_add(lost, Relaxed) == 0 {
                tracing::warn!("a TUN queue fell behind; counting the packets lost");
            }
        }
    }
}

impl<P> Drop for Spread<P> {
    /// The writers end once they have written what waits.
    fn drop(&mut self) {
        for queue in &self.queues {
            queue.waiting.lock().unwrap().closed = true;
            queue.ready.notify_one();
        }
    }
}

/// The same for every packet of a flow: its addresses and protocol, and its ports where it has
/// them where they are looked for (TCP, UDP and SCTP, not a fragment, and in IPv6 with no
/// extension header first).
pub fn flow_hash(packet: &[u8]) -> u64 {
    fn mix(h: u64, bytes: &[u8]) -> u64 {
        bytes.chunks(8).fold(h, |h, chunk| {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            (h ^ u64::from_ne_bytes(word))
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .rotate_left(29)
        })
    }
    let ports = |at: usize, protocol: u8| match protocol {
        6 | 17 | 132 => packet.get(at..at + 4).unwrap_or(&[]),
        _ => &[],
    };
    let h = match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            let (protocol, ihl) = (packet[9], usize::from(packet[0] & 0x0f) * 4);
            let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0;
            let ports = if fragment {
                &[][..]
            } else {
                ports(ihl, protocol)
            };
            mix(mix(mix(0, &packet[12..20]), &[protocol]), ports)
        }
        Some(6) if packet.len() >= 40 => {
            let protocol = packet[6];
            mix(
                mix(mix(0, &packet[8..40]), &[protocol]),
                ports(40, protocol),
            )
        }
        _ => 0,
    };
    // MurmurHash3's finish, so that every bit of the flow counts in the low ones.
    let h = (h ^ (h >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
    let h = (h ^ (h >> 33)).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A UDP packet over IPv4 from port `port`, carrying `n`, possibly a later fragment.
    fn udp(port: u16, n: u32, fragment: bool) -> Vec<u8> {
        let mut p = vec![0u8; 32];
        p[0] = 0x45;
        p[6] = if fragment { 0x00 } else { 0x40 };
        p[7] = if fragment { 0x10 } else { 0 };
        p[9] = 17;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        p[20..22].copy_from_slice(&port.to_be_bytes());
        p[22..24].copy_from_slice(&53u16.to_be_bytes());
        p[28..32].copy_from_slice(&n.to_be_bytes());
        p
    }

    /// TCP over IPv6 from port `port`.
    fn tcp6(port: u16, n: u32) -> Vec<u8> {
        let mut p = vec![0u8; 64];
        p[0] = 0x60;
        p[6] = 6;
        p[23] = 1;
        p[39] = 2;
        p[40..42].copy_from_slice(&port.to_be_bytes());
        p[42..44].copy_from_slice(&443u16.to_be_bytes());
        p[44..48].copy_from_slice(&n.to_be_bytes());
        p
    }

    #[test]
    fn a_flow_hashes_the_same_and_flows_spread() {
        for port in 1000..1016 {
            assert_eq!(
                flow_hash(&udp(port, 1, false)),
                flow_hash(&udp(port, 2, false))
            );
            assert_eq!(flow_hash(&tcp6(port, 1)), flow_hash(&tcp6(port, 9)));
        }
        // A later fragment has no ports: its addresses and protocol choose.
        assert_eq!(flow_hash(&udp(1, 1, true)), flow_hash(&udp(2, 2, true)));
        for make in [|p| udp(p, 0, false), |p| tcp6(p, 0)] {
            let mut used = [0; 4];
            for port in 1000..1016 {
                used[(flow_hash(&make(port)) % 4) as usize] += 1;
            }
            assert!(used.iter().filter(|&&n| n > 0).count() >= 3, "{used:?}");
        }
    }

    /// Takes what waits for `queue` without waiting for more: empty when nothing waits.
    fn take_now<P>(queue: &Queue<P>, into: &mut Vec<P>) -> bool {
        let take = std::pin::pin!(queue.take(into));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        matches!(take.poll(&mut cx), std::task::Poll::Ready(true))
    }

    fn port(packet: &[u8]) -> u16 {
        u16::from_be_bytes([packet[20], packet[21]])
    }

    fn queue_of(port: u16) -> usize {
        (flow_hash(&udp(port, 0, false)) % 4) as usize
    }

    /// 200 batches of one packet each, while no writer takes them, all wait and none is lost;
    /// then each flow's packets are on one queue, in the order they came.
    #[test]
    fn single_packets_wait_for_a_writer_behind_and_keep_their_order() {
        let counters = Counters::default();
        let (mut spread, queues) = Spread::new(4);
        for n in 0..200 {
            spread.send(vec![udp(1000 + (n % 16) as u16, n, false)], &counters);
        }
        assert_eq!(counters.queue_full.load(Relaxed), 0);
        let mut seen = std::collections::HashMap::new();
        let mut taken = 0;
        for (number, queue) in queues.iter().enumerate() {
            let mut batch = Vec::new();
            assert!(take_now(queue, &mut batch));
            assert!(!take_now(queue, &mut Vec::new()), "all of it at once");
            for packet in batch {
                let n = u32::from_be_bytes(packet[28..32].try_into().unwrap());
                let (queue, last) = seen.entry(port(&packet)).or_insert((number, None));
                assert_eq!(*queue, number, "a flow on two queues");
                assert!(*last < Some(n), "a flow out of order");
                *last = Some(n);
                taken += 1;
            }
        }
        assert_eq!((taken, seen.len()), (200, 16));
    }

    /// Past its room, a queue loses what it is given, counted, while another gets its own.
    #[test]
    fn a_full_queue_holds_up_no_other() {
        let counters = Counters::default();
        let (mut spread, queues) = Spread::new(4);
        let stuck = 1000;
        let other = (1001..).find(|&p| queue_of(p) != queue_of(stuck)).unwrap();
        let big = |port, n| {
            let mut packet = udp(port, n, false);
            packet.resize(1400, 0);
            packet
        };
        let fit = WAITING / 4 / (1400 + PACKET_COST);
        let mut got = 0;
        for n in 0..(fit as u32 + 50) {
            spread.send(vec![big(stuck, n), big(other, n)], &counters);
            let mut batch = Vec::new();
            assert!(take_now(&queues[queue_of(other)], &mut batch));
            got += batch.len();
        }
        assert_eq!(got, fit + 50, "the other queue got all of its own");
        assert_eq!(counters.queue_full.load(Relaxed), 50);
        let mut batch = Vec::new();
        assert!(take_now(&queues[queue_of(stuck)], &mut batch));
        assert_eq!(batch.len(), fit);
        // The first that came wait; the last were lost.
        let last = u32::from_be_bytes(batch[fit - 1][28..32].try_into().unwrap());
        assert_eq!(last as usize, fit - 1);
    }

    /// Once its buffers have grown, spreading a batch and taking it allocates nothing.
    #[test]
    fn spreading_allocates_nothing_once_warm() {
        let counters = Counters::default();
        let (mut spread, queues) = Spread::new(4);
        let mut taken: Vec<Vec<Vec<u8>>> = queues.iter().map(|_| Vec::new()).collect();
        let batch = || {
            (0..64)
                .map(|n| udp(1000 + (n % 16) as u16, n, false))
                .collect()
        };
        let mut round = |spread: &mut Spread<Vec<u8>>, batch: Vec<Vec<u8>>| {
            spread.send(batch, &counters);
            for (queue, into) in queues.iter().zip(&mut taken) {
                into.clear();
                take_now(queue, into);
            }
        };
        for _ in 0..3 {
            round(&mut spread, batch());
        }
        let next = batch();
        let made = crate::testing::allocations_in(|| round(&mut spread, next));
        assert_eq!(made, 0);
    }

    /// The writers end once the spreading side is gone and they have taken what waited.
    #[test]
    fn writers_end_with_the_spreading() {
        let counters = Counters::default();
        let (mut spread, queues) = Spread::new(2);
        spread.send(vec![udp(1000, 0, false)], &counters);
        drop(spread);
        let waited: usize = queues
            .iter()
            .map(|queue| {
                let mut batch = Vec::new();
                take_now(queue, &mut batch);
                batch.len()
            })
            .sum();
        assert_eq!(waited, 1);
        assert!(queues.iter().all(|queue| !take_now(queue, &mut Vec::new())));
    }
}
