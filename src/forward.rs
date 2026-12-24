//! Packets between the tailnet and the TUN device.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::Relaxed},
};

use std::mem::MaybeUninit;

use bytes::BufMut;
use tailscale::{PacketMut, PacketReceiver, PacketSender};
use tokio::sync::mpsc;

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

/// Batches from the tailnet that may wait for the queues' writers, all queues together. Each
/// queue gets a share of each batch, so a queue may hold this many of its shares times the
/// number of queues.
const QUEUE_DEPTH: usize = 2;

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
        while let Some(batch) = receiver.recv_packets().await {
            counters.from_tailnet.fetch_add(batch.len() as u64, Relaxed);
            write_batch(0, tun, batch, &mut writes, &counters).await;
        }
        anyhow::bail!("the device stopped delivering packets");
    }
    let (mut spread, queues) = Spread::new(tun.len());
    for (number, (tun, queue)) in tun.into_iter().zip(queues).enumerate() {
        tokio::spawn(write_queue(number, tun, queue, counters.clone()));
    }
    while let Some(batch) = receiver.recv_packets().await {
        counters.from_tailnet.fetch_add(batch.len() as u64, Relaxed);
        spread.send(batch, &counters)?;
    }
    anyhow::bail!("the device stopped delivering packets")
}

/// Writes what one queue is given, until the sending side is gone.
pub async fn write_queue<P: AsRef<[u8]> + AsMut<[u8]>>(
    number: usize,
    tun: Arc<Tun>,
    mut queue: mpsc::Receiver<Vec<P>>,
    counters: Arc<Counters>,
) {
    let mut writes = Writes::new();
    while let Some(batch) = queue.recv().await {
        write_batch(number, &tun, batch, &mut writes, &counters).await;
    }
}

async fn write_batch<P: AsRef<[u8]> + AsMut<[u8]>>(
    number: usize,
    tun: &Tun,
    batch: Vec<P>,
    writes: &mut Writes<P>,
    counters: &Counters,
) {
    counters.queues[number]
        .written
        .fetch_add(batch.len() as u64, Relaxed);
    tun.prepare(batch, writes, &counters.offload);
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
}

/// Hands each packet to a queue's writer by its flow, so that a flow's packets keep their order
/// and are joined as before. A queue whose writer is behind loses what it is given, counted, and
/// holds up nothing else.
pub struct Spread<P> {
    queues: Vec<mpsc::Sender<Vec<P>>>,
}

impl<P> Spread<P> {
    pub fn new(queues: usize) -> (Self, Vec<mpsc::Receiver<Vec<P>>>) {
        let depth = QUEUE_DEPTH * queues;
        let (senders, receivers) = (0..queues).map(|_| mpsc::channel(depth)).unzip();
        (Self { queues: senders }, receivers)
    }
}

impl<P: AsRef<[u8]>> Spread<P> {
    /// Fails only when a queue's writer is gone.
    pub fn send(&mut self, batch: Vec<P>, counters: &Counters) -> anyhow::Result<()> {
        let n = self.queues.len() as u64;
        let mut each: Vec<Vec<P>> = self.queues.iter().map(|_| Vec::new()).collect();
        for packet in batch {
            each[(flow_hash(packet.as_ref()) % n) as usize].push(packet);
        }
        for (queue, packets) in self.queues.iter().zip(each) {
            if packets.is_empty() {
                continue;
            }
            match queue.try_send(packets) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(lost)) => {
                    if counters.queue_full.fetch_add(lost.len() as u64, Relaxed) == 0 {
                        tracing::warn!("a TUN queue fell behind; counting the packets lost");
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    anyhow::bail!("a TUN queue's writer stopped")
                }
            }
        }
        Ok(())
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

    /// Each flow's packets reach one queue, in the order they came; and a queue whose writer is
    /// behind loses its packets, counted, while the others get theirs.
    #[test]
    fn flows_keep_their_order_and_a_full_queue_holds_up_no_other() {
        let counters = Counters::default();
        let (mut spread, mut queues) = Spread::new(4);
        let batch: Vec<Vec<u8>> = (0..64)
            .map(|n| udp(1000 + (n % 16) as u16, n, false))
            .collect();
        spread.send(batch, &counters).unwrap();
        let mut seen = std::collections::HashMap::new();
        for (number, queue) in queues.iter_mut().enumerate() {
            while let Ok(batch) = queue.try_recv() {
                for packet in batch {
                    let port = u16::from_be_bytes([packet[20], packet[21]]);
                    let n = u32::from_be_bytes(packet[28..32].try_into().unwrap());
                    let (queue, last) = seen.entry(port).or_insert((number, None));
                    assert_eq!(*queue, number, "flow {port} on two queues");
                    assert!(*last < Some(n), "flow {port} out of order");
                    *last = Some(n);
                }
            }
        }
        assert_eq!(seen.len(), 16);

        // One flow's queue is never read: after QUEUE_DEPTH × 4 shares, it loses packets.
        let stuck = (flow_hash(&udp(1000, 0, false)) % 4) as usize;
        let other = (1001..)
            .find(|&p| (flow_hash(&udp(p, 0, false)) % 4) as usize != stuck)
            .unwrap();
        for round in 0..(QUEUE_DEPTH * 4) as u32 + 3 {
            let batch = vec![udp(1000, round, false), udp(other, round, false)];
            spread.send(batch, &counters).unwrap();
            for (number, queue) in queues.iter_mut().enumerate() {
                if number != stuck {
                    let got: usize = std::iter::from_fn(|| queue.try_recv().ok())
                        .map(|batch| batch.len())
                        .sum();
                    let want =
                        usize::from((flow_hash(&udp(other, 0, false)) % 4) as usize == number);
                    assert_eq!(got, want, "round {round}, queue {number}");
                }
            }
        }
        assert_eq!(counters.queue_full.load(Relaxed), 3);
    }
}
