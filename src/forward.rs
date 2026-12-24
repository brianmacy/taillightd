//! Packets between the tailnet and the TUN device.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::Relaxed},
};

use std::mem::MaybeUninit;

use bytes::BufMut;
use tailscale::{PacketMut, PacketReceiver, PacketSender};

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
    pub offload: OffloadCounters,
}

/// From the internet (through the kernel's NAT) into the tailnet. Ends with an error only when
/// the device has shut down or the TUN device failed.
pub async fn tun_to_tailnet(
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
        buffers.0.send_packets(batch).await?;
    }
}

/// From the tailnet to the kernel, which forwards and NATs them.
pub async fn tailnet_to_tun(
    tun: Arc<Tun>,
    mut receiver: PacketReceiver,
    counters: Arc<Counters>,
) -> anyhow::Result<()> {
    let mut writes = Writes::new();
    while let Some(batch) = receiver.recv_packets().await {
        counters.from_tailnet.fetch_add(batch.len() as u64, Relaxed);
        tun.prepare(batch, &mut writes, &counters.offload);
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
    anyhow::bail!("the device stopped delivering packets")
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
