//! Packets between the tailnet and the TUN device.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::Relaxed},
};

use tailscale::{PacketReceiver, PacketSender};

use crate::tun::{OffloadCounters, Tun};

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
    let mut batch = Vec::with_capacity(BATCH);
    // What an offloaded read lands in, kept between batches.
    let mut big = Vec::new();
    loop {
        tun.read_batch(&mut batch, BATCH, mtu, &counters.offload, &mut big)
            .await?;
        counters.to_tailnet.fetch_add(batch.len() as u64, Relaxed);
        sender.send(batch.drain(..)).await?;
    }
}

/// From the tailnet to the kernel, which forwards and NATs them.
pub async fn tailnet_to_tun(
    tun: Arc<Tun>,
    mut receiver: PacketReceiver,
    counters: Arc<Counters>,
) -> anyhow::Result<()> {
    let mut writes = crate::offload::Writes::new();
    while let Some(batch) = receiver.recv().await {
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
        writes.clear();
    }
    anyhow::bail!("the device stopped delivering packets")
}
