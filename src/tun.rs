//! A Linux TUN device: raw IP packets, no packet-information header, and with segmentation
//! offload a virtio-net header before each.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::fd::AsRawFd,
    os::unix::fs::OpenOptionsExt,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

use anyhow::{Context, bail};
use tokio::io::{Interest, unix::AsyncFd};

use crate::offload::{self, MAX_PACKET, VNET_HDR_LEN, VnetHdr, Writes};

// The C libraries disagree on their type, hence the casts where they are used.
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_VNET_HDR: libc::c_short = 0x4000;
const TUN_F_CSUM: libc::c_uint = 0x01;
const TUN_F_TSO4: libc::c_uint = 0x02;
const TUN_F_TSO6: libc::c_uint = 0x04;
const TUN_F_TSO_ECN: libc::c_uint = 0x08;

/// What offload did, and what it dropped.
#[derive(Default)]
pub struct OffloadCounters {
    /// Packets of up to 64 KiB from the kernel, cut into segments.
    pub cut: AtomicU64,
    /// Packets written to the kernel joined from several segments.
    pub joined: AtomicU64,
    /// Packets from the kernel that were not what their header said.
    pub dropped: AtomicU64,
}

/// `struct ifreq` as TUNSETIFF reads it: the name, then the flags, padded to 40 bytes.
#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    flags: libc::c_short,
    _pad: [u8; 22],
}

pub struct Tun {
    fd: AsyncFd<File>,
    /// Whether a virtio-net header goes before each packet, and the kernel offloads.
    offload: bool,
}

impl Tun {
    /// Create the interface, or attach to it if it is left from an earlier run. With `offload`,
    /// asks the kernel for segmentation offload, and goes without it if it refuses.
    pub fn open(name: &str, offload: bool) -> anyhow::Result<Self> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ {
            bail!("bad interface name {name:?}");
        }
        if offload {
            match Self::open_with(name, true) {
                Ok(tun) => {
                    tracing::info!(tun = name, "segmentation offload on");
                    return Ok(tun);
                }
                Err(e) => {
                    tracing::warn!(tun = name, error = %format!("{e:#}"), "no segmentation offload");
                }
            }
        }
        Self::open_with(name, false)
    }

    fn open_with(name: &str, offload: bool) -> anyhow::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .context("opening /dev/net/tun")?;
        let mut req = IfReq {
            name: [0; libc::IFNAMSIZ],
            flags: IFF_TUN | IFF_NO_PI | if offload { IFF_VNET_HDR } else { 0 },
            _pad: [0; 22],
        };
        req.name[..name.len()].copy_from_slice(name.as_bytes());
        // SAFETY: TUNSETIFF reads and writes one `struct ifreq`; `req` has its layout and size
        // and lives for the whole call. The fd is open.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) };
        if rc < 0 {
            return Err(io::Error::last_os_error()).context("TUNSETIFF");
        }
        if offload {
            let features = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN;
            // SAFETY: TUNSETOFFLOAD takes its argument by value. The fd is open.
            let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETOFFLOAD as _, features) };
            if rc < 0 {
                // The header stays with this fd; closing it takes the interface away too.
                return Err(io::Error::last_os_error()).context("TUNSETOFFLOAD");
            }
        }
        // SAFETY: a `File` owns its descriptor: it stays open, and is the same one, until the
        // `AsyncFd` that now owns the `File` drops it.
        let fd = unsafe { AsyncFd::register(file) }.map_err(|e| e.into_parts().1)?;
        Ok(Self { fd, offload })
    }

    pub fn offload(&self) -> bool {
        self.offload
    }

    /// Read as many packets as are waiting, up to about `max`, into `batch`, cut to fit the
    /// tunnel. Waits for at least one. With offload, the kernel's packets land in `big` first.
    pub async fn read_batch(
        &self,
        batch: &mut Vec<Vec<u8>>,
        max: usize,
        mtu: usize,
        counters: &OffloadCounters,
        big: &mut Vec<u8>,
    ) -> io::Result<()> {
        if self.offload {
            big.resize(VNET_HDR_LEN + MAX_PACKET, 0);
        }
        loop {
            let mut guard = self.fd.readable().await?;
            while batch.len() < max {
                if self.offload {
                    match guard.get_inner().read(big) {
                        Ok(n) => cut(&big[..n], batch, counters),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            guard.clear_ready();
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                    continue;
                }
                let mut buf = vec![0u8; mtu];
                match guard.get_inner().read(&mut buf) {
                    Ok(n) => {
                        buf.truncate(n);
                        batch.push(buf);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        guard.clear_ready();
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            if !batch.is_empty() {
                return Ok(());
            }
        }
    }

    /// What to write for `packets`: with offload, consecutive segments of a flow joined.
    pub fn prepare(
        &self,
        packets: Vec<Vec<u8>>,
        out: &mut Writes<Vec<u8>>,
        counters: &OffloadCounters,
    ) {
        if self.offload {
            let start = out.len();
            offload::coalesce(packets, out);
            let joined = out
                .iter()
                .skip(start)
                .filter(|(hdr, _)| hdr.gso_size != 0)
                .count();
            counters.joined.fetch_add(joined as u64, Relaxed);
        } else {
            for packet in packets {
                out.push(packet);
            }
        }
    }

    /// Write one packet, made of `parts` in order, waiting while the kernel's queue is full. With
    /// offload, `hdr` goes in front. The parts are gathered by the kernel, not copied here.
    pub async fn write<'a>(
        &self,
        hdr: &VnetHdr,
        parts: impl Iterator<Item = &'a [u8]>,
    ) -> io::Result<()> {
        let hdr = hdr.to_bytes();
        let mut slices: [&[u8]; 1 + offload::MOST_PARTS] = [&[]; 1 + offload::MOST_PARTS];
        let mut n = 0;
        if self.offload {
            slices[0] = &hdr;
            n = 1;
        }
        for part in parts {
            if n == slices.len() {
                return Err(io::Error::other("a packet of too many parts"));
            }
            slices[n] = part;
            n += 1;
        }
        self.fd
            .async_io(Interest::WRITABLE, |file| {
                let iovecs = slices.map(|part| libc::iovec {
                    iov_base: part.as_ptr() as *mut _,
                    iov_len: part.len(),
                });
                // SAFETY: the buffers of the first `n` iovecs are borrowed through the call, and
                // the kernel only reads them. The fd is open.
                let rc =
                    unsafe { libc::writev(file.as_raw_fd(), iovecs.as_ptr(), n as libc::c_int) };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            })
            .await
    }
}

/// Cuts what one read with offload returned into packets for the tunnel; drops and counts what
/// isn't what its header says.
/// Buffers for the tunnel's `PacketSender`, which takes bytes and copies them into its own: a new
/// one each time. Its own buffers, with room for the tunnel's header and tag, replace these once
/// it takes them.
struct Fresh;

impl offload::Buffers for Fresh {
    type Packet = Vec<u8>;

    fn get(&mut self, len: usize) -> Vec<u8> {
        vec![0; len]
    }
}

fn cut(read: &[u8], batch: &mut Vec<Vec<u8>>, counters: &OffloadCounters) {
    let result = match VnetHdr::parse(read) {
        Some(hdr) => {
            if hdr.gso_type != 0 {
                counters.cut.fetch_add(1, Relaxed);
            }
            offload::split(hdr, &read[VNET_HDR_LEN..], &mut Fresh, batch)
        }
        None => Err(offload::Malformed("shorter than its header")),
    };
    if let Err(offload::Malformed(why)) = result
        && counters.dropped.fetch_add(1, Relaxed) == 0
    {
        tracing::warn!(why, "dropped a packet from the kernel; counting the rest");
    }
}

/// Needs Linux's namespaces, which the tests on a Mac lack.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpListener, TcpStream},
        sync::Arc,
        time::Duration,
    };

    use super::*;

    const BYTES: usize = 16 << 20;
    const ADDRESSES: [&str; 2] = ["10.7.0.2:5201", "[fd00:7::2]:5201"];

    fn ip(args: &str) {
        let ok = std::process::Command::new("ip")
            .args(args.split(' '))
            .status()
            .unwrap()
            .success();
        assert!(ok, "ip {args}");
    }

    /// Addresses on a TUN device, and routes to the other end through it.
    fn configure(dev: &str, me: u8, them: u8) {
        ip(&format!("link set {dev} up mtu 1280"));
        ip("link set lo up");
        ip(&format!("addr add 10.7.0.{me}/32 dev {dev}"));
        ip(&format!("addr add fd00:7::{me}/128 dev {dev} nodad"));
        ip(&format!("route add 10.7.0.{them}/32 dev {dev}"));
        ip(&format!("route add fd00:7::{them}/128 dev {dev}"));
    }

    /// The same bytes on both ends, without keeping them.
    fn byte(i: usize) -> u8 {
        (i ^ (i >> 9) ^ (i >> 17)) as u8
    }

    fn send(mut stream: TcpStream) {
        let chunk: Vec<u8> = (0..BYTES).map(byte).collect();
        stream.write_all(&chunk).unwrap();
    }

    fn receive(mut stream: TcpStream) {
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut got = vec![0; BYTES];
        stream.read_exact(&mut got).unwrap();
        let first_bad = got.iter().enumerate().position(|(i, b)| *b != byte(i));
        assert_eq!(first_bad, None, "the bytes that arrived differ");
    }

    /// Moves packets from one TUN device to the other, as the tunnel would, until dropped.
    async fn wire(from: Arc<Tun>, to: Arc<Tun>, counters: Arc<OffloadCounters>) {
        let (mut batch, mut writes, mut big) = (Vec::new(), Writes::new(), Vec::new());
        loop {
            from.read_batch(&mut batch, 64, 1280, &counters, &mut big)
                .await
                .unwrap();
            to.prepare(std::mem::take(&mut batch), &mut writes, &counters);
            for (hdr, parts) in writes.iter() {
                to.write(hdr, parts).await.unwrap();
            }
            writes.clear();
        }
    }

    /// TCP through two TUN devices joined by the code above, each with or without offload, both
    /// ways, over IPv4 and IPv6. The kernel at each end checks what it is handed. The far end is
    /// a thread in a network namespace of its own.
    fn across(offload_here: bool, offload_there: bool) -> (u64, u64) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in = rt.enter();
        let here = Arc::new(Tun::open("tla", offload_here).unwrap());
        configure("tla", 1, 2);
        let handle = rt.handle().clone();
        let (ready, there) = std::sync::mpsc::channel();
        let peer = std::thread::spawn(move || {
            // SAFETY: unshare moves only this thread into a new network namespace; the programs it
            // starts are in it too.
            let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
            assert_eq!(rc, 0, "unshare: {}", io::Error::last_os_error());
            let _in = handle.enter();
            let tun = Arc::new(Tun::open("tlb", offload_there).unwrap());
            configure("tlb", 2, 1);
            let listeners = ADDRESSES.map(|a| TcpListener::bind(a).unwrap());
            ready.send(tun.clone()).unwrap();
            for listener in listeners {
                receive(listener.accept().unwrap().0);
                send(listener.accept().unwrap().0);
            }
        });
        let there = there.recv().unwrap();
        assert_eq!(
            (here.offload(), there.offload()),
            (offload_here, offload_there)
        );
        let counters = Arc::new(OffloadCounters::default());
        let a = rt.spawn(wire(here.clone(), there.clone(), counters.clone()));
        let b = rt.spawn(wire(there, here, counters.clone()));
        for address in ADDRESSES {
            let address: SocketAddr = address.parse().unwrap();
            send(TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap());
            receive(TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap());
        }
        peer.join().unwrap();
        a.abort();
        b.abort();
        assert_eq!(counters.dropped.load(Relaxed), 0);
        (counters.cut.load(Relaxed), counters.joined.load(Relaxed))
    }

    #[test]
    #[ignore = "run by tcp_crosses_the_tun_with_and_without_offload, in a namespace of its own"]
    fn offload_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        ip("link set lo up");
        for (here, there) in [(true, true), (true, false), (false, true), (false, false)] {
            let (cut, joined) = across(here, there);
            println!("offload {here}/{there}: {cut} cut, {joined} joined");
            // Large packets come from a kernel with offload, and are joined for one with it.
            assert_eq!(cut > 0, here || there, "offload {here}/{there}: {cut} cut");
            assert_eq!(
                joined > 0,
                here || there,
                "offload {here}/{there}: {joined} joined"
            );
        }
    }

    #[test]
    #[ignore = "needs root and /dev/net/tun"]
    fn tcp_crosses_the_tun_with_and_without_offload() {
        crate::testing::in_own_namespace("tun::tests::offload_in_this_namespace");
    }
}
