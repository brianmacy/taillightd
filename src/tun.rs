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

use crate::offload::{self, Buffers, Fill, MAX_PACKET, VNET_HDR_LEN, VnetHdr, Writes};

// The C libraries disagree on their type, hence the casts where they are used.
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_VNET_HDR: libc::c_short = 0x4000;
const IFF_MULTI_QUEUE: libc::c_short = 0x0100;
const TUN_F_CSUM: libc::c_uint = 0x01;
const TUN_F_TSO4: libc::c_uint = 0x02;
const TUN_F_TSO6: libc::c_uint = 0x04;
const TUN_F_TSO_ECN: libc::c_uint = 0x08;
const TUN_F_USO4: libc::c_uint = 0x20;
const TUN_F_USO6: libc::c_uint = 0x40;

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
    /// Whether the kernel offloads UDP too (Linux 6.2 and later): it hands over and takes UDP
    /// datagrams of a flow joined into one packet.
    udp: bool,
}

impl Tun {
    /// Create the interface, or attach to it if it is left from an earlier run. With `offload`,
    /// asks the kernel for segmentation offload, and goes without it if it refuses.
    pub fn open(name: &str, offload: bool) -> anyhow::Result<Self> {
        Self::first(name, offload, false)
    }

    /// As [`Self::open`], with `queues` queues: the kernel spreads the flows that it hands over
    /// among them, and each is read on its own. One queue where the kernel can't have several
    /// (an older kernel, or the interface left from an earlier run with one).
    pub fn open_queues(name: &str, offload: bool, queues: usize) -> anyhow::Result<Vec<Self>> {
        if queues > 1 {
            let all = Self::first(name, offload, true).and_then(|first| {
                let offload = first.offload;
                let mut all = vec![first];
                for _ in 1..queues {
                    all.push(Self::open_with(name, offload, true)?);
                }
                Ok(all)
            });
            match all {
                Ok(all) => {
                    tracing::info!(tun = name, queues, "queues");
                    return Ok(all);
                }
                // Closing the queues opened takes the interface away, and it is made again.
                Err(e) => tracing::warn!(tun = name, error = %format!("{e:#}"), "one queue"),
            }
        }
        Ok(vec![Self::open(name, offload)?])
    }

    fn first(name: &str, offload: bool, queues: bool) -> anyhow::Result<Self> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ {
            bail!("bad interface name {name:?}");
        }
        if offload {
            match Self::open_with(name, true, queues) {
                Ok(tun) => {
                    tracing::info!(tun = name, "segmentation offload on");
                    return Ok(tun);
                }
                Err(e) => {
                    tracing::warn!(tun = name, error = %format!("{e:#}"), "no segmentation offload");
                }
            }
        }
        Self::open_with(name, false, queues)
    }

    /// A stand-in for the device in tests: `file`, which must be non-blocking.
    #[cfg(all(test, target_os = "linux"))]
    pub fn from_file(file: File, offload: bool) -> io::Result<Self> {
        // SAFETY: as in `open_with`: the `File` owns its descriptor until the `AsyncFd` drops it.
        let fd = unsafe { AsyncFd::register(file) }.map_err(|e| e.into_parts().1)?;
        Ok(Self {
            fd,
            offload,
            udp: offload,
        })
    }

    fn open_with(name: &str, offload: bool, queues: bool) -> anyhow::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .context("opening /dev/net/tun")?;
        let mut req = IfReq {
            name: [0; libc::IFNAMSIZ],
            flags: IFF_TUN
                | IFF_NO_PI
                | if offload { IFF_VNET_HDR } else { 0 }
                | if queues { IFF_MULTI_QUEUE } else { 0 },
            _pad: [0; 22],
        };
        req.name[..name.len()].copy_from_slice(name.as_bytes());
        // SAFETY: TUNSETIFF reads and writes one `struct ifreq`; `req` has its layout and size
        // and lives for the whole call. The fd is open.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) };
        if rc < 0 {
            return Err(io::Error::last_os_error()).context("TUNSETIFF");
        }
        let mut udp = false;
        if offload {
            let tcp = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN;
            // SAFETY: TUNSETOFFLOAD takes its argument by value. The fd is open.
            let set = |features: libc::c_uint| unsafe {
                libc::ioctl(file.as_raw_fd(), TUNSETOFFLOAD as _, features)
            };
            // A kernel before 6.2 refuses features that it doesn't know (EINVAL).
            udp = set(tcp | TUN_F_USO4 | TUN_F_USO6) == 0;
            if !udp && set(tcp) < 0 {
                // The header stays with this fd; closing it takes the interface away too.
                return Err(io::Error::last_os_error()).context("TUNSETOFFLOAD");
            }
        }
        // SAFETY: a `File` owns its descriptor: it stays open, and is the same one, until the
        // `AsyncFd` that now owns the `File` drops it.
        let fd = unsafe { AsyncFd::register(file) }.map_err(|e| e.into_parts().1)?;
        Ok(Self { fd, offload, udp })
    }

    pub fn offload(&self) -> bool {
        self.offload
    }

    /// Whether the kernel offloads UDP too.
    pub fn udp_offload(&self) -> bool {
        self.udp
    }

    /// Read as many packets as are waiting, up to about `max`, into `batch`, each in a buffer of
    /// `buffers`, cut to fit the tunnel. Waits for at least one. With offload, the kernel's packets
    /// land in `big` first, and are cut from there into their buffers.
    pub async fn read_batch<B: Buffers>(
        &self,
        buffers: &mut B,
        batch: &mut Vec<B::Packet>,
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
                let read = if self.offload {
                    guard.get_inner().read(big).map(|n| {
                        cut(&big[..n], buffers, batch, counters);
                    })
                } else {
                    let mut packet = buffers.get(mtu);
                    read_into(guard.get_inner(), &mut packet, mtu).map(|()| batch.push(packet))
                };
                match read {
                    Ok(()) => {}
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
    pub fn prepare<P: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        packets: impl IntoIterator<Item = P>,
        out: &mut Writes<P>,
        counters: &OffloadCounters,
    ) {
        if self.offload {
            let start = out.len();
            offload::coalesce(packets, out, self.udp);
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

/// Reads one packet of at most `mtu` bytes into the room of `packet`, which is not zeroed first.
pub fn read_into(file: &File, packet: &mut impl Fill, mtu: usize) -> io::Result<()> {
    let room = packet.room();
    let len = room.len().min(mtu);
    // SAFETY: the kernel writes at most `len` bytes, into room that `packet` owns. The fd is open.
    let n = unsafe { libc::read(file.as_raw_fd(), room.as_mut_ptr().cast(), len) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel wrote the first `n` bytes.
    unsafe { packet.took(n as usize) };
    Ok(())
}

/// Cuts what one read with offload returned into packets for the tunnel; drops and counts what
/// isn't what its header says.
fn cut<B: Buffers>(
    read: &[u8],
    buffers: &mut B,
    batch: &mut Vec<B::Packet>,
    counters: &OffloadCounters,
) {
    let result = match VnetHdr::parse(read) {
        Some(hdr) => {
            if hdr.gso_type != 0 {
                counters.cut.fetch_add(1, Relaxed);
            }
            offload::split(hdr, &read[VNET_HDR_LEN..], buffers, batch)
        }
        None => Err(offload::Malformed("shorter than its header")),
    };
    if let Err(offload::Malformed(why)) = result
        && counters.dropped.fetch_add(1, Relaxed) == 0
    {
        tracing::warn!(why, "dropped a packet from the kernel; counting the rest");
    }
}

const TUNSETPERSIST: libc::c_ulong = 0x4004_54cb;
const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
const SIOCSIFFLAGS: libc::c_ulong = 0x8914;

/// Attaches to the TUN device `name`, made if it isn't there: plain, without offload.
fn attach(name: &str) -> anyhow::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC)
        .open("/dev/net/tun")
        .context("opening /dev/net/tun")?;
    let mut req = if_req(name, IFF_TUN | IFF_NO_PI)?;
    // SAFETY: TUNSETIFF reads and writes one `struct ifreq`; `req` has its layout and size and
    // lives for the whole call. The fd is open.
    if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) } < 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("TUNSETIFF {name}"));
    }
    Ok(file)
}

fn if_req(name: &str, flags: libc::c_short) -> anyhow::Result<IfReq> {
    if name.len() >= libc::IFNAMSIZ {
        bail!("{name} is too long for an interface name");
    }
    let mut req = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags,
        _pad: [0; 22],
    };
    req.name[..name.len()].copy_from_slice(name.as_bytes());
    Ok(req)
}

/// Makes `name` a TUN device that stays when no program has it open, as the drop link of ADR
/// 0002 (5) is: what the kernel sends to it, nobody reads, and it drops. Leaves it as it is if it
/// is there already.
pub fn make_persistent(name: &str) -> anyhow::Result<()> {
    let file = attach(name)?;
    // SAFETY: TUNSETPERSIST takes an int by value. The fd is open.
    if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETPERSIST as _, 1 as libc::c_int) } < 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("making {name} stay"));
    }
    Ok(())
}

/// Takes a TUN device that [`make_persistent`] made away, if it is there.
pub fn remove_persistent(name: &str) -> anyhow::Result<()> {
    if !has_link(name) {
        return Ok(());
    }
    let file = attach(name)?;
    // SAFETY: as in make_persistent. The device goes when the fd is closed, at the end.
    if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETPERSIST as _, 0 as libc::c_int) } < 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("letting {name} go"));
    }
    Ok(())
}

/// Whether there is a network interface of that name.
pub fn has_link(name: &str) -> bool {
    std::path::Path::new("/sys/class/net").join(name).exists()
}

/// Sets the interface up, by `SIOCSIFFLAGS`.
pub fn set_up(name: &str) -> anyhow::Result<()> {
    use std::os::fd::FromRawFd as _;
    #[cfg(target_os = "linux")]
    let kind = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let kind = libc::SOCK_DGRAM;
    // SAFETY: a plain socket call; the fd is checked and owned at once.
    let fd = unsafe { libc::socket(libc::AF_INET, kind, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("a socket for SIOCSIFFLAGS");
    }
    // SAFETY: `fd` is a new socket that nothing else owns.
    let socket = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    let mut req = if_req(name, 0)?;
    // SAFETY: SIOCGIFFLAGS and SIOCSIFFLAGS read and write one `struct ifreq`, which `req` is,
    // for the whole call. The fd is open.
    if unsafe { libc::ioctl(socket.as_raw_fd(), SIOCGIFFLAGS as _, &mut req) } < 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("the flags of {name}"));
    }
    req.flags |= libc::IFF_UP as libc::c_short;
    // SAFETY: as above.
    if unsafe { libc::ioctl(socket.as_raw_fd(), SIOCSIFFLAGS as _, &mut req) } < 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("setting {name} up"));
    }
    Ok(())
}

/// Needs Linux's namespaces, which the tests on a Mac lack.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpListener, TcpStream},
        os::fd::FromRawFd,
        sync::Arc,
        time::Duration,
    };

    use super::*;
    use crate::testing::Fresh;

    /// A packet is read into the tunnel's buffer as it is, not zeroed or copied, and keeps the
    /// room around it. A pipe stands in for the TUN device, whose reads are the same call.
    #[test]
    fn a_packet_is_read_where_it_is_sealed() {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for both.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: both are new, and each is owned by one `File` from here.
        let (read, mut write) = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
        let sent: Vec<u8> = (0..1500).map(|i| i as u8).collect();
        write.write_all(&sent).unwrap();
        let mut packet = tailscale::PacketMut::for_tunnel(1280);
        let at = packet.as_ref().as_ptr();
        let made = crate::testing::allocations_in(|| read_into(&read, &mut packet, 1280).unwrap());
        assert_eq!(made, 0);
        assert_eq!(packet.as_ref(), &sent[..1280], "read no more than the MTU");
        assert_eq!(packet.as_ref().as_ptr(), at);
        assert!(packet.headroom() >= 16 && packet.capacity() - packet.len() >= 31);
    }

    /// A large batch is written a turn at a time: a task that waits meanwhile runs before the
    /// batch is all written. A pipe stands in for the TUN device; it holds the whole batch.
    #[test]
    fn a_large_batch_lets_others_run_while_it_is_written() {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for both.
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
            0
        );
        // SAFETY: both are new, and each is owned by one `File` from here.
        let (read, write) = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ran = rt.block_on(async {
            let tun = Tun::from_file(write, false).unwrap();
            let ran = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counted = ran.clone();
            let other = tokio::spawn(async move {
                loop {
                    counted.fetch_add(1, Relaxed);
                    tokio::task::yield_now().await;
                }
            });
            // 3000 packets of 20 bytes: three turns, and 60,000 bytes, which the pipe holds.
            let mut batch: Vec<Vec<u8>> = (0..3000).map(|_| vec![0x45; 20]).collect();
            let counters = crate::forward::Counters::default();
            let mut writes = crate::offload::Writes::new();
            crate::forward::write_batch(0, &tun, &mut batch, &mut writes, &counters).await;
            let ran = ran.load(Relaxed);
            other.abort();
            ran
        });
        assert!(ran >= 2, "the other task ran {ran} times");
        let mut written = Vec::new();
        (&read).read_to_end(&mut written).unwrap();
        assert_eq!(written.len(), 3000 * 20);
    }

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

    fn send_n(mut stream: TcpStream, bytes: usize) {
        let chunk: Vec<u8> = (0..bytes).map(byte).collect();
        stream.write_all(&chunk).unwrap();
    }

    fn receive_n(mut stream: TcpStream, bytes: usize) {
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut got = vec![0; bytes];
        stream.read_exact(&mut got).unwrap();
        assert!(
            got.iter().enumerate().all(|(i, b)| *b == byte(i)),
            "the bytes differ"
        );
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
            from.read_batch(&mut Fresh, &mut batch, 64, 1280, &counters, &mut big)
                .await
                .unwrap();
            to.prepare(std::mem::take(&mut batch), &mut writes, &counters);
            for (hdr, parts) in writes.iter() {
                to.write(hdr, parts).await.unwrap();
            }
            writes.clear();
        }
    }

    /// Reads `from` and writes to `to` as `wire` does, counting the packets as the program does:
    /// read from queue `number`, or, past the queues, written to the only one.
    async fn count_wire(
        from: Arc<Tun>,
        to: Arc<Tun>,
        counters: Arc<crate::forward::Counters>,
        number: usize,
    ) {
        let (mut batch, mut writes, mut big) = (Vec::new(), Writes::new(), Vec::new());
        loop {
            from.read_batch(
                &mut Fresh,
                &mut batch,
                64,
                1280,
                &counters.offload,
                &mut big,
            )
            .await
            .unwrap();
            match counters.queues.get(number) {
                Some(queue) => queue.read.fetch_add(batch.len() as u64, Relaxed),
                // Writing the only queue, as the program does.
                None => counters.queues[0]
                    .written
                    .fetch_add(batch.len() as u64, Relaxed),
            };
            to.prepare(std::mem::take(&mut batch), &mut writes, &counters.offload);
            for (hdr, parts) in writes.iter() {
                to.write(hdr, parts).await.unwrap();
            }
            writes.clear();
        }
    }

    /// A flow's addresses and ports, hashed: the same for all of its packets.
    fn flow_of(packet: &[u8]) -> usize {
        use std::hash::{Hash, Hasher};
        let (addresses, l4) = if packet[0] >> 4 == 4 {
            (&packet[12..20], usize::from(packet[0] & 0x0f) * 4)
        } else {
            (&packet[8..40], 40)
        };
        let mut hasher = std::hash::DefaultHasher::new();
        (addresses, &packet[l4..l4 + 4]).hash(&mut hasher);
        hasher.finish() as usize
    }

    const FLOWS: usize = 16;
    const FLOW_BYTES: usize = 2 << 20;

    /// Sixteen TCP connections at once through `asked` queues (`queues` of them opened), half of
    /// them each way. Returns the packets read from each queue, and written to each.
    fn spread_across(asked: usize, queues: usize) -> (Vec<u64>, Vec<u64>) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in = rt.enter();
        let here: Vec<Arc<Tun>> = Tun::open_queues("tlq", true, asked)
            .unwrap()
            .into_iter()
            .map(Arc::new)
            .collect();
        assert_eq!(here.len(), queues);
        configure("tlq", 1, 2);
        let handle = rt.handle().clone();
        let (ready, there) = std::sync::mpsc::channel();
        let peer = std::thread::spawn(move || {
            // SAFETY: as in `across`.
            let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
            assert_eq!(rc, 0, "unshare: {}", io::Error::last_os_error());
            let _in = handle.enter();
            let tun = Arc::new(Tun::open("tlr", true).unwrap());
            configure("tlr", 2, 1);
            let listener = TcpListener::bind(ADDRESSES[0]).unwrap();
            ready.send(tun.clone()).unwrap();
            // Connections may complete in another order than they were made, over several
            // queues: each says first which way its bytes go.
            let ends: Vec<_> = (0..FLOWS)
                .map(|_| {
                    let mut stream = listener.accept().unwrap().0;
                    std::thread::spawn(move || {
                        let mut way = [0];
                        stream.read_exact(&mut way).unwrap();
                        if way[0] == 0 {
                            receive_n(stream, FLOW_BYTES)
                        } else {
                            send_n(stream, FLOW_BYTES)
                        }
                    })
                })
                .collect();
            ends.into_iter().for_each(|end| end.join().unwrap());
        });
        let there = there.recv().unwrap();
        let counters = Arc::new(crate::forward::Counters::default());
        let mut wires: Vec<_> = here
            .iter()
            .enumerate()
            .map(|(number, queue)| {
                rt.spawn(count_wire(
                    queue.clone(),
                    there.clone(),
                    counters.clone(),
                    number,
                ))
            })
            .collect();
        // The other way, as the program does: with one queue, written as read; with several,
        // spread by flow over the queues' writers.
        if let [queue] = &here[..] {
            let write = count_wire(there, queue.clone(), counters.clone(), usize::MAX);
            wires.push(rt.spawn(write));
        } else {
            // The device hands each flow to one receiver; here a hash of its addresses and ports
            // stands in for it, and each queue's writer writes what its channel brings.
            let mut channels = Vec::new();
            for (number, queue) in here.iter().enumerate() {
                let (send, mut receive) = tokio::sync::mpsc::unbounded_channel::<Vec<Vec<u8>>>();
                channels.push(send);
                let (queue, counters) = (queue.clone(), counters.clone());
                wires.push(rt.spawn(async move {
                    let mut writes = crate::offload::Writes::new();
                    while let Some(mut batch) = receive.recv().await {
                        crate::forward::write_batch(
                            number,
                            &queue,
                            &mut batch,
                            &mut writes,
                            &counters,
                        )
                        .await;
                    }
                }));
            }
            let spreading = counters.clone();
            wires.push(rt.spawn(async move {
                let (mut batch, mut big) = (Vec::new(), Vec::new());
                loop {
                    there
                        .read_batch(
                            &mut Fresh,
                            &mut batch,
                            64,
                            1280,
                            &spreading.offload,
                            &mut big,
                        )
                        .await
                        .unwrap();
                    let mut each: Vec<Vec<Vec<u8>>> = channels.iter().map(|_| Vec::new()).collect();
                    for packet in batch.drain(..) {
                        each[flow_of(&packet) % channels.len()].push(packet);
                    }
                    for (channel, packets) in channels.iter().zip(each) {
                        if !packets.is_empty() {
                            channel.send(packets).unwrap();
                        }
                    }
                }
            }));
        }
        let address: SocketAddr = ADDRESSES[0].parse().unwrap();
        let ends: Vec<_> = (0..FLOWS)
            .map(|i| {
                let mut stream =
                    TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
                stream.write_all(&[(i % 2) as u8]).unwrap();
                std::thread::spawn(move || {
                    if i % 2 == 0 {
                        send_n(stream, FLOW_BYTES)
                    } else {
                        receive_n(stream, FLOW_BYTES)
                    }
                })
            })
            .collect();
        ends.into_iter().for_each(|end| end.join().unwrap());
        peer.join().unwrap();
        wires.iter().for_each(|wire| wire.abort());
        let each = |f: fn(&crate::forward::QueueCounters) -> &AtomicU64| {
            counters.queues[..queues]
                .iter()
                .map(|q| f(q).load(Relaxed))
                .collect()
        };
        (each(|q| &q.read), each(|q| &q.written))
    }

    #[test]
    #[ignore = "run by flows_are_spread_over_the_queues, in a namespace of its own"]
    fn queues_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        ip("link set lo up");
        let (read, written) = spread_across(4, 4);
        println!("per queue: read {read:?}, written {written:?}");
        for (what, counts) in [("read", &read), ("written", &written)] {
            let total: u64 = counts.iter().sum();
            let busy = counts.iter().filter(|&&n| n * 10 >= total).count();
            assert!(busy >= 2, "one queue carries nearly all {what}: {counts:?}");
        }
        // The fall-back: an interface left with one queue gets one, and still forwards.
        ip("tuntap add dev tlq mode tun");
        let (read, written) = spread_across(4, 1);
        println!("one queue: read {read:?}, written {written:?}");
        assert!(read[0] > 0 && written[0] > 0);
        ip("tuntap del dev tlq mode tun");
    }

    #[test]
    #[ignore = "needs root and /dev/net/tun"]
    fn flows_are_spread_over_the_queues() {
        crate::testing::in_own_namespace("tun::tests::queues_in_this_namespace");
    }

    /// TCP through two TUN devices joined by the code above, each with or without offload, both
    /// ways, over IPv4 and IPv6. The kernel at each end checks what it is handed. The far end is
    /// a thread in a network namespace of its own. This end has `queues` queues.
    fn across(offload_here: bool, offload_there: bool, queues: usize) -> (u64, u64) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in = rt.enter();
        let here: Vec<Arc<Tun>> = Tun::open_queues("tla", offload_here, queues)
            .unwrap()
            .into_iter()
            .map(Arc::new)
            .collect();
        assert_eq!(here.len(), queues);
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
        assert!(here.iter().all(|queue| queue.offload() == offload_here));
        assert_eq!(there.offload(), offload_there);
        let counters = Arc::new(OffloadCounters::default());
        // Each of this end's queues is read on its own, as the program does; one writes.
        let mut wires: Vec<_> = here
            .iter()
            .map(|queue| rt.spawn(wire(queue.clone(), there.clone(), counters.clone())))
            .collect();
        wires.push(rt.spawn(wire(there, here[0].clone(), counters.clone())));
        for address in ADDRESSES {
            let address: SocketAddr = address.parse().unwrap();
            send(TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap());
            receive(TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap());
        }
        peer.join().unwrap();
        wires.iter().for_each(|wire| wire.abort());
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
        let ways = [(true, true), (true, false), (false, true), (false, false)];
        for ((here, there), queues) in ways.into_iter().zip([1, 4, 1, 4]) {
            let (cut, joined) = across(here, there, queues);
            println!("offload {here}/{there}, {queues} queues: {cut} cut, {joined} joined");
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

    /// UDP sent in one go with `UDP_SEGMENT`, as QUIC sends it, crosses two TUN devices with
    /// offload, over IPv4 and IPv6: where the kernel offloads UDP it hands the datagrams over
    /// joined, they are cut, joined again for the far end, and arrive as they were sent. So do as
    /// many small datagrams in one send as the kernel takes: 128, or 64 before Linux raised
    /// `UDP_MAX_SEGMENTS`.
    #[test]
    #[ignore = "run by udp_crosses_the_tun_with_offload, in a namespace of its own"]
    fn udp_in_this_namespace() {
        const UDP_SEGMENT: libc::c_int = 103;
        const SIZE: usize = 1200;
        const SENDS: usize = 5;
        const SMALL: usize = 20;
        let small =
            |count: usize| -> Vec<u8> { (0..SMALL * count).map(|i| (i % 251) as u8).collect() };
        let message =
            |n: usize| -> Vec<u8> { (0..SIZE * 20 + 300).map(|i| (i * 7 + n) as u8).collect() };
        if !crate::testing::own_process() {
            return;
        }
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in = rt.enter();
        let here = Arc::new(Tun::open("tla", true).unwrap());
        configure("tla", 1, 2);
        let handle = rt.handle().clone();
        let (ready, there) = std::sync::mpsc::channel();
        let (most_tx, most) = std::sync::mpsc::channel::<usize>();
        let peer = std::thread::spawn(move || {
            // SAFETY: unshare moves only this thread into a new network namespace.
            let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
            assert_eq!(rc, 0, "unshare: {}", io::Error::last_os_error());
            let _in = handle.enter();
            let tun = Arc::new(Tun::open("tlb", true).unwrap());
            configure("tlb", 2, 1);
            let sockets = ADDRESSES.map(|a| std::net::UdpSocket::bind(a).unwrap());
            ready.send(tun).unwrap();
            for socket in sockets {
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut buf = [0u8; 2048];
                for n in 0..SENDS {
                    let sent = message(n);
                    for (i, chunk) in sent.chunks(SIZE).enumerate() {
                        let len = socket.recv(&mut buf).expect("a datagram");
                        assert_eq!(&buf[..len], chunk, "send {n}, datagram {i}");
                    }
                }
                let count = most.recv().unwrap();
                for (i, chunk) in small(count).chunks(SMALL).enumerate() {
                    let len = socket.recv(&mut buf).expect("a small datagram");
                    assert_eq!(&buf[..len], chunk, "small datagram {i} of {count}");
                }
            }
        });
        let there = there.recv().unwrap();
        let udp = here.udp_offload() && there.udp_offload();
        // From 6.2 on the kernel has it, and must grant it.
        let release = rustix::system::uname()
            .release()
            .to_string_lossy()
            .into_owned();
        let mut numbers = release
            .split(['.', '-'])
            .map(|n| n.parse::<u32>().unwrap_or(0));
        let version = (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0));
        assert_eq!(udp, version >= (6, 2), "UDP offload on {release}");
        let counters = Arc::new(OffloadCounters::default());
        let wires = [
            rt.spawn(wire(here.clone(), there.clone(), counters.clone())),
            rt.spawn(wire(there, here, counters.clone())),
        ];
        for address in ADDRESSES {
            let address: SocketAddr = address.parse().unwrap();
            let any: SocketAddr = if address.is_ipv4() {
                "0.0.0.0:0".parse().unwrap()
            } else {
                "[::]:0".parse().unwrap()
            };
            let socket = std::net::UdpSocket::bind(any).unwrap();
            socket.connect(address).unwrap();
            let segment = |size: usize| {
                let size = size as libc::c_int;
                // SAFETY: setsockopt reads one c_int from `size`, which lives through the call.
                let rc = unsafe {
                    libc::setsockopt(
                        std::os::fd::AsRawFd::as_raw_fd(&socket),
                        libc::SOL_UDP,
                        UDP_SEGMENT,
                        (&raw const size).cast(),
                        size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                assert_eq!(rc, 0, "UDP_SEGMENT: {}", io::Error::last_os_error());
            };
            segment(SIZE);
            for n in 0..SENDS {
                socket.send(&message(n)).unwrap();
                // One at a time, so that the far socket's buffer can't overflow.
                std::thread::sleep(Duration::from_millis(50));
            }
            // As many as the kernel takes in one send: it refuses more than UDP_MAX_SEGMENTS.
            segment(SMALL);
            let count = match socket.send(&small(128)) {
                Ok(_) => 128,
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                    socket.send(&small(64)).unwrap();
                    64
                }
                Err(e) => panic!("sending 128 small datagrams: {e}"),
            };
            println!("{count} small datagrams in one send to {address}");
            most_tx.send(count).unwrap();
            std::thread::sleep(Duration::from_millis(50));
        }
        peer.join().unwrap();
        wires.iter().for_each(|wire| wire.abort());
        let (cut, joined) = (counters.cut.load(Relaxed), counters.joined.load(Relaxed));
        println!("UDP offload {udp}: {cut} cut, {joined} joined");
        assert_eq!(counters.dropped.load(Relaxed), 0);
        assert_eq!(cut > 0, udp, "{cut} cut");
        assert_eq!(joined > 0, udp, "{joined} joined");
    }

    #[test]
    #[ignore = "needs root and /dev/net/tun"]
    fn udp_crosses_the_tun_with_offload() {
        crate::testing::in_own_namespace("tun::tests::udp_in_this_namespace");
    }
}
