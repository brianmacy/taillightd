//! Segmentation offload on the TUN device, written from the virtio-net header's specification.
//!
//! With offload, the kernel hands the TUN device TCP packets of up to 64 KiB, which are cut here
//! into segments that fit the tunnel ([`split`]), and takes such packets back: consecutive
//! segments of a flow in one batch from the tailnet are joined ([`coalesce`]) and written at once.
//! Nothing waits for more packets to join: what one batch holds is all that is joined.

use std::hash::BuildHasher;
use std::mem::MaybeUninit;

/// `struct virtio_net_hdr`, which the kernel puts before each packet: its size.
pub const VNET_HDR_LEN: usize = 10;
/// The largest IP packet, and so the largest one that the kernel reads or that is joined here.
pub const MAX_PACKET: usize = 65535;
/// The most segments that one TCP packet from the kernel is cut into, for a segment size of 536
/// bytes, the least that TCP assumes. A smaller one still works, with more.
const MOST_TCP_SEGMENTS: usize = MAX_PACKET.div_ceil(536);
/// The most datagrams of one UDP packet from the kernel: Linux's `UDP_MAX_SEGMENTS`, which it
/// raised from 64 to 128 (a local program may send that many with one `UDP_SEGMENT` send). TCP's
/// 536 says nothing of UDP, whose datagrams may be a few bytes each.
const MOST_UDP_SEGMENTS: usize = 128;
/// Room that a batch makes for one packet's segments, of either kind: a TCP packet of segments
/// smaller than 536 bytes takes more, which the batch grows for.
pub const MOST_SEGMENTS: usize = if MOST_TCP_SEGMENTS > MOST_UDP_SEGMENTS {
    MOST_TCP_SEGMENTS
} else {
    MOST_UDP_SEGMENTS
};
/// The least segment size Linux sends with (`TCP_MIN_SND_MSS`), and the least that a packet is
/// cut into: one that the kernel joined from smaller segments of another sender (#35), legal if
/// rare, is cut into segments of this size, larger than they came but still far below the
/// tunnel's MTU, rather than into up to 65,535 segments, each a buffer of the tunnel's.
const LEAST_MSS: usize = 48;

const NEEDS_CSUM: u8 = 1;
const GSO_NONE: u8 = 0;
const GSO_TCPV4: u8 = 1;
const GSO_TCPV6: u8 = 4;
const GSO_UDP_L4: u8 = 5;
const GSO_ECN: u8 = 0x80;

const TCP: u8 = 6;
const UDP: u8 = 17;
const FIN: u8 = 0x01;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
/// Don't Fragment, in the IPv4 header's sixth byte.
const DF: u8 = 0x40;
const CWR: u8 = 0x80;

/// `struct virtio_net_hdr`, in the machine's byte order, which TUN uses unless told otherwise.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VnetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VnetHdr {
    pub fn parse(b: &[u8]) -> Option<Self> {
        let b: &[u8; VNET_HDR_LEN] = b.get(..VNET_HDR_LEN)?.try_into().ok()?;
        let u16_at = |i: usize| u16::from_ne_bytes([b[i], b[i + 1]]);
        Some(Self {
            flags: b[0],
            gso_type: b[1],
            hdr_len: u16_at(2),
            gso_size: u16_at(4),
            csum_start: u16_at(6),
            csum_offset: u16_at(8),
        })
    }

    pub fn to_bytes(self) -> [u8; VNET_HDR_LEN] {
        let mut b = [0; VNET_HDR_LEN];
        b[0] = self.flags;
        b[1] = self.gso_type;
        b[2..4].copy_from_slice(&self.hdr_len.to_ne_bytes());
        b[4..6].copy_from_slice(&self.gso_size.to_ne_bytes());
        b[6..8].copy_from_slice(&self.csum_start.to_ne_bytes());
        b[8..10].copy_from_slice(&self.csum_offset.to_ne_bytes());
        b
    }
}

/// A packet from the kernel that can't be what its header says. It is dropped, and counted.
#[derive(Debug, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

/// Where packets for the tailnet are written: each in a buffer of its own, which is sent as it
/// is. The tunnel's buffers have room around the packet for its header and tag, so that nothing
/// is copied again.
pub trait Buffers {
    type Packet: Fill;

    /// An empty packet with room for `len` bytes.
    fn get(&mut self, len: usize) -> Self::Packet;
}

/// A packet that is filled by appending to it, with nothing written twice and nothing zeroed
/// first.
pub trait Fill: AsRef<[u8]> + AsMut<[u8]> {
    /// The room after the packet's bytes: at least what was asked for when it was made.
    fn room(&mut self) -> &mut [MaybeUninit<u8>];

    /// Takes the first `n` bytes of the room into the packet.
    ///
    /// # Safety
    ///
    /// They have been written.
    unsafe fn took(&mut self, n: usize);

    fn put(&mut self, bytes: &[u8]) {
        let room = &mut self.room()[..bytes.len()];
        // SAFETY: `room` is as long as `bytes`, and is ours, apart from them.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), room.as_mut_ptr().cast(), bytes.len())
        };
        // SAFETY: just written.
        unsafe { self.took(bytes.len()) };
    }

    /// Appends `bytes` and adds their 16-bit words to `acc`, as [`sum`] does, in the same pass.
    fn put_summed(&mut self, bytes: &[u8], acc: u64) -> u64 {
        let acc = copy_and_sum(&mut self.room()[..bytes.len()], bytes, acc);
        // SAFETY: copy_and_sum wrote each of them.
        unsafe { self.took(bytes.len()) };
        acc
    }
}

impl Fill for Vec<u8> {
    fn room(&mut self) -> &mut [MaybeUninit<u8>] {
        self.spare_capacity_mut()
    }

    unsafe fn took(&mut self, n: usize) {
        // SAFETY: the caller wrote them, within the capacity that `room` showed.
        unsafe { self.set_len(self.len() + n) };
    }
}

/// Turns what the kernel read out into packets for the tailnet: the segments of a TCP packet
/// that it left to be cut, and checksums that it left to be done. Each byte is copied once,
/// into the buffer that is sent, and checksums are summed in the same pass.
pub fn split<B: Buffers>(
    hdr: VnetHdr,
    packet: &[u8],
    buffers: &mut B,
    out: &mut Vec<B::Packet>,
) -> Result<(), Malformed> {
    match hdr.gso_type & !GSO_ECN {
        GSO_NONE => {
            let mut copy = buffers.get(packet.len());
            if hdr.flags & NEEDS_CSUM == 0 {
                copy.put(packet);
            } else {
                let (start, offset) = (usize::from(hdr.csum_start), usize::from(hdr.csum_offset));
                if start + offset + 2 > packet.len() {
                    return Err(Malformed("its checksum is outside it"));
                }
                copy.put(&packet[..start]);
                let acc = copy.put_summed(&packet[start..], 0);
                store_checksum(copy.as_mut(), start + offset, acc, offset);
            }
            out.push(copy);
            Ok(())
        }
        GSO_TCPV4 | GSO_TCPV6 => split_tcp(hdr, packet, buffers, out),
        GSO_UDP_L4 => split_udp(hdr, packet, buffers, out),
        _ => Err(Malformed("a kind of segmentation that was not offered")),
    }
}

/// Writes the checksum that `acc` sums to at `at`. `offset`, from where the sum started, tells
/// UDP (6) apart.
fn store_checksum(packet: &mut [u8], at: usize, acc: u64, offset: usize) {
    let mut sum = !fold(acc);
    // In UDP, 0 means "no checksum"; its one's complement twin says the same sum.
    if sum == 0 && offset == 6 {
        sum = 0xffff;
    }
    packet[at..at + 2].copy_from_slice(&sum.to_be_bytes());
}

/// Finishes a checksum that the kernel started: the field holds the pseudo-header's sum.
#[cfg(test)]
fn finish_checksum(packet: &mut [u8], start: usize, offset: usize) -> Result<(), Malformed> {
    if start + offset + 2 > packet.len() {
        return Err(Malformed("its checksum is outside it"));
    }
    let acc = sum(0, &packet[start..]);
    store_checksum(packet, start + offset, acc, offset);
    Ok(())
}

fn split_tcp<B: Buffers>(
    hdr: VnetHdr,
    packet: &[u8],
    buffers: &mut B,
    out: &mut Vec<B::Packet>,
) -> Result<(), Malformed> {
    let l4 = usize::from(hdr.csum_start);
    if l4 < 20 || packet.len() < l4 + 20 {
        return Err(Malformed("too short for TCP"));
    }
    let v4 = hdr.gso_type & !GSO_ECN == GSO_TCPV4;
    match (v4, packet[0] >> 4) {
        (true, 4) if l4 == usize::from(packet[0] & 0x0f) * 4 && packet[9] == TCP => {}
        (false, 6) if l4 >= 40 => {}
        _ => return Err(Malformed("not the TCP packet that its header says")),
    }
    let hdrs = l4 + usize::from(packet[l4 + 12] >> 4) * 4;
    if hdrs < l4 + 20 || hdrs > packet.len() || hdr.gso_size == 0 {
        return Err(Malformed("a bad TCP header or segment size"));
    }
    // TCP's segments may be cut anywhere: the receiver sees the same bytes.
    let mss = usize::from(hdr.gso_size).max(LEAST_MSS);
    let seq = u32::from_be_bytes(packet[l4 + 4..l4 + 8].try_into().unwrap());
    let flags = packet[l4 + 13];
    let id = u16::from_be_bytes([packet[4], packet[5]]);
    let payload = &packet[hdrs..];
    let count = payload.len().div_ceil(mss).max(1);
    for i in 0..count {
        let chunk = payload
            .get(i * mss..payload.len().min((i + 1) * mss))
            .unwrap_or(&[]);
        let len = hdrs + chunk.len();
        let mut buffer = buffers.get(len);
        buffer.put(&packet[..hdrs]);
        let segment = buffer.as_mut();
        if v4 {
            segment[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            segment[4..6].copy_from_slice(&id.wrapping_add(i as u16).to_be_bytes());
            ipv4_checksum(segment);
        } else {
            segment[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
        }
        let seq = seq.wrapping_add((i * mss) as u32);
        segment[l4 + 4..l4 + 8].copy_from_slice(&seq.to_be_bytes());
        let mut flags = flags;
        if i + 1 < count {
            flags &= !(FIN | PSH);
        }
        if i > 0 {
            flags &= !CWR;
        }
        segment[l4 + 13] = flags;
        segment[l4 + 16..l4 + 18].fill(0);
        // The TCP header is a whole number of words, so the payload's words line up.
        let headers = sum(pseudo_header_of(segment, len - l4), &segment[l4..hdrs]);
        let tcp = !fold(buffer.put_summed(chunk, headers));
        buffer.as_mut()[l4 + 16..l4 + 18].copy_from_slice(&tcp.to_be_bytes());
        out.push(buffer);
    }
    Ok(())
}

/// Cuts a UDP packet that the kernel left to be cut into datagrams of `gso_size` bytes of
/// payload (the last one may be shorter), each with its own lengths, IPv4 ID and checksum.
fn split_udp<B: Buffers>(
    hdr: VnetHdr,
    packet: &[u8],
    buffers: &mut B,
    out: &mut Vec<B::Packet>,
) -> Result<(), Malformed> {
    let l4 = usize::from(hdr.csum_start);
    let hdrs = l4 + 8;
    if l4 < 20 || packet.len() < hdrs {
        return Err(Malformed("too short for UDP"));
    }
    match packet[0] >> 4 {
        4 if l4 == usize::from(packet[0] & 0x0f) * 4 && packet[9] == UDP => {}
        6 if l4 >= 40 => {}
        _ => return Err(Malformed("not the UDP packet that its header says")),
    }
    let size = usize::from(hdr.gso_size);
    let payload = &packet[hdrs..];
    let count = payload.len().div_ceil(size.max(1)).max(1);
    if size == 0 || count > MOST_UDP_SEGMENTS {
        return Err(Malformed("a bad UDP segment size"));
    }
    let v4 = packet[0] >> 4 == 4;
    let id = u16::from_be_bytes([packet[4], packet[5]]);
    for i in 0..count {
        let chunk = payload
            .get(i * size..payload.len().min((i + 1) * size))
            .unwrap_or(&[]);
        let len = hdrs + chunk.len();
        let mut buffer = buffers.get(len);
        buffer.put(&packet[..hdrs]);
        let datagram = buffer.as_mut();
        if v4 {
            datagram[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            datagram[4..6].copy_from_slice(&id.wrapping_add(i as u16).to_be_bytes());
            ipv4_checksum(datagram);
        } else {
            datagram[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
        }
        datagram[l4 + 4..l4 + 6].copy_from_slice(&((len - l4) as u16).to_be_bytes());
        datagram[l4 + 6..l4 + 8].fill(0);
        // The UDP header is two words, so the payload's words line up.
        let headers = sum(
            pseudo_header_for(datagram, UDP, len - l4),
            &datagram[l4..hdrs],
        );
        let acc = buffer.put_summed(chunk, headers);
        store_checksum(buffer.as_mut(), l4 + 6, acc, 6);
        out.push(buffer);
    }
    Ok(())
}

/// The most packets in one write: a joined packet is at most [`MAX_PACKET`] bytes, which is 64
/// segments of a little over 1000 bytes.
pub const MOST_PARTS: usize = 64;

/// What to write to the kernel for a batch from the tailnet, in order: each write is a virtio
/// header and one packet, or the first segment of a joined flow followed by the payloads of the
/// others, which `writev` gathers without copying them. Kept between batches, so that it
/// allocates nothing once it is big enough.
pub struct Writes<P> {
    writes: Vec<Write>,
    packets: Vec<P>,
    /// For each packet, the next one of the same write, or [`END`].
    next: Vec<usize>,
    /// The groups that [`coalesce`] is joining, in [`BUCKETS`] buckets of [`WAYS`] by their flow;
    /// kept for the room.
    open: Vec<Option<Group>>,
    /// The slots of `open` that were filled in this batch.
    used: Vec<usize>,
}

/// Groups are found by a keyed hash of their flow, among at most `WAYS` in its bucket, after the
/// group that the last packet joined: the work for each packet does not grow with the number of
/// flows, however a sender picks them. A full
/// bucket finishes its oldest group early, which joins less but is always right.
const BUCKETS: usize = 128;
const WAYS: usize = 8;

struct Write {
    hdr: VnetHdr,
    first: usize,
    /// How many bytes of each later packet are headers, left out of the write.
    skip: usize,
}

const END: usize = usize::MAX;

impl<P: AsRef<[u8]>> Writes<P> {
    pub fn new() -> Self {
        Self {
            writes: Vec::new(),
            packets: Vec::new(),
            next: Vec::new(),
            open: Vec::new(),
            used: Vec::new(),
        }
    }

    /// A write of `packet` as it is.
    pub fn push(&mut self, packet: P) {
        self.writes.push(Write {
            hdr: VnetHdr::default(),
            first: self.packets.len(),
            skip: 0,
        });
        self.next.push(END);
        self.packets.push(packet);
    }

    pub fn len(&self) -> usize {
        self.writes.len()
    }

    /// The writes, each with its header and its parts in order.
    pub fn iter(&self) -> impl Iterator<Item = (&VnetHdr, Parts<'_, P>)> {
        self.writes.iter().map(|write| {
            let parts = Parts {
                writes: self,
                at: write.first,
                skip: 0,
                later: write.skip,
            };
            (&write.hdr, parts)
        })
    }

    /// Forgets the writes and drops their packets, keeping the room.
    pub fn clear(&mut self) {
        self.writes.clear();
        self.packets.clear();
        self.next.clear();
    }

    fn first(&self, write: usize) -> &[u8] {
        self.packets[self.writes[write].first].as_ref()
    }
}

/// The bytes of one write, part by part.
pub struct Parts<'a, P> {
    writes: &'a Writes<P>,
    at: usize,
    skip: usize,
    later: usize,
}

impl<'a, P: AsRef<[u8]>> Iterator for Parts<'a, P> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.at == END {
            return None;
        }
        let part = &self.writes.packets[self.at].as_ref()[self.skip..];
        self.at = self.writes.next[self.at];
        self.skip = self.later;
        Some(part)
    }
}

/// Packets for the kernel, each with the header that says what it is: consecutive segments of a
/// TCP flow in `packets` are joined into one write, as the kernel's own receive offload would join
/// them; others go as they are. Packets of one flow keep their order. Payloads are not copied:
/// only the first segment's headers are changed, in place.
pub fn coalesce<P: AsRef<[u8]> + AsMut<[u8]>>(
    packets: impl IntoIterator<Item = P>,
    out: &mut Writes<P>,
    udp: bool,
) {
    let mut open = std::mem::take(&mut out.open);
    if open.is_empty() {
        open.resize_with(BUCKETS * WAYS, || None);
    }
    let mut used = std::mem::take(&mut out.used);
    // The slot of the group that the last packet went to: a run of one flow's segments finds it
    // there, without hashing.
    let mut last = None;
    for packet in packets {
        let bytes = packet.as_ref();
        // UDP is joined only where the kernel takes it joined.
        let flow = Segment::flow_of(bytes).filter(|&(_, is_udp)| udp || !is_udp);
        let Some(segment) = flow.and_then(|flow| Segment::of(bytes, flow)) else {
            // A packet of a flow that is being joined could overtake it; the flow's next segment
            // starts a new packet instead.
            if let Some(flow) = flow
                && let (Some(slot), _) = find(&open, out, bytes, flow, last)
                && let Some(group) = open[slot].take()
            {
                finish(out, group);
            }
            out.push(packet);
            continue;
        };
        let flow = (segment.l4, segment.udp);
        let pushed = !segment.udp && bytes[segment.l4 + 13] & PSH != 0;
        let (found, bucket) = find(&open, out, bytes, flow, last);
        if let Some(slot) = found
            && let Some(group) = &mut open[slot]
        {
            last = Some(slot);
            if group.takes(out.first(group.write), bytes, &segment) {
                let at = out.packets.len();
                out.next[group.last] = at;
                out.next.push(END);
                out.packets.push(packet);
                group.last = at;
                group.count += 1;
                group.len += segment.len;
                group.next_seq = segment.seq.wrapping_add(segment.len as u32);
                group.pushed |= pushed;
                if pushed || segment.len < group.segment_len || group.count == MOST_PARTS {
                    let group = open[slot].take().unwrap();
                    finish(out, group);
                }
                continue;
            }
            let group = open[slot].take().unwrap();
            finish(out, group);
        }
        let group = Group {
            write: out.len(),
            last: out.packets.len(),
            l4: segment.l4,
            hdrs: segment.hdrs,
            segment_len: segment.len,
            len: bytes.len(),
            next_seq: segment.seq.wrapping_add(segment.len as u32),
            count: 1,
            pushed,
            udp: segment.udp,
        };
        if !pushed {
            let slot = place(&mut open, out, bytes, segment.l4, bucket);
            open[slot] = Some(group);
            used.push(slot);
            last = Some(slot);
        }
        out.push(packet);
    }
    for slot in used.drain(..) {
        if let Some(group) = open[slot].take() {
            finish(out, group);
        }
    }
    out.open = open;
    out.used = used;
}

/// The slot of the group that `packet`'s flow is joining, if there is one: `last` first, then its
/// bucket, which is also returned once it has been hashed. At most `WAYS + 1` flows are compared.
fn find<P: AsRef<[u8]>>(
    open: &[Option<Group>],
    out: &Writes<P>,
    packet: &[u8],
    (l4, udp): (usize, bool),
    last: Option<usize>,
) -> (Option<usize>, Option<usize>) {
    let joining = |slot: usize| {
        open[slot].as_ref().is_some_and(|group| {
            group.udp == udp && same_flow(out.first(group.write), group.l4, packet, l4)
        })
    };
    if let Some(slot) = last
        && joining(slot)
    {
        return (Some(slot), None);
    }
    let bucket = bucket(packet, l4);
    let first = bucket * WAYS;
    (
        (first..first + WAYS).find(|&slot| joining(slot)),
        Some(bucket),
    )
}

/// A free slot for a new group of `packet`'s flow, which has none, in its bucket (hashed here if
/// `bucket` is not known yet): in a full bucket, the oldest group's, finished first.
fn place<P: AsRef<[u8]> + AsMut<[u8]>>(
    open: &mut [Option<Group>],
    out: &mut Writes<P>,
    packet: &[u8],
    l4: usize,
    bucket: Option<usize>,
) -> usize {
    let first = bucket.unwrap_or_else(|| self::bucket(packet, l4)) * WAYS;
    let slots = first..first + WAYS;
    if let Some(free) = slots.clone().find(|&slot| open[slot].is_none()) {
        return free;
    }
    let oldest = slots
        .min_by_key(|&slot| open[slot].as_ref().map_or(0, |group| group.write))
        .unwrap();
    if let Some(group) = open[oldest].take() {
        finish(out, group);
    }
    oldest
}

/// The bucket of `packet`'s flow: its addresses and ports, hashed with a key of this process's
/// own, so that a sender cannot choose flows that share one.
fn bucket(packet: &[u8], l4: usize) -> usize {
    #[cfg(test)]
    {
        tests::HASHED.set(tests::HASHED.get() + 1);
        if tests::ONE_BUCKET.get() {
            return 0;
        }
    }
    let addresses = addresses(packet);
    let flow = (&packet[addresses], &packet[l4..l4 + 4]);
    // Tests hash with a fixed key, so that the buckets that their flows share are the same each
    // time.
    #[cfg(test)]
    let hash = std::hash::BuildHasherDefault::<std::hash::DefaultHasher>::default().hash_one(flow);
    #[cfg(not(test))]
    let hash = {
        static KEY: std::sync::OnceLock<std::hash::RandomState> = std::sync::OnceLock::new();
        KEY.get_or_init(std::hash::RandomState::new).hash_one(flow)
    };
    (hash % BUCKETS as u64) as usize
}

/// A data segment of TCP that may be joined to others: no IP options, extension headers or
/// fragments, only ACK and perhaps PSH set, and some payload. Or, with `udp`, a UDP datagram
/// with some payload and a checksum.
struct Segment {
    l4: usize,
    hdrs: usize,
    seq: u32,
    len: usize,
    udp: bool,
}

impl Segment {
    fn of(packet: &[u8], (l4, udp): (usize, bool)) -> Option<Self> {
        if packet[0] >> 4 == 4 {
            // Options are left alone.
            if l4 != 20 {
                return None;
            }
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            // Fragments (MF set, or an offset) are left alone.
            if total != packet.len() || u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
                return None;
            }
        } else if l4 != 40
            || usize::from(u16::from_be_bytes([packet[4], packet[5]])) + 40 != packet.len()
        {
            return None;
        }
        if udp {
            let hdrs = l4 + 8;
            let length = usize::from(u16::from_be_bytes([packet[l4 + 4], packet[l4 + 5]]));
            // Without a checksum (IPv4's 0), the joined one would get one that vouches for what
            // nobody checked; with a wrong one, the receiver should be the one to drop it.
            if length != packet.len() - l4
                || hdrs >= packet.len()
                || packet[l4 + 6..l4 + 8] == [0, 0]
                || fold(sum(pseudo_header_for(packet, UDP, length), &packet[l4..])) != 0xffff
            {
                return None;
            }
            return Some(Self {
                l4,
                hdrs,
                seq: 0,
                len: packet.len() - hdrs,
                udp,
            });
        }
        let hdrs = l4 + usize::from(packet[l4 + 12] >> 4) * 4;
        if hdrs < l4 + 20 || hdrs >= packet.len() || packet[l4 + 13] & !PSH != ACK {
            return None;
        }
        // The joined packet gets new checksums, so a segment that arrived damaged would leave
        // with right ones: it is passed on as it is, for its receiver to drop.
        let ip_ok = l4 == 40 || fold(sum(0, &packet[..l4])) == 0xffff;
        if !ip_ok || fold(sum(pseudo_header(packet, l4), &packet[l4..])) != 0xffff {
            return None;
        }
        Some(Self {
            l4,
            hdrs,
            seq: u32::from_be_bytes(packet[l4 + 4..l4 + 8].try_into().unwrap()),
            len: packet.len() - hdrs,
            udp,
        })
    }

    /// Where TCP or UDP starts, and whether it is UDP, also in a packet that is never joined but
    /// must not overtake its flow's segments either: after IPv4 options, or after IPv6 extension
    /// headers (hop-by-hop, routing, destination options, and a first fragment).
    fn flow_of(packet: &[u8]) -> Option<(usize, bool)> {
        let (l4, protocol) = match packet.first()? >> 4 {
            4 if packet[0] & 0x0f >= 5 && packet.len() >= 20 => {
                (usize::from(packet[0] & 0x0f) * 4, packet[9])
            }
            6 => {
                let (mut next, mut at) = (*packet.get(6)?, 40);
                // A few at most: more are not worth looking through.
                for _ in 0..4 {
                    if next == TCP || next == UDP {
                        break;
                    }
                    let header = packet.get(at..at + 8)?;
                    at += match next {
                        0 | 43 | 60 => (usize::from(header[1]) + 1) * 8,
                        // Only the first fragment has the ports.
                        44 if u16::from_be_bytes([header[2], header[3]]) >> 3 == 0 => 8,
                        _ => return None,
                    };
                    next = header[0];
                }
                (at, next)
            }
            _ => return None,
        };
        let least = match protocol {
            TCP => 20,
            UDP => 8,
            _ => return None,
        };
        (packet.len() >= l4 + least).then_some((l4, protocol == UDP))
    }
}

/// Segments being joined into one write, `out.writes[write]`, whose headers are still the first
/// one's.
struct Group {
    write: usize,
    /// The packet that ends it so far.
    last: usize,
    l4: usize,
    hdrs: usize,
    segment_len: usize,
    /// Of the joined packet, headers included.
    len: usize,
    next_seq: u32,
    count: usize,
    /// Whether a later segment had PSH, which the joined packet then has.
    pushed: bool,
    udp: bool,
}

impl Group {
    /// Whether `packet`, of the same flow, can join: the next in sequence, no longer than the
    /// others, with the same IP and TCP header apart from its sequence, length and checksums.
    fn takes(&self, first: &[u8], packet: &[u8], segment: &Segment) -> bool {
        if segment.hdrs != self.hdrs
            || (!self.udp && segment.seq != self.next_seq)
            || segment.len > self.segment_len
            || self.len + segment.len > MAX_PACKET
        {
            return false;
        }
        let ip_same = if self.l4 == 20 {
            // The kernel numbers the packets it cuts the joined one into from the first's ID up:
            // the next one's, unless DF makes the IDs mean nothing (RFC 6864).
            let id = |packet: &[u8]| u16::from_be_bytes([packet[4], packet[5]]);
            let numbered =
                first[6] & DF != 0 || id(packet) == id(first).wrapping_add(self.count as u16);
            // Version, TOS; flags; TTL and protocol.
            first[..2] == packet[..2]
                && first[6..7] == packet[6..7]
                && first[8..10] == packet[8..10]
                && numbered
        } else {
            // Version, traffic class and flow label; next header and hop limit.
            first[..4] == packet[..4] && first[6..8] == packet[6..8]
        };
        let l4 = self.l4;
        if self.udp {
            // The ports are the flow's; the length and checksum are each datagram's own.
            return ip_same;
        }
        // Acknowledgement, header length, flags but PSH, window; then the options.
        ip_same
            && first[l4 + 8..l4 + 13] == packet[l4 + 8..l4 + 13]
            && first[l4 + 13] & !PSH == packet[l4 + 13] & !PSH
            && first[l4 + 14..l4 + 16] == packet[l4 + 14..l4 + 16]
            && first[l4 + 20..self.hdrs] == packet[l4 + 20..self.hdrs]
    }
}

/// Whether `packet`'s addresses and ports are those of the packet `first`.
fn same_flow(first: &[u8], l4: usize, packet: &[u8], packet_l4: usize) -> bool {
    #[cfg(test)]
    tests::COMPARED.set(tests::COMPARED.get() + 1);
    // The ports first: they tell most flows apart, in one word.
    first[l4..l4 + 4] == packet[packet_l4..packet_l4 + 4]
        && first[0] >> 4 == packet[0] >> 4
        && first[addresses(first)] == packet[addresses(packet)]
}

/// Where the addresses of an IP packet are.
fn addresses(packet: &[u8]) -> std::ops::Range<usize> {
    if packet[0] >> 4 == 4 { 12..20 } else { 8..40 }
}

/// Gives a joined packet its lengths, and the header that tells the kernel how to cut it again.
fn finish<P: AsRef<[u8]> + AsMut<[u8]>>(out: &mut Writes<P>, group: Group) {
    if group.count == 1 {
        return;
    }
    let write = &mut out.writes[group.write];
    let packet = out.packets[write.first].as_mut();
    let l4 = group.l4;
    let len = group.len;
    if l4 == 20 {
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        ipv4_checksum(packet);
    } else {
        packet[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
    }
    if group.udp {
        packet[l4 + 4..l4 + 6].copy_from_slice(&((len - l4) as u16).to_be_bytes());
    } else if group.pushed {
        packet[l4 + 13] |= PSH;
    }
    // The kernel finishes the checksum from the pseudo-header's sum, as it does for its own.
    let (protocol, offset, gso_type) = match (group.udp, l4 == 20) {
        (true, _) => (UDP, 6, GSO_UDP_L4),
        (false, true) => (TCP, 16, GSO_TCPV4),
        (false, false) => (TCP, 16, GSO_TCPV6),
    };
    let partial = fold(pseudo_header_for(packet, protocol, len - l4));
    packet[l4 + offset..l4 + offset + 2].copy_from_slice(&partial.to_be_bytes());
    write.skip = group.hdrs;
    write.hdr = VnetHdr {
        flags: NEEDS_CSUM,
        gso_type,
        hdr_len: group.hdrs as u16,
        gso_size: group.segment_len as u16,
        csum_start: l4 as u16,
        csum_offset: offset as u16,
    };
}

/// The sum of TCP's pseudo-header for the TCP segment at `l4` to the end of `packet`.
fn pseudo_header(packet: &[u8], l4: usize) -> u64 {
    pseudo_header_of(packet, packet.len() - l4)
}

/// The sum of TCP's pseudo-header for a segment of `tcp_len` bytes, headers included.
fn pseudo_header_of(packet: &[u8], tcp_len: usize) -> u64 {
    pseudo_header_for(packet, TCP, tcp_len)
}

/// The sum of the pseudo-header of `protocol` for `len` bytes of it, headers included.
fn pseudo_header_for(packet: &[u8], protocol: u8, len: usize) -> u64 {
    let addresses = if packet[0] >> 4 == 4 {
        &packet[12..20]
    } else {
        &packet[8..40]
    };
    sum(u64::from(protocol) + len as u64, addresses)
}

fn ipv4_checksum(packet: &mut [u8]) {
    let len = usize::from(packet[0] & 0x0f) * 4;
    packet[10..12].fill(0);
    let checksum = !fold(sum(0, &packet[..len]));
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
}

/// Copies `from` into `to`, of the same length, and adds its 16-bit words to `acc` as [`sum`]
/// does: one pass over the bytes instead of two. `to` need not hold bytes yet.
pub fn copy_and_sum(to: &mut [MaybeUninit<u8>], from: &[u8], mut acc: u64) -> u64 {
    let (to_words, to_rest) = to.as_chunks_mut::<8>();
    let (words, rest) = from.as_chunks::<8>();
    for (to, word) in to_words.iter_mut().zip(words) {
        *to = word.map(MaybeUninit::new);
        let word = u64::from_be_bytes(*word);
        acc += (word >> 32) + (word & 0xffff_ffff);
    }
    for (to, byte) in to_rest.iter_mut().zip(rest) {
        to.write(*byte);
    }
    sum(acc, rest)
}

/// RFC 1071's sum, of big-endian 16-bit words, not yet folded. It is taken four bytes at a
/// time: folded, the sum of 32-bit words is the same.
fn sum(mut acc: u64, data: &[u8]) -> u64 {
    let (words, rest) = data.as_chunks::<4>();
    for word in words {
        acc += u64::from(u32::from_be_bytes(*word));
    }
    let (pairs, rest) = rest.as_chunks::<2>();
    for pair in pairs {
        acc += u64::from(u16::from_be_bytes(*pair));
    }
    if let [last] = rest {
        acc += u64::from(*last) << 8;
    }
    acc
}

fn fold(mut acc: u64) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::testing::Fresh;

    thread_local! {
        /// How often two flows were compared.
        pub static COMPARED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        /// How often a flow was hashed.
        pub static HASHED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        /// Every flow in one bucket, as if a sender could choose them so.
        pub static ONE_BUCKET: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// A segment of `payload` of flow `n` (its source port and the last byte of its address).
    fn of_flow(n: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut p = segment(false, seq, payload, ACK);
        p[15] = (n >> 16) as u8;
        p[20..22].copy_from_slice(&(n as u16).to_be_bytes());
        ipv4_checksum(&mut p);
        checksum_again(&mut p);
        p
    }

    /// The comparisons that joining `packets` takes, and what it writes.
    fn compared(packets: Vec<Vec<u8>>) -> (usize, Vec<(VnetHdr, Vec<u8>)>) {
        COMPARED.set(0);
        let out = joined(packets);
        (COMPARED.get(), out)
    }

    /// Each packet is compared with at most `WAYS + 1` groups (the last one's, then its bucket),
    /// for many flows and for flows that all land in one bucket: a batch of tiny segments, each of
    /// another flow, costs no more per packet than one of a few flows.
    #[test]
    fn flows_are_found_with_work_that_does_not_grow_with_them() {
        for one in [false, true] {
            ONE_BUCKET.set(one);
            for flows in [64, 1000, 12_400] {
                let packets: Vec<_> = (0..flows).map(|n| of_flow(n, 1, b"x")).collect();
                let (comparisons, out) = compared(packets);
                assert_eq!(out.len(), flows as usize, "a packet lost or joined");
                assert!(
                    comparisons <= (WAYS + 1) * flows as usize,
                    "{comparisons} comparisons for {flows} flows, one bucket {one}"
                );
            }
        }
        ONE_BUCKET.set(false);
    }

    /// A run of one flow's segments finds its group without hashing, in one comparison each.
    #[test]
    fn a_run_of_one_flow_is_joined_without_hashing() {
        let packets: Vec<_> = (0..40)
            .map(|i| of_flow(7, 1 + i * 100, &data(100)))
            .collect();
        HASHED.set(0);
        let (comparisons, out) = compared(packets);
        assert_eq!(out.len(), 1);
        // The first segment is hashed once, to be looked for and placed; the others are found in
        // the last slot.
        assert_eq!(HASHED.get(), 1);
        assert_eq!(comparisons, 39);
    }

    /// A few hundred ordinary flows, their segments interleaved, are joined as fully as one.
    #[test]
    fn hundreds_of_flows_are_joined_fully() {
        let flows = 300;
        let packets: Vec<_> = (0..4)
            .flat_map(|i| (0..flows).map(move |n| of_flow(n, 1 + i * 100, &data(100))))
            .collect();
        let out = joined(packets);
        // With the fixed key of tests no bucket gets more than `WAYS` of these flows, so each
        // flow is one write. With a process's random key, now and then one bucket gets more (this
        // test failed in 2 to 4 runs of 150 with it, at 300 flows at once): those flows push each other out, and their
        // segments go in a write each, as without offload, for as long as they all last. That
        // costs writes and CPU, never packets or their order (the test after this one).
        assert_eq!(out.len(), flows as usize);
        assert!(out.iter().all(|(_, p)| tcp_checksum_ok(p) || p.len() > 152));
        let segments: usize = out.iter().map(|(_, p)| (p.len() - 52) / 100).sum();
        assert_eq!(segments, 4 * flows as usize);
    }

    /// Flows that share a full bucket lose nothing and keep their order: the oldest group is
    /// finished early.
    #[test]
    fn a_full_bucket_finishes_its_oldest_and_loses_nothing() {
        ONE_BUCKET.set(true);
        let flows = WAYS as u32 + 1;
        let packets: Vec<_> = (0..2)
            .flat_map(|i| (0..flows).map(move |n| of_flow(n, 1 + i * 100, &data(100))))
            .collect();
        let out = joined(packets);
        ONE_BUCKET.set(false);
        let segments: usize = out.iter().map(|(_, p)| (p.len() - 52) / 100).sum();
        assert_eq!(segments, 2 * flows as usize);
        // Each flow's segments are written in their order, whole.
        let mut next = std::collections::HashMap::new();
        for (_, p) in &out {
            assert!(tcp_checksum_ok(p) || p.len() > 152);
            let flow = u16::from_be_bytes([p[20], p[21]]);
            let seq = u32::from_be_bytes(p[24..28].try_into().unwrap());
            let expected = next.entry(flow).or_insert(1);
            assert_eq!(seq, *expected, "flow {flow} out of order");
            *expected += (p.len() - 52) as u32;
        }
    }

    /// What `coalesce` writes, each write's parts put together as the kernel gets them.
    fn joined(packets: Vec<Vec<u8>>) -> Vec<(VnetHdr, Vec<u8>)> {
        let mut out = Writes::new();
        coalesce(packets, &mut out, true);
        out.iter()
            .map(|(hdr, parts)| (*hdr, parts.flatten().copied().collect()))
            .collect()
    }

    /// Checks a TCP checksum the long way, word by word, apart from the code above.
    fn tcp_checksum_ok(packet: &[u8]) -> bool {
        let (l4, src_dst) = if packet[0] >> 4 == 4 {
            (usize::from(packet[0] & 0x0f) * 4, &packet[12..20])
        } else {
            (40, &packet[8..40])
        };
        let mut bytes = src_dst.to_vec();
        bytes.extend_from_slice(&[0, TCP]);
        let len = (packet.len() - l4) as u32;
        bytes.extend_from_slice(&len.to_be_bytes());
        bytes.extend_from_slice(&packet[l4..]);
        if bytes.len() % 2 == 1 {
            bytes.push(0);
        }
        let mut total: u32 = 0;
        for pair in bytes.chunks(2) {
            total += u32::from(pair[0]) << 8 | u32::from(pair[1]);
            total = (total & 0xffff) + (total >> 16);
        }
        total == 0xffff
    }

    fn ipv4_checksum_ok(packet: &[u8]) -> bool {
        let mut total: u32 = 0;
        for pair in packet[..20].chunks(2) {
            total += u32::from(pair[0]) << 8 | u32::from(pair[1]);
            total = (total & 0xffff) + (total >> 16);
        }
        total == 0xffff
    }

    /// A TCP segment with timestamps, as Linux sends them, and right checksums.
    fn segment(v6: bool, seq: u32, payload: &[u8], flags: u8) -> Vec<u8> {
        let mut tcp = vec![0u8; 32];
        tcp[..4].copy_from_slice(&[0xc3, 0x50, 0x14, 0x51]);
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&7777u32.to_be_bytes());
        tcp[12] = 8 << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&502u16.to_be_bytes());
        tcp[20..32].copy_from_slice(&[1, 1, 8, 10, 0, 0, 0, 9, 0, 0, 0, 3]);
        tcp.extend_from_slice(payload);
        let mut packet = if v6 {
            let mut ip = vec![0x60, 0, 0, 0, 0, 0, TCP, 64];
            ip[4..6].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
            ip.extend_from_slice(&[0xfd; 16]);
            ip.extend_from_slice(&[0x20; 16]);
            ip
        } else {
            let mut ip = vec![0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, TCP, 0, 0];
            ip[2..4].copy_from_slice(&((20 + tcp.len()) as u16).to_be_bytes());
            ip.extend_from_slice(&[100, 64, 0, 2, 203, 0, 113, 80]);
            ip
        };
        let l4 = packet.len();
        packet.extend_from_slice(&tcp);
        if !v6 {
            ipv4_checksum(&mut packet);
        }
        let checksum = !fold(sum(pseudo_header(&packet, l4), &packet[l4..]));
        packet[l4 + 16..l4 + 18].copy_from_slice(&checksum.to_be_bytes());
        packet
    }

    /// The TCP checksum of an IPv4 segment written again, after a change to its header.
    fn checksum_again(packet: &mut [u8]) {
        packet[36..38].fill(0);
        let checksum = !fold(sum(pseudo_header(packet, 20), &packet[20..]));
        packet[36..38].copy_from_slice(&checksum.to_be_bytes());
    }

    fn data(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + i / 251) as u8).collect()
    }

    /// What the kernel's checksum offload does with a packet marked NEEDS_CSUM.
    fn kernel_finishes(hdr: VnetHdr, packet: &mut [u8]) {
        assert_eq!(hdr.flags, NEEDS_CSUM);
        finish_checksum(packet, hdr.csum_start.into(), hdr.csum_offset.into()).unwrap();
    }

    #[test]
    fn headers_read_back_as_written() {
        let hdr = VnetHdr {
            flags: 1,
            gso_type: 4,
            hdr_len: 72,
            gso_size: 1208,
            csum_start: 40,
            csum_offset: 16,
        };
        assert_eq!(VnetHdr::parse(&hdr.to_bytes()), Some(hdr));
        assert_eq!(VnetHdr::parse(&[0; 9]), None);
    }

    #[test]
    fn segments_are_joined_and_cut_back_the_same() {
        for v6 in [false, true] {
            let payload = data(1208 * 5 + 300);
            let mut originals: Vec<Vec<u8>> = payload
                .chunks(1208)
                .enumerate()
                .map(|(i, chunk)| segment(v6, 1000 + (i * 1208) as u32, chunk, ACK))
                .collect();
            *originals.last_mut().unwrap() =
                segment(v6, 1000 + 5 * 1208, &payload[5 * 1208..], ACK | PSH);
            let mut out = joined(originals.clone());
            assert_eq!(out.len(), 1, "v6 {v6}: all six joined");
            let (hdr, joined) = out.pop().unwrap();
            assert_eq!(hdr.gso_size, 1208);
            assert_eq!(hdr.gso_type, if v6 { GSO_TCPV6 } else { GSO_TCPV4 });
            assert_eq!(joined.len(), originals[0].len() - 1208 + payload.len());
            if !v6 {
                assert!(ipv4_checksum_ok(&joined));
            }
            // Finished as a network card would, the joined packet's checksum is right.
            let mut finished = joined.clone();
            kernel_finishes(hdr, &mut finished);
            assert!(tcp_checksum_ok(&finished));
            // And cut again as the kernel hands it over, it is the segments it was made of (but
            // for the IP ID, which the kernel counts up from the first one's).
            let mut cut = Vec::new();
            split(hdr, &joined, &mut Fresh, &mut cut).unwrap();
            assert_eq!(cut.len(), originals.len());
            for (i, (cut, original)) in cut.iter().zip(&originals).enumerate() {
                assert!(tcp_checksum_ok(cut), "segment {i}");
                if v6 {
                    assert_eq!(cut, original, "segment {i}");
                } else {
                    assert!(ipv4_checksum_ok(cut));
                    assert_eq!(u16::from_be_bytes([cut[4], cut[5]]), 0x1234 + i as u16);
                    assert_eq!(cut[20..], original[20..], "segment {i}");
                }
            }
        }
    }

    /// A UDP datagram of the same flow (addresses and ports) as [`segment`]'s, with its checksum.
    fn datagram(v6: bool, payload: &[u8]) -> Vec<u8> {
        let mut packet = segment(v6, 0, &[], ACK);
        let l4 = if v6 { 40 } else { 20 };
        packet.truncate(l4 + 8);
        packet.extend_from_slice(payload);
        if v6 {
            packet[6] = UDP;
            let len = (packet.len() - 40) as u16;
            packet[4..6].copy_from_slice(&len.to_be_bytes());
        } else {
            packet[9] = UDP;
            let len = packet.len() as u16;
            packet[2..4].copy_from_slice(&len.to_be_bytes());
            ipv4_checksum(&mut packet);
        }
        let len = packet.len() - l4;
        packet[l4 + 4..l4 + 6].copy_from_slice(&(len as u16).to_be_bytes());
        packet[l4 + 6..l4 + 8].fill(0);
        let acc = sum(pseudo_header_for(&packet, UDP, len), &packet[l4..]);
        store_checksum(&mut packet, l4 + 6, acc, 6);
        packet
    }

    fn udp_checksum_ok(packet: &[u8]) -> bool {
        let l4 = if packet[0] >> 4 == 4 { 20 } else { 40 };
        let len = packet.len() - l4;
        usize::from(u16::from_be_bytes([packet[l4 + 4], packet[l4 + 5]])) == len
            && fold(sum(pseudo_header_for(packet, UDP, len), &packet[l4..])) == 0xffff
    }

    #[test]
    fn udp_datagrams_are_joined_and_cut_back_the_same() {
        for v6 in [false, true] {
            let payload = data(1200 * 5 + 300);
            let originals: Vec<Vec<u8>> = payload.chunks(1200).map(|c| datagram(v6, c)).collect();
            let mut out = joined(originals.clone());
            assert_eq!(out.len(), 1, "v6 {v6}: all six joined");
            let (hdr, joined) = out.pop().unwrap();
            assert_eq!(
                (hdr.gso_type, hdr.gso_size, hdr.csum_offset),
                (GSO_UDP_L4, 1200, 6)
            );
            if !v6 {
                assert!(ipv4_checksum_ok(&joined));
            }
            let mut finished = joined.clone();
            kernel_finishes(hdr, &mut finished);
            assert!(udp_checksum_ok(&finished));
            let mut cut = Vec::new();
            split(hdr, &joined, &mut Fresh, &mut cut).unwrap();
            assert_eq!(cut.len(), originals.len());
            for (i, (cut, original)) in cut.iter().zip(&originals).enumerate() {
                assert!(udp_checksum_ok(cut), "datagram {i}");
                if v6 {
                    assert_eq!(cut, original, "datagram {i}");
                } else {
                    assert!(ipv4_checksum_ok(cut));
                    assert_eq!(u16::from_be_bytes([cut[4], cut[5]]), 0x1234 + i as u16);
                    assert_eq!(cut[20..], original[20..], "datagram {i}");
                }
            }
        }
    }

    /// UDP is joined only where the kernel takes it, never with TCP of the same addresses and
    /// ports, nor when it has no checksum or a wrong one; and nothing overtakes what isn't joined.
    #[test]
    fn only_the_udp_that_may_be_joined_is() {
        let joined_with = |packets: Vec<Vec<u8>>, udp| {
            let mut out = Writes::new();
            coalesce(packets, &mut out, udp);
            out.iter()
                .map(|(hdr, parts)| (hdr.gso_size, parts.flatten().copied().collect::<Vec<u8>>()))
                .collect::<Vec<_>>()
        };
        let a = datagram(false, &data(500));
        let b = datagram(false, &data(500));
        assert_eq!(joined_with(vec![a.clone(), b.clone()], true).len(), 1);
        let apart = joined_with(vec![a.clone(), b.clone()], false);
        assert_eq!(apart, [(0, a.clone()), (0, b.clone())], "not offered");

        let mut unchecked = datagram(false, &data(500));
        unchecked[26..28].fill(0);
        let mut damaged = datagram(false, &data(500));
        damaged[40] ^= 1;
        let tcp = segment(false, 1, &data(500), ACK);
        let longer = datagram(false, &data(600));
        for (what, middle) in [("unchecked", unchecked), ("damaged", damaged)] {
            let out = joined_with(vec![a.clone(), middle.clone(), b.clone()], true);
            assert_eq!(
                out.into_iter().map(|(_, p)| p).collect::<Vec<_>>(),
                [a.clone(), middle, b.clone()],
                "{what}"
            );
        }
        // TCP of the same addresses and ports is another flow: the datagrams around it are joined,
        // and it stays as it is.
        let out = joined_with(vec![a.clone(), tcp.clone(), b.clone()], true);
        assert_eq!(out.len(), 2);
        assert_eq!((out[0].0, out[1].0, &out[1].1), (500, 0, &tcp));
        let out = joined_with(vec![a.clone(), longer.clone()], true);
        assert_eq!(out.len(), 2, "a longer datagram starts another");
    }

    #[test]
    fn udp_that_cannot_be_cut_is_refused() {
        let packet = datagram(false, &data(3000));
        let hdr = |gso_size, csum_start| VnetHdr {
            flags: NEEDS_CSUM,
            gso_type: GSO_UDP_L4,
            hdr_len: 28,
            gso_size,
            csum_start,
            csum_offset: 6,
        };
        let mut out = Vec::new();
        assert!(split(hdr(0, 20), &packet, &mut Fresh, &mut out).is_err());
        assert!(split(hdr(1000, 24), &packet, &mut Fresh, &mut out).is_err());
        assert!(split(hdr(1, 20), &packet, &mut Fresh, &mut out).is_err());
        assert!(out.is_empty());
        split(hdr(1000, 20), &packet, &mut Fresh, &mut out).unwrap();
        assert_eq!(out.len(), 3);
    }

    /// As many small datagrams as Linux sends in one UDP packet, 128, are cut whole; one more is
    /// no packet of the kernel's.
    #[test]
    fn the_most_datagrams_the_kernel_sends_are_cut() {
        let hdr = VnetHdr {
            flags: NEEDS_CSUM,
            gso_type: GSO_UDP_L4,
            hdr_len: 28,
            gso_size: 20,
            csum_start: 20,
            csum_offset: 6,
        };
        let mut out = Vec::new();
        split(hdr, &datagram(false, &data(20 * 128)), &mut Fresh, &mut out).unwrap();
        assert_eq!(out.len(), 128);
        assert!(out.iter().all(|d| d.len() == 48 && udp_checksum_ok(d)));
        let mut out = Vec::new();
        assert!(split(hdr, &datagram(false, &data(20 * 129)), &mut Fresh, &mut out).is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn only_what_may_be_joined_is() {
        let a = segment(false, 1, &data(100), ACK);
        let gap = segment(false, 500, &data(100), ACK);
        let mut other_window = segment(false, 101, &data(100), ACK);
        other_window[34..36].copy_from_slice(&9u16.to_be_bytes());
        checksum_again(&mut other_window);
        let mut fin = segment(false, 101, &data(100), ACK | FIN);
        let longer = segment(false, 101, &data(200), ACK);
        let udp = {
            let mut p = a.clone();
            p[9] = 17;
            p
        };
        for (what, second) in [
            ("a gap in the sequence", gap),
            ("another window", other_window),
            ("FIN", fin.clone()),
            ("a longer segment", longer),
            ("UDP", udp),
        ] {
            let out = joined(vec![a.clone(), second.clone()]);
            assert_eq!(out.len(), 2, "{what}");
            assert_eq!(out[0], (VnetHdr::default(), a.clone()), "{what}");
            assert_eq!(out[1], (VnetHdr::default(), second), "{what}");
        }
        // A FIN after a segment of its flow doesn't let the next one overtake it.
        fin[13 + 20] = ACK | FIN;
        let next = segment(false, 201, &data(100), ACK);
        let out = joined(vec![a.clone(), fin.clone(), next.clone()]);
        assert_eq!(
            out.iter().map(|(_, p)| p.clone()).collect::<Vec<_>>(),
            [a, fin, next]
        );
    }

    #[test]
    fn damaged_segments_are_passed_on_unjoined() {
        for v6 in [false, true] {
            let l4 = if v6 { 40 } else { 20 };
            let first = segment(v6, 1, &data(100), ACK);
            let next = segment(v6, 201, &data(100), ACK);
            let mut payload = segment(v6, 101, &data(100), ACK);
            payload[l4 + 40] ^= 0x10;
            let mut tcp_header = segment(v6, 101, &data(100), ACK);
            tcp_header[l4 + 14] ^= 1; // the window
            let mut damaged = vec![("payload", payload), ("TCP header", tcp_header)];
            if !v6 {
                let mut ip = segment(v6, 101, &data(100), ACK);
                ip[8] ^= 1; // TTL, which the TCP checksum doesn't cover
                damaged.push(("IPv4 header", ip));
            }
            for (what, bad) in damaged {
                // As the first segment, and after a good one.
                for packets in [
                    vec![bad.clone(), next.clone()],
                    vec![first.clone(), bad.clone(), next.clone()],
                ] {
                    let out = joined(packets.clone());
                    assert_eq!(out.len(), packets.len(), "{what}, v6 {v6}");
                    for ((hdr, packet), sent) in out.iter().zip(&packets) {
                        assert_eq!((hdr, packet), (&VnetHdr::default(), sent), "{what}");
                    }
                }
            }
        }
    }

    #[test]
    fn flows_are_joined_apart_and_keep_their_order() {
        let other = |seq| {
            let mut p = segment(false, seq, &data(100), ACK);
            p[20 + 1] ^= 1; // another source port
            p[36..38].fill(0);
            let checksum = !fold(sum(pseudo_header(&p, 20), &p[20..]));
            p[36..38].copy_from_slice(&checksum.to_be_bytes());
            p
        };
        let packets = vec![
            segment(false, 1, &data(100), ACK),
            other(1),
            segment(false, 101, &data(100), ACK),
            other(101),
            segment(false, 201, &data(50), ACK),
            segment(false, 251, &data(100), ACK),
        ];
        let out = joined(packets);
        let sizes: Vec<_> = out
            .iter()
            .map(|(h, p)| (h.gso_size, p.len() - 52))
            .collect();
        // A shorter segment ends its packet; the next one starts another.
        assert_eq!(sizes, [(100, 250), (100, 200), (0, 100)]);
    }

    /// A packet of a flow with IPv4 options is never joined, and its flow's later segments don't
    /// overtake it; without DF, only segments numbered one after another are joined, as the kernel
    /// numbers the packets it cuts the joined one into.
    #[test]
    fn ip_options_and_numbers_are_kept() {
        let with_options = |seq, payload: &[u8]| {
            let mut p = segment(false, seq, payload, ACK);
            p.splice(20..20, [1, 1, 1, 0]);
            p[0] = 0x46;
            let total = p.len() as u16;
            p[2..4].copy_from_slice(&total.to_be_bytes());
            ipv4_checksum(&mut p);
            p
        };
        let a = segment(false, 1, &data(100), ACK);
        let ack = with_options(101, &[]);
        let b = segment(false, 101, &data(100), ACK);
        let out = joined(vec![a.clone(), ack.clone(), b.clone()]);
        assert_eq!(
            out.iter().map(|(_, p)| p.clone()).collect::<Vec<_>>(),
            [a, ack, b]
        );

        let numbered = |seq, id: u16| {
            let mut p = segment(false, seq, &data(100), ACK);
            p[4..6].copy_from_slice(&id.to_be_bytes());
            p[6] = 0;
            ipv4_checksum(&mut p);
            p
        };
        let out = joined(vec![numbered(1, 7), numbered(101, 9)]);
        assert_eq!(out.len(), 2, "IDs 7 and 9 joined");
        let out = joined(vec![
            numbered(1, 0xffff),
            numbered(101, 0),
            numbered(201, 1),
        ]);
        assert_eq!(out.len(), 1, "IDs one after another not joined");
    }

    /// Neither do the later segments of a flow overtake one of its packets with IPv6 extension
    /// headers: a hop-by-hop, routing or destination options header, or a first fragment.
    #[test]
    fn ipv6_extension_headers_are_kept_in_order() {
        let with_header = |next: u8, header: &[u8]| {
            let mut p = segment(true, 101, &[], ACK);
            p[6] = next;
            p.splice(40..40, header.iter().copied());
            let payload = (p.len() - 40) as u16;
            p[4..6].copy_from_slice(&payload.to_be_bytes());
            p
        };
        let options = [TCP, 0, 1, 4, 0, 0, 0, 0];
        let fragment = [TCP, 0, 0, 0, 0, 0, 0, 7];
        for (next, header) in [(0, options), (43, options), (60, options), (44, fragment)] {
            let a = segment(true, 1, &data(100), ACK);
            let ack = with_header(next, &header);
            let b = segment(true, 101, &data(100), ACK);
            let out = joined(vec![a.clone(), ack.clone(), b.clone()]);
            assert_eq!(
                out.iter().map(|(_, p)| p.clone()).collect::<Vec<_>>(),
                [a, ack, b],
                "next header {next}"
            );
        }
    }

    /// Joining copies no payload and allocates nothing once `Writes` has room: each later part is
    /// the received packet's own bytes.
    #[test]
    fn joining_copies_and_allocates_nothing() {
        let batch = |n: u32| -> Vec<Vec<u8>> {
            (0..n)
                .map(|i| segment(i % 2 == 1, 1 + i / 2 * 1200, &data(1200), ACK))
                .collect()
        };
        let mut out = Writes::new();
        // The first batch makes the room.
        coalesce(batch(64), &mut out, true);
        out.clear();
        let packets = batch(64);
        let payloads: Vec<*const u8> = packets.iter().map(|p| p.as_ptr()).collect();
        let made = crate::testing::allocations_in(|| coalesce(packets, &mut out, true));
        assert_eq!(made, 0, "allocations while joining");
        // Two flows, v4 and v6, each joined into one write.
        assert_eq!(out.len(), 2);
        let mut seen = Vec::new();
        for (hdr, parts) in out.iter() {
            assert_eq!(hdr.gso_size, 1200);
            for part in parts {
                let at = payloads
                    .iter()
                    .position(|&p| part.as_ptr() >= p && part.as_ptr() < p.wrapping_add(1300));
                assert!(at.is_some(), "a part that is not in a received packet");
                seen.push(at);
            }
        }
        assert_eq!(
            seen.len(),
            64,
            "each packet written once, from where it arrived"
        );
    }

    #[test]
    fn copying_sums_as_summing_does() {
        let from = data(77);
        for len in 0..from.len() {
            let mut to = Vec::with_capacity(len);
            assert_eq!(
                to.put_summed(&from[..len], 5),
                sum(5, &from[..len]),
                "{len}"
            );
            assert_eq!(to, from[..len], "{len}");
        }
    }

    /// Buffers made before, as the tunnel's pool hands them out, counting what is asked for.
    struct Pool(Vec<Vec<u8>>, usize);

    impl Buffers for Pool {
        type Packet = Vec<u8>;

        fn get(&mut self, len: usize) -> Vec<u8> {
            self.1 += 1;
            let mut buffer = self.0.pop().expect("a buffer in the pool");
            assert!(buffer.capacity() >= len);
            buffer.clear();
            buffer
        }
    }

    /// A 64 KiB packet from the kernel is cut into its segments with one buffer each, from the
    /// tunnel, and no other allocation: the bytes go straight to where they are sent from.
    #[test]
    fn cutting_allocates_nothing_but_the_segments() {
        for v6 in [false, true] {
            let payload = data(1208 * 50);
            let first = segment(v6, 1, &payload[..1208], ACK);
            let mut whole = first[..first.len() - 1208].to_vec();
            whole.extend_from_slice(&payload);
            let hdr = VnetHdr {
                flags: NEEDS_CSUM,
                gso_type: if v6 { GSO_TCPV6 } else { GSO_TCPV4 },
                hdr_len: (first.len() - 1208) as u16,
                gso_size: 1208,
                csum_start: if v6 { 40 } else { 20 },
                csum_offset: 16,
            };
            let mut pool = Pool((0..50).map(|_| vec![0; 1400]).collect(), 0);
            let mut out = Vec::with_capacity(50);
            let made = crate::testing::allocations_in(|| {
                split(hdr, &whole, &mut pool, &mut out).unwrap();
            });
            assert_eq!(made, 0, "v6 {v6}: allocations while cutting");
            assert_eq!((pool.1, out.len()), (50, 50), "v6 {v6}");
            assert!(out.iter().all(|s| tcp_checksum_ok(s)), "v6 {v6}");
        }
    }

    /// The tunnel's buffers, made before, as its pool hands them out.
    struct Tunnel(Vec<tailscale::PacketMut>);

    impl Buffers for Tunnel {
        type Packet = tailscale::PacketMut;

        fn get(&mut self, len: usize) -> tailscale::PacketMut {
            let packet = self.0.pop().expect("a buffer in the pool");
            assert!(packet.capacity() >= len);
            packet
        }
    }

    /// Cut into the tunnel's own buffers, each segment is written where it is sealed: no
    /// allocation, the buffer not moved, and its room for the WireGuard header (16 bytes) in
    /// front and the padding and tag (at least 31) behind kept.
    #[test]
    fn segments_are_cut_into_the_tunnel_s_buffers() {
        for v6 in [false, true] {
            let payload = data(1208 * 50);
            let first = segment(v6, 1, &payload[..1208], ACK);
            let hdrs = first.len() - 1208;
            let mut whole = first[..hdrs].to_vec();
            whole.extend_from_slice(&payload);
            let hdr = VnetHdr {
                flags: NEEDS_CSUM,
                gso_type: if v6 { GSO_TCPV6 } else { GSO_TCPV4 },
                hdr_len: hdrs as u16,
                gso_size: 1208,
                csum_start: if v6 { 40 } else { 20 },
                csum_offset: 16,
            };
            let mut pool = Tunnel(
                (0..50)
                    .map(|_| tailscale::PacketMut::for_tunnel(hdrs + 1208))
                    .collect(),
            );
            let mut at: Vec<*const u8> = pool.0.iter().map(|p| p.as_ref().as_ptr()).collect();
            at.reverse();
            let mut out = Vec::with_capacity(50);
            let made = crate::testing::allocations_in(|| {
                split(hdr, &whole, &mut pool, &mut out).unwrap();
            });
            assert_eq!(made, 0, "v6 {v6}: allocations while cutting");
            assert_eq!(out.len(), 50);
            for (i, (segment, at)) in out.iter().zip(at).enumerate() {
                assert_eq!(segment.as_ref().as_ptr(), at, "v6 {v6}: segment {i} moved");
                assert!(segment.headroom() >= 16, "v6 {v6}: segment {i}");
                assert!(
                    segment.capacity() - segment.len() >= 31,
                    "v6 {v6}: segment {i}"
                );
                assert!(tcp_checksum_ok(segment.as_ref()), "v6 {v6}: segment {i}");
                assert_eq!(segment[hdrs..], payload[i * 1208..(i + 1) * 1208]);
            }
        }
    }

    /// Packets as the tunnel hands them over are joined where they are, as received.
    #[test]
    fn the_tunnel_s_packets_are_joined_where_they_are() {
        let batch = |n: u32| -> Vec<tailscale::PacketMut> {
            (0..n)
                .map(|i| tailscale::PacketMut::from(segment(false, 1 + i * 1200, &data(1200), ACK)))
                .collect()
        };
        let mut out = Writes::new();
        coalesce(batch(50), &mut out, true);
        out.clear();
        let packets = batch(50);
        let starts: Vec<*const u8> = packets.iter().map(|p| p.as_ref().as_ptr()).collect();
        let made = crate::testing::allocations_in(|| coalesce(packets, &mut out, true));
        assert_eq!(made, 0, "allocations while joining");
        let (hdr, parts) = out.iter().next().unwrap();
        assert_eq!((out.len(), hdr.gso_size), (1, 1200));
        let parts: Vec<&[u8]> = parts.collect();
        let hdrs = parts[0].len() - 1200;
        assert_eq!(parts.len(), 50);
        for (i, (part, start)) in parts.into_iter().zip(starts).enumerate() {
            let skip = if i == 0 { 0 } else { hdrs };
            assert_eq!(part.as_ptr(), start.wrapping_add(skip), "part {i}");
        }
    }

    #[test]
    fn joined_packets_stay_within_the_largest_ip_packet() {
        let packets: Vec<_> = (0..80)
            .map(|i| segment(false, 1 + i * 1208, &data(1208), ACK))
            .collect();
        let out = joined(packets);
        assert!(out.len() >= 2);
        assert!(out.iter().all(|(_, p)| p.len() <= MAX_PACKET));
        let total: usize = out.iter().map(|(_, p)| p.len() - 52).sum();
        assert_eq!(total, 80 * 1208);
    }

    #[test]
    fn checksums_left_to_us_are_finished() {
        let mut packet = segment(true, 5, &data(333), ACK);
        let right = packet.clone();
        let partial = fold(pseudo_header(&packet, 40));
        packet[56..58].copy_from_slice(&partial.to_be_bytes());
        let hdr = VnetHdr {
            flags: NEEDS_CSUM,
            csum_start: 40,
            csum_offset: 16,
            ..Default::default()
        };
        let mut out = Vec::new();
        split(hdr, &packet, &mut Fresh, &mut out).unwrap();
        assert_eq!(out, [right]);
    }

    #[test]
    fn what_cannot_be_cut_is_refused() {
        let packet = segment(false, 1, &data(3000), ACK);
        let tcp4 = VnetHdr {
            flags: NEEDS_CSUM,
            gso_type: GSO_TCPV4,
            gso_size: 1000,
            csum_start: 20,
            csum_offset: 16,
            ..Default::default()
        };
        let mut out = Vec::new();
        for hdr in [
            VnetHdr {
                gso_type: 5,
                ..tcp4
            },
            VnetHdr {
                gso_type: GSO_TCPV6,
                ..tcp4
            },
            VnetHdr {
                gso_size: 0,
                ..tcp4
            },
            VnetHdr {
                csum_start: 24,
                ..tcp4
            },
        ] {
            assert!(
                split(hdr, &packet, &mut Fresh, &mut out).is_err(),
                "{hdr:?}"
            );
        }
        assert!(split(tcp4, &packet[..30], &mut Fresh, &mut out).is_err());
        let none = VnetHdr {
            gso_type: GSO_NONE,
            csum_offset: 4000,
            ..tcp4
        };
        assert!(split(none, &packet, &mut Fresh, &mut out).is_err());
        assert!(out.is_empty());
        let least = VnetHdr {
            gso_size: LEAST_MSS as u16,
            ..tcp4
        };
        split(least, &packet, &mut Fresh, &mut out).unwrap();
        assert_eq!(out.len(), 3000_usize.div_ceil(LEAST_MSS));
        out.clear();
        // Joined from smaller segments of another sender: cut into the least size, every byte
        // there in order, at most 1,366 segments from one read, not 65,535 (#35).
        for gso_size in [1, 20, LEAST_MSS as u16 - 1] {
            let small = VnetHdr { gso_size, ..tcp4 };
            split(small, &packet, &mut Fresh, &mut out).unwrap();
            assert_eq!(out.len(), 3000_usize.div_ceil(LEAST_MSS), "{gso_size}");
            let mut bytes = Vec::new();
            let first = u32::from_be_bytes(packet[24..28].try_into().unwrap());
            for (i, segment) in out.iter().enumerate() {
                let seq = u32::from_be_bytes(segment[24..28].try_into().unwrap());
                assert_eq!(seq, first + bytes.len() as u32, "segment {i}");
                // 20 bytes of IPv4, 32 of TCP with its options.
                assert!(segment.len() <= 52 + LEAST_MSS);
                bytes.extend_from_slice(&segment[52..]);
            }
            assert_eq!(bytes, packet[52..], "{gso_size}");
            out.clear();
        }
        split(
            VnetHdr {
                gso_type: GSO_TCPV4 | GSO_ECN,
                ..tcp4
            },
            &packet,
            &mut Fresh,
            &mut out,
        )
        .unwrap();
        assert_eq!(out.len(), 3);
    }
}
