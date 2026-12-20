//! A Linux TUN device: raw IP packets, no packet-information header.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::OpenOptionsExt,
};

use anyhow::{Context, bail};
use tokio::io::{Interest, unix::AsyncFd};

// The C libraries disagree on its type, hence the cast where it is used.
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

/// `struct ifreq` as TUNSETIFF reads it: the name, then the flags, padded to 40 bytes.
#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    flags: libc::c_short,
    _pad: [u8; 22],
}

pub struct Tun {
    fd: AsyncFd<File>,
}

impl Tun {
    /// Create the interface, or attach to it if it is left from an earlier run.
    pub fn open(name: &str) -> anyhow::Result<Self> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ {
            bail!("bad interface name {name:?}");
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .context("opening /dev/net/tun")?;
        let mut req = IfReq {
            name: [0; libc::IFNAMSIZ],
            flags: IFF_TUN | IFF_NO_PI,
            _pad: [0; 22],
        };
        req.name[..name.len()].copy_from_slice(name.as_bytes());
        // SAFETY: TUNSETIFF reads and writes one `struct ifreq`; `req` has its layout and size
        // and lives for the whole call. The fd is open.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) };
        if rc < 0 {
            return Err(io::Error::last_os_error()).context("TUNSETIFF");
        }
        // SAFETY: a `File` owns its descriptor: it stays open, and is the same one, until the
        // `AsyncFd` that now owns the `File` drops it.
        let fd = unsafe { AsyncFd::register(file) }.map_err(|e| e.into_parts().1)?;
        Ok(Self { fd })
    }

    /// Read as many packets as are waiting, up to `max`, into `batch`. Waits for at least one.
    pub async fn read_batch(
        &self,
        batch: &mut Vec<Vec<u8>>,
        max: usize,
        mtu: usize,
    ) -> io::Result<()> {
        loop {
            let mut guard = self.fd.readable().await?;
            while batch.len() < max {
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

    /// Write one packet, waiting while the kernel's queue is full.
    pub async fn write(&self, packet: &[u8]) -> io::Result<()> {
        self.fd
            .async_io(Interest::WRITABLE, |mut file| {
                file.write(packet).map(|_| ())
            })
            .await
    }
}
