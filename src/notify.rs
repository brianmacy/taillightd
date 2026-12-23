//! systemd's notifications, as `sd_notify(3)` sends them: that the daemon is ready, and that it
//! still makes progress, so that systemd starts again one that hangs. Outside systemd, nothing.

use std::{os::unix::net::UnixDatagram, time::Duration};

/// Sends `state` (such as `READY=1`) to systemd, if it started this process and asked for it.
pub fn send(state: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    if let Err(e) = send_to(&path, state) {
        tracing::warn!(error = %e, socket = ?path, state, "telling systemd");
    }
}

fn send_to(path: &std::ffi::OsStr, state: &str) -> std::io::Result<()> {
    let socket = UnixDatagram::unbound()?;
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(path);
    match bytes.strip_prefix(b"@") {
        #[cfg(target_os = "linux")]
        Some(name) => {
            use std::os::linux::net::SocketAddrExt;
            let address = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
            socket.send_to_addr(state.as_bytes(), &address)?;
        }
        #[cfg(not(target_os = "linux"))]
        Some(_) => return Err(std::io::ErrorKind::Unsupported.into()),
        None => {
            socket.send_to(state.as_bytes(), path)?;
        }
    }
    Ok(())
}

/// How often systemd wants to hear from this process (`WatchdogSec=`), if it does.
pub fn watchdog() -> Option<Duration> {
    if let Some(pid) = std::env::var_os("WATCHDOG_PID")
        && pid.to_str().and_then(|p| p.parse::<u32>().ok()) != Some(std::process::id())
    {
        return None;
    }
    let usec: u64 = std::env::var("WATCHDOG_USEC").ok()?.parse().ok()?;
    (usec > 0).then(|| Duration::from_micros(usec))
}

/// Whether to tell systemd that all is well, from the uplink watcher's rounds: always until its
/// first round (the node is still signing in or setting up), then only while rounds keep
/// coming, at most `stale` apart.
#[derive(Debug)]
pub struct Progress {
    seen: u64,
    since: tokio::time::Instant,
    stale: Duration,
}

impl Progress {
    pub fn new(stale: Duration, now: tokio::time::Instant) -> Self {
        Self {
            seen: 0,
            since: now,
            stale,
        }
    }

    /// Given the rounds counted so far, at `now`.
    pub fn alive(&mut self, rounds: u64, now: tokio::time::Instant) -> bool {
        if rounds != self.seen {
            self.seen = rounds;
            self.since = now;
        }
        rounds == 0 || now.duration_since(self.since) <= self.stale
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_is_rounds_that_keep_coming() {
        let start = tokio::time::Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut progress = Progress::new(Duration::from_secs(20), start);
        // Still starting: however long it takes.
        assert!(progress.alive(0, at(300)));
        assert!(progress.alive(1, at(301)));
        assert!(progress.alive(1, at(321)));
        assert!(!progress.alive(1, at(322)));
        // A round again.
        assert!(progress.alive(2, at(330)));
    }

    #[test]
    fn systemd_hears_on_its_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let listener = UnixDatagram::bind(&path).unwrap();
        send_to(path.as_os_str(), "READY=1").unwrap();
        let mut got = [0u8; 16];
        let n = listener.recv(&mut got).unwrap();
        assert_eq!(&got[..n], b"READY=1");
    }
}
