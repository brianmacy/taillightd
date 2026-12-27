//! The node's own lookups while it uses an exit node (ADR 0002, 2): control's name, and DERP's
//! where the DERP map has no address. The system's resolver would send them into the tunnel,
//! which may be gone, so they are asked here, from marked sockets, of the uplink's resolvers; the
//! last good answers are kept and used when none answers, as Go's `dnsresolvecache` does.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use crate::doh::{self, Resolvers};

/// systemd-resolved's stub, which forwards from sockets of its own, without the mark.
const STUBS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)),
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 54)),
];
/// Where systemd-resolved writes its upstream resolvers.
const RESOLVED_UPSTREAMS: &str = "/run/systemd/resolve/resolv.conf";

/// The file that names the uplink's resolvers: `resolv_conf`, or systemd-resolved's list of its
/// upstreams when that names only its stub.
pub fn uplink_resolv_conf(resolv_conf: &Path) -> PathBuf {
    uplink_resolv_conf_with(resolv_conf, Path::new(RESOLVED_UPSTREAMS))
}

fn uplink_resolv_conf_with(resolv_conf: &Path, upstreams: &Path) -> PathBuf {
    let named = doh::resolvers_in(resolv_conf, 53).unwrap_or_default();
    let only_stubs = !named.is_empty() && named.iter().all(|r| STUBS.contains(&r.ip()));
    if only_stubs && doh::resolvers_in(upstreams, 53).is_ok() {
        upstreams.to_owned()
    } else {
        resolv_conf.to_owned()
    }
}

/// Looks names up as this module says.
pub struct Lookup {
    resolvers: Arc<Resolvers>,
    /// Where the last good answers are kept.
    kept: PathBuf,
    last: Mutex<HashMap<String, Vec<IpAddr>>>,
}

impl Lookup {
    /// Asks the resolvers that `resolv_conf` names, and keeps answers in `kept`.
    pub fn new(resolv_conf: &Path, kept: PathBuf) -> anyhow::Result<Self> {
        let resolvers = Resolvers::new(resolv_conf, 53, |problem| {
            if let Some(problem) = problem {
                tracing::warn!(problem, "the node's own lookups");
            }
        })?;
        let last = std::fs::read(&kept)
            .ok()
            .and_then(|text| serde_json::from_slice(&text).ok())
            .unwrap_or_default();
        Ok(Self {
            resolvers: Arc::new(resolvers),
            kept,
            last: Mutex::new(last),
        })
    }

    /// The addresses of `name`, IPv4 first, from the resolvers or else as last kept.
    pub async fn lookup(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        let asked = self.ask(name).await;
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        match asked {
            Ok(found) if !found.is_empty() => {
                if last.get(name) != Some(&found) {
                    last.insert(name.to_owned(), found.clone());
                    let text = serde_json::to_vec(&*last).map_err(io::Error::other)?;
                    if let Err(error) = std::fs::write(&self.kept, text) {
                        tracing::warn!(%error, path = %self.kept.display(), "keeping the answers");
                    }
                }
                Ok(found)
            }
            asked => match last.get(name) {
                Some(kept) => {
                    let why = asked
                        .err()
                        .map_or_else(|| "no address".to_owned(), |e| e.to_string());
                    tracing::warn!(name, why, "using the addresses last found");
                    Ok(kept.clone())
                }
                None => Err(asked.err().unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, format!("{name} has no address"))
                })),
            },
        }
    }

    async fn ask(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        let (a, aaaa) = (query(name, A)?, query(name, AAAA)?);
        let (a, aaaa) = tokio::join!(
            doh::resolve(&a, &self.resolvers),
            doh::resolve(&aaaa, &self.resolvers)
        );
        if let (Err(a), Err(_)) = (&a, &aaaa) {
            return Err(io::Error::other(format!("{a:#}")));
        }
        let mut found = a.map(|answer| addresses(&answer, A)).unwrap_or_default();
        found.extend(
            aaaa.map(|answer| addresses(&answer, AAAA))
                .unwrap_or_default(),
        );
        Ok(found)
    }

    /// As the fork's resolver hook wants it.
    pub fn into_resolver(self: Arc<Self>) -> tailscale::Resolver {
        Arc::new(move |name: String| {
            let lookup = self.clone();
            Box::pin(async move { lookup.lookup(&name).await })
        })
    }
}

const A: u16 = 1;
const AAAA: u16 = 28;

/// A query for `name`, recursion desired, with a random ID.
fn query(name: &str, kind: u16) -> io::Result<Vec<u8>> {
    let id: u16 = rand::random();
    let mut query = id.to_be_bytes().to_vec();
    query.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let name = name.strip_suffix('.').unwrap_or(name);
    for label in name.split('.') {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|len| (1..=63).contains(len));
        let Some(len) = len else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("no such name {name:?}"),
            ));
        };
        query.push(len);
        query.extend(label.as_bytes());
    }
    query.push(0);
    query.extend(kind.to_be_bytes());
    query.extend(1u16.to_be_bytes());
    Ok(query)
}

/// The addresses of `kind` in an answer, if it says no error.
fn addresses(answer: &[u8], kind: u16) -> Vec<IpAddr> {
    let at = |i: usize| {
        answer
            .get(i..i + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
    };
    let (Some(flags), Some(questions), Some(answers)) = (at(2), at(4), at(6)) else {
        return Vec::new();
    };
    if flags & 0x000f != 0 {
        return Vec::new();
    }
    // Past a name: its labels, up to the end or a pointer to another.
    let skip_name = |mut i: usize| -> Option<usize> {
        loop {
            let len = *answer.get(i)?;
            match len {
                0 => return Some(i + 1),
                l if l & 0xc0 == 0xc0 => return Some(i + 2),
                l => i += 1 + usize::from(l),
            }
        }
    };
    let mut i = 12;
    for _ in 0..questions {
        let Some(end) = skip_name(i) else {
            return Vec::new();
        };
        i = end + 4;
    }
    let mut found = Vec::new();
    for _ in 0..answers {
        let Some(end) = skip_name(i) else { break };
        let (Some(rtype), Some(class), Some(len)) = (at(end), at(end + 2), at(end + 8)) else {
            break;
        };
        let data = end + 10;
        let Some(rdata) = answer.get(data..data + usize::from(len)) else {
            break;
        };
        match (rtype, class, rdata.len()) {
            (t, 1, 4) if t == kind && t == A => {
                found.push(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )));
            }
            (t, 1, 16) if t == kind && t == AAAA => {
                let bytes: [u8; 16] = rdata.try_into().expect("16 bytes");
                found.push(IpAddr::V6(Ipv6Addr::from(bytes)));
            }
            _ => {}
        }
        i = data + usize::from(len);
    }
    found
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::net::UdpSocket;

    use super::*;

    /// An answer to `query`: a CNAME, then the address `ip` for each, with a pointer to the
    /// question's name as resolvers write them.
    fn answer(query: &[u8], ips: &[IpAddr]) -> Vec<u8> {
        let mut answer = query.to_vec();
        answer[2] = 0x81;
        answer[3] = 0x80;
        let n = u16::try_from(ips.len() + 1).unwrap();
        answer[6..8].copy_from_slice(&n.to_be_bytes());
        // The CNAME, which is skipped.
        answer.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        for ip in ips {
            let (kind, data) = match ip {
                IpAddr::V4(v4) => (A, v4.octets().to_vec()),
                IpAddr::V6(v6) => (AAAA, v6.octets().to_vec()),
            };
            answer.extend([0xc0, 12]);
            answer.extend(kind.to_be_bytes());
            answer.extend([0, 1, 0, 0, 0, 60]);
            answer.extend(u16::try_from(data.len()).unwrap().to_be_bytes());
            answer.extend(data);
        }
        answer
    }

    #[test]
    fn answers_are_read() {
        let q = query("control.example.com", A).unwrap();
        assert_eq!(&q[12..20], b"\x07control");
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        let v6: IpAddr = "2001:db8::7".parse().unwrap();
        assert_eq!(addresses(&answer(&q, &[v4]), A), [v4]);
        let q6 = query("control.example.com.", AAAA).unwrap();
        assert_eq!(addresses(&answer(&q6, &[v6]), AAAA), [v6]);
        // Only the kind asked for, and nothing from an answer that says an error.
        assert!(addresses(&answer(&q, &[v6]), A).is_empty());
        let mut failed = answer(&q, &[v4]);
        failed[3] |= 3;
        assert!(addresses(&failed, A).is_empty());
        for bad in ["", "a..b", &"x".repeat(64)] {
            assert!(query(bad, A).is_err(), "{bad:?}");
        }
    }

    /// systemd-resolved's stub gives way to its upstreams; any other resolver stays.
    #[test]
    fn the_stub_gives_way_to_its_upstreams() {
        let dir = tempfile::tempdir().unwrap();
        let (conf, upstreams) = (dir.path().join("resolv.conf"), dir.path().join("upstreams"));
        std::fs::write(&upstreams, "nameserver 192.0.2.53\n").unwrap();
        std::fs::write(&conf, "nameserver 127.0.0.53\noptions edns0\n").unwrap();
        assert_eq!(uplink_resolv_conf_with(&conf, &upstreams), upstreams);
        std::fs::write(&conf, "nameserver 127.0.0.53\nnameserver 192.0.2.1\n").unwrap();
        assert_eq!(uplink_resolv_conf_with(&conf, &upstreams), conf);
        std::fs::write(&conf, "nameserver 127.0.0.53\n").unwrap();
        assert_eq!(
            uplink_resolv_conf_with(&conf, &dir.path().join("none")),
            conf
        );
    }

    /// A resolver that answers every query for `name` with `ips` of its kind, until `answering`
    /// says no more.
    async fn resolver(
        ips: Vec<IpAddr>,
        answering: Arc<std::sync::atomic::AtomicBool>,
    ) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0; 512];
            loop {
                let (len, from) = socket.recv_from(&mut buf).await.unwrap();
                if !answering.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
                let q = &buf[..len];
                let kind = u16::from_be_bytes([q[len - 4], q[len - 3]]);
                let of_kind: Vec<IpAddr> = ips
                    .iter()
                    .copied()
                    .filter(|ip| ip.is_ipv4() == (kind == A))
                    .collect();
                socket.send_to(&answer(q, &of_kind), from).await.unwrap();
            }
        });
        addr
    }

    /// Both kinds are asked, and once found, the answers are kept and used when no resolver
    /// answers, also by a new process.
    #[tokio::test]
    async fn the_last_answers_stand_in_for_silent_resolvers() {
        let dir = tempfile::tempdir().unwrap();
        let answering = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let ips: Vec<IpAddr> = vec!["192.0.2.7".parse().unwrap(), "2001:db8::7".parse().unwrap()];
        let at = resolver(ips.clone(), answering.clone()).await;
        let conf = dir.path().join("resolv.conf");
        // The test's resolver has a port of its own, which `resolv.conf` can't say.
        let lookup = Lookup {
            resolvers: Arc::new(Resolvers::with(&conf, at)),
            kept: dir.path().join("names.json"),
            last: Mutex::new(HashMap::new()),
        };
        assert_eq!(lookup.lookup("control.example").await.unwrap(), ips);
        answering.store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(lookup.lookup("control.example").await.unwrap(), ips);
        assert!(lookup.lookup("other.example").await.is_err());
        let kept: HashMap<String, Vec<IpAddr>> =
            serde_json::from_slice(&std::fs::read(dir.path().join("names.json")).unwrap()).unwrap();
        assert_eq!(kept["control.example"], ips);
    }
}
