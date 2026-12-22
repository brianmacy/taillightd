//! The commands that ask the running daemon: `ip`, `ping`, `up` and `down`, beside `status`.

use std::{net::IpAddr, process::ExitStatus};

use anyhow::{Context, bail};

use crate::control::Status;

/// Which of the node's addresses `ip` prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Both,
    V4,
    V6,
}

/// The node's tailnet addresses, as `tailscale ip` prints them.
pub fn ip(status: &Status, family: Family) -> anyhow::Result<Vec<IpAddr>> {
    if status.addresses.is_empty() {
        bail!("the node has no tailnet addresses yet: see `taillightd status`");
    }
    Ok(status
        .addresses
        .iter()
        .copied()
        .filter(|address| match family {
            Family::Both => true,
            Family::V4 => address.is_ipv4(),
            Family::V6 => address.is_ipv6(),
        })
        .collect())
}

/// A peer, by its name (with or without the tailnet's domain, in any case) or a tailnet address.
/// Returns its name and the address to ping, and how it is reached now.
pub fn resolve(status: &Status, target: &str) -> anyhow::Result<(String, IpAddr, Option<String>)> {
    let wanted = target.trim_end_matches('.').to_lowercase();
    let short = |name: &str| name.split('.').next().unwrap_or_default().to_lowercase();
    let address = target.parse::<IpAddr>().ok();
    let peer = status.peers.iter().find(|peer| match address {
        Some(address) => peer.address == Some(address),
        None => peer.name.to_lowercase() == wanted || short(&peer.name) == short(&wanted),
    });
    match (peer, address) {
        (Some(peer), _) => {
            let address = peer
                .address
                .with_context(|| format!("{} has no address", peer.name))?;
            Ok((peer.name.clone(), address, peer.path.clone()))
        }
        // An address the node doesn't know as a peer's, such as one behind a subnet router.
        (None, Some(address)) => Ok((target.to_owned(), address, None)),
        (None, None) => bail!("no peer is called {target:?}: see `taillightd status`"),
    }
}

/// Pings `address` `count` times with the machine's `ping`, through the tunnel as any program on
/// this machine reaches the tailnet. Its output goes straight to ours.
pub fn ping(address: IpAddr, count: u32) -> anyhow::Result<ExitStatus> {
    let mut command = std::process::Command::new("ping");
    if address.is_ipv6() {
        command.arg("-6");
    }
    command
        .args(["-c", &count.to_string()])
        .arg(address.to_string())
        .status()
        .context("running ping")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::Peer;

    fn status() -> Status {
        Status {
            addresses: vec![
                "100.64.0.9".parse().unwrap(),
                "fd7a:115c:a1e0::9".parse().unwrap(),
            ],
            peers: vec![
                Peer {
                    name: "laptop.tail1234.ts.net".into(),
                    address: Some("100.64.0.2".parse().unwrap()),
                    path: Some("relay nyc".into()),
                    ..Default::default()
                },
                Peer {
                    name: "phone".into(),
                    address: Some("100.64.0.3".parse().unwrap()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn the_node_s_addresses_by_family() {
        let status = status();
        assert_eq!(ip(&status, Family::Both).unwrap().len(), 2);
        assert_eq!(ip(&status, Family::V4).unwrap(), [status.addresses[0]]);
        assert_eq!(ip(&status, Family::V6).unwrap(), [status.addresses[1]]);
        assert!(ip(&Status::default(), Family::Both).is_err());
    }

    #[test]
    fn peers_are_found_by_name_or_address() {
        let status = status();
        let laptop = "100.64.0.2".parse::<IpAddr>().unwrap();
        for name in [
            "laptop",
            "LAPTOP",
            "laptop.tail1234.ts.net",
            "laptop.tail1234.ts.net.",
        ] {
            let (found, address, path) = resolve(&status, name).unwrap();
            assert_eq!(
                (found.as_str(), address),
                ("laptop.tail1234.ts.net", laptop)
            );
            assert_eq!(path.as_deref(), Some("relay nyc"));
        }
        assert_eq!(resolve(&status, "100.64.0.3").unwrap().0, "phone");
        // Not a peer's, but may be reached through one.
        assert_eq!(resolve(&status, "192.168.7.4").unwrap().0, "192.168.7.4");
        assert!(resolve(&status, "printer").is_err());
    }

    /// On Linux only: a Mac's firewall that blocks all incoming drops pings even on loopback.
    #[test]
    #[cfg(target_os = "linux")]
    fn ping_runs_the_machine_s_ping() {
        assert!(ping("127.0.0.1".parse().unwrap(), 1).unwrap().success());
    }
}
