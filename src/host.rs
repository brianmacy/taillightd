//! The host's side: the interface's addresses and routes, forwarding, and the host's LANs.

use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::{Context, bail};
use ipnet::IpNet;
use tokio::process::Command;

/// Tailscale's address ranges, routed into the tunnel so that replies reach the clients.
pub const TAILNET_V4: &str = "100.64.0.0/10";
pub const TAILNET_V6: &str = "fd7a:115c:a1e0::/48";

/// Bring the interface up with this node's tailnet addresses, and route the tailnet to it.
pub async fn configure(tun: &str, mtu: u16, v4: Ipv4Addr, v6: Ipv6Addr) -> anyhow::Result<()> {
    let mtu = mtu.to_string();
    ip(&["link", "set", "dev", tun, "mtu", &mtu, "up"]).await?;
    ip(&["addr", "replace", &format!("{v4}/32"), "dev", tun]).await?;
    ip(&[
        "-6",
        "addr",
        "replace",
        &format!("{v6}/128"),
        "dev",
        tun,
        "nodad",
    ])
    .await?;
    ip(&["route", "replace", TAILNET_V4, "dev", tun]).await?;
    ip(&["-6", "route", "replace", TAILNET_V6, "dev", tun]).await?;
    Ok(())
}

/// The machine's name, without its domain.
pub fn name() -> anyhow::Result<String> {
    let path = "/proc/sys/kernel/hostname";
    let name = std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
    Ok(name.trim().split('.').next().unwrap_or_default().to_owned())
}

/// The number of a local user, if there is one of exactly this name. Asks `getent`, as only that knows all
/// the places that users come from: the program is static and can't load the system's modules for it.
pub async fn uid_of(name: &str) -> anyhow::Result<Option<u32>> {
    if !is_user_name(name) {
        return Ok(None);
    }
    let out = Command::new("getent")
        .args(["passwd", name])
        .output()
        .await
        .context("running getent")?;
    Ok(out
        .status
        .success()
        .then(|| parse_uid(&String::from_utf8_lossy(&out.stdout), name))
        .flatten())
}

/// Names that no program takes for an option or for several words.
fn is_user_name(name: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || "._@-".contains(c);
    !name.is_empty() && name.len() <= 256 && !name.starts_with('-') && name.chars().all(plain)
}

/// From a line as in `/etc/passwd`. `getent` takes numbers for names too, so the name has to be the same.
fn parse_uid(line: &str, name: &str) -> Option<u32> {
    let mut fields = line.trim().split(':');
    (fields.next()? == name).then_some(())?;
    fields.nth(1)?.parse().ok()
}

/// The forwarding sysctls that are off. An exit node needs them on.
pub fn forwarding_off() -> Vec<&'static str> {
    FORWARDING
        .into_iter()
        .filter(|path| !std::fs::read_to_string(path).is_ok_and(|value| value.trim() == "1"))
        .collect()
}

const FORWARDING: [&str; 2] = [
    "/proc/sys/net/ipv4/ip_forward",
    "/proc/sys/net/ipv6/conf/all/forwarding",
];

/// Turn on forwarding, which an exit node needs. Go only warns when it is off; this machine
/// has no other job, so the daemon turns it on.
pub fn enable_forwarding() -> anyhow::Result<()> {
    for path in forwarding_off() {
        std::fs::write(path, "1").map_err(|e| forwarding_error(path, e))?;
    }
    Ok(())
}

fn forwarding_error(path: &str, e: std::io::Error) -> anyhow::Error {
    let mut what = format!("turning on {path}");
    // A container's /proc/sys is read-only: its runtime sets the network's sysctls.
    if e.kind() == std::io::ErrorKind::ReadOnlyFilesystem {
        what.push_str(
            ", which is read-only here, as in a container: turn forwarding on when starting it, \
             such as `docker run --sysctl net.ipv4.ip_forward=1 \
             --sysctl net.ipv6.conf.all.forwarding=1`",
        );
    }
    anyhow::Error::new(e).context(what)
}

/// The subnets of the host's interfaces, other than the tunnel's: Go's `interfaceRoutes`, which an
/// exit node's default route must not reach. Single addresses (`/32`, `/128`, as a cloud VM's public
/// address or one from DHCPv6) are the host's own, which Go keeps from the default route too.
pub async fn lan_subnets(tun: &str) -> anyhow::Result<Vec<IpNet>> {
    let out = Command::new("ip")
        .args(["-o", "addr", "show"])
        .output()
        .await
        .context("running ip")?;
    if !out.status.success() {
        bail!("ip addr: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(parse_subnets(&String::from_utf8_lossy(&out.stdout), tun))
}

fn parse_subnets(text: &str, tun: &str) -> Vec<IpNet> {
    let tailnet: [IpNet; 2] = [TAILNET_V4.parse().unwrap(), TAILNET_V6.parse().unwrap()];
    let mut nets: Vec<IpNet> = text
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let _index = words.next()?;
            let name = words.next()?;
            let family = words.next()?;
            let addr = words.next()?;
            if name == tun || !matches!(family, "inet" | "inet6") {
                return None;
            }
            let net: IpNet = addr.parse().ok()?;
            let ours = tailnet.iter().any(|t| t.contains(&net.addr()));
            (!ours).then(|| net.trunc())
        })
        .collect();
    nets.sort();
    nets.dedup();
    nets
}

async fn ip(args: &[&str]) -> anyhow::Result<()> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .await
        .context("running ip")?;
    if !out.status.success() {
        bail!(
            "ip {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_only_proc_sys_says_what_to_do() {
        use std::io::{Error, ErrorKind};
        let path = "/proc/sys/net/ipv4/ip_forward";
        let read_only = forwarding_error(path, Error::from(ErrorKind::ReadOnlyFilesystem));
        let text = format!("{read_only:#}");
        assert!(text.contains("--sysctl net.ipv4.ip_forward=1"), "{text}");
        let denied = forwarding_error(path, Error::from(ErrorKind::PermissionDenied));
        assert_eq!(denied.to_string(), format!("turning on {path}"));
    }

    /// Output of `ip -o addr show` on a Debian 12 VM, with documentation addresses.
    const IP_ADDR: &str = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
1: lo    inet6 ::1/128 scope host noprefixroute \\       valid_lft forever preferred_lft forever
2: eth0    inet 203.0.113.10/24 brd 203.0.113.255 scope global eth0\\       valid_lft forever preferred_lft forever
2: eth0    inet6 2001:db8:1::10/64 scope global \\       valid_lft forever preferred_lft forever
2: eth0    inet6 fe80::1/64 scope link \\       valid_lft forever preferred_lft forever
2: eth0    inet 198.51.100.7/32 scope global eth0\\       valid_lft forever preferred_lft forever
2: eth0    inet6 2001:db8:2::7/128 scope global dynamic \\       valid_lft 3600sec preferred_lft 3600sec
5: taillight0    inet 100.64.0.9/32 scope global taillight0\\       valid_lft forever preferred_lft forever
6: tailscale0    inet 100.100.1.1/10 scope global tailscale0\\       valid_lft forever preferred_lft forever
";

    #[test]
    fn users_are_found_by_their_exact_name() {
        assert_eq!(
            parse_uid("root:x:0:0:root:/root:/bin/bash\n", "root"),
            Some(0)
        );
        assert_eq!(parse_uid("root:x:0:0:root:/root:/bin/bash\n", "0"), None);
        for bad in ["", "-c", "a b", "a;b", "a:b", "a\nb"] {
            assert!(!is_user_name(bad), "{bad:?}");
        }
        assert!(is_user_name("alice.b-c_1@example.com"));
    }

    #[test]
    fn lans_are_the_interfaces_subnets() {
        let nets = parse_subnets(IP_ADDR, "taillight0");
        // The host's single addresses too, as its loopback `::1`; not the tunnel's.
        let expected: Vec<IpNet> = [
            "127.0.0.0/8",
            "198.51.100.7/32",
            "203.0.113.0/24",
            "::1/128",
            "2001:db8:1::/64",
            "2001:db8:2::7/128",
            "fe80::/64",
        ]
        .map(|net| net.parse().unwrap())
        .into();
        assert_eq!(nets, expected);
    }
}
