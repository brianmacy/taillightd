//! The host's side: the interface's addresses and routes, forwarding, and the host's LANs.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    process::{Output, Stdio},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};

use anyhow::{Context, bail};
use ipnet::IpNet;
use tokio::{io::AsyncWriteExt, process::Command};

/// How long a program this daemon runs may take. `ip`, `nft`, `iptables` and `getent` answer at
/// once, so one that hasn't is hung, and waiting on would hold up the start or keep the rules.
pub const PROGRAM_LIMIT: Duration = Duration::from_secs(10);

/// Runs `command` to its end, with `input` on its standard input, and returns what it wrote. An
/// error if it doesn't start, or doesn't end within [`PROGRAM_LIMIT`]; then it is killed.
pub async fn output(command: &mut Command, input: Option<&[u8]>) -> io::Result<Output> {
    output_within(command, input, PROGRAM_LIMIT).await
}

/// How many programs [`output`] has started: none while nothing changes (ADR 0001, polling).
static STARTED: AtomicU64 = AtomicU64::new(0);

#[cfg(all(test, target_os = "linux"))]
pub fn programs_started() -> u64 {
    STARTED.load(Relaxed)
}

async fn output_within(
    command: &mut Command,
    input: Option<&[u8]>,
    limit: Duration,
) -> io::Result<Output> {
    STARTED.fetch_add(1, Relaxed);
    let program = command
        .as_std()
        .get_program()
        .to_string_lossy()
        .into_owned();
    command
        .kill_on_drop(true)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let run = async {
        if let Some(input) = input {
            let mut stdin = child.stdin.take().expect("piped");
            stdin.write_all(input).await?;
        }
        child.wait_with_output().await
    };
    // Dropping `run` drops the child, which kills it.
    tokio::time::timeout(limit, run).await.unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "{program} did not end within {} s, and was killed",
                limit.as_secs_f32()
            ),
        ))
    })
}

/// Tailscale's address ranges, routed into the tunnel so that replies reach the clients.
pub const TAILNET_V4: &str = "100.64.0.0/10";
pub const TAILNET_V6: &str = "fd7a:115c:a1e0::/48";

/// Bring the interface up with this node's tailnet addresses, and route the tailnet to it.
pub async fn configure(tun: &str, mtu: u16, v4: Ipv4Addr, v6: Ipv6Addr) -> anyhow::Result<()> {
    refuse_router_advertisements(&format!("{IPV6_CONF}/{tun}/accept_ra"))?;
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

/// No router advertisement is taken from the tunnel: no peer has any business sending one, and
/// `enable_forwarding` leaves a 0 as it is.
fn refuse_router_advertisements(path: &str) -> anyhow::Result<()> {
    match std::fs::write(path, "0") {
        Ok(()) => Ok(()),
        // Without IPv6 there is nothing to refuse.
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        // As in a container, whose runtime sets the sysctls: then none of them is ours to set.
        Err(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem => {
            tracing::warn!(
                path,
                "read-only: the tunnel takes router advertisements as the host's default says"
            );
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("writing {path}")),
    }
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
    let out = output(Command::new("getent").args(["passwd", name]), None)
        .await
        .context("running getent")?;
    Ok(out
        .status
        .success()
        .then(|| parse_uid(&String::from_utf8_lossy(&out.stdout), name))
        .flatten())
}

/// A local user's uid, group and groups, for a forwarding child to become, if there is a user of
/// exactly this name. As [`uid_of`], from `getent`; the groups from `id -G`, which both glibc's
/// and busybox's systems have.
pub async fn user(name: &str) -> anyhow::Result<Option<crate::ssh_socket::User>> {
    if !is_user_name(name) {
        return Ok(None);
    }
    let out = output(Command::new("getent").args(["passwd", name]), None)
        .await
        .context("running getent")?;
    let line = String::from_utf8_lossy(&out.stdout);
    let Some((uid, gid)) = out
        .status
        .success()
        .then(|| parse_ids(&line, name))
        .flatten()
    else {
        return Ok(None);
    };
    let out = output(Command::new("id").args(["-G", "--", name]), None)
        .await
        .context("running id")?;
    if !out.status.success() {
        bail!("id -G {name} failed");
    }
    let groups = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .context("reading id -G")?;
    Ok(Some(crate::ssh_socket::User { uid, gid, groups }))
}

/// The uid and group from a line as in `/etc/passwd`, if it is of `name`.
fn parse_ids(line: &str, name: &str) -> Option<(u32, u32)> {
    let mut fields = line.trim().split(':');
    (fields.next()? == name).then_some(())?;
    let uid = fields.nth(1)?.parse().ok()?;
    Some((uid, fields.next()?.parse().ok()?))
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

const IPV6_FORWARDING: &str = "/proc/sys/net/ipv6/conf/all/forwarding";

const LOOSE_PICKUP: &str = "/proc/sys/net/netfilter/nf_conntrack_tcp_loose";

/// Whether conntrack takes up a TCP connection it meets in the middle as `new`
/// (`net.netfilter.nf_conntrack_tcp_loose`, the kernel's default). Off, it takes such packets as
/// `invalid`, as it does out-of-window segments of the connections it knows, so the firewall can't
/// answer them with a reset (#32). Unknown, before conntrack is loaded, counts as on.
pub fn loose_pickup() -> bool {
    std::fs::read_to_string(LOOSE_PICKUP).map_or(true, |value| value.trim() != "0")
}

const FORWARDING: [&str; 2] = ["/proc/sys/net/ipv4/ip_forward", IPV6_FORWARDING];

/// Turn on forwarding, which an exit node needs. Go only warns when it is off; this machine
/// has no other job, so the daemon turns it on.
pub fn enable_forwarding() -> anyhow::Result<()> {
    let off = forwarding_off();
    // A host that already forwards IPv6 was set up by someone, with accept_ra as they want it there.
    if off.contains(&IPV6_FORWARDING) {
        keep_router_advertisements(IPV6_CONF)?;
    }
    for path in off {
        std::fs::write(path, "1").map_err(|e| forwarding_error(path, e))?;
    }
    Ok(())
}

const IPV6_CONF: &str = "/proc/sys/net/ipv6/conf";

/// Once IPv6 forwarding is on, Linux takes no router advertisements on an interface whose
/// `accept_ra` is 1, and drops the default routes they gave: a host that gets its IPv6 route that
/// way would lose it while offering `::/0`. So, as forwarding is turned on, interfaces that take
/// them (and `default`, for those that come later) are set to 2, which takes them while
/// forwarding. Those set to 0 stay.
fn keep_router_advertisements(conf: &str) -> anyhow::Result<()> {
    let entries = std::fs::read_dir(conf).with_context(|| format!("reading {conf}"))?;
    for entry in entries {
        let entry = entry.with_context(|| format!("reading {conf}"))?;
        if ["all", "lo"]
            .map(std::ffi::OsStr::new)
            .contains(&entry.file_name().as_os_str())
        {
            continue;
        }
        let path = entry.path().join("accept_ra");
        let Ok(value) = std::fs::read_to_string(&path) else {
            continue; // an interface that has just gone
        };
        if value.trim() != "1" {
            continue;
        }
        match std::fs::write(&path, "2") {
            Ok(()) => {
                tracing::info!(path = %path.display(), "taking router advertisements while forwarding")
            }
            // As in a container, whose runtime sets its sysctls: say what to do, and go on.
            Err(e) if e.kind() == std::io::ErrorKind::ReadOnlyFilesystem => tracing::warn!(
                path = %path.display(),
                "read-only: if this interface gets its IPv6 route from router advertisements, \
                 set accept_ra to 2 when starting, or the route goes once forwarding is on"
            ),
            Err(e) => {
                return Err(
                    anyhow::Error::new(e).context(format!("writing 2 to {}", path.display()))
                );
            }
        }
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
/// address or one from DHCPv6) are the host's own, which Go keeps from the default route too. Those
/// of links that are down too, as `ip -o addr show` lists them.
pub async fn lan_subnets(tun: &str) -> anyhow::Result<Vec<IpNet>> {
    netlink::lan_subnets(tun).await
}

/// `lan_subnets` of the addresses, each with its link's name.
#[cfg(any(target_os = "linux", test))]
fn own_subnets<'a>(addresses: impl IntoIterator<Item = (&'a str, IpNet)>, tun: &str) -> Vec<IpNet> {
    let tailnet: [IpNet; 2] = [TAILNET_V4.parse().unwrap(), TAILNET_V6.parse().unwrap()];
    let mut nets: Vec<IpNet> = addresses
        .into_iter()
        .filter(|(name, net)| *name != tun && !tailnet.iter().any(|t| t.contains(&net.addr())))
        .map(|(_, net)| net.trunc())
        .collect();
    nets.sort();
    nets.dedup();
    nets
}

/// What [`Networks::next`] tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(target_os = "linux"),
    expect(dead_code, reason = "only Linux's netlink reports")
)]
pub enum Report {
    /// An address or a link changed.
    Changed,
    /// Reports were lost (`ENOBUFS`: the kernel had more than the socket could hold), so anything
    /// may have changed.
    Lost,
}

pub use netlink::Networks;

#[cfg(target_os = "linux")]
mod netlink {
    use std::collections::HashMap;

    use anyhow::Context;
    use futures_channel::mpsc::UnboundedReceiver;
    use futures_util::{StreamExt, TryStreamExt};
    use ipnet::IpNet;
    use rtnetlink::{
        Handle, MulticastGroup,
        packet_core::{NetlinkMessage, NetlinkPayload},
        packet_route::{RouteNetlinkMessage, address::AddressAttribute, link::LinkAttribute},
        sys::{AsyncSocket, SocketAddr},
    };
    use tokio::{task::JoinHandle, time::Instant};

    use super::Report;

    const GROUPS: [MulticastGroup; 3] = [
        MulticastGroup::Link,
        MulticastGroup::Ipv4Ifaddr,
        MulticastGroup::Ipv6Ifaddr,
    ];

    pub async fn lan_subnets(tun: &str) -> anyhow::Result<Vec<IpNet>> {
        let (connection, handle, _) =
            rtnetlink::new_connection().context("opening a netlink socket")?;
        let connection = tokio::spawn(connection);
        let nets = within_limit(subnets(&handle, tun)).await;
        connection.abort();
        nets
    }

    /// As a program would be, a list that doesn't come within [`super::PROGRAM_LIMIT`] is given up.
    async fn within_limit(
        list: impl Future<Output = anyhow::Result<Vec<IpNet>>>,
    ) -> anyhow::Result<Vec<IpNet>> {
        let limit = super::PROGRAM_LIMIT;
        tokio::time::timeout(limit, list).await.unwrap_or_else(|_| {
            anyhow::bail!("the kernel didn't list the host's networks within {limit:?}")
        })
    }

    /// The addresses of all links, as `ip -o addr show` lists them, by the links' names. One list
    /// after the other: while the kernel sends one, it refuses another on the same socket.
    async fn subnets(handle: &Handle, tun: &str) -> anyhow::Result<Vec<IpNet>> {
        let mut names = HashMap::new();
        let mut links = handle.link().get().execute();
        while let Some(link) = links.try_next().await.context("listing the links")? {
            let name = link.attributes.into_iter().find_map(|a| match a {
                LinkAttribute::IfName(name) => Some(name),
                _ => None,
            });
            names.extend(name.map(|name| (link.header.index, name)));
        }
        let mut found = Vec::new();
        let mut addresses = handle.address().get().execute();
        while let Some(a) = addresses
            .try_next()
            .await
            .context("listing the addresses")?
        {
            // A point-to-point link's own address is its local one, the other its peer's.
            let mut ip = None;
            for attribute in a.attributes {
                match attribute {
                    AddressAttribute::Local(local) => ip = Some(local),
                    AddressAttribute::Address(address) => ip = ip.or(Some(address)),
                    _ => {}
                }
            }
            let net = ip.and_then(|ip| IpNet::new(ip, a.header.prefix_len).ok());
            if let (Some(net), Some(name)) = (net, names.get(&a.header.index)) {
                found.push((name.clone(), net));
            }
        }
        Ok(super::own_subnets(
            found.iter().map(|(name, net)| (name.as_str(), *net)),
            tun,
        ))
    }

    /// The host's networks, and the kernel's reports of each change to its addresses and links: so
    /// that the rules follow at once, with no program run to look (ADR 0001, polling). Subscribed
    /// before the first list, so that no change falls in between.
    pub struct Networks {
        tun: String,
        handle: Handle,
        reports: UnboundedReceiver<(NetlinkMessage<RouteNetlinkMessage>, SocketAddr)>,
        pub(super) connection: JoinHandle<()>,
        /// The burst in hand, kept when `next` is dropped meanwhile: until when it settles, and
        /// whether reports of it were lost.
        quiet: Option<Instant>,
        lost: bool,
        /// A list over it didn't come in time: no longer to be relied on.
        stuck: bool,
    }

    impl Networks {
        pub fn watch(tun: &str) -> anyhow::Result<Self> {
            Self::watch_with(tun, None)
        }

        /// As [`watch`](Self::watch), and routes and rules too: another default gateway, for
        /// one, or the exit node's rules or table taken away.
        pub fn watch_with_routes(tun: &str) -> anyhow::Result<Self> {
            let mut groups = GROUPS.to_vec();
            groups.extend([
                MulticastGroup::Ipv4Route,
                MulticastGroup::Ipv6Route,
                MulticastGroup::Ipv4Rule,
                MulticastGroup::Ipv6Rule,
            ]);
            Self::subscribe(tun, &groups, None)
        }

        /// With a receive buffer of `buffer` bytes instead of the kernel's default.
        pub(super) fn watch_with(tun: &str, buffer: Option<usize>) -> anyhow::Result<Self> {
            Self::subscribe(tun, &GROUPS, buffer)
        }

        fn subscribe(
            tun: &str,
            groups: &[MulticastGroup],
            buffer: Option<usize>,
        ) -> anyhow::Result<Self> {
            let (mut connection, handle, reports) = rtnetlink::new_multicast_connection(groups)
                .context("subscribing to the kernel's reports of addresses and links")?;
            if let Some(size) = buffer {
                connection.socket_mut().socket_mut().set_rx_buf_sz(size)?;
            }
            Ok(Self {
                tun: tun.to_owned(),
                handle,
                reports,
                connection: tokio::spawn(connection),
                quiet: None,
                lost: false,
                stuck: false,
            })
        }

        /// The host's networks now: [`super::lan_subnets`]. If they don't come in time, the
        /// subscription is [`stuck`](Self::stuck).
        pub async fn subnets(&mut self) -> anyhow::Result<Vec<IpNet>> {
            let limit = super::PROGRAM_LIMIT;
            match tokio::time::timeout(limit, subnets(&self.handle, &self.tun)).await {
                Ok(nets) => nets,
                Err(_) => {
                    self.stuck = true;
                    anyhow::bail!("the kernel didn't list the host's networks within {limit:?}")
                }
            }
        }

        /// Whether a list over it failed for want of an answer: then take a new one.
        pub fn stuck(&self) -> bool {
            self.stuck
        }

        /// Waits for a report, then `settle` longer for the rest of its burst. `None` once the
        /// socket has ended. Cancel-safe: dropped, it keeps the reports it took for the next call.
        pub async fn next(&mut self, settle: std::time::Duration) -> Option<Report> {
            let quiet = match self.quiet {
                Some(quiet) => quiet,
                None => {
                    let first = self.reports.next().await?;
                    self.lost = kind(first) == Report::Lost;
                    *self.quiet.insert(Instant::now() + settle)
                }
            };
            while let Ok(Some(more)) = tokio::time::timeout_at(quiet, self.reports.next()).await {
                self.lost |= kind(more) == Report::Lost;
            }
            self.quiet = None;
            Some(if self.lost {
                Report::Lost
            } else {
                Report::Changed
            })
        }
    }

    impl Drop for Networks {
        fn drop(&mut self) {
            self.connection.abort();
        }
    }

    fn kind((message, _): (NetlinkMessage<RouteNetlinkMessage>, SocketAddr)) -> Report {
        match message.payload {
            NetlinkPayload::Overrun(_) => Report::Lost,
            _ => Report::Changed,
        }
    }
}

/// Only Linux has these.
#[cfg(not(target_os = "linux"))]
mod netlink {
    use anyhow::bail;
    use ipnet::IpNet;

    use super::Report;

    pub async fn lan_subnets(_tun: &str) -> anyhow::Result<Vec<IpNet>> {
        bail!("the host's networks are read on Linux only")
    }

    pub struct Networks;

    impl Networks {
        pub fn watch(_tun: &str) -> anyhow::Result<Self> {
            bail!("the host's networks are watched on Linux only")
        }

        pub fn watch_with_routes(_tun: &str) -> anyhow::Result<Self> {
            bail!("the host's networks are watched on Linux only")
        }

        pub async fn subnets(&mut self) -> anyhow::Result<Vec<IpNet>> {
            lan_subnets("").await
        }

        pub fn stuck(&self) -> bool {
            false
        }

        pub async fn next(&mut self, _settle: std::time::Duration) -> Option<Report> {
            None
        }
    }
}

pub(crate) async fn ip(args: &[&str]) -> anyhow::Result<()> {
    ip_output(args).await.map(|_| ())
}

/// What `ip` writes, as text.
pub(crate) async fn ip_output(args: &[&str]) -> anyhow::Result<String> {
    let out = output(Command::new("ip").args(args), None)
        .await
        .context("running ip")?;
    if !out.status.success() {
        bail!(
            "ip {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    /// Runs `ip` with `args`, which must succeed.
    fn ip(args: &str) {
        let ok = std::process::Command::new("ip")
            .args(args.split(' '))
            .status()
            .unwrap()
            .success();
        assert!(ok, "ip {args}");
    }

    #[cfg(target_os = "linux")]
    fn default_route() -> String {
        let out = std::process::Command::new("ip")
            .args(["-6", "route", "show", "default"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    #[cfg(target_os = "linux")]
    /// Router advertisements for `dev`, every second, with a lifetime of 4 s, until `stop`.
    fn advertise(dev: &str, stop: &std::sync::atomic::AtomicBool) {
        use std::sync::atomic::Ordering::Relaxed;
        // SAFETY: plain socket calls on a socket this function owns, with buffers that outlive
        // the calls.
        unsafe {
            let fd = libc::socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_ICMPV6);
            assert!(fd >= 0, "raw socket: {}", std::io::Error::last_os_error());
            let index = libc::if_nametoindex(std::ffi::CString::new(dev).unwrap().as_ptr());
            let hops: libc::c_int = 255;
            for (option, value) in [
                (libc::IPV6_MULTICAST_HOPS, hops),
                (libc::IPV6_MULTICAST_IF, index as libc::c_int),
            ] {
                let rc = libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    option,
                    (&raw const value).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                );
                assert_eq!(rc, 0, "setsockopt: {}", std::io::Error::last_os_error());
            }
            let mut to: libc::sockaddr_in6 = std::mem::zeroed();
            to.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            to.sin6_addr.s6_addr = "ff02::1".parse::<Ipv6Addr>().unwrap().octets();
            to.sin6_scope_id = index;
            // Type 134, hop limit 64, no flags, a router lifetime of 4 s; the kernel sums it.
            let advertisement = [134u8, 0, 0, 0, 64, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0];
            let mut failed = 0;
            while !stop.load(Relaxed) {
                let sent = libc::sendto(
                    fd,
                    advertisement.as_ptr().cast(),
                    advertisement.len(),
                    0,
                    (&raw const to).cast(),
                    size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                );
                // The first may go before the other end is up; later ones must not fail.
                if sent < 0 {
                    failed += 1;
                    let error = std::io::Error::last_os_error();
                    assert!(failed < 5, "sendto, {failed} times: {error}");
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            libc::close(fd);
        }
    }

    /// What decides whether `dev` takes router advertisements, for a failure's message.
    #[cfg(target_os = "linux")]
    fn state_of(dev: &str) -> String {
        let out = |args: &[&str]| {
            let out = std::process::Command::new("ip")
                .args(args)
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };
        let sysctl = |path: String| std::fs::read_to_string(path).unwrap_or_default();
        format!(
            "addresses {:?}, routes {:?}, accept_ra {:?}, forwarding {:?}",
            out(&["-6", "addr", "show", "dev", dev]),
            out(&["-6", "route", "show", "dev", dev]),
            sysctl(format!("{IPV6_CONF}/{dev}/accept_ra")).trim(),
            sysctl(format!("{IPV6_CONF}/{dev}/forwarding")).trim(),
        )
    }

    #[cfg(target_os = "linux")]
    /// Needs root: see the next test.
    #[test]
    #[ignore = "needs root, and its own process and network namespace"]
    fn router_advertisements_in_this_namespace() {
        use std::{
            sync::{Arc, atomic::AtomicBool, atomic::Ordering::Relaxed},
            time::{Duration, Instant},
        };
        if !crate::testing::own_process() {
            return;
        }
        ip("link set lo up");
        ip("link add tlra0 type veth peer name tlra1");
        let stop = Arc::new(AtomicBool::new(false));
        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let (moved_tx, moved_rx) = std::sync::mpsc::channel::<()>();
        let router = std::thread::spawn({
            let stop = stop.clone();
            move || {
                // SAFETY: unshare moves only this thread into a new network namespace; the
                // programs it starts are in it too.
                let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
                assert_eq!(rc, 0, "unshare: {}", std::io::Error::last_os_error());
                // SAFETY: no arguments, and it cannot fail.
                tid_tx.send(unsafe { libc::gettid() }).unwrap();
                moved_rx.recv().unwrap();
                ip("link set tlra1 addrgenmode none");
                ip("addr add fe80::1/64 dev tlra1 nodad");
                ip("link set tlra1 up");
                advertise("tlra1", &stop);
            }
        });
        ip(&format!("link set tlra1 netns {}", tid_rx.recv().unwrap()));
        moved_tx.send(()).unwrap();
        ip("link set tlra0 addrgenmode none");
        ip("addr add fe80::2/64 dev tlra0 nodad");
        ip("link set tlra0 up");
        let start = Instant::now();
        while !default_route().contains("via fe80::1") {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "no route from the advertisements: {}",
                state_of("tlra0")
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        enable_forwarding().unwrap();
        // Longer than the last advertisement's lifetime before forwarding went on.
        std::thread::sleep(Duration::from_secs(7));
        let route = default_route();
        stop.store(true, Relaxed);
        router.join().unwrap();
        assert!(
            route.contains("via fe80::1 dev tlra0"),
            "default route after 7 s: {route:?}; {}",
            state_of("tlra0")
        );
        let accept_ra = std::fs::read_to_string("/proc/sys/net/ipv6/conf/tlra0/accept_ra").unwrap();
        assert_eq!(accept_ra.trim(), "2");
    }

    /// Needs root: see the next test.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root, and its own process and network namespace"]
    fn already_forwarding_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        let accept_ra = "/proc/sys/net/ipv6/conf/tlra0/accept_ra";
        ip("link add tlra0 type veth peer name tlra1");
        std::fs::write(IPV6_FORWARDING, "1").unwrap();
        std::fs::write(accept_ra, "1").unwrap();
        enable_forwarding().unwrap();
        assert_eq!(std::fs::read_to_string(accept_ra).unwrap().trim(), "1");
    }

    /// A host that already forwards IPv6 keeps its `accept_ra`: there, 1 ignores advertisements,
    /// and 2 would take default routes that its owner chose not to.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root"]
    fn a_host_that_forwards_keeps_its_accept_ra() {
        crate::testing::in_own_namespace("host::tests::already_forwarding_in_this_namespace");
    }

    /// The tunnel takes no router advertisements, while other interfaces keep taking them once
    /// forwarding is on.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root"]
    fn the_tunnel_takes_no_router_advertisements() {
        crate::testing::in_own_namespace("host::tests::tunnel_advertisements_in_this_namespace");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by the_tunnel_takes_no_router_advertisements, in a namespace of its own"]
    async fn tunnel_advertisements_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        let accept_ra = |dev: &str| {
            std::fs::read_to_string(format!("{IPV6_CONF}/{dev}/accept_ra"))
                .unwrap()
                .trim()
                .to_owned()
        };
        std::fs::write(IPV6_FORWARDING, "0").unwrap();
        std::fs::write(format!("{IPV6_CONF}/default/accept_ra"), "1").unwrap();
        let _tun = crate::tun::Tun::open("tltun", false).unwrap();
        assert_eq!(accept_ra("tltun"), "1");
        configure(
            "tltun",
            1280,
            "100.64.0.9".parse().unwrap(),
            "fd7a:115c:a1e0::9".parse().unwrap(),
        )
        .await
        .unwrap();
        enable_forwarding().unwrap();
        assert_eq!(accept_ra("tltun"), "0");
        assert_eq!(accept_ra("default"), "2");
    }

    /// A host that gets its IPv6 default route from router advertisements keeps it once the
    /// exit node turns forwarding on.
    #[test]
    #[ignore = "needs root"]
    fn the_default_route_outlives_forwarding() {
        crate::testing::in_own_namespace("host::tests::router_advertisements_in_this_namespace");
    }

    /// The host's networks from the kernel are `ip`'s, and each change to them is reported.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root"]
    fn networks_follow_the_kernel() {
        crate::testing::in_own_namespace("host::tests::networks_in_this_namespace");
        crate::testing::in_own_namespace("host::tests::lost_reports_in_this_namespace");
    }

    #[cfg(target_os = "linux")]
    fn ip_subnets(tun: &str) -> Vec<IpNet> {
        let out = std::process::Command::new("ip")
            .args(["-o", "addr", "show"])
            .output()
            .unwrap();
        parse_subnets(&String::from_utf8_lossy(&out.stdout), tun)
    }

    #[cfg(target_os = "linux")]
    async fn reported(networks: &mut Networks) -> Report {
        tokio::time::timeout(
            Duration::from_secs(5),
            networks.next(Duration::from_millis(200)),
        )
        .await
        .expect("a report within 5 s")
        .expect("still subscribed")
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by networks_follow_the_kernel, in a namespace of its own"]
    async fn networks_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        ip("link add tlnet0 type veth peer name tlnet1");
        ip("link add tltun type veth peer name tltun1");
        ip("addr add 100.64.0.9/32 dev tltun");
        ip("addr add 192.0.2.77/32 dev tltun");
        // Down, and still listed.
        ip("addr add 203.0.113.10/24 dev tlnet0");
        ip("addr add 2001:db8:1::10/64 dev tlnet0 nodad");
        let net = |s: &str| s.parse::<IpNet>().unwrap();
        let lan = lan_subnets("tltun").await.unwrap();
        assert_eq!(lan, ip_subnets("tltun"));
        for there in [
            "127.0.0.0/8",
            "::1/128",
            "203.0.113.0/24",
            "2001:db8:1::/64",
        ] {
            assert!(lan.contains(&net(there)), "{there} in {lan:?}");
        }
        for not in ["192.0.2.77/32", "100.64.0.9/32"] {
            assert!(!lan.contains(&net(not)), "{not} in {lan:?}");
        }

        let mut networks = Networks::watch("tltun").unwrap();
        ip("addr add 198.51.100.7/32 dev tlnet0");
        assert_eq!(reported(&mut networks).await, Report::Changed);
        let lan = networks.subnets().await.unwrap();
        assert!(lan.contains(&net("198.51.100.7/32")), "{lan:?}");
        assert_eq!(lan, ip_subnets("tltun"));

        // A report taken by a `next` that is dropped while it settles is kept for the next call.
        ip("addr add 198.51.100.8/32 dev tlnet0");
        let dropped = tokio::time::timeout(
            Duration::from_millis(300),
            networks.next(Duration::from_secs(1)),
        )
        .await;
        assert!(dropped.is_err(), "settled before the time it was given");
        let kept = tokio::time::timeout(
            Duration::from_secs(2),
            networks.next(Duration::from_secs(1)),
        )
        .await
        .expect("the report taken before is lost");
        assert_eq!(kept, Some(Report::Changed));
        ip("addr del 198.51.100.8/32 dev tlnet0");
        assert_eq!(reported(&mut networks).await, Report::Changed);

        ip("addr del 198.51.100.7/32 dev tlnet0");
        assert_eq!(reported(&mut networks).await, Report::Changed);
        let lan = networks.subnets().await.unwrap();
        assert!(!lan.contains(&net("198.51.100.7/32")), "{lan:?}");

        for state in ["up", "down"] {
            ip(&format!("link set tlnet0 {state}"));
            assert_eq!(reported(&mut networks).await, Report::Changed, "{state}");
            // Up, the link may get more addresses, one report after the other.
            tokio::time::sleep(Duration::from_millis(500)).await;
            while let Ok(Some(_)) =
                tokio::time::timeout(Duration::from_millis(300), networks.next(Duration::ZERO))
                    .await
            {}
            assert_eq!(
                networks.subnets().await.unwrap(),
                ip_subnets("tltun"),
                "{state}"
            );
        }
    }

    /// Reports lost to a full buffer say so, and an ended subscription ends the reports.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by networks_follow_the_kernel, in a namespace of its own"]
    async fn lost_reports_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        ip("link add tlnet0 type veth peer name tlnet1");
        // As small a buffer as the kernel takes.
        let mut networks = Networks::watch_with("tltun", Some(1)).unwrap();
        // The test's one thread runs `ip` to its end, and the reports meanwhile fill the buffer.
        let batch: String = (0..300)
            .map(|i| format!("addr add 10.77.{}.{}/32 dev tlnet0\n", i / 200, i % 200 + 1))
            .collect();
        let mut add = std::process::Command::new("ip")
            .args(["-batch", "-"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut add.stdin.take().unwrap(), batch.as_bytes()).unwrap();
        assert!(add.wait().unwrap().success());
        assert_eq!(reported(&mut networks).await, Report::Lost);
        let lan = networks.subnets().await.unwrap();
        assert_eq!(
            lan.iter()
                .filter(|n| n.to_string().starts_with("10.77."))
                .count(),
            300
        );

        networks.connection.abort();
        let ended = tokio::time::timeout(Duration::from_secs(5), async {
            while networks.next(Duration::ZERO).await.is_some() {}
        })
        .await;
        assert!(ended.is_ok(), "reports still come after the socket ended");
    }

    #[tokio::test]
    async fn a_program_that_hangs_is_killed_and_named() {
        let started = std::time::Instant::now();
        let limit = Duration::from_millis(300);
        let e = output_within(Command::new("sleep").arg("30"), None, limit)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            e.to_string(),
            "sleep did not end within 0.3 s, and was killed"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        // One that ends in time, with what it was given.
        let out = output_within(Command::new("cat").arg("-"), Some(b"rules"), limit)
            .await
            .unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"rules");
    }

    #[test]
    fn only_interfaces_that_take_advertisements_are_changed() {
        let conf = tempfile::tempdir().unwrap();
        for (name, value) in [
            ("all", "1"),
            ("default", "1"),
            ("lo", "1"),
            ("eth0", "1"),
            ("eth1", "0"),
            ("wg0", "2"),
        ] {
            std::fs::create_dir(conf.path().join(name)).unwrap();
            std::fs::write(conf.path().join(name).join("accept_ra"), value).unwrap();
        }
        keep_router_advertisements(conf.path().to_str().unwrap()).unwrap();
        let read =
            |name: &str| std::fs::read_to_string(conf.path().join(name).join("accept_ra")).unwrap();
        let now: Vec<_> = ["all", "default", "lo", "eth0", "eth1", "wg0"]
            .map(read)
            .into();
        assert_eq!(now, ["1", "2", "1", "2", "0", "2"]);
    }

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
        assert_eq!(
            parse_ids("alice:x:1000:100:Alice:/home/alice:/bin/sh\n", "alice"),
            Some((1000, 100))
        );
        assert_eq!(parse_ids("alice:x:1000:100::/:/bin/sh", "bob"), None);
        for bad in ["", "-c", "a b", "a;b", "a:b", "a\nb"] {
            assert!(!is_user_name(bad), "{bad:?}");
        }
        assert!(is_user_name("alice.b-c_1@example.com"));
    }

    /// `ip -o addr show`'s list, as `lan_subnets` makes it.
    fn parse_subnets(text: &str, tun: &str) -> Vec<IpNet> {
        let addresses = text.lines().filter_map(|line| {
            let mut words = line.split_whitespace();
            let _index = words.next()?;
            let name = words.next()?;
            let family = words.next()?;
            let net: IpNet = words.next()?.parse().ok()?;
            matches!(family, "inet" | "inet6").then_some((name, net))
        });
        own_subnets(addresses, tun)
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
