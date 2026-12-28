//! The machine's names while it uses an exit node (ADR 0002, 8): with systemd-resolved, the TUN's
//! link gets `exit_node.resolvers` and the routing domain `~.`, so that names are looked up through
//! the exit node, and those of a domain that another link names (the LAN's own) by that link.

use std::net::IpAddr;

use anyhow::{Context, bail};
use tokio::process::Command;

/// Where systemd-resolved listens for its own programs: there while it runs.
const RESOLVED: &str = "/run/systemd/resolve/io.systemd.Resolve";

/// Whether systemd-resolved runs here.
pub fn resolved_runs() -> bool {
    std::path::Path::new(RESOLVED).exists()
}

/// The TUN's link looks names up with `resolvers`, for every domain that no other link names.
pub async fn take(tun: &str, resolvers: &[IpAddr]) -> anyhow::Result<()> {
    let resolvers: Vec<String> = resolvers.iter().map(IpAddr::to_string).collect();
    let mut dns = vec!["dns", tun];
    dns.extend(resolvers.iter().map(String::as_str));
    resolvectl(&dns).await?;
    resolvectl(&["domain", tun, "~."]).await?;
    resolvectl(&["default-route", tun, "true"]).await?;
    Ok(())
}

/// The TUN's link's resolvers and domains taken away, if the link is there: without it,
/// systemd-resolved has forgotten them.
pub async fn give_back(tun: &str) -> anyhow::Result<()> {
    if !crate::tun::has_link(tun) || !resolved_runs() {
        return Ok(());
    }
    resolvectl(&["revert", tun]).await
}

/// The links other than `tun` that have `~.` too, by `resolvectl domain`: names are looked up by
/// them as well as through the exit node then.
pub async fn others_with_all(tun: &str) -> anyhow::Result<Vec<String>> {
    let listed = resolvectl_output(&["domain"]).await?;
    Ok(with_all(&listed, tun))
}

/// The links of `resolvectl domain`'s output, other than `tun`, with `~.`; `Global` for the global
/// setting.
fn with_all(listed: &str, tun: &str) -> Vec<String> {
    listed
        .lines()
        .filter_map(|line| {
            let (link, domains) = line.split_once(':')?;
            domains
                .split_whitespace()
                .any(|domain| domain == "~.")
                .then(|| {
                    // `Link 2 (eth0)`, or `Global`.
                    match link.split_once('(') {
                        Some((_, name)) => name.trim_end_matches(')').to_owned(),
                        None => link.trim().to_owned(),
                    }
                })
        })
        .filter(|name| name != tun)
        .collect()
}

async fn resolvectl(args: &[&str]) -> anyhow::Result<()> {
    resolvectl_output(args).await.map(|_| ())
}

async fn resolvectl_output(args: &[&str]) -> anyhow::Result<String> {
    let out = crate::host::output(Command::new("resolvectl").args(args), None)
        .await
        .context("running resolvectl")?;
    if !out.status.success() {
        bail!(
            "resolvectl {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `resolvectl domain`'s lines: the links with `~.`, the TUN's own left out.
    #[test]
    fn links_with_all_domains() {
        let listed =
            "Global:\nLink 2 (eth0): lan ~.\nLink 3 (wlan0): home\nLink 9 (taillight0): ~.\n";
        assert_eq!(with_all(listed, "taillight0"), ["eth0"]);
        assert_eq!(with_all("Global: ~. corp\n", "taillight0"), ["Global"]);
        // Only `~.` itself: `~lan` is the LAN's own.
        assert!(with_all("Link 2 (eth0): ~lan\n", "taillight0").is_empty());
        assert!(with_all("", "taillight0").is_empty());
    }
}
