//! The kernel's part of forwarding: NAT out to the internet, the exit node's "guest Wi-Fi" rule,
//! and MSS clamping, as one nftables table that is replaced as a whole.

use std::{
    net::{Ipv4Addr, Ipv6Addr},
    process::Stdio,
};

use anyhow::{Context, bail};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use tokio::{io::AsyncWriteExt, process::Command};

/// Our own table. Nothing else of the ruleset is touched.
pub const TABLE: &str = "taillightd";

/// Never reached through the exit node's default route, even if they are the host's own: Go's
/// `removeFromDefaultRoute` (private and link-local ranges, multicast, the tailnet's own ranges).
pub const NEVER_V4: [&str; 6] = [
    "192.168.0.0/16",
    "172.16.0.0/12",
    "10.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "100.64.0.0/10",
];
pub const NEVER_V6: [&str; 3] = ["fe80::/10", "ff00::/8", "fd7a:115c:a1e0::/48"];

/// What the table is built from.
#[derive(Debug, Clone, PartialEq)]
pub struct Rules {
    pub tun: String,
    /// This node's tailnet addresses: the only local ones clients reach through the tunnel.
    pub self_v4: Ipv4Addr,
    pub self_v6: Ipv6Addr,
    /// Subnets of the host's interfaces, which a default route must not reach (Go's
    /// `shrinkDefaultRoute`).
    pub lan: Vec<IpNet>,
    /// Subnets this node offers: reachable even where they overlap the blocked ones.
    pub offered: Vec<IpNet>,
    pub clamp_mss: bool,
    /// Where the SSH service listens, if there is one: clients' port 22 is redirected there.
    pub ssh_port: Option<u16>,
}

impl Rules {
    /// The ruleset for `nft -f`: one transaction that replaces our table.
    pub fn ruleset(&self) -> String {
        let tun = &self.tun;
        let never_v4 = NEVER_V4.iter().map(|net| net.parse::<Ipv4Net>().unwrap());
        let never_v6 = NEVER_V6.iter().map(|net| net.parse::<Ipv6Net>().unwrap());
        let blocked_v4 = set(never_v4.chain(v4(&self.lan)));
        let blocked_v6 = set(never_v6.chain(v6(&self.lan)));
        let offered = format!(
            "{}{}",
            elements("offered_v4", "ipv4_addr", v4(&self.offered)),
            elements("offered_v6", "ipv6_addr", v6(&self.offered)),
        );
        let (self_v4, self_v6) = (self.self_v4, self.self_v6);
        let clamp = if self.clamp_mss {
            format!(
                "\t\tiifname \"{tun}\" tcp flags syn tcp option maxseg size set rt mtu\n\
                 \t\toifname \"{tun}\" tcp flags syn tcp option maxseg size set rt mtu\n"
            )
        } else {
            String::new()
        };

        let ssh = match self.ssh_port {
            Some(port) => format!(
                "\tchain prerouting {{\n\
                 \t\ttype nat hook prerouting priority dstnat; policy accept;\n\
                 \t\tiifname \"{tun}\" ip daddr {self_v4} tcp dport 22 redirect to :{port}\n\
                 \t\tiifname \"{tun}\" ip6 daddr {self_v6} tcp dport 22 redirect to :{port}\n\
                 \t}}\n"
            ),
            None => String::new(),
        };

        // `add` then `delete` makes the delete safe when the table does not exist yet.
        format!(
            "add table inet {TABLE}\n\
             delete table inet {TABLE}\n\
             table inet {TABLE} {{\n\
             \tset blocked_v4 {{\n\t\ttype ipv4_addr; flags interval; auto-merge\n\t\telements = {{ {blocked_v4} }}\n\t}}\n\
             \tset blocked_v6 {{\n\t\ttype ipv6_addr; flags interval; auto-merge\n\t\telements = {{ {blocked_v6} }}\n\t}}\n\
             {offered}\
             {ssh}\
             \tchain input {{\n\
             \t\ttype filter hook input priority filter; policy accept;\n\
             \t\tiifname \"{tun}\" ip daddr {self_v4} accept\n\
             \t\tiifname \"{tun}\" ip6 daddr {self_v6} accept\n\
             \t\tiifname \"{tun}\" ip daddr @offered_v4 accept\n\
             \t\tiifname \"{tun}\" ip6 daddr @offered_v6 accept\n\
             \t\tiifname \"{tun}\" ip daddr @blocked_v4 drop\n\
             \t\tiifname \"{tun}\" ip6 daddr @blocked_v6 drop\n\
             \t}}\n\
             \tchain forward {{\n\
             \t\ttype filter hook forward priority filter; policy accept;\n\
             {clamp}\
             \t\tiifname \"{tun}\" ip daddr @offered_v4 accept\n\
             \t\tiifname \"{tun}\" ip6 daddr @offered_v6 accept\n\
             \t\tiifname \"{tun}\" ip daddr @blocked_v4 drop\n\
             \t\tiifname \"{tun}\" ip6 daddr @blocked_v6 drop\n\
             \t}}\n\
             \tchain postrouting {{\n\
             \t\ttype nat hook postrouting priority srcnat; policy accept;\n\
             \t\tiifname \"{tun}\" oifname != \"{tun}\" masquerade\n\
             \t}}\n\
             }}\n"
        )
    }

    pub async fn apply(&self) -> anyhow::Result<()> {
        nft(&self.ruleset())
            .await
            .context("installing the nftables table")
    }
}

/// Take our table away. Connections already tracked keep their NAT state in conntrack, so a
/// restart that puts the table back soon does not cut them.
pub async fn remove() -> anyhow::Result<()> {
    nft(&format!(
        "add table inet {TABLE}\ndelete table inet {TABLE}\n"
    ))
    .await
}

fn v4(nets: &[IpNet]) -> impl Iterator<Item = Ipv4Net> + '_ {
    nets.iter().filter_map(|net| match net {
        IpNet::V4(net) => Some(*net),
        IpNet::V6(_) => None,
    })
}

fn v6(nets: &[IpNet]) -> impl Iterator<Item = Ipv6Net> + '_ {
    nets.iter().filter_map(|net| match net {
        IpNet::V6(net) => Some(*net),
        IpNet::V4(_) => None,
    })
}

/// A named set; nft refuses an empty `elements = { }`, so that line is left out then.
fn elements<N: std::fmt::Display>(name: &str, ty: &str, nets: impl Iterator<Item = N>) -> String {
    let nets = set(nets);
    let elements = if nets.is_empty() {
        String::new()
    } else {
        format!("\t\telements = {{ {nets} }}\n")
    };
    format!("\tset {name} {{\n\t\ttype {ty}; flags interval; auto-merge\n{elements}\t}}\n")
}

fn set<N: std::fmt::Display>(nets: impl Iterator<Item = N>) -> String {
    nets.map(|net| net.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

async fn nft(ruleset: &str) -> anyhow::Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("running nft")?;
    let mut stdin = child.stdin.take().expect("piped");
    stdin.write_all(ruleset.as_bytes()).await?;
    drop(stdin);
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!("nft: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Rules {
        Rules {
            tun: "taillight0".into(),
            self_v4: "100.64.0.9".parse().unwrap(),
            self_v6: "fd7a:115c:a1e0::9".parse().unwrap(),
            lan: vec![
                "203.0.113.0/24".parse().unwrap(),
                "2001:db8::/64".parse().unwrap(),
            ],
            offered: vec!["192.168.7.0/24".parse().unwrap()],
            clamp_mss: true,
            ssh_port: Some(5253),
        }
    }

    #[test]
    fn the_ruleset_has_go_s_exit_node_rules() {
        let ruleset = rules().ruleset();
        for expected in [
            "elements = { 192.168.0.0/16, 172.16.0.0/12, 10.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 100.64.0.0/10, 203.0.113.0/24 }",
            "elements = { fe80::/10, ff00::/8, fd7a:115c:a1e0::/48, 2001:db8::/64 }",
            "iifname \"taillight0\" ip daddr 100.64.0.9 accept",
            "set offered_v4 {\n\t\ttype ipv4_addr; flags interval; auto-merge\n\t\telements = { 192.168.7.0/24 }",
            "set offered_v6 {\n\t\ttype ipv6_addr; flags interval; auto-merge\n\t}",
            "iifname \"taillight0\" ip daddr @offered_v4 accept\n\t\tiifname \"taillight0\" ip6 daddr @offered_v6 accept\n\t\tiifname \"taillight0\" ip daddr @blocked_v4 drop",
            "iifname \"taillight0\" ip6 daddr fd7a:115c:a1e0::9 accept",
            "iifname \"taillight0\" oifname != \"taillight0\" masquerade",
            "iifname \"taillight0\" ip daddr 100.64.0.9 tcp dport 22 redirect to :5253",
            "oifname \"taillight0\" tcp flags syn tcp option maxseg size set rt mtu",
        ] {
            assert!(ruleset.contains(expected), "{expected}\n{ruleset}");
        }
    }

    #[test]
    fn clamping_and_ssh_can_be_left_out() {
        let ruleset = Rules {
            clamp_mss: false,
            ssh_port: None,
            ..rules()
        }
        .ruleset();
        assert!(!ruleset.contains("redirect"));
        assert!(!ruleset.contains("maxseg"));
    }

    /// The real nft accepts the ruleset. Needs root and nftables: run in the bench with
    /// `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "needs root and nftables"]
    async fn nft_accepts_the_ruleset() {
        rules().apply().await.unwrap();
        rules().apply().await.unwrap();
        remove().await.unwrap();
        remove().await.unwrap();
    }
}
