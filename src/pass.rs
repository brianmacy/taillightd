//! Passes through another firewall. One that Docker, ufw or an admin set up with iptables drops
//! what it does not know, whatever our own table accepts. So we put a few rules of our own at
//! the top of its chains, as Go's `tailscaled` does, but only for what an exit node needs.

use std::io::ErrorKind;

use anyhow::{Context, bail};
use tokio::process::Command;

/// IPv4's and IPv6's rules. Both print and take rules alike.
const PROGRAMS: [&str; 2] = ["iptables", "ip6tables"];
/// Marks our rules, so that they are found again.
const MARK: [&str; 4] = ["-m", "comment", "--comment", "taillightd"];

/// What has to get through.
#[derive(Debug, Clone)]
pub struct Passes {
    pub tun: String,
    /// WireGuard's port, unless it changes with each start.
    pub udp_port: Option<u16>,
    /// The TCP ports that are open to the tailnet: the peer API's and SSH's.
    pub tcp_ports: Vec<u16>,
}

impl Passes {
    /// Each rule as its chain and the rest, written as `iptables -S` prints it.
    fn rules(&self) -> Vec<(&'static str, Vec<String>)> {
        let tun = &self.tun;
        let mut rules = vec![
            ("FORWARD", format!("-i {tun}")),
            (
                "FORWARD",
                format!("-o {tun} -m conntrack --ctstate RELATED,ESTABLISHED"),
            ),
        ];
        if let Some(port) = self.udp_port {
            rules.push(("INPUT", format!("-p udp -m udp --dport {port}")));
        }
        for port in &self.tcp_ports {
            rules.push(("INPUT", format!("-i {tun} -p tcp -m tcp --dport {port}")));
        }
        rules
            .into_iter()
            .map(|(chain, what)| {
                let words = what.split(' ').chain(MARK).chain(["-j", "ACCEPT"]);
                (chain, words.map(str::to_owned).collect())
            })
            .collect()
    }

    /// The rules that `listing` (of `iptables -S`) lacks: none where no other firewall filters.
    fn missing(&self, listing: &str) -> Vec<(&'static str, Vec<String>)> {
        if !filters(listing) {
            return Vec::new();
        }
        let there = |(chain, rule): &(&str, Vec<String>)| {
            let line = format!("-A {chain} {}", rule.join(" "));
            listing.lines().any(|l| l.trim() == line)
        };
        let mut missing = self.rules();
        missing.retain(|rule| !there(rule));
        missing
    }

    /// Puts in what is missing, also after the other firewall threw it out.
    pub async fn apply(&self) -> anyhow::Result<()> {
        for program in PROGRAMS {
            let Some(listing) = run(program, &["-S"]).await? else {
                continue;
            };
            for (chain, rule) in self.missing(&listing) {
                let mut args = vec!["-I", chain, "1"];
                args.extend(rule.iter().map(String::as_str));
                run(program, &args).await?;
                tracing::info!(
                    program,
                    chain,
                    rule = rule.join(" "),
                    "let through another firewall"
                );
            }
        }
        Ok(())
    }
}

/// Whether iptables or ip6tables keeps its rules apart from nf_tables, where nf_tables' notifications don't see
/// them change. Asked once, at the start.
pub async fn legacy() -> bool {
    for program in PROGRAMS {
        if let Ok(out) = crate::host::output(Command::new(program).arg("-V"), None).await
            && String::from_utf8_lossy(&out.stdout).contains("legacy")
        {
            return true;
        }
    }
    false
}

/// Takes all our rules away.
pub async fn remove() -> anyhow::Result<()> {
    for program in PROGRAMS {
        let Some(listing) = run(program, &["-S"]).await? else {
            continue;
        };
        for rule in listing.lines().filter(|line| is_ours(line)) {
            let mut args = vec!["-D"];
            args.extend(rule.split_whitespace().skip(1));
            run(program, &args).await?;
        }
    }
    Ok(())
}

fn is_ours(line: &str) -> bool {
    line.starts_with("-A ") && line.contains(&MARK.join(" "))
}

/// Whether anything but us filters what comes in or is forwarded.
fn filters(listing: &str) -> bool {
    listing.lines().any(|line| {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["-P", "INPUT" | "FORWARD", policy, ..] => *policy != "ACCEPT",
            ["-A", "INPUT" | "FORWARD", ..] => !is_ours(line),
            _ => false,
        }
    })
}

/// The program's output, or `None` where it is not installed or the kernel has no table for it: then
/// nothing filters with it.
async fn run(program: &str, args: &[&str]) -> anyhow::Result<Option<String>> {
    // `-w` waits for others that change the rules at the same moment.
    let out = match crate::host::output(Command::new(program).arg("-w").args(args), None).await {
        Ok(out) => out,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("running {program}")),
    };
    if !out.status.success() {
        let error = String::from_utf8_lossy(&out.stderr);
        // iptables-legacy on a kernel without that table: nothing can filter there.
        if error.contains("Table does not exist") {
            return Ok(None);
        }
        bail!("{program} {}: {}", args.join(" "), error.trim());
    }
    Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `iptables -S` on a host with Docker.
    const DOCKER: &str = "\
-P INPUT ACCEPT
-P FORWARD DROP
-P OUTPUT ACCEPT
-N DOCKER
-N DOCKER-USER
-A FORWARD -j DOCKER-USER
-A FORWARD -o docker0 -j DOCKER
";

    fn passes() -> Passes {
        Passes {
            tun: "taillight0".into(),
            udp_port: Some(41641),
            tcp_ports: vec![5252],
        }
    }

    #[test]
    fn without_another_firewall_nothing_is_added() {
        let open = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT DROP\n";
        assert!(passes().missing(open).is_empty());
        let ours = format!(
            "{open}-A FORWARD -i taillight0 {} -j ACCEPT\n",
            MARK.join(" ")
        );
        assert!(passes().missing(&ours).is_empty());
    }

    #[test]
    fn what_docker_drops_gets_through_once() {
        let missing = passes().missing(DOCKER);
        let lines: Vec<String> = missing
            .iter()
            .map(|(chain, rule)| format!("-A {chain} {}", rule.join(" ")))
            .collect();
        assert_eq!(
            lines[..2],
            [
                "-A FORWARD -i taillight0 -m comment --comment taillightd -j ACCEPT",
                "-A FORWARD -o taillight0 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment taillightd -j ACCEPT",
            ]
        );
        assert_eq!(lines.len(), 4);
        let with_two = format!("{DOCKER}{}\n{}\n", lines[0], lines[3]);
        assert_eq!(passes().missing(&with_two), missing[1..3]);
    }

    #[test]
    fn ports_that_change_or_are_not_used_are_not_opened() {
        let passes = Passes {
            udp_port: None,
            tcp_ports: vec![],
            ..passes()
        };
        assert!(
            passes
                .missing(DOCKER)
                .iter()
                .all(|(chain, _)| *chain == "FORWARD")
        );
    }

    /// The real iptables takes the rules, prints them as we expect, and gives them back. In a network
    /// namespace of its own, as it sets the FORWARD policy to DROP, which the machine's would keep.
    #[test]
    #[ignore = "needs root and iptables, and adds a namespace: only in a throwaway Linux"]
    fn iptables_takes_the_rules() {
        crate::testing::in_own_namespace("pass::tests::iptables_in_this_namespace");
    }

    #[tokio::test]
    #[ignore = "run by iptables_takes_the_rules, in a namespace of its own"]
    async fn iptables_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        for program in PROGRAMS {
            run(program, &["-P", "FORWARD", "DROP"])
                .await
                .unwrap()
                .expect("iptables is installed");
        }
        passes().apply().await.unwrap();
        for program in PROGRAMS {
            let listing = run(program, &["-S"]).await.unwrap().unwrap();
            assert!(passes().missing(&listing).is_empty(), "{listing}");
            assert_eq!(listing.lines().filter(|l| is_ours(l)).count(), 4);
        }
        // Thrown out by the other firewall, and put back.
        run("iptables", &["-F", "FORWARD"]).await.unwrap();
        passes().apply().await.unwrap();
        let listing = run("iptables", &["-S"]).await.unwrap().unwrap();
        assert!(passes().missing(&listing).is_empty(), "{listing}");
        remove().await.unwrap();
        for program in PROGRAMS {
            let listing = run(program, &["-S"]).await.unwrap().unwrap();
            assert!(!listing.contains("taillightd"), "{listing}");
        }
    }
}
