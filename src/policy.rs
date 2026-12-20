//! Which SSH connections the tailnet's policy allows, and as which local user: Go's `evalSSHPolicy`.

use std::net::IpAddr;

use tailscale::{SshAction, SshPolicy, SshPrincipal, SshRule};

/// Who connects.
#[derive(Debug, Clone)]
pub struct Caller {
    pub stable_id: String,
    pub ip: IpAddr,
    /// The login name of the node's owner.
    pub login: String,
}

/// The first rule that matches: its action, and the local user. `None` means no.
///
/// `now` is in milliseconds since 1970. `uid_of` gives the number of a local user, if there is one of that name.
pub fn evaluate<'a>(
    policy: &'a SshPolicy,
    caller: &Caller,
    ssh_user: &str,
    now: i64,
    uid_of: impl Fn(&str) -> Option<u32>,
) -> Option<(&'a SshAction, String)> {
    policy.rules.iter().find_map(|rule| {
        let action = rule.action.as_ref()?;
        let expired = rule
            .rule_expires
            .is_some_and(|expires| expires.as_millisecond() < now);
        if expired || !rule.principals.iter().any(|p| matches(p, caller)) {
            return None;
        }
        if action.reject {
            return Some((action, String::new()));
        }
        Some((action, local_user(rule, ssh_user, &uid_of)?))
    })
}

fn matches(principal: &SshPrincipal, caller: &Caller) -> bool {
    principal.any
        || (!principal.node.is_empty() && principal.node == caller.stable_id)
        || principal.node_ip.parse() == Ok(caller.ip)
        || (!principal.user_login.is_empty() && principal.user_login == caller.login)
}

fn local_user(
    rule: &SshRule,
    ssh_user: &str,
    uid_of: impl Fn(&str) -> Option<u32>,
) -> Option<String> {
    let mapped = rule
        .ssh_users
        .get(ssh_user)
        .or_else(|| rule.ssh_users.get("*"))?;
    match mapped.as_str() {
        "" => None,
        // `=` is `autogroup:nonroot`: any user but root, whatever root is called here.
        "=" => (uid_of(ssh_user)? != 0).then(|| ssh_user.to_owned()),
        name => Some(name.to_owned()),
    }
}

/// Fills in the variables of a URL that asks control to decide.
pub fn expand(url: &str, variables: &[(&str, &str)]) -> String {
    // The longer names first, or `$SRC_NODE_IP` would be taken for one that it starts with.
    let mut variables = variables.to_vec();
    variables.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
    variables.iter().fold(url.to_owned(), |url, (name, value)| {
        let value: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
        url.replace(&format!("${name}"), &value)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Some time in 2027.
    const NOW: i64 = 1_800_000_000_000;

    fn rule(principal: SshPrincipal, users: &[(&str, &str)], action: SshAction) -> SshRule {
        SshRule {
            principals: vec![principal],
            ssh_users: users
                .iter()
                .map(|(from, to)| (from.to_string(), to.to_string()))
                .collect(),
            action: Some(action),
            ..Default::default()
        }
    }

    fn alice() -> SshPrincipal {
        SshPrincipal {
            user_login: "alice@example.com".into(),
            ..Default::default()
        }
    }

    fn accept() -> SshAction {
        SshAction {
            accept: true,
            ..Default::default()
        }
    }

    fn uid(name: &str) -> Option<u32> {
        match name {
            "root" | "toor" => Some(0),
            "alice" => Some(1000),
            _ => None,
        }
    }

    /// The local user that `login` gets as `user`, if any.
    fn gets(rules: Vec<SshRule>, login: &str, user: &str) -> Option<String> {
        let caller = Caller {
            stable_id: "n1".into(),
            ip: "100.64.0.7".parse().unwrap(),
            login: login.into(),
        };
        let policy = SshPolicy { rules };
        let (action, local) = evaluate(&policy, &caller, user, NOW, uid)?;
        (!action.reject).then_some(local)
    }

    #[test]
    fn nonroot_means_any_user_but_root() {
        let rules = || vec![rule(alice(), &[("*", "="), ("root", "")], accept())];
        assert_eq!(
            gets(rules(), "alice@example.com", "alice").unwrap(),
            "alice"
        );
        for user in ["root", "toor", "nobody-here"] {
            assert_eq!(gets(rules(), "alice@example.com", user), None, "{user}");
        }
        assert_eq!(gets(rules(), "bob@example.com", "alice"), None);
        // Nor does `*` let root in when the policy has no entry for it.
        let only_star = vec![rule(alice(), &[("*", "=")], accept())];
        assert_eq!(gets(only_star, "alice@example.com", "root"), None);
    }

    #[test]
    fn root_only_where_the_policy_names_it() {
        let rules = vec![rule(alice(), &[("root", "root")], accept())];
        assert_eq!(
            gets(rules.clone(), "alice@example.com", "root").unwrap(),
            "root"
        );
        assert_eq!(gets(rules, "alice@example.com", "alice"), None);
    }

    #[test]
    fn the_first_rule_that_matches_decides() {
        let reject = SshAction {
            reject: true,
            ..Default::default()
        };
        let mut rules = vec![
            rule(alice(), &[], reject),
            rule(alice(), &[("*", "=")], accept()),
        ];
        assert_eq!(gets(rules.clone(), "alice@example.com", "alice"), None);
        rules[0].rule_expires = Some("2026-01-01T00:00:00Z".parse().unwrap());
        assert!(gets(rules.clone(), "alice@example.com", "alice").is_some());
        rules[1].action = None;
        assert_eq!(gets(rules, "alice@example.com", "alice"), None);
    }

    #[test]
    fn empty_rules_and_principals_match_nobody() {
        assert_eq!(gets(vec![], "", "alice"), None);
        let nobody = rule(SshPrincipal::default(), &[("*", "=")], accept());
        assert_eq!(gets(vec![nobody], "", "alice"), None);
    }

    #[test]
    fn nodes_match_by_id_and_address() {
        for principal in [
            SshPrincipal {
                node: "n1".into(),
                ..Default::default()
            },
            SshPrincipal {
                node_ip: "100.64.0.7".into(),
                ..Default::default()
            },
            SshPrincipal {
                any: true,
                ..Default::default()
            },
        ] {
            let rules = vec![rule(principal, &[("*", "=")], accept())];
            assert!(gets(rules, "tagged-devices", "alice").is_some());
        }
    }

    #[test]
    fn variables_are_filled_in_and_escaped() {
        let url = "https://unused/a/$SRC_NODE_ID/$SRC_NODE_IP?u=$SSH_USER";
        let filled = expand(
            url,
            &[
                ("SRC_NODE_I", "x"),
                ("SRC_NODE_IP", "fd7a::1"),
                ("SRC_NODE_ID", "7"),
                ("SSH_USER", "a&b=c"),
            ],
        );
        assert_eq!(filled, "https://unused/a/7/fd7a%3A%3A1?u=a%26b%3Dc");
    }
}
