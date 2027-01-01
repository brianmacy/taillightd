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

/// The first rule that matches: its action, the local user, and the names of the client's
/// variables that it accepts (`acceptEnv`). `None` means no.
///
/// `now` is in milliseconds since 1970. `uid_of` gives the number of a local user, if there is one of that name.
pub fn evaluate<'a>(
    policy: &'a SshPolicy,
    caller: &Caller,
    ssh_user: &str,
    now: i64,
    uid_of: impl Fn(&str) -> Option<u32>,
) -> Option<(&'a SshAction, String, &'a [String])> {
    policy.rules.iter().find_map(|rule| {
        let action = rule.action.as_ref()?;
        let expired = rule
            .rule_expires
            .is_some_and(|expires| expires.as_millisecond() < now);
        if expired || !rule.principals.iter().any(|p| matches(p, caller)) {
            return None;
        }
        if action.reject {
            return Some((action, String::new(), &[][..]));
        }
        Some((
            action,
            local_user(rule, ssh_user, &uid_of)?,
            &rule.accept_env[..],
        ))
    })
}

/// The longest name of a variable taken from a client: names are short (`LOGIN_NAME_MAX` is 256),
/// and a longer one would only keep the matching busy.
const LONGEST_NAME: usize = 256;

/// The client's variables that the rule's `accept` patterns let through, as Go's `filterEnv`:
/// a pattern is a name, or one with `*` (any characters) and `?` (one character). Whatever the
/// patterns, a name is refused that steers the dynamic linker, glibc or the resolver in the
/// user's processes, or that `su`'s PAM session may read as the login's own: the seat, terminal,
/// class and runtime folder that `pam_systemd` registers, and Kerberos's settings (#43); and those
/// that name files, folders or sockets to trust, as `TMPDIR`, `TZDIR`, `XAUTHORITY`, `SYSTEMD_*`,
/// or a `TZ` with a path (#49). And one
/// that has characters other than letters, digits, `_` and `-` (they would
/// break `su`'s list of names to keep), as is a value with a NUL.
pub fn accepted_env<'a>(
    accept: &[String],
    variables: &'a [(String, String)],
) -> Vec<&'a (String, String)> {
    variables
        .iter()
        .filter(|(name, value)| may_keep(name, value) && accepts(accept, name))
        .collect()
}

/// Whether a variable could be passed on by some rule: the checks of [`accepted_env`] that
/// don't depend on the rule's patterns, which the SSH server makes as the client sends it.
pub fn may_keep(name: &str, value: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let dangerous = upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("XDG_SESSION_")
        || upper.starts_with("KRB5")
        || upper.starts_with("SYSTEMD_")
        // A zone by its name, as `Europe/Berlin`, is read from the system's zones; an absolute
        // path, or one that climbs out of them, reads a file that the client names.
        || upper == "TZ" && (value.trim_start_matches(':').starts_with('/') || value.contains(".."))
        || [
            "XDG_SEAT",
            "XDG_VTNR",
            "XDG_RUNTIME_DIR",
            "GOTRACEBACK",
            "GCONV_PATH",
            "LOCPATH",
            "NLSPATH",
            "HOSTALIASES",
            "RES_OPTIONS",
            "GLIBC_TUNABLES",
            "TZDIR",
            "LOCALDOMAIN",
            "RESOLV_HOST_CONF",
            "TMPDIR",
            "DBUS_SYSTEM_BUS_ADDRESS",
            "DISPLAY",
            "XAUTHORITY",
        ]
        .contains(&upper.as_str());
    let plain = !name.is_empty()
        && name.len() <= LONGEST_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    plain && !value.contains('\0') && !dangerous
}

/// Whether one of the rule's patterns lets `name` through.
pub fn accepts(accept: &[String], name: &str) -> bool {
    accept.iter().any(|pattern| matches_pattern(pattern, name))
}

/// Whether `name` matches `pattern`, whose `*` stands for any characters and `?` for one. One
/// place to go back to, the latest `*`: linear in the name for each `*`, not exponential.
fn matches_pattern(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.as_bytes(), name.as_bytes());
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some((p, n));
            p += 1;
        } else if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if let Some((at, from)) = star {
            // The latest `*` takes one more character, and the rest of the pattern is tried again.
            p = at + 1;
            n = from + 1;
            star = Some((at, from + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&b| b == b'*')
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
        let (action, local, _) = evaluate(&policy, &caller, user, NOW, uid)?;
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

    #[test]
    fn patterns_match_as_go_s() {
        for (pattern, name, matches) in [
            ("LANG", "LANG", true),
            ("LANG", "LANGUAGE", false),
            ("LC_*", "LC_ALL", true),
            ("LC_*", "LC_", true),
            ("LC_*", "LANG", false),
            ("*", "ANYTHING", true),
            ("A?C", "ABC", true),
            ("A?C", "AC", false),
            ("*_*_X", "A_B_C_X", true),
            ("*_*_X", "A_B_C_Y", false),
            ("**", "", true),
            ("", "A", false),
        ] {
            assert_eq!(matches_pattern(pattern, name), matches, "{pattern} {name}");
        }
    }

    /// Many `*` and a long name that almost matches: done at once, not in exponential time.
    #[test]
    fn a_hostile_pattern_is_matched_quickly() {
        let pattern = "*a".repeat(30) + "b";
        let name = "a".repeat(256);
        let start = std::time::Instant::now();
        assert!(!matches_pattern(&pattern, &name));
        assert!(start.elapsed() < std::time::Duration::from_millis(100));
    }

    #[test]
    fn only_the_accepted_and_harmless_variables_go_through() {
        let pair = |n: &str, v: &str| (n.to_owned(), v.to_owned());
        let sent = [
            pair("LANG", "C.UTF-8"),
            pair("LC_ALL", "C"),
            pair("EDITOR", "vi"),
            pair("LD_PRELOAD", "/tmp/x.so"),
            pair("ld_library_path", "/tmp"),
            pair("GLIBC_TUNABLES", "x"),
            pair("XDG_SEAT", "seat0"),
            pair("XDG_VTNR", "1"),
            pair("XDG_SESSION_CLASS", "user"),
            pair("xdg_session_type", "x11"),
            pair("XDG_RUNTIME_DIR", "/tmp"),
            pair("KRB5CCNAME", "/tmp/cc"),
            pair("KRB5_CONFIG", "/tmp/k"),
            pair("XDG_CONFIG_HOME", "/home/a/.config"),
            pair("BAD,NAME", "x"),
            pair("NUL", "a\0b"),
            pair(&"L".repeat(257), "x"),
        ];
        let accept = |patterns: &[&str]| -> Vec<String> {
            let patterns: Vec<String> = patterns.iter().map(|p| p.to_string()).collect();
            accepted_env(&patterns, &sent)
                .into_iter()
                .map(|(name, _)| name.clone())
                .collect()
        };
        assert_eq!(accept(&["LANG", "LC_*"]), ["LANG", "LC_ALL"]);
        assert_eq!(
            accept(&["*"]),
            ["LANG", "LC_ALL", "EDITOR", "XDG_CONFIG_HOME"]
        );
        // The session's own names, as `pam_systemd` may read them, not even when named.
        assert_eq!(accept(&["XDG_*", "KRB5*"]), ["XDG_CONFIG_HOME"]);
        assert!(accept(&[]).is_empty());
    }

    /// Names that root's `su`, PAM or libc may read as files, folders or sockets to trust, and a
    /// `TZ` that names a file, don't go through even with `*` (#49).
    #[test]
    fn names_that_point_at_files_are_refused() {
        let pair = |n: &str, v: &str| (n.to_owned(), v.to_owned());
        let sent = [
            pair("TZ", "Europe/Berlin"),
            pair("TZ", ":/tmp/zone"),
            pair("TZ", "UTC"),
            pair("TZ", "../../tmp/zone"),
            pair("TZDIR", "/tmp"),
            pair("LOCALDOMAIN", "evil.example"),
            pair("RESOLV_HOST_CONF", "/tmp/h"),
            pair("TMPDIR", "/tmp/x"),
            pair("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/tmp/bus"),
            pair("SYSTEMD_PAGER", "sh"),
            pair("systemd_log_level", "debug"),
            pair("DISPLAY", ":0"),
            pair("XAUTHORITY", "/tmp/xa"),
        ];
        let kept: Vec<(&str, &str)> = accepted_env(&["*".into()], &sent)
            .into_iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        assert_eq!(kept, [("TZ", "Europe/Berlin"), ("TZ", "UTC")]);
    }

    #[test]
    fn the_rule_s_accepted_variables_come_with_its_action() {
        let mut with_env = rule(alice(), &[("*", "=")], accept());
        with_env.accept_env = vec!["LC_*".into()];
        let policy = SshPolicy {
            rules: vec![with_env],
        };
        let caller = Caller {
            stable_id: "n1".into(),
            ip: "100.64.0.7".parse().unwrap(),
            login: "alice@example.com".into(),
        };
        let (_, local, accept) = evaluate(&policy, &caller, "alice", NOW, uid).unwrap();
        assert_eq!(
            (local.as_str(), accept),
            ("alice", &["LC_*".to_owned()][..])
        );
    }
}
