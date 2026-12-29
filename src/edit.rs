//! `taillightd exit-node use` and `off`: the settings file changed in its exit node only, with its
//! comments and the rest of its text as they were.

use anyhow::{Context, bail};

use crate::config::Config;

/// The settings, changed, and what was changed besides `use`, for the command to say.
#[derive(Debug, PartialEq, Eq)]
pub struct Edited {
    pub text: String,
    pub notes: Vec<&'static str>,
}

/// Written beside `use: none`, so that the machine doesn't start offering itself.
pub const OFFER_WRITTEN: &str =
    "`offer: false` written, so that this machine doesn't start offering itself as an exit node";
/// `offer: true` changed for `use`, as a machine doesn't offer itself and use another at once.
pub const OFFER_CHANGED: &str =
    "`offer: true` changed to `offer: false`: this machine no longer offers itself as an exit node";
/// The old `exit_node: true` replaced for `use`.
pub const OLD_FORM_REPLACED: &str =
    "`exit_node: true` replaced: this machine no longer offers itself as an exit node";
/// No `exit_node` written, which offers by default, and one added for `use`.
pub const NO_LONGER_OFFERING: &str = "this machine no longer offers itself as an exit node";

/// The settings text with `exit_node.use` set to `node`, the exit nodes in the order they are
/// tried, or, with `None`, with no exit node used:
/// `use` taken out, and `offer: false` written where `offer` isn't, as a node that uses none would
/// offer itself by default; an `offer` that is written stays. For `use`, `offer: true` becomes
/// `false`. The result is checked as `taillightd check` does.
pub fn exit_node_use(text: &str, node: Option<&[String]>) -> anyhow::Result<Edited> {
    let mut notes = Vec::new();
    if let Some(node) = node
        && (node.is_empty() || node.iter().any(|name| name.trim().is_empty()))
    {
        bail!("no exit node named");
    }
    if let Some(node) = node
        && let Err(why) = taillight_exitnodes::validate(&trimmed(Some(node)))
    {
        bail!("{why}");
    }
    // Settings that already do as asked stay as they are: `off` doesn't stop a machine offering.
    if let Ok(config) = Config::parse(text)
        && config.exit_node.use_nodes == trimmed(node)
    {
        return Ok(Edited {
            text: text.to_owned(),
            notes,
        });
    }
    let lines: Vec<&str> = text.lines().collect();
    let key = lines.iter().position(|line| is_key(line, "exit_node"));
    let mut out: Vec<String> = lines.iter().map(|line| (*line).to_owned()).collect();
    match key {
        None => {
            if let Some(node) = node {
                out.push("exit_node:".into());
                out.push(format!("  use: {}", use_value(node)));
                notes.push(NO_LONGER_OFFERING);
            }
        }
        Some(at) => {
            let value = lines[at]["exit_node:".len()..].trim();
            let value = value.split(" #").next().unwrap_or("").trim();
            if !value.is_empty() {
                if value.starts_with('{') {
                    bail!("exit_node is written as {{ ... }}: change it in the file itself");
                }
                // The old `exit_node: true` or `false`: offering, or nothing; using one replaces it.
                match node {
                    Some(node) => {
                        if value == "true" {
                            notes.push(OLD_FORM_REPLACED);
                        }
                        out[at] = "exit_node:".into();
                        out.insert(at + 1, format!("  use: {}", use_value(node)));
                    }
                    None => return checked(text, None, notes),
                }
            } else {
                let end = (at + 1..lines.len())
                    .find(|&i| {
                        let line = lines[i];
                        !line.trim().is_empty()
                            && !line.trim_start().starts_with('#')
                            && !line.starts_with([' ', '\t'])
                    })
                    .unwrap_or(lines.len());
                let children: Vec<usize> = (at + 1..end)
                    .filter(|&i| {
                        let line = lines[i].trim_start();
                        !line.is_empty() && !line.starts_with('#')
                    })
                    .collect();
                let indent: String = children
                    .first()
                    .map(|&i| {
                        let line = lines[i];
                        line[..line.len() - line.trim_start().len()].to_owned()
                    })
                    .unwrap_or_else(|| "  ".into());
                let child = |name: &str| {
                    children
                        .iter()
                        .copied()
                        .find(|&i| is_key(lines[i].trim_start(), name))
                };
                let (using, offering) = (child("use"), child("offer"));
                if node.is_some()
                    && let Some(i) = offering
                    && Config::parse(text).is_ok_and(|config| config.exit_node.offer)
                {
                    out[i] = format!("{indent}offer: false");
                    notes.push(OFFER_CHANGED);
                }
                match (node, using) {
                    (Some(node), Some(i)) => {
                        out[i] = format!("{indent}use: {}", use_value(node));
                    }
                    (Some(node), None) => {
                        out.insert(at + 1, format!("{indent}use: {}", use_value(node)));
                    }
                    (None, using) => {
                        if offering.is_none() {
                            out.insert(at + 1, format!("{indent}offer: false"));
                            notes.push(OFFER_WRITTEN);
                        }
                        if let Some(i) = using {
                            out.remove(i + usize::from(offering.is_none()));
                        }
                    }
                }
            }
        }
    }
    let mut changed = out.join("\n");
    if text.ends_with('\n') || text.is_empty() {
        changed.push('\n');
    }
    checked(&changed, node, notes)
}

/// `text`, if it loads and uses `node`.
fn checked(
    text: &str,
    node: Option<&[String]>,
    notes: Vec<&'static str>,
) -> anyhow::Result<Edited> {
    let config = Config::parse(text).context("the settings, changed")?;
    if config.exit_node.use_nodes != trimmed(node) {
        bail!(
            "the settings, changed, would use {:?}",
            config.exit_node.use_nodes
        );
    }
    if node.is_none() && config.exit_node.offer && !config.exit_node.old_form {
        bail!("the settings, changed, would offer this machine as an exit node");
    }
    Ok(Edited {
        text: text.to_owned(),
        notes,
    })
}

/// What to write by hand where the settings can't be changed safely.
pub fn by_hand(node: Option<&[String]>) -> String {
    match node {
        Some(node) => format!(
            "change it by hand: under `exit_node:`, write `use: {}` and `offer: false`",
            use_value(node)
        ),
        None => "change it by hand: under `exit_node:`, take `use:` out and write `offer: false` if `offer` isn't written".into(),
    }
}

/// Whether `line` is `name:` at its start, with a value or none.
fn is_key(line: &str, name: &str) -> bool {
    line.strip_prefix(name)
        .is_some_and(|rest| rest.starts_with(':'))
}

/// The names, trimmed; none for `None`.
fn trimmed(node: Option<&[String]>) -> Vec<String> {
    node.unwrap_or_default()
        .iter()
        .map(|name| name.trim().to_owned())
        .collect()
}

/// `use`'s value: one name, or a list of them in the order they are tried.
fn use_value(node: &[String]) -> String {
    match node {
        [one] => scalar(one),
        several => {
            let names: Vec<String> = several.iter().map(|name| scalar(name)).collect();
            format!("[{}]", names.join(", "))
        }
    }
}

/// A YAML scalar for a node's name or address: quoted, so that no name means something else.
fn scalar(value: &str) -> String {
    format!(
        "\"{}\"",
        value.trim().replace('\\', "\\\\").replace('"', "\\\"")
    )
}

/// Writes `text` to `path` in place of what is there: by a new file beside it, renamed over it,
/// with the old one's owner and permissions, so that nothing reads it half written.
pub fn replace(path: &std::path::Path, text: &str) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;
    let old = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    let (permissions, owner) = (old.permissions(), (old.uid(), old.gid()));
    let mut new = path.as_os_str().to_owned();
    new.push(format!(".{}.new", std::process::id()));
    let new = std::path::PathBuf::from(new);
    let written = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&new)?;
        file.set_permissions(permissions)?;
        std::os::unix::fs::fchown(&file, Some(owner.0), Some(owner.1))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&new, path)
    })();
    if written.is_err() {
        _ = std::fs::remove_file(&new);
    }
    written.with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "# The node.\nkey_file: k\n";

    fn uses(text: &str) -> Option<String> {
        let nodes = Config::parse(text).unwrap().exit_node.use_nodes;
        (!nodes.is_empty()).then(|| nodes.join(", "))
    }

    fn edit(text: &str, node: Option<&str>) -> (String, Vec<&'static str>) {
        let node = node.map(|node| vec![node.to_owned()]);
        let edited = exit_node_use(text, node.as_deref()).unwrap();
        (edited.text, edited.notes)
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// No exit_node key: one is written for `use`, and `off` has nothing to change; settings that
    /// already use the node stay as they are.
    #[test]
    fn without_the_key() {
        let (text, notes) = edit(BASE, Some("nas"));
        assert_eq!(
            text,
            "# The node.\nkey_file: k\nexit_node:\n  use: \"nas\"\n"
        );
        assert_eq!(notes, [NO_LONGER_OFFERING]);
        assert_eq!(uses(&text).as_deref(), Some("nas"));
        // A machine without the key offers itself, as it did: `off` doesn't change that.
        assert_eq!(edit(BASE, None), (BASE.into(), vec![]));
        assert_eq!(edit(&text, Some(" nas ")), (text, vec![]));
    }

    /// A block: `use` replaced or added with the block's indent, comments and other keys kept;
    /// `off` takes `use` out and writes `offer: false` where `offer` isn't written, and says so.
    #[test]
    fn in_a_block() {
        let text = "key_file: k\nexit_node:\n    # Which one.\n    use: nas   # the NAS\n    when_gone: direct\ntags: []\n";
        let (other, notes) = edit(text, Some("100.64.0.9"));
        assert_eq!(
            other,
            "key_file: k\nexit_node:\n    # Which one.\n    use: \"100.64.0.9\"\n    when_gone: direct\ntags: []\n"
        );
        assert!(notes.is_empty());
        let (off, notes) = edit(text, None);
        assert_eq!(
            off,
            "key_file: k\nexit_node:\n    offer: false\n    # Which one.\n    when_gone: direct\ntags: []\n"
        );
        assert_eq!(notes, [OFFER_WRITTEN]);
        assert_eq!(uses(&off), None);
        assert!(!Config::parse(&off).unwrap().exit_node.offer);
        let (back, notes) = edit(&off, Some("nas"));
        assert_eq!(uses(&back).as_deref(), Some("nas"));
        assert!(notes.is_empty());
        // A written `offer: false` stays at `off`, and isn't written twice.
        let written = "key_file: k\nexit_node:\n  offer: false\n  use: nas\n";
        assert_eq!(
            edit(written, None),
            ("key_file: k\nexit_node:\n  offer: false\n".into(), vec![])
        );
        // `use` on a machine that offers: `offer: true` becomes `false`, said.
        let offering = "key_file: k\nexit_node:\n  # Offer.\n  offer: true\n";
        assert_eq!(
            edit(offering, Some("nas")),
            (
                "key_file: k\nexit_node:\n  use: \"nas\"\n  # Offer.\n  offer: false\n".into(),
                vec![OFFER_CHANGED]
            )
        );
    }

    /// The old `exit_node: true` is replaced by a block for `use`; `off` leaves it, as it uses
    /// none. The `{ ... }` form is left to the user.
    #[test]
    fn other_forms() {
        let text = "exit_node: true  # offer\nkey_file: k\n";
        let (using, notes) = edit(text, Some("nas"));
        assert_eq!(using, "exit_node:\n  use: \"nas\"\nkey_file: k\n");
        assert_eq!(notes, [OLD_FORM_REPLACED]);
        assert_eq!(edit(text, None), (text.into(), vec![]));
        assert!(exit_node_use("key_file: k\nexit_node: { use: nas }\n", None).is_err());
        // Settings that don't load aren't changed.
        assert!(exit_node_use("exit_node: [\n", Some(&names(&["nas"]))).is_err());
        assert!(by_hand(Some(&names(&["nas"]))).contains("use: \"nas\""));
    }

    /// A name with YAML's own characters stays a name.
    #[test]
    fn names_are_quoted() {
        let (text, _) = edit(BASE, Some("a: \"b\" # c"));
        assert_eq!(uses(&text).as_deref(), Some("a: \"b\" # c"));
        assert!(exit_node_use(BASE, Some(&names(&["  "]))).is_err());
    }

    /// Several exit nodes, tried in order, with `auto`: written as a list, and read back as one.
    #[test]
    fn a_list_of_exit_nodes() {
        let list = names(&["nas", "auto"]);
        let edited = exit_node_use(BASE, Some(&list)).unwrap();
        assert_eq!(
            edited.text,
            "# The node.\nkey_file: k\nexit_node:\n  use: [\"nas\", \"auto\"]\n"
        );
        assert_eq!(uses(&edited.text).as_deref(), Some("nas, auto"));
        // One of them again: a scalar.
        let (one, _) = edit(&edited.text, Some("mini"));
        assert_eq!(uses(&one).as_deref(), Some("mini"));
        assert!(one.contains("  use: \"mini\"\n"), "{one}");
        // A list that the settings would refuse isn't written.
        let twice = exit_node_use(BASE, Some(&names(&["nas", "NAS"]))).unwrap_err();
        assert!(twice.to_string().contains("twice"), "{twice}");
        assert!(exit_node_use(BASE, Some(&[])).is_err());
    }

    /// The file is replaced whole, with its owner and permissions, and nothing is left beside it.
    #[test]
    fn the_file_is_replaced() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("taillightd.yaml");
        std::fs::write(&path, BASE).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let before = std::fs::metadata(&path).unwrap();
        replace(&path, "hostname: other\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "hostname: other\n");
        let after = std::fs::metadata(&path).unwrap();
        assert_eq!(after.permissions().mode() & 0o777, 0o640);
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
