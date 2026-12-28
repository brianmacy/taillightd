//! `taillightd exit-node use` and `off`: the settings file changed in its exit node only, with its
//! comments and the rest of its text as they were.

use anyhow::{Context, bail};

use crate::config::Config;

/// The settings text with `exit_node.use` set to `node`, or, with `None`, with no exit node used:
/// `use` taken out, and `offer: false` written where `offer` isn't, as a node that uses none would
/// offer itself by default. The result is checked as `taillightd check` does.
pub fn exit_node_use(text: &str, node: Option<&str>) -> anyhow::Result<String> {
    if let Some(node) = node
        && node.trim().is_empty()
    {
        bail!("no exit node named");
    }
    // Settings that already do as asked stay as they are: `off` doesn't stop a machine offering.
    if let Ok(config) = Config::parse(text)
        && config.exit_node.use_node.as_deref() == node.map(str::trim)
    {
        return Ok(text.to_owned());
    }
    let lines: Vec<&str> = text.lines().collect();
    let key = lines.iter().position(|line| is_key(line, "exit_node"));
    let mut out: Vec<String> = lines.iter().map(|line| (*line).to_owned()).collect();
    match key {
        None => {
            if let Some(node) = node {
                out.push("exit_node:".into());
                out.push(format!("  use: {}", scalar(node)));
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
                        out[at] = "exit_node:".into();
                        out.insert(at + 1, format!("  use: {}", scalar(node)));
                    }
                    None => return checked(text, None),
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
                match (node, using) {
                    (Some(node), Some(i)) => {
                        out[i] = format!("{indent}use: {}", scalar(node));
                    }
                    (Some(node), None) => {
                        out.insert(at + 1, format!("{indent}use: {}", scalar(node)));
                    }
                    (None, using) => {
                        if offering.is_none() {
                            out.insert(at + 1, format!("{indent}offer: false"));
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
    checked(&changed, node)
}

/// `text`, if it loads and uses `node`.
fn checked(text: &str, node: Option<&str>) -> anyhow::Result<String> {
    let config = Config::parse(text).context("the settings, changed")?;
    if config.exit_node.use_node.as_deref() != node.map(str::trim) {
        bail!(
            "the settings, changed, would use {:?}",
            config.exit_node.use_node
        );
    }
    if node.is_none() && config.exit_node.offer && !config.exit_node.old_form {
        bail!("the settings, changed, would offer this machine as an exit node");
    }
    Ok(text.to_owned())
}

/// Whether `line` is `name:` at its start, with a value or none.
fn is_key(line: &str, name: &str) -> bool {
    line.strip_prefix(name)
        .is_some_and(|rest| rest.starts_with(':'))
}

/// A YAML scalar for a node's name or address: quoted, so that no name means something else.
fn scalar(value: &str) -> String {
    format!(
        "\"{}\"",
        value.trim().replace('\\', "\\\\").replace('"', "\\\"")
    )
}

/// Writes `text` to `path` in place of what is there: by a new file beside it, renamed over it,
/// with the old one's permissions, so that nothing reads it half written.
pub fn replace(path: &std::path::Path, text: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let permissions = std::fs::metadata(path)
        .with_context(|| format!("reading {}", path.display()))?
        .permissions();
    let mut new = path.as_os_str().to_owned();
    new.push(format!(".{}.new", std::process::id()));
    let new = std::path::PathBuf::from(new);
    let written = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&new)?;
        file.set_permissions(permissions)?;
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
        Config::parse(text).unwrap().exit_node.use_node
    }

    /// No exit_node key: one is written for `use`, and `off` has nothing to change; settings that
    /// already use the node stay as they are.
    #[test]
    fn without_the_key() {
        let text = exit_node_use(BASE, Some("nas")).unwrap();
        assert_eq!(
            text,
            "# The node.\nkey_file: k\nexit_node:\n  use: \"nas\"\n"
        );
        assert_eq!(uses(&text).as_deref(), Some("nas"));
        // A machine without the key offers itself, as it did: `off` doesn't change that.
        assert_eq!(exit_node_use(BASE, None).unwrap(), BASE);
        assert_eq!(exit_node_use(&text, Some(" nas ")).unwrap(), text);
    }

    /// A block: `use` replaced or added with the block's indent, comments and other keys kept;
    /// `off` takes `use` out and writes `offer: false`.
    #[test]
    fn in_a_block() {
        let text = "key_file: k\nexit_node:\n    # Which one.\n    use: nas   # the NAS\n    when_gone: direct\ntags: []\n";
        let other = exit_node_use(text, Some("100.64.0.9")).unwrap();
        assert_eq!(
            other,
            "key_file: k\nexit_node:\n    # Which one.\n    use: \"100.64.0.9\"\n    when_gone: direct\ntags: []\n"
        );
        let off = exit_node_use(text, None).unwrap();
        assert_eq!(
            off,
            "key_file: k\nexit_node:\n    offer: false\n    # Which one.\n    when_gone: direct\ntags: []\n"
        );
        assert_eq!(uses(&off), None);
        assert!(!Config::parse(&off).unwrap().exit_node.offer);
        let back = exit_node_use(&off, Some("nas")).unwrap();
        assert_eq!(uses(&back).as_deref(), Some("nas"));
        // `offer: false` stays; a machine that offers can't use one too.
        let offering = "key_file: k\nexit_node:\n  offer: true\n";
        assert!(exit_node_use(offering, Some("nas")).is_err());
    }

    /// The old `exit_node: true` is replaced by a block for `use`; `off` leaves it, as it uses
    /// none. The `{ ... }` form is left to the user.
    #[test]
    fn other_forms() {
        let text = "exit_node: true  # offer\nkey_file: k\n";
        let using = exit_node_use(text, Some("nas")).unwrap();
        assert_eq!(using, "exit_node:\n  use: \"nas\"\nkey_file: k\n");
        assert_eq!(exit_node_use(text, None).unwrap(), text);
        assert!(exit_node_use("key_file: k\nexit_node: { use: nas }\n", None).is_err());
        // Settings that don't load aren't changed.
        assert!(exit_node_use("exit_node: [\n", Some("nas")).is_err());
    }

    /// A name with YAML's own characters stays a name.
    #[test]
    fn names_are_quoted() {
        let text = exit_node_use(BASE, Some("a: \"b\" # c")).unwrap();
        assert_eq!(uses(&text).as_deref(), Some("a: \"b\" # c"));
        assert!(exit_node_use(BASE, Some("  ")).is_err());
    }

    /// The file is replaced whole, with its permissions.
    #[test]
    fn the_file_is_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("taillightd.yaml");
        std::fs::write(&path, BASE).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        replace(&path, "hostname: other\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "hostname: other\n");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }
}
