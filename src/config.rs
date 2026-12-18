//! The daemon's settings, from YAML.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use ipnet::IpNet;
use serde::Deserialize;

/// The routes an exit node offers, as Go's `--advertise-exit-node` does: both or neither.
pub const EXIT_ROUTES: [&str; 2] = ["0.0.0.0/0", "::/0"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub key_file: PathBuf,
    #[serde(default)]
    pub auth_key_file: Option<PathBuf>,
    #[serde(default)]
    pub control_url: Option<url::Url>,
    pub hostname: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default = "yes")]
    pub exit_node: bool,
    #[serde(default)]
    pub advertise_routes: Vec<IpNet>,
    #[serde(default)]
    pub tun: Tun,
    #[serde(default = "yes")]
    pub clamp_mss: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tun {
    #[serde(default = "Tun::default_name")]
    pub name: String,
    #[serde(default = "Tun::default_mtu")]
    pub mtu: u16,
}

impl Tun {
    fn default_name() -> String {
        "taillight0".into()
    }

    fn default_mtu() -> u16 {
        1280
    }
}

impl Default for Tun {
    fn default() -> Self {
        Self {
            name: Self::default_name(),
            mtu: Self::default_mtu(),
        }
    }
}

fn yes() -> bool {
    true
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let config: Self = serde_saphyr::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> anyhow::Result<()> {
        // Linux limits interface names to 15 bytes.
        if self.tun.name.is_empty() || self.tun.name.len() > 15 {
            bail!("tun.name must be 1 to 15 characters");
        }
        // IPv6 needs at least 1280 bytes; more than Tailscale's own path can carry is lost.
        if !(1280..=1500).contains(&self.tun.mtu) {
            bail!("tun.mtu must be between 1280 and 1500");
        }
        for route in &self.advertise_routes {
            if route.prefix_len() == 0 {
                bail!("{route}: offer default routes with `exit_node: true`, as Go does");
            }
            if route.trunc() != *route {
                bail!("{route} has host bits set; did you mean {}?", route.trunc());
            }
        }
        if !self.exit_node && self.advertise_routes.is_empty() {
            bail!("nothing to offer: set `exit_node: true` or `advertise_routes`");
        }
        Ok(())
    }

    /// Everything this node offers, for `HostInfo.RoutableIPs`.
    pub fn routes(&self) -> Vec<IpNet> {
        let exit = EXIT_ROUTES.map(|route| route.parse().expect("a valid route"));
        let exit = self.exit_node.then_some(exit).into_iter().flatten();
        exit.chain(self.advertise_routes.iter().copied()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../config/taillightd.example.yaml");

    #[test]
    fn the_example_is_valid() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert_eq!(config.tun.name, "taillight0");
        assert_eq!(config.tun.mtu, 1280);
        assert!(config.clamp_mss);
        assert_eq!(
            config.routes(),
            ["0.0.0.0/0", "::/0"].map(|r| r.parse::<IpNet>().unwrap())
        );
    }

    #[test]
    fn subnets_follow_the_exit_routes() {
        let text = EXAMPLE.replace("advertise_routes: []", "advertise_routes: [192.168.7.0/24]");
        let routes = Config::parse(&text).unwrap().routes();
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[2], "192.168.7.0/24".parse::<IpNet>().unwrap());
    }

    #[test]
    fn mistakes_are_refused() {
        for (from, to) in [
            ("advertise_routes: []", "advertise_routes: [0.0.0.0/0]"),
            ("advertise_routes: []", "advertise_routes: [192.168.7.1/24]"),
            ("mtu: 1280", "mtu: 1200"),
            ("name: taillight0", "name: a-name-that-is-too-long"),
            ("exit_node: true", "exit_node: false"),
            ("clamp_mss: true", "clamp_mss: true\nunknown: 1"),
        ] {
            let text = EXAMPLE.replace(from, to);
            assert_ne!(text, EXAMPLE, "{from}");
            assert!(Config::parse(&text).is_err(), "{to} was accepted");
        }
    }
}
