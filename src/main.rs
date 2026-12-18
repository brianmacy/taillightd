//! taillightd: a Tailscale exit node built on tailscale-rs.
//!
//! The node takes clients' packets out of the tailnet into a TUN device; the kernel forwards
//! them and NATs them to the internet, and its replies come back the same way. See
//! `docs/adr/0001-exit-node.md`.

use std::{path::PathBuf, sync::Arc, sync::atomic::Ordering::Relaxed, time::Duration};

use anyhow::{Context, bail};
use tailscale::{AuthState, Device};
use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::{EnvFilter, filter::LevelFilter};

mod config;
mod firewall;
mod forward;
mod host;
mod tun;

use config::Config;

// Post-quantum only (ADR 0001): the build fails if anything turns on the fork's
// `classical-fallback` feature, which Cargo would turn on for the whole program.
const _: () = assert!(
    ts_tunnel::POST_QUANTUM_ONLY,
    "taillightd must be built without classical-fallback"
);

const USAGE: &str = "usage: taillightd run <config.yaml> | taillightd check <config.yaml>";

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (command, path) = match args.as_slice() {
        [command, path] => (command.as_str(), PathBuf::from(path)),
        _ => bail!(USAGE),
    };
    let config = Config::load(&path)?;
    match command {
        "check" => {
            println!("{} is valid; offers {:?}", path.display(), config.routes());
            Ok(())
        }
        "run" => {
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_env_filter(
                    EnvFilter::builder()
                        .with_default_directive(LevelFilter::INFO.into())
                        .from_env_lossy(),
                )
                .init();
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let result = runtime.block_on(run(config));
            // Dropping the runtime would wait for blocking tasks of the node that never end.
            runtime.shutdown_timeout(Duration::from_secs(1));
            result
        }
        _ => bail!(USAGE),
    }
}

async fn run(config: Config) -> anyhow::Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;

    let device = start_device(&config).await?;
    let result = tokio::select! {
        result = serve(&config, &device) => result,
        _ = terminate.recv() => Ok(()),
        _ = interrupt.recv() => Ok(()),
    };

    tracing::info!("ending");
    if let Err(e) = firewall::remove().await {
        tracing::warn!(error = %e, "taking the nftables table away");
    }
    if !device.shutdown(Some(Duration::from_secs(3))).await {
        tracing::warn!("the node did not stop within 3 s");
    }
    result
}

async fn start_device(config: &Config) -> anyhow::Result<Device> {
    if let Some(dir) = config.key_file.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut ts = tailscale::Config::default_with_key_file(&config.key_file).await?;
    ts.client_name = Some("taillightd".into());
    ts.requested_hostname = Some(config.hostname.clone());
    ts.requested_tags = config.tags.clone();
    ts.advertise_routes = config.routes();
    if let Some(url) = &config.control_url {
        ts.control_server_url = url.clone();
    }
    // Room for bursts: an exit node carries everybody's traffic.
    ts.udp_buffer_size = 7 << 20;
    ts.udp_message_count = 4096;

    let auth_key = match &config.auth_key_file {
        Some(path) if path.exists() => Some(
            std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?
                .trim()
                .to_owned(),
        ),
        _ => None,
    };
    let device = Device::new(&ts, auth_key).await?;
    if let AuthState::NotAuthorized(url) = device.is_authorized().await? {
        tracing::warn!(%url, "sign in to add this node to the tailnet");
    }
    Ok(device)
}

async fn serve(config: &Config, device: &Device) -> anyhow::Result<()> {
    // The addresses come with the first netmap, after sign-in.
    let (v4, v6) = loop {
        match (device.ipv4_addr().await, device.ipv6_addr().await) {
            (Ok(v4), Ok(v6)) => break (v4, v6),
            _ => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    };
    tracing::info!(%v4, %v6, routes = ?config.routes(), "in the tailnet");

    let tun = Arc::new(tun::Tun::open(&config.tun.name)?);
    host::configure(&config.tun.name, config.tun.mtu, v4, v6).await?;
    host::enable_forwarding()?;
    let rules = firewall::Rules {
        tun: config.tun.name.clone(),
        self_v4: v4,
        self_v6: v6,
        lan: host::lan_subnets(&config.tun.name).await?,
        offered: config.advertise_routes.clone(),
        clamp_mss: config.clamp_mss,
    };
    tracing::info!(lan = ?rules.lan, "clients cannot reach these through the default route");
    rules.apply().await?;

    let tunnel = device.packet_tunnel().await?;
    let counters = Arc::new(forward::Counters::default());
    let mtu = usize::from(config.tun.mtu);
    // Both directions on this task: on a small machine, handing packets between threads
    // costs more than it gains (measured in the bench, ADR 0001).
    let up = forward::tun_to_tailnet(tun.clone(), tunnel.sender, mtu, counters.clone());
    let down = forward::tailnet_to_tun(tun, tunnel.receiver, counters.clone());
    let report = async {
        let mut every = tokio::time::interval(Duration::from_secs(60));
        every.tick().await;
        loop {
            every.tick().await;
            tracing::info!(
                to_tailnet = counters.to_tailnet.load(Relaxed),
                from_tailnet = counters.from_tailnet.load(Relaxed),
                refused = counters.write_errors.load(Relaxed),
                "packets"
            );
        }
    };
    tracing::info!(tun = %config.tun.name, "forwarding");
    tokio::select! {
        result = up => result.context("tun to tailnet"),
        result = down => result.context("tailnet to tun"),
        () = report => unreachable!(),
    }
}
