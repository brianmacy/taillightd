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
mod doh;
mod firewall;
mod forward;
mod host;
mod pass;
mod tun;
mod uplink;

use config::Config;
use ipnet::IpNet;

// Post-quantum only (ADR 0001): the build fails if anything turns on the fork's
// `classical-fallback` feature, which Cargo would turn on for the whole program.
const _: () = assert!(
    tailscale::POST_QUANTUM_ONLY,
    "taillightd must be built without classical-fallback"
);

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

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

    let device = Arc::new(start_device(&config).await?);
    let result = tokio::select! {
        result = serve(&config, &device) => result,
        _ = terminate.recv() => Ok(()),
        _ = interrupt.recv() => Ok(()),
    };

    tracing::info!("ending");
    if let Err(e) = firewall::remove().await {
        tracing::warn!(error = %e, "taking the nftables table away");
    }
    if let Err(e) = pass::remove().await {
        tracing::warn!(error = %e, "taking our rules out of the other firewall");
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
    // A node that was forwarding before keeps offering its routes through a restart, so that
    // clients don't leave it for those few seconds. A new one offers nothing until it forwards.
    let restarting = config.key_file.exists();
    let mut ts = tailscale::Config::default_with_key_file(&config.key_file).await?;
    ts.client_name = Some("taillightd".into());
    ts.requested_hostname = Some(match &config.hostname {
        Some(name) => name.clone(),
        None => host::name()?,
    });
    ts.requested_tags = config.tags.clone();
    ts.advertise_routes = if restarting {
        config.routes()
    } else {
        Vec::new()
    };
    if let Some(url) = &config.control_url {
        ts.control_server_url = url.clone();
    }
    // Room for bursts: an exit node carries everybody's traffic.
    ts.udp_port = config.udp_port;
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
    match device.is_authorized().await? {
        AuthState::Authorized => {}
        AuthState::NotAuthorized(url) => {
            tracing::warn!(%url, "sign in to add this node to the tailnet");
        }
        AuthState::NeedsApproval => tracing::warn!("an admin has to approve this node"),
    }
    Ok(device)
}

async fn serve(config: &Config, device: &Arc<Device>) -> anyhow::Result<()> {
    // The addresses come with the first netmap, after sign-in.
    let (v4, v6) = loop {
        match (device.ipv4_addr().await, device.ipv6_addr().await) {
            (Ok(v4), Ok(v6)) => break (v4, v6),
            _ => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    };
    tracing::info!(%v4, %v6, routes = ?config.routes(), "in the tailnet");

    // A machine that cannot forward (no TUN, no netfilter to NAT with) must not be offered:
    // clients would lose the internet through it. It stays in the tailnet and tries again.
    let (tun, rules, peer_api) = loop {
        match set_up_forwarding(config, v4, v6).await {
            Ok((tun, rules)) => match start_peer_api(config, device, v4, v6).await {
                Ok(peer_api) => break (tun, rules, peer_api),
                Err(e) => {
                    tracing::error!(
                        error = format!("{e:#}"),
                        "cannot answer DNS; offering nothing"
                    );
                    offer(device, Vec::new()).await?;
                    tokio::time::sleep(config.uplink.interval()).await;
                }
            },
            Err(e) => {
                tracing::error!(error = format!("{e:#}"), "cannot forward; offering nothing");
                offer(device, Vec::new()).await?;
                tokio::time::sleep(config.uplink.interval()).await;
            }
        }
    };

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
        result = watch_uplink(config, device) => result.context("watching the uplink"),
        result = peer_api => result.context("the peer api"),
        () = keep_rules(config, rules) => unreachable!(),
        () = report => unreachable!(),
    }
}

/// Opens the TUN device, routes the tailnet's addresses to it and installs the NAT rules.
async fn set_up_forwarding(
    config: &Config,
    v4: std::net::Ipv4Addr,
    v6: std::net::Ipv6Addr,
) -> anyhow::Result<(Arc<tun::Tun>, firewall::Rules)> {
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
    passes(config).apply().await?;
    Ok((tun, rules))
}

/// What another firewall on this machine has to let through.
fn passes(config: &Config) -> pass::Passes {
    pass::Passes {
        tun: config.tun.name.clone(),
        udp_port: (config.udp_port != 0).then_some(config.udp_port),
        peer_api_port: config.peer_api.as_ref().map(|api| api.port),
    }
}

/// Keeps the rules right while the machine changes: its networks (another address from DHCP, a new
/// Docker network), and another firewall that is loaded again without ours.
async fn keep_rules(config: &Config, mut rules: firewall::Rules) {
    let passes = passes(config);
    let mut every = tokio::time::interval(config.uplink.interval());
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut failing = false;
    loop {
        every.tick().await;
        let result = async {
            let lan = host::lan_subnets(&config.tun.name).await?;
            if lan != rules.lan {
                tracing::info!(?lan, "this machine's networks changed");
                let new = firewall::Rules {
                    lan,
                    ..rules.clone()
                };
                new.apply().await?;
                rules = new;
            }
            passes.apply().await
        }
        .await;
        match result {
            Ok(()) => failing = false,
            // Once, not every few seconds.
            Err(e) if !failing => {
                failing = true;
                tracing::error!(
                    error = format!("{e:#}"),
                    "the firewall rules may be out of date"
                );
            }
            Err(_) => {}
        }
    }
}

/// Listens for the peer API's DNS queries on both tailnet addresses. Clients are told the port
/// whether it answers or not, and a Go client that cannot reach it loses DNS, so a node that
/// cannot serve it must not be offered.
async fn start_peer_api(
    config: &Config,
    device: &Arc<Device>,
    v4: std::net::Ipv4Addr,
    v6: std::net::Ipv6Addr,
) -> anyhow::Result<std::pin::Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>> {
    let Some(api) = &config.peer_api else {
        return Ok(Box::pin(std::future::pending()));
    };
    let resolvers: Arc<[std::net::SocketAddr]> = doh::resolvers_in(&api.resolv_conf)?.into();
    tracing::info!(
        port = api.port,
        ?resolvers,
        "answering DNS for exit node clients"
    );
    let access = Arc::new(Rules(device.clone()));
    let mut servers = tokio::task::JoinSet::new();
    for ip in [std::net::IpAddr::from(v4), v6.into()] {
        let listener = tokio::net::TcpListener::bind((ip, api.port))
            .await
            .with_context(|| format!("listening on {ip} port {}", api.port))?;
        servers.spawn(doh::serve(listener, resolvers.clone(), access.clone()));
    }
    // Only now that it listens: clients that are told of it send it all their DNS.
    device.set_peerapi_port(Some(api.port)).await?;
    Ok(Box::pin(async move {
        match servers.join_next().await {
            Some(result) => result?,
            None => Ok(()),
        }
    }))
}

/// The tailnet's rules decide who may ask, as in Go.
struct Rules(Arc<Device>);

impl doh::Access for Rules {
    async fn allows(&self, peer: std::net::IpAddr) -> bool {
        match self.0.allows_tcp(peer, doh::internet(peer), 53).await {
            Ok(allowed) => allowed,
            Err(e) => {
                tracing::warn!(%peer, error = %e, "asking the rules about a DNS query");
                false
            }
        }
    }

    async fn allows_name(&self, name: &str) -> bool {
        match self.0.exit_node_dns_allows(name).await {
            Ok(allowed) => allowed,
            Err(e) => {
                tracing::warn!(%name, error = %e, "asking whether control filters a name");
                false
            }
        }
    }
}

/// Offers the exit routes while the uplink works and withdraws them while it doesn't, so that
/// clients choose another exit node (Taillight drops nodes without both default routes).
async fn watch_uplink(config: &Config, device: &Device) -> anyhow::Result<()> {
    let uplink = &config.uplink;
    let up = uplink::reachable(&uplink.targets, uplink.timeout()).await;
    let mut health = uplink::Health::new(up, uplink.down_after, uplink.up_after);
    offer(device, routes(config, up)).await?;

    let mut every = tokio::time::interval(uplink.interval());
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    every.tick().await;
    loop {
        every.tick().await;
        let ok = uplink::reachable(&uplink.targets, uplink.timeout()).await;
        if let Some(up) = health.observe(ok) {
            offer(device, routes(config, up)).await?;
        }
    }
}

fn routes(config: &Config, uplink_up: bool) -> Vec<IpNet> {
    if uplink_up {
        config.routes()
    } else {
        tracing::warn!(targets = ?config.uplink.targets, "the uplink is down");
        config.routes_without_uplink()
    }
}

async fn offer(device: &Device, routes: Vec<IpNet>) -> anyhow::Result<()> {
    tracing::info!(?routes, "offering");
    device
        .set_advertised_routes(routes)
        .await
        .context("telling control which routes this node offers")
}
