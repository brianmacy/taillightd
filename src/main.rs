//! taillightd: a Tailscale exit node built on tailscale-rs.
//!
//! The node takes clients' packets out of the tailnet into a TUN device; the kernel forwards
//! them and NATs them to the internet, and its replies come back the same way. See
//! `docs/adr/0001-exit-node.md`.

use std::{path::PathBuf, sync::Arc, sync::atomic::Ordering::Relaxed, time::Duration};

use anyhow::{Context, bail};
use tailscale::{AuthState, Device};
use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::{
    EnvFilter, Layer,
    filter::{FilterExt, LevelFilter, filter_fn},
    fmt,
    layer::SubscriberExt,
    util::SubscriberInitExt,
};

mod cli;
mod config;
mod control;
mod dns;
mod doh;
mod edit;
mod enroll;
mod exit_auto;
mod exit_use;
mod firewall;
mod forward;
mod host;
mod lookup;
mod notify;
mod offload;
mod pass;
mod peers;
mod policy;
mod ssh;
mod ssh_socket;
#[cfg(test)]
mod testing;
mod tun;
mod uplink;

use config::Config;
use control::Daemon;
use enroll::Credential;
use ipnet::IpNet;

// Post-quantum only (ADR 0001): the build fails if anything turns on the fork's
// `classical-fallback` feature, which Cargo would turn on for the whole program.
const _: () = assert!(
    tailscale::POST_QUANTUM_ONLY,
    "taillightd must be built without classical-fallback"
);

#[cfg(target_env = "musl")]
#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

const DEFAULT_CONFIG: &str = "/etc/taillightd/taillightd.yaml";

const USAGE: &str = "\
usage: taillightd <command> [config.yaml]

  status   show how the node is; with --json for programs (docs/status.md)
  ip       print the node's tailnet addresses; -4 or -6 for one
  ping     ping a peer by name or address through the tailnet: ping <peer> [config.yaml]
  down     offer no routes, so that clients choose another node, until `up`
  up       offer the routes again
  check    check the settings
  run      run the node (the service taillightd does)
  ssh      let the tailnet log in (the service taillightd-ssh does)
  exit-node use <node>...
           send this machine's traffic through those exit nodes, tried in this order (names,
           tailnet addresses, or `auto` for any other): the settings are changed, and a running
           taillightd follows them at once
  exit-node off
           let this machine out directly again: the settings use no exit node, and what
           `when_gone: block` left in place is taken away; with --rules-only, only that, with
           the settings as they are (the package's removal does it)
  exit-node block
           with those settings, let nothing out until taillightd runs and its exit node
           is there (taillightd-block.service does it at boot)
  version  print the version

The settings are in /etc/taillightd/taillightd.yaml unless another file is given.";

fn main() -> anyhow::Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // The SSH service's child for a forwarded port: before anything else, while it is the only
    // thread, it becomes the user.
    if args.first().map(String::as_str) == Some(ssh_socket::SUBCOMMAND) {
        return ssh_socket::child(&std::env::var(ssh_socket::WORK)?);
    }
    let mut flag = |name: &str| {
        let before = args.len();
        args.retain(|arg| arg != name);
        args.len() != before
    };
    let (json, v4, v6) = (flag("--json"), flag("-4"), flag("-6"));
    let rules_only = flag("--rules-only");
    // `ping` takes a peer before the settings.
    let target = match args.first().map(String::as_str) {
        Some("ping") if args.len() >= 2 => Some(args.remove(1)),
        _ => None,
    };
    let exit_node = match args.first().map(String::as_str) {
        Some("exit-node") => match args.get(1).map(String::as_str) {
            Some("off" | "block") => Some((args.remove(1), None)),
            Some("use") if args.len() >= 3 => {
                // The names, then the settings file if one is given: it has a `/` or ends in
                // `.yaml`, which no node's name does.
                let is_path = |arg: &String| {
                    arg.contains('/') || arg.ends_with(".yaml") || arg.ends_with(".yml")
                };
                let end = match args.last() {
                    Some(last) if args.len() > 3 && is_path(last) => args.len() - 1,
                    _ => args.len(),
                };
                let nodes: Vec<String> = args.drain(2..end).collect();
                Some((args.remove(1), Some(nodes)))
            }
            _ => bail!(USAGE),
        },
        _ => None,
    };
    if rules_only && !matches!(&exit_node, Some((what, _)) if what == "off") {
        bail!(USAGE);
    }
    let (command, path) = match args.as_slice() {
        [command] => (command.as_str(), PathBuf::from(DEFAULT_CONFIG)),
        [command, path] => (command.as_str(), PathBuf::from(path)),
        _ => bail!(USAGE),
    };
    if (json && command != "status") || ((v4 || v6) && command != "ip") || (v4 && v6) {
        bail!(USAGE);
    }
    if command == "ping" && target.is_none() {
        bail!(USAGE);
    }
    match command {
        "help" | "--help" | "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        "version" | "--version" | "-V" => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "exit-node" => match exit_node {
            Some((what, _)) if what == "block" => {
                let config = Config::load(&path)?;
                // Run again when nftables is reloaded (`taillightd-block.service`): the daemon,
                // if it runs, keeps its rules itself, and is asked to put its block back, as the
                // settings it follows say, without reading them again; before its device is up,
                // which may be for long, nothing else of it would (#43).
                if runs(std::path::Path::new(RUN_DIR)) {
                    if !blocks_early(&config.exit_node) {
                        println!(
                            "taillightd runs and keeps its rules itself; the settings use no exit node with `when_gone: block`"
                        );
                        return Ok(());
                    }
                    let put_back = block_on(control::put_back(&config.socket))
                        .context("asking the running taillightd to put its rules back")?;
                    let Some(put_back) = put_back else {
                        println!(
                            "taillightd runs, but didn't answer the request to put its rules back, which one older than 0.3.4 doesn't know: it keeps them itself once its exit node is there, and `systemctl restart taillightd` puts them back before"
                        );
                        return Ok(());
                    };
                    println!(
                        "taillightd runs and keeps its rules itself; asked to put them back: {}",
                        put_back.message
                    );
                    return match put_back.followed {
                        true => Ok(()),
                        false => Err(anyhow::anyhow!("{}", put_back.message)),
                    };
                }
                let _only = only_instance(state_dir(&config), std::path::Path::new(RUN_DIR))?;
                block_on(exit_node_block(&config))
            }
            Some((_, Some(nodes))) => block_on(set_exit_node(&path, Some(&nodes))),
            _ if rules_only => block_on(exit_node_rules_off(&path)),
            _ => block_on(set_exit_node(&path, None)),
        },
        "check" => check(&path),
        "status" => {
            let config = Config::load(&path)?;
            let status = block_on(control::status(&config.socket))?;
            match json {
                true => println!("{}", serde_json::to_string_pretty(&status)?),
                false => print!("{}", status.text()),
            }
            Ok(())
        }
        "ip" => {
            let config = Config::load(&path)?;
            let status = block_on(control::status(&config.socket))?;
            let family = match (v4, v6) {
                (true, _) => cli::Family::V4,
                (_, true) => cli::Family::V6,
                _ => cli::Family::Both,
            };
            for address in cli::ip(&status, family)? {
                println!("{address}");
            }
            Ok(())
        }
        "ping" => {
            let config = Config::load(&path)?;
            let status = block_on(control::status(&config.socket))?;
            let target = target.unwrap_or_default();
            let (name, address, path) = cli::resolve(&status, &target)?;
            let path = path.unwrap_or_else(|| "no path yet".into());
            let name = control::shown(&name);
            println!("pinging {name} ({address}), {}", control::shown(&path));
            let ran = cli::ping(address, 3)?;
            if !ran.success() {
                bail!("{name} did not answer");
            }
            Ok(())
        }
        "down" | "up" => {
            let config = Config::load(&path)?;
            let request = match command {
                "down" => control::Request::Down,
                _ => control::Request::Up,
            };
            let status = block_on(control::ask_status(&config.socket, &request))?;
            print!("{}", status.text());
            if let Some(problem) = &status.hold_problem {
                eprintln!("warning: {problem}");
            }
            Ok(())
        }
        "run" => {
            let config = Config::load(&path)?;
            log();
            block_on(run(config, &path))
        }
        "ssh" => {
            let config = Config::load(&path)?;
            log();
            block_on(async {
                let mut terminate = signal(SignalKind::terminate())?;
                tokio::select! {
                    result = ssh::run(&config) => result,
                    _ = terminate.recv() => Ok(()),
                }
            })
        }
        _ => bail!(USAGE),
    }
}

fn log() {
    let levels = EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .from_env_lossy();
    let spans = spans_wanted(&levels);
    tracing_subscriber::registry()
        .with(
            fmt::layer()
                .with_ansi(false)
                .with_filter(levels.and(filter_fn(move |m| spans || !m.is_span()))),
        )
        .init();
}

/// A span's fields are formatted when it opens, whether or not anything is logged in it, and the
/// node opens one for every batch of packets: a quarter of the upload's speed (ADR 0001). So
/// spans are kept only when some part logs at debug or finer; lines then lose their prefixes.
fn spans_wanted(levels: &EnvFilter) -> bool {
    levels.max_level_hint() >= Some(LevelFilter::DEBUG)
}

/// `taillightd check`: whether the settings at `path` are valid, and with them, whether the kernel
/// takes the connection marks that using an exit node needs (#49). It fails only for settings
/// that aren't valid: it is the service's `ExecStartPre`, and a daemon that can't mark connections
/// still runs and says so, so a refusal is only a warning.
fn check(path: &std::path::Path) -> anyhow::Result<()> {
    let config = Config::load(path)?;
    println!("{} is valid; offers {:?}", path.display(), config.routes());
    if config.exit_node.uses() && config.firewall == config::Firewall::Own {
        match block_on(exit_use::check_marks(&config.tun.name)) {
            Ok(None) => println!("the kernel takes the connection marks"),
            Ok(Some(why)) => println!("the connection marks: {why}"),
            Err(error) => eprintln!("warning: {error:#}"),
        }
    }
    Ok(())
}

fn block_on<T>(work: impl Future<Output = anyhow::Result<T>>) -> anyhow::Result<T> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(work);
    // Dropping the runtime would wait for blocking tasks of the node that never end.
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

async fn run(config: Config, path: &std::path::Path) -> anyhow::Result<()> {
    // Before anything that another one would lose: its socket, its table, its node.
    let _only = only_instance(state_dir(&config), std::path::Path::new(RUN_DIR))?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;

    let name = match &config.hostname {
        Some(name) => name.clone(),
        None => host::name()?,
    };
    if config.exit_node.old_form {
        tracing::warn!(
            "`exit_node: true` and `false` mean `exit_node: {{ offer: ... }}` now; the old form goes at 1.0"
        );
    }
    // The hold of `taillightd down` before a crash, read before anything is offered (#45).
    let daemon = Arc::new(
        Daemon::new(&config, name.clone())
            .keeping_hold_in(std::path::Path::new(RUN_DIR).join(control::HOLD_FILE)),
    );
    let local = control::serve(control::listen(&config.socket)?, daemon.clone());
    // Ready once `status` can answer: signing in may wait for long, on control or on a person.
    notify::send("READY=1");
    // A node that doesn't offer may start to use an exit node on a reload: its sockets have the
    // mark from the start, as Go's always do, so that its own traffic never enters its tunnel.
    if !config.exit_node.offer {
        own_sockets_past_the_tunnel(&config)?;
        block_before_the_device(&config, &daemon).await;
    }
    let (exit_node, exit_node_now) = tokio::sync::watch::channel(config.exit_node.clone());
    let work = async {
        let device = start_device(&config, name, &daemon).await?;
        serve(&config, &device, &daemon, exit_node_now).await
    };
    let result = tokio::select! {
        result = work => result,
        result = local => result,
        () = watchdog(&config, &daemon) => unreachable!(),
        () = keep_the_block(&config, &daemon, &exit_node) => unreachable!(),
        () = daemon.keep_hold_fresh() => unreachable!(),
        result = reloads(path, &config, &daemon, &exit_node) => result,
        _ = terminate.recv() => Ok(()),
        _ = interrupt.recv() => Ok(()),
    };
    // Stopped as asked, not crashed: a hold doesn't outlast that (#45). After an error the
    // service starts it again as after a crash, and the hold stays.
    if result.is_ok() {
        daemon.forget_hold();
    }

    tracing::info!("ending");
    notify::send("STOPPING=1");
    if config.firewall == config::Firewall::Own {
        if let Err(e) = firewall::remove().await {
            tracing::warn!(error = %e, "taking the nftables table away");
        }
        if let Err(e) = pass::remove().await {
            tracing::warn!(error = %e, "taking our rules out of the other firewall");
        }
    }
    if let Some(device) = daemon.take_device() {
        stop(&device).await;
    }
    if !config.exit_node.offer {
        stop_using(&config, &exit_node.borrow()).await;
    }
    // The next one replaces it, but until then nobody should wait at it.
    if let Err(e) = std::fs::remove_file(&config.socket) {
        tracing::warn!(error = %e, "taking the local socket away");
    }
    result
}

/// Before the node: its sockets and the daemon's own get the mark, and its names are looked up
/// past the tunnel (ADR 0002, 1 and 2), which may be gone, from the last run.
fn own_sockets_past_the_tunnel(config: &Config) -> anyhow::Result<()> {
    exit_use::mark_own();
    tailscale::set_socket_mark(exit_use::MARK).context("marking the node's sockets")?;
    let resolv_conf = config
        .peer_api
        .as_ref()
        .map_or_else(config::PeerApi::default_resolv_conf, |api| {
            api.resolv_conf.clone()
        });
    let uplink = lookup::uplink_resolv_conf(&resolv_conf);
    let names = state_dir(config).join(OWN_NAMES);
    let lookup = lookup::Lookup::new(&uplink, names)
        .with_context(|| format!("the node's own lookups, with {}", uplink.display()))?;
    tailscale::set_resolver(Some(Arc::new(lookup).into_resolver()));
    tracing::info!(resolvers = %uplink.display(), "the node's own names are looked up past the tunnel");
    Ok(())
}

/// Under `when_gone: block`, the host's traffic goes nowhere from the start (ADR 0002, 5): the
/// marks, the drop link, `unreachable` and the rules go in before the device, which takes until
/// sign-in and until control is reached, and after a reboot nothing of the last run is left. The
/// node's own sockets have the mark by then, so it signs in all the same. If that fails, the
/// daemon goes on, as the node is needed to put it right, and says so in the log and in `status`
/// until the exit node's own round puts the rules in place.
async fn block_before_the_device(config: &Config, daemon: &Daemon) {
    if blocks_early(&config.exit_node) {
        place_the_block(config, &config.exit_node, daemon).await;
    }
}

/// Whether the settings `exit` block the host's traffic before the device: an exit node to use,
/// with `when_gone: block`.
fn blocks_early(exit: &config::ExitNode) -> bool {
    exit.uses() && exit.when_gone == config::WhenGone::Block
}

/// [`block_early`] for the settings `exit`, said in the log and in `status`; what is in place, for
/// a command.
async fn place_the_block(
    config: &Config,
    exit: &config::ExitNode,
    daemon: &Daemon,
) -> control::Reloaded {
    let mut marks_missing = None;
    let (not_blocked, answer) = match block_early(config, exit).await {
        Ok(Early::BlockedWithoutMarks(e)) => {
            tracing::error!(
                error = %e,
                "the connection marks couldn't be installed: this machine's traffic goes nowhere all the same (`block_without_marks`), and connections from its networks get no answers"
            );
            let text = format!(
                "this machine's traffic goes nowhere until the exit node is there, and connections from its networks get no answers: the connection marks couldn't be installed: {e}"
            );
            marks_missing = Some(e);
            (None, control::Reloaded::new(true, text))
        }
        Ok(_) => {
            let text = "this machine's traffic goes nowhere until the exit node is there";
            tracing::info!("{text}");
            (None, control::Reloaded::new(true, text))
        }
        Err(e) => {
            let e = format!("{e:#}");
            tracing::error!(
                error = %e,
                "the exit node's rules couldn't be put in place: this machine goes out directly until they are"
            );
            let text = format!(
                "the exit node's rules couldn't be put in place, so this machine goes out directly: {e}"
            );
            (Some(e), control::Reloaded::new(false, text))
        }
    };
    daemon.using(control::Using {
        node: exit.use_nodes.join(", "),
        not_blocked,
        marks_missing,
        ..Default::default()
    });
    answer
}

/// Until the exit node's own round runs, which is only once the device is up after sign-in, the
/// settings `exit`, read again, followed at once (#42): under `when_gone: block` the host's
/// traffic goes nowhere, and otherwise what such a block put in place is taken away. What is in
/// place then, for the command; `None` once the round runs, which follows them itself.
async fn before_the_device(
    config: &Config,
    exit: &config::ExitNode,
    daemon: &Daemon,
) -> Option<control::Reloaded> {
    let followed = daemon.exit_node_followed.lock().await;
    if *followed || exit.offer {
        return None;
    }
    if blocks_early(exit) {
        return Some(place_the_block(config, exit, daemon).await);
    }
    daemon.not_using();
    let own = config.firewall == config::Firewall::Own;
    let was = async {
        let was = exit_use::in_place(exit.table).await?;
        if was {
            exit_use::remove(exit.table).await?;
            if own {
                exit_use::unmark_connections().await?;
            }
        }
        anyhow::Ok(was)
    };
    let text = match exit.uses() {
        true => "this machine goes out directly until the exit node is there",
        false => "this machine goes out directly",
    };
    Some(match was.await {
        Ok(was) => {
            if was {
                tracing::info!("the exit node's block taken away: {text}");
            }
            control::Reloaded::new(true, text)
        }
        Err(e) => {
            let e = format!("{e:#}");
            tracing::error!(error = %e, "the exit node's block can't be taken away");
            control::Reloaded::new(
                false,
                format!(
                    "the exit node's block can't be taken away, so this machine's traffic still goes nowhere: {e}"
                ),
            )
        }
    })
}

/// What [`block_early`] put in place.
#[derive(Debug, PartialEq, Eq)]
enum Early {
    /// Nothing: the settings use no exit node with `when_gone: block`.
    Nothing,
    Blocked,
    /// The block without the connection marks, which couldn't be installed, as
    /// `block_without_marks` asks: connections from other interfaces get no answers (#43).
    BlockedWithoutMarks(String),
}

/// What [`block_before_the_device`] and `taillightd exit-node block` put in place, if the
/// settings `exit` use an exit node with `when_gone: block`. If the connection marks can't be
/// installed, an error, and nothing blocks, unless `block_without_marks` says to block all the
/// same, without the gateways' routes, whose refusals are in the marks.
async fn block_early(config: &Config, exit: &config::ExitNode) -> anyhow::Result<Early> {
    if !blocks_early(exit) {
        return Ok(Early::Nothing);
    }
    let tun = &config.tun.name;
    exit_use::count_the_mark()?;
    let (lan, gateways) = block_parts(config, exit).await?;
    let own = config.firewall == config::Firewall::Own;
    if own && let Err(e) = exit_use::mark_connections(tun, &gateways).await {
        if !exit.block_without_marks {
            return Err(e);
        }
        exit_use::block(exit.table, &lan, &[]).await?;
        return Ok(Early::BlockedWithoutMarks(format!("{e:#}")));
    }
    exit_use::block(exit.table, &lan, &gateways).await?;
    Ok(Early::Blocked)
}

/// What [`block_early`] puts in place for the settings `exit` now: the host's networks, with
/// `allow_lan`, and the strict uplinks' gateways routed by them, refused first, as later (ADR
/// 0002, 5): the node's own traffic would stall on their ARP requests otherwise. With
/// `allow_lan`, only the uplinks whose gateways' networks it lets past need none (#46).
async fn block_parts(
    config: &Config,
    exit: &config::ExitNode,
) -> anyhow::Result<(Vec<IpNet>, Vec<exit_use::Gateway>)> {
    let tun = &config.tun.name;
    let lan = match exit.allow_lan {
        true => host::lan_subnets(tun).await?,
        false => Vec::new(),
    };
    let gateways = match config.firewall == config::Firewall::Own {
        true => {
            let (strict, routes) = strict_rp_filter(tun);
            exit_use::strict_and_gateways(&routes, &strict, &lan).1
        }
        false => Vec::new(),
    };
    Ok((lan, gateways))
}

/// What of [`block_early`]'s block for the settings `exit` is missing now (#43).
async fn block_lacking(config: &Config, exit: &config::ExitNode) -> anyhow::Result<Vec<String>> {
    let (lan, gateways) = block_parts(config, exit).await?;
    let mut lacking = exit_use::block_lacking(exit.table, &lan, &gateways).await?;
    if config.firewall == config::Firewall::Own
        && !exit_use::marks_in_place(&config.tun.name, &gateways).await?
    {
        lacking.push(format!("nft table inet {}", exit_use::MARKS_TABLE));
    }
    Ok(lacking)
}

/// Until the exit node's own round runs, the block before the device kept in place, as the round
/// keeps its own: a restart of systemd-networkd at boot, say, takes its rules and routes away, and
/// a flushed ruleset its connection marks (#43). Looked at when the kernel or nf_tables tell of a
/// change, or in rounds where they can't, and put back after pauses that grow while something
/// keeps taking it away. Never ends.
async fn keep_the_block(
    config: &Config,
    daemon: &Daemon,
    exit_node: &tokio::sync::watch::Sender<config::ExitNode>,
) {
    if config.exit_node.offer {
        return std::future::pending().await;
    }
    let own = config.firewall == config::Firewall::Own;
    let mut networks = host::Networks::watch_with_routes(&config.tun.name).ok();
    let mut ruleset = own.then(|| firewall::Changes::watch().ok()).flatten();
    let mut every = tokio::time::interval(config.uplink.interval());
    let settle = config.changes.settle();
    let mut repairs = Repairs::new(tokio::time::Instant::now());
    loop {
        let networks_changed = async {
            match &mut networks {
                Some(watching) => watching.next(settle).await,
                None => std::future::pending().await,
            }
        };
        let ruleset_changed = async {
            match &mut ruleset {
                Some(watching) => watching.next(settle).await,
                None => std::future::pending().await,
            }
        };
        let repair_again = repairs.wait();
        let look = tokio::select! {
            _ = every.tick() => networks.is_none() || (own && ruleset.is_none()),
            seen = networks_changed => {
                if seen.is_none() {
                    networks = None;
                }
                true
            }
            seen = ruleset_changed => {
                if seen.is_none() {
                    ruleset = None;
                }
                true
            }
            () = repair_again => true,
        };
        let exit = exit_node.borrow().clone();
        if !look || !blocks_early(&exit) {
            continue;
        }
        // Not while the settings change or the round takes over, which keeps it itself.
        let followed = daemon.exit_node_followed.lock().await;
        if *followed {
            drop(followed);
            return std::future::pending().await;
        }
        let now = tokio::time::Instant::now();
        repairs.held = now < repairs.next;
        if repairs.held {
            continue;
        }
        match block_lacking(config, &exit).await {
            Ok(lacking) if lacking.is_empty() => {}
            Ok(lacking) => {
                tracing::warn!(
                    ?lacking,
                    "the block before the exit node was taken away: putting it back"
                );
                place_the_block(config, &exit, daemon).await;
                repairs.repaired(now);
            }
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "can't look at the block before the exit node")
            }
        }
    }
}

/// `taillightd exit-node block`, at boot before the network (`taillightd-block.service`): what
/// the daemon puts in place first, so that nothing goes out directly before it runs.
async fn exit_node_block(config: &Config) -> anyhow::Result<()> {
    match block_early(config, &config.exit_node).await? {
        Early::Blocked => {
            println!("this machine's traffic goes nowhere until taillightd's exit node is there")
        }
        Early::BlockedWithoutMarks(e) => {
            println!("this machine's traffic goes nowhere until taillightd's exit node is there");
            eprintln!(
                "warning: the connection marks couldn't be installed, so connections from this machine's networks get no answers: {e}"
            );
        }
        Early::Nothing => {
            println!("nothing to do: the settings use no exit node with `when_gone: block`")
        }
    }
    Ok(())
}

/// What stays of using an exit node when the daemon stops (ADR 0002, 5): with `when_gone: block`,
/// the rules and the table's unreachable route, so the machine's traffic still goes nowhere but
/// through the exit node, and the connection marks, so connections from elsewhere are still
/// answered; with `direct`, nothing.
async fn stop_using(config: &Config, exit: &config::ExitNode) {
    if let Err(e) = dns::give_back(&config.tun.name).await {
        tracing::warn!(error = %format!("{e:#}"), "taking the tunnel's resolvers away");
    }
    if exit.uses() && exit.when_gone == config::WhenGone::Block {
        tracing::warn!(
            "this machine reaches the internet only through the exit node, also while taillightd is stopped: `taillightd exit-node off` lets it out directly"
        );
        return;
    }
    if let Err(e) = exit_use::remove(exit.table).await {
        tracing::warn!(error = %e, "taking the exit node's table away");
    }
    if config.firewall == config::Firewall::Own
        && let Err(e) = exit_use::unmark_connections().await
    {
        tracing::warn!(error = %e, "taking the connection marks away");
    }
}

/// The uplinks whose strict reverse-path check keeps their neighbours out (ADR 0002, 5), and the
/// main table as `/proc/net/route` has it, for their gateways; read from `/proc` and `/sys`, with
/// no program run. None where there is no such check, as on a Mac.
fn strict_rp_filter(tun: &str) -> (Vec<String>, String) {
    let conf = std::path::Path::new("/proc/sys/net/ipv4/conf");
    let links = std::path::Path::new("/sys/class/net");
    match std::fs::read_to_string("/proc/net/route") {
        Ok(routes) => (
            exit_use::strict_rp_filter(conf, links, &routes, &[tun, exit_use::DROP_LINK]),
            routes,
        ),
        Err(_) => (Vec::new(), String::new()),
    }
}

/// Puts `want`'s gateways in place in the order that lets nothing past (ADR 0002, 5): their
/// refusals first, with those of the gateways in place (`guarded`) kept, then the table, then the
/// refusals of the gateways no longer wanted taken away. Where the refusals can't be set, no
/// gateway is routed by its uplink. Gives the gateways now in place.
async fn put_gateways(
    tun: &str,
    exit: &config::ExitNode,
    direct: bool,
    lan: &[IpNet],
    guarded: &[exit_use::Gateway],
    want: &[exit_use::Gateway],
) -> anyhow::Result<(
    Vec<exit_use::Gateway>,
    std::collections::BTreeSet<exit_use::Route>,
)> {
    let mut both: Vec<exit_use::Gateway> = guarded.iter().chain(want).cloned().collect();
    both.sort();
    both.dedup();
    let routed = match want.is_empty() && guarded.is_empty() {
        true => Vec::new(),
        false => match exit_use::mark_connections(tun, &both).await {
            Ok(()) => want.to_vec(),
            Err(e) => {
                tracing::warn!(
                    error = %format!("{e:#}"),
                    "the gateways' refusals can't be set: their own addresses aren't routed by the uplink"
                );
                Vec::new()
            }
        },
    };
    let applied = exit_use::apply(tun, exit.table, direct, lan, &routed).await?;
    if both != routed
        && let Err(e) = exit_use::mark_connections(tun, &routed).await
    {
        tracing::warn!(error = %format!("{e:#}"), "the refusals of gateways no longer used stay");
    }
    Ok((routed, applied))
}

/// Warns if the machine's resolvers are on its own networks, which without `allow_lan` go into the
/// tunnel, where the exit node doesn't let them through: the machine's names then go unanswered.
/// The node's own lookups are not affected: they go past the tunnel.
/// The machine's names, while it uses `exit`'s node (ADR 0002, 8): with systemd-resolved and
/// `resolvers`, through the exit node, but for the domains that other links name; otherwise as
/// they were, with a warning where that leaves them unanswered or past the exit node.
async fn look_names_up(config: &Config, exit: &config::ExitNode) {
    let tun = &config.tun.name;
    let warn_of_lan = async || {
        if exit.allow_lan {
            tracing::warn!(
                "with `allow_lan`, this machine's names are looked up by the resolvers its settings name, which may be on its own network, past the exit node"
            );
        } else {
            match host::lan_subnets(tun).await {
                Ok(lan) => warn_of_lan_resolvers(config, &lan),
                Err(e) => tracing::warn!(error = %format!("{e:#}"), "this machine's networks"),
            }
        }
    };
    if exit.resolvers.is_empty() {
        if let Err(e) = dns::give_back(tun).await {
            tracing::warn!(error = %format!("{e:#}"), "taking the tunnel's resolvers away");
        }
        warn_of_lan().await;
        return;
    }
    if !dns::resolved_runs() {
        tracing::warn!(
            "without systemd-resolved, this machine's names are looked up as /etc/resolv.conf says, not with `exit_node.resolvers`"
        );
        warn_of_lan().await;
        return;
    }
    if let Err(e) = dns::take(tun, &exit.resolvers).await {
        tracing::error!(error = %format!("{e:#}"), "the tunnel's resolvers couldn't be set");
        warn_of_lan().await;
        return;
    }
    tracing::info!(resolvers = ?exit.resolvers, "this machine's names are looked up through the exit node");
    match dns::others_with_all(tun).await {
        Ok(others) if !others.is_empty() => tracing::warn!(
            links = ?others,
            "these links have the routing domain `~.` too: names are looked up by their resolvers as well as through the exit node"
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %format!("{e:#}"), "other links' domains"),
    }
}

fn warn_of_lan_resolvers(config: &Config, lan: &[IpNet]) {
    let resolv_conf = config
        .peer_api
        .as_ref()
        .map_or_else(config::PeerApi::default_resolv_conf, |api| {
            api.resolv_conf.clone()
        });
    let uplink = lookup::uplink_resolv_conf(&resolv_conf);
    let resolvers = doh::resolvers_in(&uplink, 53).unwrap_or_default();
    let local: Vec<_> = resolvers
        .iter()
        .map(|resolver| resolver.ip())
        .filter(|ip| lan.iter().any(|net| net.contains(ip)))
        .collect();
    if !local.is_empty() {
        tracing::warn!(
            resolvers = ?local,
            "this machine's resolvers are on its own network, which goes into the tunnel without `exit_node.allow_lan: true`: its names go unanswered"
        );
    }
}

/// On SIGHUP or [`control::Request::Reload`] (`taillightd exit-node use` and `off`), reads the
/// settings again for the exit node that this machine uses: which one, whether one is used at
/// all, and `allow_lan` and `when_gone`, are followed at once. Nothing else is: to offer one or
/// no longer, or another table, taillightd starts again. Settings that don't load change nothing.
async fn reloads(
    path: &std::path::Path,
    config: &Config,
    daemon: &Daemon,
    exit_node: &tokio::sync::watch::Sender<config::ExitNode>,
) -> anyhow::Result<()> {
    let mut hangup = signal(SignalKind::hangup()).context("listening for SIGHUP")?;
    let mut asked = daemon.reload_requests();
    loop {
        let (what, answer) = tokio::select! {
            _ = hangup.recv() => (control::Asked::Reload, None),
            Some((what, answer)) = async {
                match &mut asked {
                    Some(asked) => asked.recv().await,
                    None => std::future::pending().await,
                }
            } => (what, Some(answer)),
        };
        let outcome = match what {
            control::Asked::Reload => reload_now(path, config, daemon, exit_node).await,
            control::Asked::PutBack => put_back_now(config, daemon, exit_node).await,
        };
        if let Some(answer) = answer {
            _ = answer.send(outcome);
        }
    }
}

/// One reading of the settings for [`reloads`], followed at once also before the device is up:
/// what came of it, as the log and the command say.
async fn reload_now(
    path: &std::path::Path,
    config: &Config,
    daemon: &Daemon,
    exit_node: &tokio::sync::watch::Sender<config::ExitNode>,
) -> control::Reloaded {
    let outcome = reload(path, exit_node);
    if !outcome.followed {
        return outcome;
    }
    let exit = exit_node.borrow().clone();
    before_the_device(config, &exit, daemon)
        .await
        .unwrap_or(outcome)
}

/// [`control::Request::PutBack`]: the block before the exit node is there put back, as the
/// settings that are followed now say, without reading them again (#43). Once the exit node's own
/// round runs, it keeps its rules itself.
async fn put_back_now(
    config: &Config,
    daemon: &Daemon,
    exit_node: &tokio::sync::watch::Sender<config::ExitNode>,
) -> control::Reloaded {
    let exit = exit_node.borrow().clone();
    if !blocks_early(&exit) {
        return control::Reloaded::new(
            true,
            "the settings it follows use no exit node with `when_gone: block`: nothing to put back",
        );
    }
    before_the_device(config, &exit, daemon)
        .await
        .unwrap_or_else(|| {
            control::Reloaded::new(true, "its exit node's round keeps its rules itself")
        })
}

/// One reading of the settings for [`reload_now`]: what came of it, as the log and the command say.
fn reload(
    path: &std::path::Path,
    exit_node: &tokio::sync::watch::Sender<config::ExitNode>,
) -> control::Reloaded {
    let new = match Config::load(path) {
        Ok(config) => config.exit_node,
        Err(e) => {
            let e = format!("{e:#}");
            tracing::error!(error = %e, "the settings don't load; nothing changes");
            return control::Reloaded::new(false, format!("the settings don't load: {e}"));
        }
    };
    let old = exit_node.borrow().clone();
    match exit_use::reloadable(&old, &new) {
        Ok(true) => {
            tracing::info!(?new, "the exit node's settings, read again");
            exit_node.send_replace(new);
            control::Reloaded::new(true, "taillightd follows the settings now")
        }
        Ok(false) => {
            tracing::info!("the exit node's settings are as they were");
            control::Reloaded::new(true, "taillightd already does as the settings say")
        }
        Err(why) => {
            tracing::error!(
                why,
                "taillightd has to start again for that; nothing changes"
            );
            control::Reloaded::new(
                false,
                format!(
                    "{why}: taillightd does that once it starts again (systemctl restart taillightd)"
                ),
            )
        }
    }
}

/// `taillightd exit-node use NODE` and `off`: the settings changed to use `node` or none, and
/// followed at once: by the daemon if it runs; if it doesn't, with `off`, by taking away what a
/// stop under `when_gone: block` left. Settings that can't be read or changed don't keep `off`
/// from that.
async fn set_exit_node(path: &std::path::Path, node: Option<&[String]>) -> anyhow::Result<()> {
    // Settings that can't be changed safely are left as they are, with what to write by hand.
    let edited = std::fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))
        .and_then(|text| {
            let edited = edit::exit_node_use(&text, node)
                .with_context(|| format!("changing {}", path.display()))?;
            if edited.text != text {
                edit::replace(path, &edited.text)?;
            }
            Ok(edited)
        })
        .with_context(|| format!("{} is unchanged: {}", path.display(), edit::by_hand(node)));
    let config = match (edited, node) {
        (Ok(edited), _) => {
            for note in &edited.notes {
                println!("{note}");
            }
            Config::parse(&edited.text)?
        }
        (Err(e), Some(_)) => return Err(e),
        // `off` still lets the machine out directly, if taillightd isn't running, and fails.
        (Err(e), None) => {
            exit_node_rules_off(path).await?;
            return Err(e);
        }
    };
    let what = match node {
        Some(node) => format!("the settings use {}", control::shown(&node.join(", "))),
        None => "the settings use no exit node".into(),
    };
    if control::runs(&config.socket) {
        let reloaded = control::reload(&config.socket).await?;
        if !reloaded.followed {
            bail!("{what}, but {}", reloaded.message);
        }
        println!("{what}: {}", reloaded.message);
        return Ok(());
    }
    println!("{what}; taillightd is not running");
    match node {
        Some(_) => Ok(()),
        None => {
            let _only = only_instance(state_dir(&config), std::path::Path::new(RUN_DIR))?;
            let own = config.firewall == config::Firewall::Own;
            exit_node_off(config.exit_node.table, own).await
        }
    }
}

/// `taillightd exit-node off --rules-only`, as the package does when it is removed: what a stop
/// under `when_gone: block` left, taken away, with the settings as they are. Where they can't be
/// read, only what is recognizably taillightd's: its rules for the default table, the drop link
/// and its marks' nftables table; the table's routes stay, unused.
async fn exit_node_rules_off(path: &std::path::Path) -> anyhow::Result<()> {
    let run = std::path::Path::new(RUN_DIR);
    let e = match Config::load(path) {
        Ok(config) => {
            let _only = only_instance(state_dir(&config), run)?;
            let own = config.firewall == config::Firewall::Own;
            return exit_node_off(config.exit_node.table, own).await;
        }
        Err(e) => e,
    };
    let table = config::ExitNode::default().table;
    eprintln!(
        "warning: {e:#}: taking away only what is taillightd's own: its rules for table {table}, its drop link {} and its nftables table {}",
        exit_use::DROP_LINK,
        exit_use::MARKS_TABLE
    );
    // The state folder is in the settings: only the machine's lock is taken.
    let _run = lock(run)?;
    let was = exit_use::remove_ours(table).await?;
    exit_use::unmark_connections().await?;
    match was {
        true => println!("this machine goes out directly again"),
        false => println!("nothing to take away: this machine already goes out directly"),
    }
    Ok(())
}

/// `taillightd exit-node off`: what a stop under `when_gone: block` left, taken away.
async fn exit_node_off(table: u32, own: bool) -> anyhow::Result<()> {
    let was = exit_use::in_place(table).await?;
    exit_use::remove(table).await?;
    if own {
        exit_use::unmark_connections().await?;
    }
    match was {
        true => println!("this machine goes out directly again"),
        false => println!("nothing to take away: this machine already goes out directly"),
    }
    Ok(())
}

/// Uses the exit node that the configuration names while the node runs (ADR 0002): the host's
/// traffic goes into the TUN by the exit node's table, and the device sends it to that node while
/// the node is there and offers itself. While it isn't, the traffic goes nowhere, or out directly
/// with `when_gone: direct`. With no exit node to use, it waits for ever.
async fn use_exit_node(
    config: &Config,
    device: &Device,
    daemon: &Daemon,
    mut exit_node: tokio::sync::watch::Receiver<config::ExitNode>,
) -> anyhow::Result<()> {
    if config.exit_node.offer {
        return std::future::pending().await;
    }
    // From now on this round follows the settings, not a reload (`before_the_device`).
    *daemon.exit_node_followed.lock().await = true;
    loop {
        while !exit_node.borrow_and_update().uses() {
            exit_node
                .changed()
                .await
                .context("following the settings")?;
        }
        use_while_named(config, device, daemon, &mut exit_node).await?;
        // The settings name none any more (`taillightd exit-node off`): out directly again.
        let prefs = tailscale::RoutePrefs {
            exit_node: None,
            accept_subnet_routes: true,
        };
        device.set_route_prefs(prefs).await?;
        let table = exit_node.borrow().table;
        dns::give_back(&config.tun.name).await?;
        exit_use::remove(table).await?;
        if config.firewall == config::Firewall::Own {
            exit_use::unmark_connections().await?;
        }
        daemon.not_using();
        tracing::info!("no exit node any more: this machine goes out directly");
    }
}

/// What a probe or a round of pings measured, for the choice of exit node.
enum Measured {
    /// A round of probes through the node in use, with what the tunnel says of it if none answered.
    Probed {
        node: String,
        answered: bool,
        tunnel: Option<taillight_exitnodes::Tunnel>,
        began: tokio::time::Instant,
        /// If none answered, the count from beyond the exit node at the end.
        counted: Option<u64>,
    },
    /// Each exit node's round trips.
    Pinged(Vec<(String, Vec<Option<Duration>>)>),
}

/// The name of the peer with the stable id `node`, for the log.
fn shown_node(peers: &[taillight_exitnodes::Peer], node: &str) -> String {
    let name = peers
        .iter()
        .find(|peer| peer.id == node)
        .map(|peer| peer.name.as_str());
    name.unwrap_or(node).to_owned()
}

/// [`use_exit_node`] while the settings name an exit node; returns once they name none.
async fn use_while_named(
    config: &Config,
    device: &Device,
    daemon: &Daemon,
    exit_node: &mut tokio::sync::watch::Receiver<config::ExitNode>,
) -> anyhow::Result<()> {
    let tun = &config.tun.name;
    // With `firewall: external`, the host's own (docs/firewall.md), and no refusals of ours: no
    // gateway is routed by its uplink then.
    let own = config.firewall == config::Firewall::Own;
    // The gateways that the table routes already, from the start or a stop under `block`, keep
    // their refusals until the first round has its own.
    let mut guarded: Vec<exit_use::Gateway> = Vec::new();
    // The connection marks while they can't be installed: tried again after pauses that grow,
    // and said in `status`, instead of ending the daemon, which would start again and fail the
    // same way (#43).
    let mut unmarked: Option<Unmarked> = None;
    if own {
        exit_use::loosen(tun)?;
        guarded = exit_use::routed_gateways(config.exit_node.table).await?;
        if let Err(e) = exit_use::mark_connections(tun, &guarded).await {
            // The first round takes the gateways' routes away, as they have no refusals.
            guarded.clear();
            unmarked = Some(Unmarked::after(None, &e));
        }
    }
    let mut changes = device.peer_changes().await?;
    // The kernel tells of another gateway or uplink, or of rules and routes of the exit node's
    // table taken away, and nf_tables of a flushed ruleset, which takes the gateways' refusals
    // with it; where either can't be watched, they are looked at again as often as the uplink.
    let mut networks = host::Networks::watch_with_routes(tun)
        .inspect_err(|e| tracing::warn!(error = %format!("{e:#}"), "not told of other gateways"))
        .ok();
    let mut ruleset = own
        .then(|| {
            firewall::Changes::watch()
                .inspect_err(
                    |e| tracing::warn!(error = %format!("{e:#}"), "not told of a flushed ruleset"),
                )
                .ok()
        })
        .flatten();
    let mut every = tokio::time::interval(config.uplink.interval());
    let settle = config.changes.settle();
    let mut last = None;
    let mut names: Option<(Vec<std::net::IpAddr>, bool)> = None;
    // The choice between the exit nodes, with what the probes and pings measure, which come back
    // from their tasks by `measured`.
    let mut failover = taillight_exitnodes::Failover::default();
    let (measuring, mut measured) = tokio::sync::mpsc::channel::<Measured>(4);
    let mut traffic = exit_auto::Traffic::new(
        daemon.counters.to_tailnet.load(Relaxed),
        tokio::time::Instant::now(),
    );
    let (mut probe_at, mut ping_at) = (tokio::time::Instant::now(), tokio::time::Instant::now());
    let (mut probing, mut pinging) = (false, false);
    let mut probed: Option<String> = None;
    let mut measuring_before = false;
    // The subnet routes that the count from beyond leaves out, while its table is in place, and
    // the count read last, and when.
    let mut beyond: Option<Vec<ipnet::IpNet>> = None;
    let mut beyond_seen: Option<(u64, tokio::time::Instant)> = None;
    // The routes that the table was given last, and how often it or the rules were found lacking
    // and put back, with what lacked the last time (#40).
    let mut applied = std::collections::BTreeSet::new();
    let mut put_back = control::PutBack::default();
    // Repairs come at once at first, then no more than once a second while something keeps taking
    // the rules away, so that the two don't take turns as fast as they can (#43).
    let mut repairs = Repairs::new(tokio::time::Instant::now());
    loop {
        let exit = exit_node.borrow_and_update().clone();
        if !exit.uses() {
            return Ok(());
        }
        let wanted = exit.use_nodes.join(", ");
        let wanted = &wanted;
        let names_now = (exit.resolvers.clone(), exit.allow_lan);
        if names.as_ref() != Some(&names_now) {
            look_names_up(config, &exit).await;
            names = Some(names_now);
        }
        let nodes = device.peers().await?;
        let paths = device.peer_paths().await.unwrap_or_default();
        let mut peers = exit_auto::peers(&nodes, &paths, exit_auto::measures(&exit.use_nodes));
        let ours = device.self_node().await?.tailnet;
        exit_auto::keep_auto_off_shared(&mut peers, &nodes, ours.as_deref(), &exit.use_nodes);
        let at = tokio::time::Instant::now();
        let busy = traffic.note(daemon.counters.to_tailnet.load(Relaxed), at);
        let choice = failover.choose(&exit.wanted(), &peers, traffic.quiet(at), at.into_std());
        let there = choice
            .node
            .as_ref()
            .map(|id| tailscale::StableNodeId(id.clone()));
        let chosen = choice
            .node
            .as_ref()
            .and_then(|id| peers.iter().find(|peer| peer.id == *id))
            .map(|peer| peer.name.clone());
        let direct = !choice.default_routes;
        let lan = if exit.allow_lan {
            host::lan_subnets(tun).await?
        } else {
            Vec::new()
        };
        // With `allow_lan`, the uplinks' networks that it lets past are thrown past the tunnel,
        // their gateways among them, whose ARP requests are answered so; the others' are not (#46).
        let (strict, routes) = strict_rp_filter(tun);
        let (strict, gateways) = exit_use::strict_and_gateways(&routes, &strict, &lan);
        let gateways = match own && !direct {
            true => gateways,
            false => Vec::new(),
        };
        let now = (
            (wanted.clone(), choice.label.clone()),
            there,
            direct,
            lan,
            gateways,
            strict,
        );
        if last.as_ref().map(|(before, _)| before) != Some(&now) {
            let ((wanted, label), there, direct, lan, gateways, strict) = &now;
            let prefs = tailscale::RoutePrefs {
                exit_node: there.clone(),
                accept_subnet_routes: true,
            };
            device.set_route_prefs(prefs).await?;
            (guarded, applied) = put_gateways(tun, &exit, *direct, lan, &guarded, gateways).await?;
            // Where no gateway's ARP is let through, the tunnel itself may stall.
            let stalling: Vec<String> = match direct {
                true => Vec::new(),
                false => strict
                    .iter()
                    .filter(|dev| !guarded.iter().any(|gateway| gateway.dev == **dev))
                    .cloned()
                    .collect(),
            };
            if !strict.is_empty()
                && last
                    .as_ref()
                    .is_none_or(|((.., before), _)| before != strict)
            {
                tracing::warn!(
                    interfaces = ?strict,
                    "{}",
                    exit_use::strict_rp_filter_text(strict, &stalling)
                );
            }
            let not_let_past = exit_use::not_let_past(lan);
            if !not_let_past.is_empty() {
                tracing::warn!(
                    networks = ?not_let_past,
                    "with `allow_lan`, only networks that lie wholly in the private, link-local and unique-local ranges go past the exit node: these go through it"
                );
            }
            match (there, direct) {
                (Some(_), _) => tracing::info!(
                    node = label.as_deref().unwrap_or(wanted),
                    ?lan,
                    "using the exit node"
                ),
                (None, true) => tracing::warn!(
                    node = wanted,
                    "the exit node is not there: going out directly"
                ),
                (None, false) => tracing::warn!(
                    node = wanted,
                    "the exit node is not there: this machine's traffic goes nowhere until it is"
                ),
            }
            last = Some((now, stalling));
        }
        if let Some(((_, there, _, _, _, strict), stalling)) = &last {
            daemon.using(control::Using {
                node: wanted.clone(),
                chosen: chosen.clone(),
                label: choice.label.clone(),
                candidates: failover.status(&exit.wanted(), &peers, at.into_std()),
                there: there.is_some(),
                direct_when_gone: exit.when_gone == config::WhenGone::Direct,
                strict_rp_filter: strict.clone(),
                stalling: stalling.clone(),
                not_blocked: None,
                put_back: put_back.clone(),
                marks_missing: unmarked.as_ref().map(|u| u.why.clone()),
            });
        }
        // A round of probes through the node in use when due, and pings of the exit nodes: only
        // when the list gives a choice.
        let measures = exit_auto::measures(&exit.use_nodes);
        if measuring_before && !measures {
            // From a list to one name: what was measured no longer counts.
            failover = taillight_exitnodes::Failover::default();
            probed = None;
        }
        measuring_before = measures;
        // The count from beyond, for a probe that is only late under load: with a table of our own.
        match (own && measures, &beyond) {
            (true, _) => {
                let routes = exit_auto::subnet_routes(&nodes);
                if beyond.as_ref() != Some(&routes) {
                    if let Err(e) = exit_auto::count_from_beyond(tun, &routes).await {
                        tracing::warn!(error = %format!("{e:#}"), "can't count what comes from beyond the exit node: probes alone tell");
                    }
                    beyond = Some(routes);
                    beyond_seen = None;
                }
            }
            (false, Some(_)) => {
                if let Err(e) = exit_auto::stop_counting_from_beyond().await {
                    tracing::warn!(error = %format!("{e:#}"), "taking the count from beyond away");
                }
                beyond = None;
            }
            (false, None) => {}
        }
        let node_in_use = failover.current().map(str::to_owned);
        let in_use = node_in_use.is_some();
        if !in_use {
            probed = None;
        }
        if let Some(node) = node_in_use.filter(|_| measures && !probing && at >= probe_at) {
            probing = true;
            let wait = match probed.as_deref() == Some(node.as_str()) {
                true => exit_auto::PROBE_WAIT,
                false => exit_auto::PROBE_FIRST_WAIT,
            };
            probed = Some(node.clone());
            let resolvers = match exit.resolvers.is_empty() {
                true => config::ExitNode::default().resolvers,
                false => exit.resolvers.clone(),
            };
            let key = nodes
                .iter()
                .find(|peer| peer.stable_id.0 == node)
                .map(|peer| peer.node_key);
            let (measuring, device) = (measuring.clone(), device.clone());
            let count = beyond.is_some();
            tokio::spawn(async move {
                let began = tokio::time::Instant::now();
                let answered = exit_auto::probe_round(&resolvers, wait).await;
                let counted = match (answered, count) {
                    (false, true) => exit_auto::from_beyond().await.ok(),
                    _ => None,
                };
                let tunnel = match (answered, key) {
                    (false, Some(key)) => device.peer_health().await.ok().and_then(|health| {
                        let (_, health) = health.into_iter().find(|(k, _)| *k == key)?;
                        Some(exit_auto::tunnel(&health))
                    }),
                    _ => None,
                };
                let probed = Measured::Probed {
                    node,
                    answered,
                    tunnel,
                    began,
                    counted,
                };
                _ = measuring.send(probed).await;
            });
        }
        if measures && !pinging && at >= ping_at {
            pinging = true;
            ping_at = at + exit_auto::PING_EVERY;
            let (measuring, nodes) = (
                measuring.clone(),
                exit_auto::to_ping(&failover, &peers, &exit.use_nodes),
            );
            tokio::spawn(async move {
                let pinged = exit_auto::ping_all(nodes).await;
                _ = measuring.send(Measured::Pinged(pinged)).await;
            });
        }
        let next = next_measure(
            at,
            measures,
            (in_use && !probing).then_some(probe_at),
            (!pinging).then_some(ping_at),
        );
        let networks_changed = async {
            match &mut networks {
                Some(watching) => watching.next(settle).await,
                None => std::future::pending().await,
            }
        };
        let ruleset_changed = async {
            match &mut ruleset {
                Some(watching) => watching.next(settle).await,
                None => std::future::pending().await,
            }
        };
        let repair_again = repairs.wait();
        let marks_again = async {
            match &unmarked {
                Some(unmarked) => tokio::time::sleep_until(unmarked.at).await,
                None => std::future::pending().await,
            }
        };
        // Whether the marks table is to be looked for: after nf_tables told of a change, or in a
        // round while it can't tell; and the rules and the table, likewise after the kernel told.
        let mut look = false;
        let mut look_at_rules = false;
        tokio::select! {
            changed = changes.changed() => changed.context("following the peers")?,
            changed = exit_node.changed() => changed.context("following the settings")?,
            _ = every.tick() => {
                look = ruleset.is_none();
                look_at_rules = networks.is_none();
            }
            () = tokio::time::sleep_until(next) => {}
            () = marks_again => {}
            () = repair_again => look_at_rules = true,
            Some(measured) = measured.recv() => match measured {
                Measured::Probed { node, answered, tunnel, began, counted } => {
                    probing = false;
                    let at = tokio::time::Instant::now();
                    // Traffic from beyond the node meanwhile: it works, its answer is only late.
                    let answered = answered || counted.is_some_and(|count| {
                        let grew = exit_auto::grew_from_beyond(beyond_seen, count, began);
                        beyond_seen = Some((count, at));
                        if grew {
                            tracing::debug!(node = %shown_node(&peers, &node), "no answer in time, but traffic from beyond the exit node: it works");
                        }
                        grew
                    });
                    probe_at = at + exit_auto::probe_pause(!answered, busy);
                    if failover.probed_with(&node, answered, tunnel, began.into_std(), at.into_std()) {
                        // The choice is made again now, and the next node probed at once.
                        probe_at = at;
                        tracing::warn!(node = %shown_node(&peers, &node), "the exit node in use doesn't answer: choosing again");
                    }
                }
                Measured::Pinged(pinged) => {
                    pinging = false;
                    let at = std::time::Instant::now();
                    for (node, round_trips) in pinged {
                        for round_trip in round_trips {
                            failover.pinged(&node, round_trip, at);
                        }
                    }
                }
            },
            seen = networks_changed => match seen {
                None => {
                    tracing::warn!("the kernel's reports of routes ended: looking at gateways and rules in rounds");
                    networks = None;
                }
                Some(_) => look_at_rules = true,
            },
            seen = ruleset_changed => match seen {
                None => {
                    tracing::warn!("nf_tables' notifications ended: a flushed ruleset is found in rounds");
                    ruleset = None;
                }
                Some(_) => look = true,
            },
        }
        // A flushed ruleset took the marks and the gateways' refusals: put back at once, or, if
        // they can't be, the gateways' routes are taken away first (ADR 0002, 5).
        let gone = match own && look {
            false => false,
            true => match exit_use::marks_in_place(tun, &guarded).await {
                Ok(there) => !there,
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "can't look for the connection marks");
                    false
                }
            },
        };
        // Rules or routes of the table taken away by something else: put back in the next round,
        // which applies them again, as at a change.
        if look_at_rules && last.is_some() {
            let now = tokio::time::Instant::now();
            repairs.held = now < repairs.next;
            if !repairs.held && taken_away(exit_node.borrow().table, &applied, &mut put_back).await
            {
                last = None;
                repairs.repaired(now);
            }
        }
        if unmarked
            .as_ref()
            .is_some_and(|u| tokio::time::Instant::now() >= u.at)
        {
            match exit_use::mark_connections(tun, &guarded).await {
                Ok(()) => {
                    tracing::info!("the connection marks are in place again");
                    unmarked = None;
                    // Applied again, with the gateways' routes and their refusals.
                    last = None;
                }
                Err(e) => unmarked = Some(Unmarked::after(unmarked.take(), &e)),
            }
        }
        if gone {
            match exit_use::mark_connections(tun, &guarded).await {
                Ok(()) => tracing::warn!("the connection marks were gone: put back"),
                Err(e) => {
                    unmarked = Some(Unmarked::after(unmarked.take(), &e));
                    if let Some(((_, _, direct, lan, ..), _)) = &last {
                        let table = exit_node.borrow().table;
                        applied = exit_use::apply(tun, table, *direct, lan, &[]).await?;
                    }
                    guarded.clear();
                    // Looked at again: the warning now says that the tunnel may stall.
                    last = None;
                }
            }
        }
    }
}

/// When the exit node's rules may be put back again, after they were taken away (#43): at once up
/// to [`BURST`](Self::BURST) times in a row, then once each [`EVERY`](Self::EVERY) while they keep
/// being taken away, so that the two don't take turns as fast as they can, and nothing goes out
/// directly for longer than that; each quiet `EVERY` gives one at once back.
#[derive(Debug)]
struct Repairs {
    /// The earliest time for the next.
    next: tokio::time::Instant,
    /// When the repairs so far, one `EVERY` each, are paid for.
    paid: tokio::time::Instant,
    /// Whether a look at the rules waits for `next`.
    held: bool,
    /// Whether repairs wait now; said once when they begin to.
    limited: bool,
}

impl Repairs {
    const BURST: u32 = 5;
    const EVERY: Duration = Duration::from_secs(1);

    fn new(now: tokio::time::Instant) -> Self {
        Self {
            next: now,
            paid: now,
            held: false,
            limited: false,
        }
    }

    /// Until a held look may be taken, then no longer held; never while none is. So a look that
    /// isn't taken then, as the settings stop blocking, doesn't wake it at once again (#49).
    async fn wait(&mut self) {
        if !self.held {
            return std::future::pending().await;
        }
        tokio::time::sleep_until(self.next).await;
        self.held = false;
    }

    /// The rules were put back at `now`.
    fn repaired(&mut self, now: tokio::time::Instant) {
        self.paid = self.paid.max(now) + Self::EVERY;
        self.next = self
            .paid
            .checked_sub(Self::EVERY * (Self::BURST - 1))
            .unwrap_or(now);
        let limited = self.next > now;
        if limited && !self.limited {
            tracing::warn!(
                every = ?Self::EVERY,
                "the exit node's rules keep being taken away: put back no more often than this"
            );
        }
        self.limited = limited;
    }
}

/// The connection marks while they can't be installed (#43): why, and when they are tried again.
#[derive(Debug)]
struct Unmarked {
    why: String,
    at: tokio::time::Instant,
    pause: Duration,
}

impl Unmarked {
    const FIRST_PAUSE: Duration = Duration::from_secs(1);
    const LONGEST_PAUSE: Duration = Duration::from_secs(60);

    /// After another failure, `e`, with `before` the one before it, if any: a pause twice as long
    /// as the last, up to a minute. Said in the log the first time and when the reason changes.
    fn after(before: Option<Self>, e: &anyhow::Error) -> Self {
        let why = format!("{e:#}");
        let pause = before.as_ref().map_or(Self::FIRST_PAUSE, |before| {
            (before.pause * 2).min(Self::LONGEST_PAUSE)
        });
        if before.as_ref().is_none_or(|before| before.why != why) {
            tracing::error!(
                error = %why,
                again_in = ?pause,
                "the connection marks can't be installed: connections from this machine's networks get no answers until they are"
            );
        }
        Self {
            why,
            at: tokio::time::Instant::now() + pause,
            pause,
        }
    }
}

/// When the round is due for a measure, at `at`: the probe of the node in use at `probe`, if one
/// can start, or the pings at `ping`, if they can; those under way wake it when they end, and the
/// settings or the peers when they change. A probe with no node in use, or pings under way, are
/// left out: their time is past, and the round would turn at once and again (#42).
fn next_measure(
    at: tokio::time::Instant,
    measures: bool,
    probe: Option<tokio::time::Instant>,
    ping: Option<tokio::time::Instant>,
) -> tokio::time::Instant {
    let later = at + Duration::from_secs(3600);
    match measures {
        true => [probe, ping].into_iter().flatten().min().unwrap_or(later),
        false => later,
    }
}

/// Whether something else took away rules of the exit node's `table` or routes of `applied` (#40),
/// as `ip rule flush` or another VPN's cleanup do: then they are to be applied again, and what
/// lacked is said in the log and counted in `put_back`, for `status`.
async fn taken_away(
    table: u32,
    applied: &std::collections::BTreeSet<exit_use::Route>,
    put_back: &mut control::PutBack,
) -> bool {
    match exit_use::lacking(table, applied).await {
        Ok(lacking) if lacking.is_empty() => false,
        Ok(lacking) => {
            tracing::warn!(
                ?lacking,
                "the exit node's rules or routes were taken away: putting them back"
            );
            put_back.times += 1;
            put_back.last = lacking;
            true
        }
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "can't look at the exit node's rules");
            false
        }
    }
}

/// Tells systemd, if it watches, that the daemon is alive: while the uplink watcher's rounds keep
/// coming, as they do only while the task that forwards and keeps the rules isn't stuck. Without a
/// word, systemd kills the daemon and starts it again.
async fn watchdog(config: &Config, daemon: &Daemon) {
    let Some(limit) = notify::watchdog() else {
        return std::future::pending().await;
    };
    let uplink = &config.uplink;
    let stale = 2 * (uplink.interval() + uplink.timeout()) + host::PROGRAM_LIMIT;
    let mut progress = notify::Progress::new(stale, tokio::time::Instant::now());
    let mut every = tokio::time::interval(limit / 3);
    let mut said = false;
    loop {
        every.tick().await;
        if progress.alive(daemon.rounds(), tokio::time::Instant::now()) {
            notify::send("WATCHDOG=1");
            said = false;
        } else if !said {
            tracing::error!(
                stale_secs = stale.as_secs(),
                "the uplink watcher has done no round for this long: systemd will start the daemon again"
            );
            said = true;
        }
    }
}

async fn stop(device: &Device) {
    if device.force_shutdown(Some(Duration::from_secs(3))).await
        != tailscale::ShutdownStatus::Success
    {
        tracing::warn!("the node did not stop within 3 s");
    }
}

/// What control and the tailnet's admins see of the node: taillightd and its version, which
/// control shows as `taillightd-0.1.0` and doesn't take for a release of Tailscale's own client;
/// no package says how it was installed, it doesn't update itself, and its keys are in a plain file.
fn identify(ts: &mut tailscale::Config) {
    ts.client_name = Some("taillightd".into());
    ts.app_info = tailscale::AppInfo {
        version: Some(env!("CARGO_PKG_VERSION").into()),
        package: None,
        allows_update: false,
        state_encrypted: Some(false),
    };
}

async fn start_device(
    config: &Config,
    name: String,
    daemon: &Daemon,
) -> anyhow::Result<Arc<Device>> {
    if let Some(dir) = config.key_file.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    // A node that was forwarding before keeps offering its routes through a restart, so that
    // clients don't leave it for those few seconds. A new one offers nothing until it forwards.
    let restarting = config.key_file.exists();
    let mut ts = tailscale::Config::default_with_key_file(&config.key_file).await?;
    identify(&mut ts);
    ts.requested_hostname = Some(name);
    ts.requested_tags = config.tags.clone();
    // The chain of Tailnet Lock's updates, kept beside the keys: with it, the node checks peers'
    // signatures and leaves out those without a good one.
    ts.tailnet_lock_dir = Some(tailnet_lock_dir(config));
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
    if let Some(ssh) = &config.ssh {
        // Control sends the rules for SSH only to nodes that have keys for it.
        let key = ssh::host_key(config, ssh)?;
        ts.ssh_host_keys = vec![ssh::public_key(&key)?];
    }

    let credential = match &config.auth_key_file {
        Some(path) => Credential::read(path)?,
        None => None,
    };
    let mut auth_key = None;
    match credential {
        Some(Credential::AuthKey(key)) => auth_key = Some(key),
        Some(Credential::OAuthSecret(secret)) => {
            // Only a node that isn't in the tailnet needs an auth key.
            if restarting {
                let device = new_device(&ts, None, daemon).await?;
                match device.is_authorized().await? {
                    AuthState::NotAuthorized(_) => {}
                    AuthState::Authorized | AuthState::NeedsApproval => return Ok(device),
                }
                daemon.take_device();
                stop(&device).await;
            }
            auth_key = Some(enrolled_key(config, &secret, daemon).await);
        }
        None => {}
    }
    let device = new_device(&ts, auth_key, daemon).await?;
    match device.is_authorized().await? {
        AuthState::Authorized => {}
        AuthState::NotAuthorized(url) => {
            tracing::warn!(%url, "sign in to add this node to the tailnet");
        }
        AuthState::NeedsApproval => tracing::warn!("an admin has to approve this node"),
    }
    Ok(device)
}

/// Where Tailnet Lock's chain is kept: the folder `tailnet-lock` beside the key file.
fn tailnet_lock_dir(config: &Config) -> std::path::PathBuf {
    state_dir(config).join(TAILNET_LOCK_FOLDER)
}

/// The folder of the key file, where the node keeps its state.
fn state_dir(config: &Config) -> &std::path::Path {
    config
        .key_file
        .parent()
        .unwrap_or(std::path::Path::new("."))
}

/// Takes the machine's lock and the state folder's, which are held while the node runs: two nodes
/// with the same keys would take each other's place in the tailnet, and any second node would replace
/// the first's socket, table and rules, and remove them when it stops.
fn only_instance(
    state: &std::path::Path,
    run: &std::path::Path,
) -> anyhow::Result<[std::fs::File; 2]> {
    Ok([lock(run)?, lock(state)?])
}

/// Whether a node holds the lock in `dir`, without taking it.
fn runs(dir: &std::path::Path) -> bool {
    use rustix::fs::{FlockOperation, flock};
    let Ok(file) = std::fs::File::open(dir.join(INSTANCE_LOCK)) else {
        return false;
    };
    matches!(
        flock(&file, FlockOperation::NonBlockingLockShared),
        Err(rustix::io::Errno::WOULDBLOCK)
    )
}

/// Takes the lock in `dir`. A folder it makes is root's alone, and so is the lock, also one made
/// before: a local user who could open it could hold it, and no daemon would start (#49).
fn lock(dir: &std::path::Path) -> anyhow::Result<std::fs::File> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    use rustix::fs::{FlockOperation, flock};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join(INSTANCE_LOCK);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("making {} root's alone", path.display()))?;
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(file),
        Err(rustix::io::Errno::WOULDBLOCK) => bail!(
            "taillightd already runs (it holds {}): stop it first (systemctl stop taillightd)",
            dir.display()
        ),
        Err(e) => Err(e).with_context(|| format!("locking {}", path.display())),
    }
}

const INSTANCE_LOCK: &str = "taillightd.lock";
/// The machine's: what a node changes there (the nftables table, iptables rules) is shared, whatever
/// its state folder. The service's `RuntimeDirectory`.
const RUN_DIR: &str = "/run/taillightd";

const TAILNET_LOCK_FOLDER: &str = "tailnet-lock";
/// The last addresses found for the node's own names, while it uses an exit node.
const OWN_NAMES: &str = "own-names.json";

async fn new_device(
    ts: &tailscale::Config,
    auth_key: Option<String>,
    daemon: &Daemon,
) -> anyhow::Result<Arc<Device>> {
    let device = Arc::new(Device::new(ts, auth_key).await?);
    daemon.set_device(device.clone());
    tokio::spawn(log_control_messages(device.control_messages().await?));
    Ok(device)
}

/// Logs what control says is wrong with the node, such as why it sent no addresses, each time
/// that changes, until the device stops.
async fn log_control_messages(
    mut messages: tokio::sync::watch::Receiver<
        Arc<std::collections::BTreeMap<String, tailscale::DisplayMessage>>,
    >,
) {
    let mut logged = std::collections::BTreeMap::new();
    loop {
        let now: std::collections::BTreeMap<_, _> = messages
            .borrow_and_update()
            .iter()
            .map(|(id, message)| (id.clone(), control::Message::from_control(message)))
            .collect();
        for (id, message) in &now {
            if logged.get(id) != Some(message) {
                tracing::warn!(
                    title = message.title,
                    text = message.text,
                    severity = message.severity,
                    link = message.link.as_deref().unwrap_or_default(),
                    "control says"
                );
            }
        }
        for (id, message) in &logged {
            if !now.contains_key(id) {
                tracing::info!(title = message.title, "control no longer says");
            }
        }
        logged = now;
        if messages.changed().await.is_err() {
            return;
        }
    }
}

/// An auth key for the OAuth client's secret, however many attempts it takes: the machine may have started
/// before its network, and somebody may put the client right meanwhile.
async fn enrolled_key(config: &Config, secret: &str, daemon: &Daemon) -> String {
    let mut wait = Duration::from_secs(2);
    loop {
        match enroll::auth_key(secret, &config.tags, &config.oauth).await {
            Ok(key) => {
                tracing::info!("got an auth key to join the tailnet with");
                daemon.problem(None);
                return key;
            }
            Err(e) => {
                let problem = format!("can't join with the OAuth client: {e:#}");
                tracing::error!(problem, "trying again in {} s", wait.as_secs());
                daemon.problem(Some(problem));
            }
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_secs(60));
    }
}

async fn serve(
    config: &Config,
    device: &Arc<Device>,
    daemon: &Arc<Daemon>,
    exit_node: tokio::sync::watch::Receiver<config::ExitNode>,
) -> anyhow::Result<()> {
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
    // The tailnet's addresses, which the firewall keeps a gateway from having (#43).
    let (tailnet_v4_now, tailnet_v4) = tokio::sync::watch::channel(tailnet_v4_of(device).await?);
    let (tun, kept, peer_api) = loop {
        match set_up_forwarding(
            config,
            v4,
            v6,
            tailnet_v4.borrow().clone(),
            *daemon.held_down().borrow(),
        )
        .await
        {
            Ok((tun, rules)) => match start_peer_api(config, device, daemon, v4, v6).await {
                Ok(peer_api) => break (tun, rules, peer_api),
                Err(e) => {
                    let problem = format!("cannot answer DNS: {e:#}");
                    tracing::error!(problem, "offering nothing");
                    daemon.problem(Some(problem));
                    offer(device, Vec::new(), daemon).await?;
                    tokio::time::sleep(config.uplink.interval()).await;
                }
            },
            Err(e) => {
                let problem = format!("cannot forward: {e:#}");
                tracing::error!(problem, "offering nothing");
                daemon.problem(Some(problem));
                offer(device, Vec::new(), daemon).await?;
                tokio::time::sleep(config.uplink.interval()).await;
            }
        }
    };

    let queues = tun.len();
    // One receiver for each queue: the device hands it the packets of the flows it chose for it.
    let tunnel = device
        .packet_tunnel_queues(std::num::NonZeroUsize::new(queues).context("no TUN queue")?)
        .await?;
    let counters = daemon.counters.clone();
    // Where clients' packets may go, as the rules say; the rounds that keep the rules change it.
    let (destinations, followed) =
        tokio::sync::watch::channel(Arc::new(firewall::Destinations::of(&kept.0)));
    daemon.problem(None);
    let mtu = usize::from(config.tun.mtu);
    let offload = tun[0].offload();
    let udp_offload = tun[0].udp_offload();
    // Each queue's packets to the tailnet on a task of its own, and those from it on another, so
    // that neither direction waits on the other and the flows are cut and joined on several cores.
    let mut directions = tokio::task::JoinSet::new();
    for ((number, queue), receiver) in tun.iter().enumerate().zip(tunnel.receivers) {
        let up = forward::tun_to_tailnet(
            number,
            queue.clone(),
            tunnel.sender.clone(),
            mtu,
            counters.clone(),
        );
        directions.spawn(async move { up.await.context("tun to tailnet") });
        let down = forward::tailnet_to_tun(
            number,
            queue.clone(),
            receiver,
            followed.clone(),
            counters.clone(),
        );
        directions.spawn(async move { down.await.context("tailnet to tun") });
    }
    // The TUN's queue to the readers, bounded by the time its packets wait in it.
    if config.tun.queue_ms > 0 {
        let bound = forward::bound_queue(
            config.tun.name.clone(),
            tun.len(),
            config.tun.queue_time(),
            counters.clone(),
        );
        directions.spawn(async move { bound.await.context("the TUN's queue length") });
    }
    // Every minute, and at once on SIGUSR1, which the bench sends around each of its loads.
    let mut asked = signal(SignalKind::user_defined1()).context("listening for SIGUSR1")?;
    let report = async {
        let mut every = tokio::time::interval(Duration::from_secs(60));
        every.tick().await;
        loop {
            tokio::select! {
                _ = every.tick() => {}
                _ = asked.recv() => {}
            }
            // What the device dropped itself: those packets show nowhere else.
            let device_dropped = device.dropped_packets().await;
            if let Err(e) = &device_dropped {
                tracing::warn!(error = %e, "reading the device's dropped packets");
            }
            let device_dropped = device_dropped.ok();
            tracing::info!(
                to_underlay = device_dropped.as_ref().map(|d| d.to_underlay),
                to_overlay = device_dropped.as_ref().map(|d| d.to_overlay),
                from_underlay = device_dropped.as_ref().map(|d| d.from_underlay),
                without_session = device_dropped.as_ref().map(|d| d.without_session),
                in_socket = device_dropped.as_ref().map(|d| d.in_socket),
                disco = device_dropped.as_ref().map(|d| d.disco),
                stun = device_dropped.as_ref().map(|d| d.stun),
                to_tailnet = counters.to_tailnet.load(Relaxed),
                from_tailnet = counters.from_tailnet.load(Relaxed),
                unreachable = counters.unreachable.load(Relaxed),
                refused = counters.write_errors.load(Relaxed),
                cut = counters.offload.cut.load(Relaxed),
                joined = counters.offload.joined.load(Relaxed),
                dropped = counters.offload.dropped.load(Relaxed),
                read = ?counters.queues[..queues].iter().map(|q| q.read.load(Relaxed)).collect::<Vec<_>>(),
                written = ?counters.queues[..queues].iter().map(|q| q.written.load(Relaxed)).collect::<Vec<_>>(),
                "packets"
            );
        }
    };
    tracing::info!(tun = %config.tun.name, offload, udp_offload, queues, "forwarding");
    tokio::select! {
        Some(result) = directions.join_next() => result.context("a packet direction")?,
        result = watch_uplink(config, device, daemon) => result.context("watching the uplink"),
        result = peer_api => result.context("the peer api"),
        result = keep_rules(config, kept, &destinations, daemon, exit_node.clone(), tailnet_v4) => result.context("keeping the firewall rules"),
        result = follow_tailnet(device, &tailnet_v4_now) => result.context("following the tailnet's addresses"),
        result = use_exit_node(config, device, daemon, exit_node) => result.context("using the exit node"),
        () = report => unreachable!(),
    }
}

/// The tailnet's IPv4 addresses: the peers' and this node's.
async fn tailnet_v4_of(
    device: &Device,
) -> anyhow::Result<std::collections::BTreeSet<std::net::Ipv4Addr>> {
    let mut nodes = device.peers().await?;
    nodes.push(device.self_node().await?);
    Ok(nodes
        .iter()
        .filter_map(|node| node.tailnet_address.ipv4.map(|net| net.addr()))
        .collect())
}

/// Keeps `now` at the tailnet's IPv4 addresses, as the netmap changes.
async fn follow_tailnet(
    device: &Device,
    now: &tokio::sync::watch::Sender<std::collections::BTreeSet<std::net::Ipv4Addr>>,
) -> anyhow::Result<()> {
    let changes = device.peer_changes().await?;
    keep_up_with(changes, || tailnet_v4_of(device), now).await
}

/// Puts what `read` gives into `now`: once at once, as a change may have come between an earlier
/// reading and the subscription to `changes`, and then after each change.
async fn keep_up_with<T: PartialEq, F: Future<Output = anyhow::Result<T>>>(
    mut changes: tokio::sync::watch::Receiver<u64>,
    mut read: impl FnMut() -> F,
    now: &tokio::sync::watch::Sender<T>,
) -> anyhow::Result<()> {
    loop {
        let read = read().await?;
        now.send_if_modified(|was| {
            let changed = *was != read;
            *was = read;
            changed
        });
        changes.changed().await.context("following the netmap")?;
    }
}

/// Opens the TUN device, routes the tailnet's addresses to it and installs the NAT rules.
async fn set_up_forwarding(
    config: &Config,
    v4: std::net::Ipv4Addr,
    v6: std::net::Ipv6Addr,
    tailnet_v4: std::collections::BTreeSet<std::net::Ipv4Addr>,
    held: bool,
) -> anyhow::Result<(Vec<Arc<tun::Tun>>, (firewall::Rules, Option<String>))> {
    let tun = tun::Tun::open_queues(&config.tun.name, config.tun.offload, config.tun.queues())?
        .into_iter()
        .map(Arc::new)
        .collect();
    host::configure(&config.tun.name, config.tun.mtu, v4, v6).await?;
    Ok((
        tun,
        set_up_firewall(config, v4, v6, tailnet_v4, held).await?,
    ))
}

/// Installs the rules, or with `firewall: external` only checks that the host forwards. Returns the
/// rules to keep, and how nft listed them: not at all with `firewall: external`, where only the
/// host's networks in them are followed, for the forwarding path's own drop.
async fn set_up_firewall(
    config: &Config,
    v4: std::net::Ipv4Addr,
    v6: std::net::Ipv6Addr,
    tailnet_v4: std::collections::BTreeSet<std::net::Ipv4Addr>,
    held: bool,
) -> anyhow::Result<(firewall::Rules, Option<String>)> {
    let rules = firewall::Rules {
        tun: config.tun.name.clone(),
        self_v4: v4,
        self_v6: v6,
        lan: host::lan_subnets(&config.tun.name).await?,
        offered: config.advertise_routes.clone(),
        clamp_mss: config.clamp_mss,
        ssh_port: config.ssh.as_ref().map(|ssh| ssh.port),
        using: config.exit_node.uses(),
        exit: config.exit_node.offer && !held,
        local_links: Vec::new(),
        forward_from: config.exit_node.forward_from.clone(),
        cgnat_gateways: firewall::cgnat_gateways(&config.tun.name, &tailnet_v4),
        tailnet_v4,
    }
    .following(&config.exit_node, held);
    if config.firewall == config::Firewall::External {
        let off = host::forwarding_off();
        if !off.is_empty() {
            bail!(
                "with `firewall: external`, the host has to turn on forwarding: {} is off",
                off.join(" and ")
            );
        }
        tracing::warn!(
            ruleset = rules.ruleset(),
            "firewall: external: taillightd installs no rules. It drops clients' packets to the \
             addresses this table drops itself; the host's firewall has to do the rest (docs/firewall.md)"
        );
        tracing::info!(lan = ?rules.lan, "clients cannot reach these through the default route");
        warn_without_loose_pickup();
        return Ok((rules, None));
    }
    tracing::info!(lan = ?rules.lan, "clients cannot reach these through the default route");
    let installed = rules.apply().await?;
    // After the table, which loads conntrack.
    warn_without_loose_pickup();
    passes(config).apply().await?;
    // Last, so that the host never forwards for the tailnet without the rules. Only where the
    // node offers something: a host that only uses an exit node, or only takes SSH, forwards as
    // whoever set it up wants (#47), and what was on stays on.
    if config.exit_node.offer || !config.advertise_routes.is_empty() {
        host::enable_forwarding()?;
    }
    Ok((rules, Some(installed)))
}

/// A host that turned off conntrack's loose pickup keeps clients' connections hanging when they move
/// here from another exit node, or outlive a reboot, as nothing can answer their packets (#32).
fn warn_without_loose_pickup() {
    if !host::loose_pickup() {
        tracing::warn!(
            "net.netfilter.nf_conntrack_tcp_loose is 0: a client that switches to this exit node, or \
             whose connections outlive a reboot, has its open TCP connections hang until it gives up \
             on them (about 20 s for DNS over HTTPS), as conntrack takes their packets as invalid, \
             which no reset can safely answer (docs/firewall.md, point 8)"
        );
    }
}

/// What another firewall on this machine has to let through.
fn passes(config: &Config) -> pass::Passes {
    pass::Passes {
        tun: config.tun.name.clone(),
        udp_port: (config.udp_port != 0).then_some(config.udp_port),
        tcp_ports: (config.peer_api.iter().map(|api| api.port))
            .chain(config.ssh.iter().map(|ssh| ssh.port))
            .collect(),
    }
}

/// Keeps the rules right while the machine changes: its networks (another address from DHCP, a new
/// Docker network), and another firewall that is loaded again without ours or changes our table.
/// A round follows each burst of the kernel's reports of addresses and links and of nf_tables'
/// of the ruleset, and none comes while nothing changes (ADR 0001, polling); a slow round only where
/// one of them can't tell: iptables-legacy, or while a report source is gone.
/// Ends if our table is gone or changed and can't be put back: without it clients would reach the
/// host's networks, so the node stops forwarding, and systemd starts it again. Each change to the
/// rules goes to `destinations`, for the forwarding path. With `firewall: external` (no table,
/// `installed` is `None`), only the host's networks are followed, for that.
async fn keep_rules(
    config: &Config,
    kept: (firewall::Rules, Option<String>),
    destinations: &tokio::sync::watch::Sender<Arc<firewall::Destinations>>,
    daemon: &Daemon,
    mut exit_node: tokio::sync::watch::Receiver<config::ExitNode>,
    mut tailnet_v4: tokio::sync::watch::Receiver<std::collections::BTreeSet<std::net::Ipv4Addr>>,
) -> anyhow::Result<()> {
    use tokio::time::{Instant, sleep_until};
    let (mut rules, mut installed) = kept;
    let own = installed.is_some();
    let mut held = daemon.held_down();
    let passes = passes(config);
    let settle = config.changes.settle();
    let check = config.changes.check();
    // iptables-legacy's rules change apart from nf_tables, whose notifications don't tell of them.
    let legacy = own && pass::legacy().await;
    if legacy {
        tracing::info!(every = ?check, "iptables-legacy: checking its rules in slow rounds");
    }
    let mut slow = tokio::time::interval_at(Instant::now() + check, check);
    slow.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // While either subscription is gone, nothing reports: rounds come this often.
    let unwatched = config.changes.unwatched();
    let mut blind = tokio::time::interval_at(Instant::now() + unwatched, unwatched);
    blind.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Both are started again, and a failed round tried again, after a growing wait.
    const FIRST_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
    let mut ruleset: Option<firewall::Changes> = None;
    let mut monitor_wait = FIRST_WAIT;
    let mut monitor = Instant::now();
    let mut monitored = Instant::now();
    let mut wait = FIRST_WAIT;
    let mut networks: Option<host::Networks> = None;
    let mut subscribe = Instant::now();
    let mut subscribed = Instant::now();
    // A round is due: set by whatever saw a change, cleared only by a round that went through. One
    // that only the host's networks call for first looks whether they changed at all: a router
    // advertisement or a DHCP renewal is reported too, and must not run the round's programs.
    let mut due = false;
    let mut look = false;
    let mut retry_wait = FIRST_WAIT;
    let mut retry = None;
    let mut failing = false;
    loop {
        if due || look {
            let lan = match &mut networks {
                Some(watching) => watching.subnets().await,
                None => host::lan_subnets(&config.tun.name).await,
            };
            // Whether an exit node is used or offered, as a reload or `taillightd down` may
            // change (#43, #49), and the links forwarded from into the tunnel (#47).
            let settings = exit_node.borrow_and_update().clone();
            let held_now = *held.borrow_and_update();
            let wanted = rules.following(&settings, held_now);
            // A carrier-grade NAT uplink's gateway comes with its address, so it is looked at when
            // the networks are (#43).
            let unchanged = !due
                && wanted == rules
                && lan.as_ref().is_ok_and(|lan| *lan == rules.lan)
                && firewall::cgnat_gateways(&rules.tun, &rules.tailnet_v4) == rules.cgnat_gateways;
            let result = match &mut installed {
                _ if unchanged => Ok(()),
                Some(installed) => match rules.follow_exit(&settings, held_now, installed).await {
                    Ok(()) => keep_round(&mut rules, installed, &passes, lan).await,
                    Err(e) => Err(e),
                },
                None => {
                    rules = wanted;
                    follow_networks(&mut rules, lan)
                }
            };
            destinations.send_if_modified(|now| {
                let new = firewall::Destinations::of(&rules);
                let changed = **now != new;
                if changed {
                    *now = Arc::new(new);
                }
                changed
            });
            if networks.as_ref().is_some_and(host::Networks::stuck) {
                tracing::warn!(
                    "the kernel's list of the host's networks didn't come: subscribing again"
                );
                networks = None;
                subscribe = Instant::now();
            }
            if let Err(e) = &result
                && let Some(firewall::Lost(lost)) = e.downcast_ref::<firewall::Lost>()
            {
                let problem = format!("our nftables table is gone and can't be put back: {lost:#}");
                daemon.problem(Some(problem.clone()));
                anyhow::bail!(problem);
            }
            match result {
                Ok(()) => {
                    due = false;
                    look = false;
                    retry = None;
                    retry_wait = FIRST_WAIT;
                    if failing {
                        failing = false;
                        daemon.problem(None);
                    }
                }
                Err(e) => {
                    // Once, not each round.
                    if !failing {
                        failing = true;
                        let problem = format!("the firewall rules may be out of date: {e:#}");
                        tracing::error!(problem, again_in = ?retry_wait);
                        daemon.problem(Some(problem));
                    }
                    retry = Some(Instant::now() + retry_wait);
                    retry_wait = (retry_wait * 2).min(check);
                }
            }
        }
        let unsubscribed = networks.is_none();
        // With no table of ours, there is nothing for nf_tables' notifications to watch.
        let unmonitored = own && ruleset.is_none();
        // Both cancel-safe: a report one of them took is not lost when another branch wins.
        let ruleset_changed = async {
            match &mut ruleset {
                Some(watching) => watching.next(settle).await,
                None => std::future::pending().await,
            }
        };
        let networks_changed = async {
            match &mut networks {
                Some(watching) => watching.next(settle).await,
                None => std::future::pending().await,
            }
        };
        let retried = async {
            match retry {
                Some(at) => sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = slow.tick(), if legacy => due = true,
            Ok(()) = exit_node.changed() => due = true,
            // Held down, the node forwards no more than while it offers no exit node (#49).
            Ok(()) = held.changed() => due = true,
            // A gateway with a node's address of the tailnet isn't let past (#43).
            Ok(()) = tailnet_v4.changed() => {
                rules.tailnet_v4 = tailnet_v4.borrow_and_update().clone();
                look = true;
            }
            _ = blind.tick(), if unmonitored || unsubscribed => due = true,
            () = retried => {}
            seen = ruleset_changed => {
                due = true;
                if seen.is_none() {
                    let again_in = wait_after(&mut monitor_wait, monitored.elapsed(), FIRST_WAIT, check);
                    tracing::warn!(
                        ?again_in,
                        every = ?unwatched,
                        "nf_tables' notifications ended: checking the rules in rounds until they are back"
                    );
                    ruleset = None;
                    monitor = Instant::now() + again_in;
                }
            }
            () = sleep_until(monitor), if unmonitored => {
                match firewall::Changes::watch() {
                    // A change may have come while it was gone.
                    Ok(watching) => {
                        ruleset = Some(watching);
                        monitored = Instant::now();
                        due = true;
                    }
                    Err(e) => {
                        tracing::warn!(
                            error = format!("{e:#}"),
                            again_in = ?monitor_wait,
                            every = ?unwatched,
                            "not told of changes to the ruleset: checking it in rounds"
                        );
                        monitor = Instant::now() + monitor_wait;
                        monitor_wait = (monitor_wait * 2).min(check);
                    }
                }
            }
            seen = networks_changed => {
                look = true;
                match seen {
                    Some(host::Report::Changed) => {}
                    Some(host::Report::Lost) => {
                        tracing::warn!("reports of the host's networks were lost: looking at them all");
                    }
                    None => {
                        let again_in = wait_after(&mut wait, subscribed.elapsed(), FIRST_WAIT, check);
                        tracing::warn!(
                            ?again_in,
                            every = ?unwatched,
                            "the kernel's reports of the host's networks ended: looking at them in \
                             rounds until subscribed again"
                        );
                        networks = None;
                        subscribe = Instant::now() + again_in;
                    }
                }
            }
            () = sleep_until(subscribe), if unsubscribed => {
                match host::Networks::watch(&config.tun.name) {
                    // A change may have come while it was gone.
                    Ok(watching) => {
                        networks = Some(watching);
                        subscribed = Instant::now();
                        look = true;
                    }
                    // Nothing new seen: a round only if one was due anyway.
                    Err(e) => {
                        tracing::warn!(error = format!("{e:#}"), again_in = ?wait, "not told of changes to the host's networks");
                        subscribe = Instant::now() + wait;
                        wait = (wait * 2).min(check);
                    }
                }
            }
        }
    }
}

/// How long to wait before starting again a watcher (the subscriptions to nf_tables' and the host's
/// networks) that ended after running for `ran`; `wait` keeps the wait after that. Only one that ran
/// for `check` starts from `first` again: one that dies as soon as it starts (no permission, a
/// broken nft) is started less and less often, not every second for good, each start with a round.
fn wait_after(wait: &mut Duration, ran: Duration, first: Duration, check: Duration) -> Duration {
    if ran >= check {
        *wait = first;
    }
    let now = *wait;
    *wait = (*wait * 2).min(check);
    now
}

/// A round without a table of ours: only the host's networks, `lan`, are taken in.
fn follow_networks(
    rules: &mut firewall::Rules,
    lan: anyhow::Result<Vec<IpNet>>,
) -> anyhow::Result<()> {
    let lan = lan.context("listing this machine's networks")?;
    if lan != rules.lan {
        tracing::info!(?lan, "this machine's networks changed");
        rules.lan = lan;
    }
    rules.cgnat_gateways = firewall::cgnat_gateways(&rules.tun, &rules.tailnet_v4);
    Ok(())
}

/// One round: the table first, then the host's networks, `lan`, then the passes through another
/// firewall.
async fn keep_round(
    rules: &mut firewall::Rules,
    installed: &mut String,
    passes: &pass::Passes,
    lan: anyhow::Result<Vec<IpNet>>,
) -> anyhow::Result<()> {
    if rules.keep(installed, lan).await? {
        tracing::warn!("something took our nftables table away or changed it: put back");
    }
    passes.apply().await
}

/// Listens for the peer API's DNS queries on both tailnet addresses. Clients are told the port
/// whether it answers or not, and a Go client that cannot reach it loses DNS, so a node that
/// cannot serve it must not be offered.
async fn start_peer_api(
    config: &Config,
    device: &Arc<Device>,
    daemon: &Arc<Daemon>,
    v4: std::net::Ipv4Addr,
    v6: std::net::Ipv6Addr,
) -> anyhow::Result<std::pin::Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>> {
    let Some(api) = &config.peer_api else {
        return Ok(Box::pin(std::future::pending()));
    };
    let daemon = daemon.clone();
    let report = move |problem: Option<String>| {
        if let Some(problem) = &problem {
            tracing::warn!(problem, "DNS for exit node clients");
        }
        daemon.dns(problem);
    };
    let resolvers = Arc::new(doh::Resolvers::new(&api.resolv_conf, 53, report)?);
    tracing::info!(
        port = api.port,
        resolvers = ?resolvers.named(),
        "answering DNS for exit node clients; following {}",
        api.resolv_conf.display()
    );
    let access = Arc::new(Rules(device.clone()));
    let mut servers = tokio::task::JoinSet::new();
    for ip in [std::net::IpAddr::from(v4), v6.into()] {
        let listener = tokio::net::TcpListener::bind((ip, api.port))
            .await
            .with_context(|| format!("listening on {ip} port {}", api.port))?;
        servers.spawn(doh::serve(
            listener,
            resolvers.clone(),
            access.clone(),
            doh::Limits::DEFAULT,
        ));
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
async fn watch_uplink(config: &Config, device: &Device, daemon: &Daemon) -> anyhow::Result<()> {
    let uplink = &config.uplink;
    let first = uplink::reachable(&uplink.targets, uplink.timeout()).await;
    daemon.uplink(first);
    daemon.round();
    let (up_now, mut up) = tokio::sync::watch::channel(first);
    let check = async {
        let mut health = uplink::Health::new(
            first,
            uplink.down_after,
            uplink.up_after,
            uplink.hold_down(),
        );
        loop {
            let wait = if health.hurried() {
                uplink.retry()
            } else {
                uplink.interval()
            };
            tokio::time::sleep(wait).await;
            let ok = uplink::reachable(&uplink.targets, uplink.timeout()).await;
            daemon.round();
            if let Some(now) = health.observe(ok, std::time::Instant::now()) {
                daemon.uplink(now);
                up_now.send_replace(now);
            }
        }
    };
    // Apart from the checks, so that `taillightd down` doesn't wait for one to end.
    let follow = async {
        let mut held = daemon.held_down();
        loop {
            let held_down = *held.borrow_and_update();
            offer(
                device,
                routes(config, *up.borrow_and_update(), held_down),
                daemon,
            )
            .await?;
            daemon.told(held_down);
            tokio::select! {
                changed = up.changed() => changed?,
                changed = held.changed() => changed?,
            }
        }
    };
    tokio::select! {
        () = check => unreachable!("the checks go on"),
        result = follow => result,
    }
}

/// What the node offers: what the settings say while its uplink works, less while it doesn't, and
/// nothing while `taillightd down` holds them back.
fn routes(config: &Config, uplink_up: bool, held_down: bool) -> Vec<IpNet> {
    if held_down {
        tracing::info!("held down: offering nothing until `taillightd up`");
        Vec::new()
    } else if uplink_up {
        config.routes()
    } else {
        tracing::warn!(targets = ?config.uplink.targets, "the uplink is down");
        config.routes_without_uplink()
    }
}

async fn offer(device: &Device, routes: Vec<IpNet>, daemon: &Daemon) -> anyhow::Result<()> {
    daemon.offers(&routes);
    tracing::info!(?routes, "offering");
    device
        .set_advertised_routes(routes)
        .await
        .context("telling control which routes this node offers")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Control gets the node's version as taillightd's, such as `taillightd-0.1.0`: a bare number
    /// it would compare with Tailscale's releases, and mark the node as without their updates.
    #[test]
    fn control_is_told_whose_version_it_is() {
        let mut ts = tailscale::Config::default();
        identify(&mut ts);
        let version = ts_control::Config::from(&ts).format_version();
        assert_eq!(version, format!("taillightd-{}", env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn spans_only_when_debugging() {
        for (directives, wanted) in [
            ("info", false),
            ("warn,taillightd=info", false),
            ("debug", true),
            ("info,ts_runtime=trace", true),
        ] {
            assert_eq!(
                spans_wanted(&EnvFilter::new(directives)),
                wanted,
                "{directives}"
            );
        }
    }

    /// Under `when_gone: block`, before there is a device (no TUN, no control): an ordinary
    /// socket gets nothing out, the node's marked one does, and a connection from the uplink's
    /// network is answered (ADR 0002, 5).
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root, nftables, iproute2 and python3, and adds a namespace"]
    fn nothing_but_the_node_goes_out_before_the_device() {
        crate::testing::in_own_namespace("tests::early_block_in_this_namespace");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by nothing_but_the_node_goes_out_before_the_device, in a namespace of its own"]
    async fn early_block_in_this_namespace() {
        use std::io::{Read, Write};
        use std::process::Command;
        use std::time::Instant;
        if !crate::testing::own_process() {
            return;
        }
        let ip = |args: &str| {
            let ok = Command::new("ip").args(args.split(' ')).status().unwrap();
            assert!(ok.success(), "ip {args}");
        };
        // The uplink, and behind it a server on the internet's router: TCP and UDP echo on 7.
        let _ = Command::new("ip").args(["netns", "del", "tlbup"]).status();
        ip("netns add tlbup");
        ip("link set lo up");
        ip("link add up0 type veth peer name up1 netns tlbup");
        ip("addr add 198.18.5.2/24 dev up0");
        ip("link set up0 up");
        ip("-n tlbup addr add 198.18.5.1/24 dev up1");
        ip("-n tlbup link set up1 up");
        ip("-n tlbup link set lo up");
        ip("route add default via 198.18.5.1 dev up0");
        let server = r#"
import socket, threading
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
t.bind(("0.0.0.0", 7)); t.listen()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(("0.0.0.0", 7))
def udp():
    while True:
        data, peer = u.recvfrom(64); u.sendto(data, peer)
threading.Thread(target=udp, daemon=True).start()
while True:
    c, _ = t.accept(); c.sendall(b"hi"); c.close()
"#;
        let mut serving = Command::new("ip")
            .args(["netns", "exec", "tlbup", "python3", "-c", server])
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(500));

        let example = include_str!("../config/taillightd.example.yaml");
        let dir = tempfile::tempdir().unwrap();
        let text = example.replace("  offer: true", "  use: egress-2").replace(
            "key_file: /var/lib/taillightd/keys.json",
            &format!(
                "key_file: {}/keys.json\nsocket: {}/taillightd.sock",
                dir.path().display(),
                dir.path().display()
            ),
        );
        let config = Config::parse(&text).unwrap();
        assert_eq!(config.exit_node.when_gone, config::WhenGone::Block);
        exit_use::mark_own();
        assert!(
            block_early(&config, &config.exit_node).await.unwrap() == Early::Blocked,
            "blocked"
        );
        let rules =
            String::from_utf8(Command::new("ip").args(["rule"]).output().unwrap().stdout).unwrap();
        assert!(rules.contains("lookup 52"), "{rules}");
        // Taken away before the device is up, as by a restart of systemd-networkd or a flushed
        // ruleset: put back (#43).
        let daemon = Daemon::new(&config, "tlbup".into());
        let (settings_now, _) = tokio::sync::watch::channel(config.exit_node.clone());
        let put_back = async {
            assert!(
                block_lacking(&config, &config.exit_node)
                    .await
                    .unwrap()
                    .is_empty()
            );
            ip("rule del pref 5270");
            ip("route del unreachable default table 52");
            let flushed = Command::new("nft")
                .args(["delete", "table", "inet", exit_use::MARKS_TABLE])
                .status()
                .unwrap();
            assert!(flushed.success());
            let start = Instant::now();
            loop {
                let lacking = block_lacking(&config, &config.exit_node).await.unwrap();
                if lacking.is_empty() {
                    break start.elapsed();
                }
                assert!(start.elapsed() < Duration::from_secs(10), "{lacking:?}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        let took = tokio::select! {
            () = keep_the_block(&config, &daemon, &settings_now) => unreachable!(),
            took = put_back => took,
        };
        assert!(took < Duration::from_secs(5), "{took:?}");

        // An ordinary connection is refused at once.
        let started = Instant::now();
        let to = "198.18.5.1:7".parse().unwrap();
        let ordinary = std::net::TcpStream::connect_timeout(&to, Duration::from_secs(3));
        assert!(ordinary.is_err(), "an ordinary connection got out");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        let udp = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        udp.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let sent = udp.send_to(b"ordinary", to);
        let mut buffer = [0; 64];
        assert!(
            sent.is_err() || udp.recv_from(&mut buffer).is_err(),
            "an ordinary datagram was answered"
        );
        // The node's own socket gets through, as for its sign-in.
        let node = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        exit_use::own(&node).unwrap();
        node.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        node.send_to(b"node", to).unwrap();
        let (n, _) = node
            .recv_from(&mut buffer)
            .expect("the node's datagram answered");
        assert_eq!(&buffer[..n], b"node");
        // A connection from the uplink's network is answered.
        let listener = std::net::TcpListener::bind("0.0.0.0:7008").unwrap();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().map(Result::unwrap) {
                let _ = stream.write_all(b"answered");
            }
        });
        let call = "import socket; s = socket.create_connection(('198.18.5.2', 7008), 3); print(s.recv(16).decode())";
        let out = Command::new("ip")
            .args(["netns", "exec", "tlbup", "python3", "-c", call])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "answered",
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // `exit-node off`, with no daemon, lets it out again, and the settings use none.
        let settings = dir.path().join("taillightd.yaml");
        std::fs::write(&settings, &text).unwrap();
        set_exit_node(&settings, None).await.unwrap();
        let gets_out = || {
            let mut out =
                std::net::TcpStream::connect_timeout(&to, Duration::from_secs(3)).unwrap();
            let mut hi = String::new();
            out.read_to_string(&mut hi).unwrap();
            assert_eq!(hi, "hi");
        };
        gets_out();
        let now = Config::load(&settings).unwrap().exit_node;
        assert!(!now.uses() && !now.offer, "{now:?}");
        // As the package's removal does, with settings that can't be read: only what is
        // recognizably taillightd's goes, not a route of somebody else's in table 52.
        assert!(
            block_early(&config, &config.exit_node).await.unwrap() == Early::Blocked,
            "blocked again"
        );
        ip("route add blackhole 192.0.2.77/32 table 52");
        assert!(std::net::TcpStream::connect_timeout(&to, Duration::from_secs(3)).is_err());
        std::fs::write(&settings, "exit_node: [\n").unwrap();
        exit_node_rules_off(&settings).await.unwrap();
        gets_out();
        let left = Command::new("ip")
            .args(["route", "show", "table", "52"])
            .output()
            .unwrap();
        let left = String::from_utf8_lossy(&left.stdout);
        assert!(left.contains("192.0.2.77"), "{left}");
        assert!(!crate::tun::has_link(exit_use::DROP_LINK));
        let marks = Command::new("nft")
            .args(["list", "table", "inet", exit_use::MARKS_TABLE])
            .status()
            .unwrap();
        assert!(!marks.success(), "the marks table stayed");
        assert_eq!(
            std::fs::read_to_string(&settings).unwrap(),
            "exit_node: [\n"
        );

        // Reloads while the daemon waits for sign-in, before the exit node's round runs (#42).
        let off = text.replace("  use: egress-2", "  offer: false");
        std::fs::write(&settings, &off).unwrap();
        let started = Config::load(&settings).unwrap();
        assert!(!started.exit_node.uses() && !started.exit_node.offer);
        let daemon = Daemon::new(&started, "tltest".into());
        let (exit_node, _followed) = tokio::sync::watch::channel(started.exit_node.clone());
        // A: `exit-node use` with `block`: nothing goes out from then on, and the answer says so.
        std::fs::write(&settings, &text).unwrap();
        let answer = reload_now(&settings, &started, &daemon, &exit_node).await;
        assert!(answer.followed, "{}", answer.message);
        assert!(
            answer.message.contains("goes nowhere"),
            "{}",
            answer.message
        );
        assert!(
            std::net::TcpStream::connect_timeout(&to, Duration::from_secs(3)).is_err(),
            "an ordinary connection got out after `use`"
        );
        // A put-back, as after nftables was reloaded, follows the settings followed now, not an
        // edit of them that wasn't applied (#43).
        std::fs::write(&settings, &off).unwrap();
        let answer = put_back_now(&started, &daemon, &exit_node).await;
        assert!(answer.followed, "{}", answer.message);
        assert!(
            answer.message.contains("goes nowhere"),
            "{}",
            answer.message
        );
        assert!(exit_node.borrow().uses());
        assert!(
            std::net::TcpStream::connect_timeout(&to, Duration::from_secs(3)).is_err(),
            "an ordinary connection got out after a put-back"
        );
        // B: `exit-node off`: out directly again at once; again, and nothing changes.
        std::fs::write(&settings, &off).unwrap();
        for _ in 0..2 {
            let answer = reload_now(&settings, &started, &daemon, &exit_node).await;
            assert!(answer.followed, "{}", answer.message);
            assert_eq!(answer.message, "this machine goes out directly");
            gets_out();
        }
        // Once the round runs, it follows the settings itself: a reload only passes them on.
        *daemon.exit_node_followed.lock().await = true;
        std::fs::write(&settings, &text).unwrap();
        let answer = reload_now(&settings, &started, &daemon, &exit_node).await;
        assert_eq!(answer.message, "taillightd follows the settings now");
        gets_out();
        let answer = put_back_now(&started, &daemon, &exit_node).await;
        assert_eq!(
            answer.message,
            "its exit node's round keeps its rules itself"
        );
        gets_out();
        let _ = serving.kill();
        let _ = serving.wait();
        ip("netns del tlbup");
    }

    /// Under `block`, connection marks that can't be installed leave the host's traffic out
    /// directly, unless `block_without_marks` says to block it all the same (#43).
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root and iproute2, and adds a namespace"]
    fn without_marks_the_block_is_the_owner_s_choice() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        // An nft that installs nothing.
        let nft = dir.path().join("nft");
        std::fs::write(&nft, "#!/bin/sh\necho 'nft: failing' >&2\nexit 1\n").unwrap();
        std::fs::set_permissions(&nft, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            dir.path().display(),
            std::env::var("PATH").unwrap()
        );
        crate::testing::in_own_namespace_with(
            "tests::without_marks_in_this_namespace",
            &[("PATH", &path)],
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by without_marks_the_block_is_the_owner_s_choice, in a namespace of its own"]
    async fn without_marks_in_this_namespace() {
        use std::process::Command;
        if !crate::testing::own_process() {
            return;
        }
        let ip = |args: &str| {
            let ok = Command::new("ip").args(args.split(' ')).status().unwrap();
            assert!(ok.success(), "ip {args}");
        };
        let via = |to: &str| {
            let out = Command::new("ip")
                .args(["route", "get", to])
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            match text.split_whitespace().skip_while(|w| *w != "dev").nth(1) {
                Some(dev) if !text.starts_with("unreachable") => dev.to_owned(),
                _ => "unreachable".to_owned(),
            }
        };
        ip("link set lo up");
        ip("link add up0 type veth peer name up1");
        ip("link set up1 up");
        ip("link set up0 up");
        ip("addr add 198.18.5.2/24 dev up0");
        ip("route add default via 198.18.5.1 dev up0");
        let example = include_str!("../config/taillightd.example.yaml");
        let text = example.replace("  offer: true", "  use: egress-2");
        let config = Config::parse(&text).unwrap();
        exit_use::mark_own();
        let e = block_early(&config, &config.exit_node).await.unwrap_err();
        assert!(format!("{e:#}").contains("failing"), "{e:#}");
        assert_eq!(via("192.0.2.9"), "up0", "out directly without the marks");
        let text = text.replace(
            "  use: egress-2",
            "  use: egress-2\n  block_without_marks: true",
        );
        let config = Config::parse(&text).unwrap();
        assert!(config.exit_node.block_without_marks);
        let early = block_early(&config, &config.exit_node).await.unwrap();
        assert!(
            matches!(&early, Early::BlockedWithoutMarks(e) if e.contains("failing")),
            "{early:?}"
        );
        assert_ne!(via("192.0.2.9"), "up0", "out directly though blocked");
        exit_use::remove(config.exit_node.table).await.unwrap();
    }

    /// The tailnet's addresses are read again right after subscribing to its changes, so that a
    /// change between an earlier reading and the subscription isn't missed (#43), and after each
    /// change.
    #[tokio::test]
    async fn the_tailnet_is_read_again_once_followed() {
        let (change, changes) = tokio::sync::watch::channel(0u64);
        // Read before the subscription: one peer; since then another came.
        let (now, mut seen) = tokio::sync::watch::channel(vec![1]);
        let peers = std::sync::Mutex::new(vec![1, 2]);
        let read = || std::future::ready(anyhow::Ok(peers.lock().unwrap().clone()));
        let following = keep_up_with(changes, read, &now);
        tokio::pin!(following);
        let next = async {
            seen.changed().await.unwrap();
            seen.borrow_and_update().clone()
        };
        tokio::select! {
            _ = &mut following => panic!("ended"),
            got = next => assert_eq!(got, [1, 2]),
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("not read at once"),
        }
        peers.lock().unwrap().push(3);
        change.send_replace(1);
        let next = async {
            seen.changed().await.unwrap();
            seen.borrow_and_update().clone()
        };
        tokio::select! {
            _ = &mut following => panic!("ended"),
            got = next => assert_eq!(got, [1, 2, 3]),
        }
    }

    /// A held look wakes once when its pause is over, not again and again while nothing takes it
    /// (#49): the settings may have stopped blocking meanwhile.
    #[tokio::test]
    async fn a_held_repair_wakes_once() {
        let mut repairs = Repairs::new(tokio::time::Instant::now());
        repairs.held = true;
        tokio::time::timeout(Duration::from_secs(1), repairs.wait())
            .await
            .expect("woken when its pause is over");
        assert!(!repairs.held);
        let again = tokio::time::timeout(Duration::from_millis(100), repairs.wait()).await;
        assert!(again.is_err(), "woken again at once");
    }

    /// The exit node's rules are put back at once up to five times in a row, then at most once a
    /// second while they keep being taken away, so that nothing goes out directly for longer than
    /// that, and at once again after a few quiet seconds (#43).
    #[test]
    fn repairs_come_at_most_once_a_second_while_they_keep_coming() {
        let start = tokio::time::Instant::now();
        let mut repairs = Repairs::new(start);
        let (mut now, mut waits) = (start, Vec::new());
        for _ in 0..9 {
            // Taken away again at once: put back as soon as it may be.
            now = now.max(repairs.next);
            waits.push(now.duration_since(start).as_secs());
            repairs.repaired(now);
        }
        assert_eq!(waits, [0, 0, 0, 0, 0, 1, 2, 3, 4]);
        assert_eq!(repairs.next - now, Duration::from_secs(1));
        // Quiet for five seconds after the time it could have come: five at once again.
        now = repairs.next + Duration::from_secs(5);
        for _ in 0..5 {
            assert!(repairs.next <= now);
            repairs.repaired(now);
        }
        assert_eq!(repairs.next - now, Duration::from_secs(1));
    }

    /// Connection marks that can't be installed are tried again after pauses that grow, up to a
    /// minute (#43).
    #[test]
    fn missing_marks_are_tried_again_ever_later() {
        let e = anyhow::anyhow!("nft: no");
        let mut unmarked = None;
        let pauses: Vec<u64> = (0..8)
            .map(|_| {
                let next = Unmarked::after(unmarked.take(), &e);
                let pause = next.pause.as_secs();
                unmarked = Some(next);
                pause
            })
            .collect();
        assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(unmarked.unwrap().why, "nft: no");
    }

    /// `taillightd down`'s hold outlasts a crash, `kill -9`, but not an orderly stop nor `up`;
    /// a hold file that is there but can't be read holds the routes back too, and says so (#45).
    /// Each daemon is a process of its own, serving the local socket, which offers what it reads
    /// before anything else runs.
    #[tokio::test]
    async fn a_hold_outlasts_a_crash_but_not_a_stop() {
        use std::io::BufRead;
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("taillightd.sock");
        let start = || {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "tests::hold_in_this_process",
                    "--exact",
                    "--ignored",
                    "--nocapture",
                ])
                .env(crate::testing::OWN_PROCESS, "1")
                .env("TL_HOLD_DIR", dir.path())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            while !line.starts_with("offering") {
                line.clear();
                assert_ne!(out.read_line(&mut line).unwrap(), 0, "the daemon ended");
            }
            // Read on, so that it never waits to write.
            std::thread::spawn(move || std::io::copy(&mut out, &mut std::io::sink()));
            (child, line.trim().to_owned())
        };
        let ask = |request: control::Request| {
            let socket = socket.clone();
            async move { control::ask_status(&socket, &request).await.unwrap() }
        };
        let crash = |mut child: std::process::Child| {
            child.kill().unwrap();
            child.wait().unwrap();
        };

        let (daemon, offered) = start();
        assert_eq!(offered, "offering 2");
        let status = ask(control::Request::Down).await;
        assert!(status.held_down && status.hold_kept, "{status:?}");
        assert!(status.text().contains("also if the daemon crashes"));
        // `down`, then `kill -9`: the next one offers nothing from the start.
        crash(daemon);
        let (daemon, offered) = start();
        assert_eq!(offered, "offering 0");
        let status = ask(control::Request::Status).await;
        assert!(status.held_down && status.hold_kept, "{status:?}");
        // Then an orderly stop, as a restart that the owner asks for: offered again.
        // SAFETY: a signal to a child of this process, which is still there.
        assert_eq!(
            unsafe { libc::kill(daemon.id() as libc::pid_t, libc::SIGTERM) },
            0
        );
        let mut daemon = daemon;
        assert!(daemon.wait().unwrap().success());
        let (daemon, offered) = start();
        assert_eq!(offered, "offering 2");
        assert!(!ask(control::Request::Status).await.held_down);
        // `down`, `up`, then `kill -9`: offered.
        ask(control::Request::Down).await;
        let status = ask(control::Request::Up).await;
        assert!(
            !status.held_down && status.hold_problem.is_none(),
            "{status:?}"
        );
        crash(daemon);
        let (daemon, offered) = start();
        assert_eq!(offered, "offering 2");
        crash(daemon);
        // A hold file that can't be read, as a folder there: held back, and said.
        std::fs::create_dir(dir.path().join(control::HOLD_FILE)).unwrap();
        let (daemon, offered) = start();
        assert_eq!(offered, "offering 0");
        let status = ask(control::Request::Status).await;
        assert!(status.held_down && status.hold_kept, "{status:?}");
        let problem = status.hold_problem.clone().unwrap();
        assert!(problem.contains("can't be read"), "{problem}");
        assert!(status.text().contains(&problem));
        // `up` can't take it away either, and says so.
        let status = ask(control::Request::Up).await;
        assert!(!status.held_down, "{status:?}");
        assert!(
            status
                .hold_problem
                .unwrap()
                .contains("couldn't be taken out"),
            "a hold left that a crash would bring back"
        );
        crash(daemon);
    }

    #[tokio::test]
    #[ignore = "run by a_hold_outlasts_a_crash_but_not_a_stop, in a process of its own"]
    async fn hold_in_this_process() {
        if !crate::testing::own_process() {
            return;
        }
        let dir = std::path::PathBuf::from(std::env::var("TL_HOLD_DIR").unwrap());
        let mut config = Config::parse(include_str!("../config/taillightd.example.yaml")).unwrap();
        config.socket = dir.join("taillightd.sock");
        // As `run` does, before anything is offered.
        let daemon = Arc::new(
            Daemon::new(&config, "egress-1".into()).keeping_hold_in(dir.join(control::HOLD_FILE)),
        );
        let first = routes(&config, true, *daemon.held_down().borrow());
        let local = control::serve(control::listen(&config.socket).unwrap(), daemon.clone());
        let mut terminate = signal(SignalKind::terminate()).unwrap();
        println!("offering {}", first.len());
        tokio::select! {
            result = local => result.unwrap(),
            _ = terminate.recv() => daemon.forget_hold(),
        }
    }

    /// With no node in use, or a measure under way, the round waits for what is due: it isn't
    /// due at once and again (#42).
    #[test]
    fn the_round_waits_while_no_exit_node_is_in_use() {
        let at = tokio::time::Instant::now();
        let (past, soon) = (at - Duration::from_secs(5), at + Duration::from_secs(2));
        // No node in use: no probe, whenever it was last; the pings when due.
        assert_eq!(next_measure(at, true, None, Some(soon)), soon);
        // No node in use and the pings under way: woken by their end.
        assert!(next_measure(at, true, None, None) >= at + Duration::from_secs(60));
        // The node in use, probed when due.
        let probe = at + Duration::from_secs(1);
        assert_eq!(next_measure(at, true, Some(probe), Some(soon)), probe);
        // Nothing to measure.
        assert!(next_measure(at, false, Some(past), Some(past)) >= at + Duration::from_secs(60));
        // Pings that take longer than their pause: woken by their end, not by their past time.
        let probe = at + Duration::from_secs(9);
        assert_eq!(next_measure(at, true, Some(probe), None), probe);
    }

    /// Rules and routes of the exit node's table taken away by something else are told of by the
    /// kernel and found lacking, so that the round puts them back within a second (#40).
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root and iproute2, and adds a namespace"]
    fn rules_taken_away_come_back() {
        crate::testing::in_own_namespace("tests::rules_taken_away_in_this_namespace");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by rules_taken_away_come_back, in a namespace of its own"]
    async fn rules_taken_away_in_this_namespace() {
        use std::process::Command;
        if !crate::testing::own_process() {
            return;
        }
        let ip = |args: &str| {
            let ok = Command::new("ip").args(args.split(' ')).status().unwrap();
            assert!(ok.success(), "ip {args}");
        };
        // Where an unmarked packet to `to` goes: the device, or "unreachable".
        let via = |to: &str| {
            let family = if to.contains(':') { "-6" } else { "-4" };
            let out = Command::new("ip")
                .args([family, "route", "get", to])
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            match text.split_whitespace().skip_while(|w| *w != "dev").nth(1) {
                Some(dev) if !text.starts_with("unreachable") => dev.to_owned(),
                _ => "unreachable".to_owned(),
            }
        };
        ip("link set lo up");
        ip("link add up0 type veth peer name up1");
        ip("link set up1 up");
        ip("link set up0 up");
        ip("addr add 198.18.5.2/24 dev up0");
        ip("route add default via 198.18.5.1 dev up0");
        ip("-6 addr add 2001:db8:5::2/64 dev up0 nodad");
        ip("-6 route add default via 2001:db8:5::1 dev up0");
        // A veth stands in for the TUN.
        ip("link add tl52 type veth peer name tl52p");
        ip("link set tl52p up");
        ip("link set tl52 up");
        let settle = Duration::from_millis(100);
        let mut networks = host::Networks::watch_with_routes("tl52").unwrap();
        let mut applied = exit_use::apply("tl52", 52, false, &[], &[]).await.unwrap();
        let mut put_back = control::PutBack::default();
        // The reports of applying it: nothing lacks.
        networks.next(settle).await.unwrap();
        assert!(!taken_away(52, &applied, &mut put_back).await);
        assert_eq!(via("192.0.2.9"), "tl52");

        // What the round does after a report: look, and apply again if anything lacks.
        async fn round(
            what: &str,
            networks: &mut host::Networks,
            applied: &mut std::collections::BTreeSet<exit_use::Route>,
            put_back: &mut control::PutBack,
        ) {
            let settle = Duration::from_millis(100);
            let started = std::time::Instant::now();
            let report = tokio::time::timeout(Duration::from_secs(1), networks.next(settle)).await;
            assert!(report.is_ok_and(|r| r.is_some()), "told of {what}");
            assert!(taken_away(52, applied, put_back).await, "{what} lacks");
            *applied = exit_use::apply("tl52", 52, false, &[], &[]).await.unwrap();
            let took = started.elapsed();
            assert!(took < Duration::from_secs(1), "{what} back after {took:?}");
            // Its own reports, then nothing lacks.
            networks.next(settle).await.unwrap();
            assert!(!taken_away(52, applied, put_back).await, "{what} is back");
        }
        // A rule alone: the host's traffic goes by the main table, past the tunnel.
        ip("-4 rule del pref 5270");
        assert_eq!(via("192.0.2.9"), "up0", "out directly while it lacks");
        round("the IPv4 rule", &mut networks, &mut applied, &mut put_back).await;
        assert_eq!(via("192.0.2.9"), "tl52");
        assert_eq!(put_back.times, 1);
        assert_eq!(put_back.last, ["-4 rule pref 5270 lookup 52"]);
        // The IPv6 table emptied.
        ip("-6 route flush table 52");
        assert_eq!(via("2001:db8:99::9"), "up0", "out directly while it lacks");
        round("the IPv6 table", &mut networks, &mut applied, &mut put_back).await;
        assert_eq!(via("2001:db8:99::9"), "tl52");
        assert_eq!(put_back.times, 2);
        assert!(
            put_back
                .last
                .iter()
                .any(|r| r.starts_with("-6 ::/0 dev tl52")),
            "{:?}",
            put_back.last
        );
        // Every rule, as `ip rule flush` does but for the kernel's own.
        for family in ["-4", "-6"] {
            for pref in [5210, 5230, 5250, 5270] {
                ip(&format!("{family} rule del pref {pref}"));
            }
        }
        round("all the rules", &mut networks, &mut applied, &mut put_back).await;
        assert_eq!(put_back.last.len(), 8, "{:?}", put_back.last);
        assert_eq!(via("192.0.2.9"), "tl52");
        assert_eq!(via("2001:db8:99::9"), "tl52");
        exit_use::remove(52).await.unwrap();
    }

    /// Idle, keeping the rules starts no program; a new address is in them at once.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root, and a minute"]
    fn idle_rules_start_no_program() {
        crate::testing::in_own_namespace("tests::idle_rules_in_this_namespace");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by idle_rules_start_no_program, in a namespace of its own"]
    async fn idle_rules_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        let table = || {
            let out = std::process::Command::new("nft")
                .args(["list", "table", "inet", "taillightd"])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let config = Config::parse(include_str!("../config/taillightd.example.yaml")).unwrap();
        let kept = set_up_firewall(
            &config,
            "100.64.0.9".parse().unwrap(),
            "fd7a:115c:a1e0::9".parse().unwrap(),
            Default::default(),
            false,
        )
        .await
        .unwrap();
        let (destinations, _) =
            tokio::sync::watch::channel(Arc::new(firewall::Destinations::of(&kept.0)));
        let daemon = Daemon::new(&config, "egress-1".into());
        let checks = async {
            // Its first round, and the subscriptions.
            tokio::time::sleep(Duration::from_secs(3)).await;
            let before = host::programs_started();
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(
                host::programs_started() - before,
                0,
                "programs started over an idle minute"
            );
            assert!(!table().contains("198.51.100.99"));
            let ok = std::process::Command::new("ip")
                .args(["addr", "add", "198.51.100.99/32", "dev", "lo"])
                .status()
                .unwrap()
                .success();
            assert!(ok);
            let start = std::time::Instant::now();
            while !table().contains("198.51.100.99") {
                assert!(
                    start.elapsed() < Duration::from_secs(3),
                    "the new address is not in the rules: {}",
                    table()
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            // Renewals, as DHCP and router advertisements make them, are reported but change no
            // network: no round's programs for them.
            tokio::time::sleep(Duration::from_secs(1)).await;
            let before = host::programs_started();
            for lifetime in 100..130 {
                let lifetime = lifetime.to_string();
                let ok = std::process::Command::new("ip")
                    .args(["addr", "replace", "198.51.100.99/32", "dev", "lo"])
                    .args(["valid_lft", &lifetime, "preferred_lft", &lifetime])
                    .status()
                    .unwrap()
                    .success();
                assert!(ok);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(
                host::programs_started() - before,
                0,
                "programs started for 30 renewals of an address"
            );
        };
        tokio::select! {
            result = keep_rules(&config, kept, &destinations, &daemon, tokio::sync::watch::channel(config.exit_node.clone()).1, tokio::sync::watch::channel(std::collections::BTreeSet::new()).1) => panic!("keep_rules ended: {result:?}"),
            () = checks => {}
        }
        firewall::remove().await.unwrap();
        pass::remove().await.unwrap();
    }

    /// A round that fails, with the old table still in place, is tried again until it goes through,
    /// with nothing else changing meanwhile.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root"]
    fn a_failed_round_is_tried_again() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let out = std::process::Command::new("sh")
            .args(["-c", "command -v nft"])
            .output()
            .unwrap();
        let real = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        assert!(!real.is_empty(), "no nft");
        let flag = dir.path().join("fail");
        // The real nft, but a new table can't be installed while the flag is there.
        let nft = dir.path().join("nft");
        std::fs::write(
            &nft,
            format!(
                "#!/bin/sh\nif [ \"$1\" = -f ] && [ -e {flag:?} ]; then echo 'nft: failing' >&2; exit 1; fi\nexec {real} \"$@\"\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&nft, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!(
            "{}:{}",
            dir.path().display(),
            std::env::var("PATH").unwrap()
        );
        crate::testing::in_own_namespace_with(
            "tests::failed_round_in_this_namespace",
            &[("PATH", &path), ("TL_NFT_FAIL", flag.to_str().unwrap())],
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by a_failed_round_is_tried_again, in a namespace of its own"]
    async fn failed_round_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        let flag = std::env::var("TL_NFT_FAIL").unwrap();
        let table = || {
            let out = std::process::Command::new("nft")
                .args(["list", "table", "inet", "taillightd"])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let config = Config::parse(include_str!("../config/taillightd.example.yaml")).unwrap();
        let kept = set_up_firewall(
            &config,
            "100.64.0.9".parse().unwrap(),
            "fd7a:115c:a1e0::9".parse().unwrap(),
            Default::default(),
            false,
        )
        .await
        .unwrap();
        let (destinations, _) =
            tokio::sync::watch::channel(Arc::new(firewall::Destinations::of(&kept.0)));
        let daemon = Daemon::new(&config, "egress-1".into());
        let checks = async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            std::fs::write(&flag, "").unwrap();
            let ok = std::process::Command::new("ip")
                .args(["addr", "add", "198.51.100.98/32", "dev", "lo"])
                .status()
                .unwrap()
                .success();
            assert!(ok);
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(
                !table().contains("198.51.100.98"),
                "installed while nft failed"
            );
            assert!(
                daemon
                    .status_problem()
                    .is_some_and(|p| p.contains("may be out of date")),
                "the failed round is not reported"
            );
            // Nothing changes from here on, but the round is tried again.
            std::fs::remove_file(&flag).unwrap();
            let start = std::time::Instant::now();
            while !table().contains("198.51.100.98") {
                assert!(
                    start.elapsed() < Duration::from_secs(10),
                    "not tried again: {}",
                    table()
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let start = std::time::Instant::now();
            while daemon.status_problem().is_some() {
                assert!(
                    start.elapsed() < Duration::from_secs(2),
                    "the problem stays reported"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::select! {
            result = keep_rules(&config, kept, &destinations, &daemon, tokio::sync::watch::channel(config.exit_node.clone()).1, tokio::sync::watch::channel(std::collections::BTreeSet::new()).1) => panic!("keep_rules ended: {result:?}"),
            () = checks => {}
        }
        firewall::remove().await.unwrap();
        pass::remove().await.unwrap();
    }

    /// A table deleted by somebody else comes back at once, told by nf_tables' notifications: no
    /// round of the slow kind is due, and no `nft monitor` runs.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root"]
    fn a_deleted_table_comes_back_at_once() {
        crate::testing::in_own_namespace("tests::deleted_table_in_this_namespace");
    }

    /// This process's children that run `nft monitor`.
    #[cfg(target_os = "linux")]
    fn monitors() -> Vec<i32> {
        let me = std::process::id().to_string();
        let mut found = Vec::new();
        for entry in std::fs::read_dir("/proc").unwrap().flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            let stat = std::fs::read_to_string(entry.path().join("stat")).unwrap_or_default();
            // pid (comm) state ppid ...: the name may hold spaces, so after its ')'.
            let parent = stat
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().nth(1));
            let cmdline = std::fs::read(entry.path().join("cmdline")).unwrap_or_default();
            if parent == Some(me.as_str()) && String::from_utf8_lossy(&cmdline).contains("monitor")
            {
                found.push(pid);
            }
        }
        found
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by a_deleted_table_comes_back_at_once, in a namespace of its own"]
    async fn deleted_table_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        let there = || {
            std::process::Command::new("nft")
                .args(["list", "table", "inet", "taillightd"])
                .output()
                .unwrap()
                .status
                .success()
        };
        let config = Config::parse(include_str!("../config/taillightd.example.yaml")).unwrap();
        let kept = set_up_firewall(
            &config,
            "100.64.0.9".parse().unwrap(),
            "fd7a:115c:a1e0::9".parse().unwrap(),
            Default::default(),
            false,
        )
        .await
        .unwrap();
        let (destinations, _) =
            tokio::sync::watch::channel(Arc::new(firewall::Destinations::of(&kept.0)));
        let daemon = Daemon::new(&config, "egress-1".into());
        let checks = async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(monitors(), Vec::<i32>::new(), "no nft monitor runs");
            let ok = std::process::Command::new("nft")
                .args(["delete", "table", "inet", "taillightd"])
                .status()
                .unwrap()
                .success();
            assert!(ok && !there());
            let start = std::time::Instant::now();
            // Well before the rounds that come while nothing reports (unwatched_secs, 5 s).
            while !there() {
                assert!(
                    start.elapsed() < Duration::from_secs(2),
                    "the table is not back within 2 s"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            eprintln!("the table came back after {:?}", start.elapsed());
        };
        tokio::select! {
            result = keep_rules(&config, kept, &destinations, &daemon, tokio::sync::watch::channel(config.exit_node.clone()).1, tokio::sync::watch::channel(std::collections::BTreeSet::new()).1) => panic!("keep_rules ended: {result:?}"),
            () = checks => {}
        }
        firewall::remove().await.unwrap();
        pass::remove().await.unwrap();
    }

    /// The firewall's rules for using an exit node follow a reload that starts or stops using one,
    /// and so does the forwarding path's own drop (#43).
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root and nftables, and adds a namespace"]
    fn the_firewall_follows_a_reload_of_the_exit_node() {
        crate::testing::in_own_namespace("tests::firewall_follows_in_this_namespace");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by the_firewall_follows_a_reload_of_the_exit_node, in a namespace of its own"]
    async fn firewall_follows_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        let table = || {
            let out = std::process::Command::new("nft")
                .args(["list", "table", "inet", "taillightd"])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let example = include_str!("../config/taillightd.example.yaml");
        let config = Config::parse(&example.replace("  offer: true", "  offer: false")).unwrap();
        assert!(!config.exit_node.uses());
        let kept = set_up_firewall(
            &config,
            "100.64.0.9".parse().unwrap(),
            "fd7a:115c:a1e0::9".parse().unwrap(),
            Default::default(),
            false,
        )
        .await
        .unwrap();
        let (destinations, mut told) =
            tokio::sync::watch::channel(Arc::new(firewall::Destinations::of(&kept.0)));
        let daemon = Daemon::new(&config, "egress-1".into());
        let (exit_node, followed) = tokio::sync::watch::channel(config.exit_node.clone());
        // Only while using: what the host forwards goes into the tunnel as the node.
        let using = "saddr != 100.64.0.9 masquerade";
        let checks = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(!table().contains(using), "{}", table());
            // A node that offers no exit node reaches only what it offers, using one or not (#49).
            let to_the_internet: &[u8] = &[
                0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 100, 64, 0, 7, 192, 0, 2, 9,
            ];
            assert!(!told.borrow_and_update().allows(to_the_internet));
            assert!(table().contains("@offered_v4 drop"), "{}", table());
            for (uses, there) in [(true, true), (false, false)] {
                let mut next = config.exit_node.clone();
                if uses {
                    next.use_nodes = vec!["egress-2".into()];
                }
                assert_eq!(next.uses(), uses);
                exit_node.send_replace(next);
                let start = std::time::Instant::now();
                while table().contains(using) != there {
                    assert!(
                        start.elapsed() < Duration::from_secs(3),
                        "using {uses}: {}",
                        table()
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                assert!(!told.borrow_and_update().allows(to_the_internet));
            }
        };
        tokio::select! {
            result = keep_rules(&config, kept, &destinations, &daemon, followed, tokio::sync::watch::channel(std::collections::BTreeSet::new()).1) => panic!("keep_rules ended: {result:?}"),
            () = checks => {}
        }
        firewall::remove().await.unwrap();
        pass::remove().await.unwrap();
    }

    /// `taillightd check` is the service's `ExecStartPre`: a kernel that refuses the connection
    /// marks, or an nft that can't be run, makes it warn, not fail, so the daemon still starts.
    #[test]
    fn check_warns_of_refused_marks_but_passes() {
        crate::testing::in_own_process("tests::check_in_this_process");
    }

    #[test]
    #[ignore = "run by check_warns_of_refused_marks_but_passes, in a process of its own"]
    fn check_in_this_process() {
        use std::os::unix::fs::PermissionsExt;
        if !crate::testing::own_process() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let example = include_str!("../config/taillightd.example.yaml");
        let settings = dir.path().join("taillightd.yaml");
        std::fs::write(
            &settings,
            example
                .replace("  offer: true\n", "  offer: false\n")
                .replace("  # use: egress-2\n", "  use: egress-2\n"),
        )
        .unwrap();
        assert!(Config::load(&settings).unwrap().exit_node.uses());
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let nft = bin.join("nft");
        std::fs::write(
            &nft,
            "#!/bin/sh\necho 'Error: Could not process rule: No such file or directory' >&2\n\
             echo 'socket transparent 1' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&nft, std::fs::Permissions::from_mode(0o755)).unwrap();
        // SAFETY: this test runs alone in its process.
        unsafe { std::env::set_var("PATH", &bin) };
        check(&settings).expect("refused marks");
        // No nft at all.
        std::fs::remove_file(&nft).unwrap();
        check(&settings).expect("no nft");
        // Settings that aren't valid still fail.
        std::fs::write(&settings, "tun: [\n").unwrap();
        assert!(check(&settings).is_err());
    }

    #[test]
    fn a_watcher_that_dies_at_once_waits_ever_longer() {
        let (first, check) = (Duration::from_secs(1), Duration::from_secs(60));
        let mut wait = first;
        let waits: Vec<_> = (0..8)
            .map(|_| wait_after(&mut wait, Duration::ZERO, first, check).as_secs())
            .collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60]);
        // One that ran for a while starts from the first wait again.
        assert_eq!(wait_after(&mut wait, check, first, check), first);
        assert_eq!(wait, Duration::from_secs(2));
    }

    #[test]
    fn down_offers_nothing() {
        let config = Config::parse(
            &include_str!("../config/taillightd.example.yaml")
                .replace("advertise_routes: []", "advertise_routes: [192.168.7.0/24]"),
        )
        .unwrap();
        assert_eq!(routes(&config, true, false).len(), 3);
        assert_eq!(routes(&config, false, false).len(), 1);
        assert!(routes(&config, true, true).is_empty());
        assert!(routes(&config, false, true).is_empty());
    }

    /// `exit-node block` run again while the daemon runs leaves its rules alone (#43).
    #[test]
    fn a_running_node_is_seen_without_taking_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!runs(dir.path()), "nothing ever ran");
        let held = lock(dir.path()).unwrap();
        assert!(runs(dir.path()));
        drop(held);
        assert!(!runs(dir.path()), "stopped");
        // Seeing it didn't take it.
        let _again = lock(dir.path()).unwrap();
    }

    /// The lock and a folder made for it are the owner's alone, also a lock made before (#49).
    #[test]
    fn the_lock_is_the_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let made = dir.path().join("run");
        drop(lock(&made).unwrap());
        assert_eq!(mode(&made), 0o700);
        assert_eq!(mode(&made.join(INSTANCE_LOCK)), 0o600);
        let before = dir.path().join("before");
        std::fs::create_dir(&before).unwrap();
        std::fs::write(before.join(INSTANCE_LOCK), "").unwrap();
        std::fs::set_permissions(
            before.join(INSTANCE_LOCK),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        drop(lock(&before).unwrap());
        assert_eq!(mode(&before.join(INSTANCE_LOCK)), 0o600);
    }

    #[test]
    fn only_one_instance_runs_on_a_machine() {
        let dir = tempfile::tempdir().unwrap();
        let (state, other, run) = (
            dir.path().join("a"),
            dir.path().join("b"),
            dir.path().join("run"),
        );
        let first = only_instance(&state, &run).unwrap();
        for (state, run) in [(&state, &dir.path().join("run2")), (&other, &run)] {
            let error = only_instance(state, run).unwrap_err().to_string();
            assert!(error.contains("already runs"), "{error}");
        }
        drop(first);
        // A process that another test starts holds a copy of every descriptor from its fork to its
        // exec, the lock's too, and so the lock for a moment after the drop.
        let mut again = only_instance(&other, &run);
        for _ in 0..100 {
            if again.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            again = only_instance(&other, &run);
        }
        again.unwrap();
    }

    /// What the firewalls and sysctls of this namespace are like.
    fn host_state() -> String {
        let mut state = String::new();
        for (program, args) in [
            ("nft", &["list", "ruleset"][..]),
            ("iptables-save", &[][..]),
            ("ip6tables-save", &[][..]),
        ] {
            let out = std::process::Command::new(program).args(args).output();
            // Without iptables, there is nothing of it to change.
            let out = out.map(|out| out.stdout).unwrap_or_default();
            // iptables-save's comments say when it ran.
            let text = String::from_utf8_lossy(&out);
            state.extend(
                text.lines()
                    .filter(|l| !l.starts_with('#'))
                    .map(|l| l.to_owned() + "\n"),
            );
        }
        state + &host::forwarding_off().join(" ")
    }

    fn forwarding(on: bool) {
        for path in [
            "/proc/sys/net/ipv4/ip_forward",
            "/proc/sys/net/ipv6/conf/all/forwarding",
        ] {
            std::fs::write(path, if on { "1" } else { "0" }).unwrap();
        }
    }

    #[tokio::test]
    #[ignore = "run by an_external_firewall_is_left_alone, in a namespace of its own"]
    async fn external_firewall_in_this_namespace() {
        if !crate::testing::own_process() {
            return;
        }
        let example = include_str!("../config/taillightd.example.yaml");
        let own = Config::parse(example).unwrap();
        let external =
            Config::parse(&example.replace("firewall: own", "firewall: external")).unwrap();
        let (v4, v6) = (
            "100.64.0.9".parse().unwrap(),
            "fd7a:115c:a1e0::9".parse().unwrap(),
        );

        // Forwarding off: refused, and nothing changed.
        forwarding(false);
        let before = host_state();
        let error = set_up_firewall(&external, v4, v6, Default::default(), false)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("ip_forward"), "{error:#}");
        assert_eq!(host_state(), before);
        // Forwarding on: started, and still nothing changed.
        forwarding(true);
        let before = host_state();
        assert!(
            set_up_firewall(&external, v4, v6, Default::default(), false)
                .await
                .unwrap()
                .1
                .is_none()
        );
        assert_eq!(host_state(), before);
        // Where it is ours, it changes them.
        assert!(
            set_up_firewall(&own, v4, v6, Default::default(), false)
                .await
                .unwrap()
                .1
                .is_some()
        );
        assert_ne!(host_state(), before);
        firewall::remove().await.unwrap();
        pass::remove().await.unwrap();

        // Rules that can't be installed leave forwarding off: it is turned on last.
        forwarding(false);
        let dir = std::env::temp_dir().join("taillightd-failing-nft");
        std::fs::create_dir_all(&dir).unwrap();
        let nft = dir.join("nft");
        std::fs::write(&nft, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&nft, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let path = std::env::var("PATH").unwrap();
        // SAFETY: this test runs alone in its process, and nothing else uses the environment now.
        unsafe { std::env::set_var("PATH", format!("{}:{path}", dir.display())) };
        let failed = set_up_firewall(&own, v4, v6, Default::default(), false).await;
        // SAFETY: as above.
        unsafe { std::env::set_var("PATH", path) };
        assert!(failed.is_err());
        assert_eq!(
            host::forwarding_off().len(),
            2,
            "forwarding turned on without the rules"
        );
    }

    #[test]
    #[ignore = "needs root, nftables and iproute2, and adds a namespace: only in a throwaway Linux"]
    fn an_external_firewall_is_left_alone() {
        crate::testing::in_own_namespace("tests::external_firewall_in_this_namespace");
    }
}
