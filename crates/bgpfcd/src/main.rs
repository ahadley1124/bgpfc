//! `bgpfcd`: the bgpfc BGP-4 routing daemon.
//!
//! Milestone 8 shape (AGENTS.md §3): the configuration file, listener
//! threads, one thread per neighbour driving its FSM, the RIB thread, the
//! FIB thread, the control threads, and a main thread (the coordinator)
//! that owns the configuration and the peer table and acts on signals
//! and reload requests. Since step 12 the coordinator also runs the RTR
//! client of the `rpki` block, which feeds the RIB thread, and since step
//! 14, with `mode sidecar`, Routinator as the client's cache. Since step
//! 15 a kernel thread follows the kernel's routing table, which the RIB
//! resolves next hops against (RFC 4271 §9.1.2).
//! A daemon that restarts in install mode keeps the kernel routes of its
//! protocol number for the families of the neighbors with
//! `graceful-restart yes` until their End-of-RIB (RFC 4724 §4.1, see
//! [`restart`] and `start_fib`).
#![forbid(unsafe_code)]

mod args;
mod auth;
mod bfd;
mod bgpsec;
mod bird;
mod bmp;
mod control;
mod convergence;
mod coordinator;
mod cores;
mod crossroads;
mod drain;
mod dynamic;
mod ended;
mod fib;
mod fib_queue;
mod flowspec;
mod igpd;
mod kernel;
mod lifecycle;
mod link;
mod lookout;
mod malformed;
mod memory;
mod messages;
mod mrt;
mod netns;
mod outbox;
mod owner;
mod peer;
mod planes;
mod privileges;
#[cfg(feature = "profiling")]
mod profiling;
mod reader;
mod restart;
mod rib;
mod rpki;
mod seat;
mod shrink;
mod spent;
mod text;
mod vital;
mod wiring;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bgpfc_config::ast::{Also, GracefulShutdown, Neighbor, VpnService};
use bgpfc_config::bird::Interface;
use bgpfc_config::diff::{ConfigDiff, GlobalChange};
use bgpfc_fib::arrivals::{Arrival, Way};
use bgpfc_fib::route::RT_TABLE_MAIN;
use bgpfc_wire::error::CeaseSubcode;
use bgpfc_wire::prefix::Prefix;

use crate::bird::coordinator::Latest;
use crate::control::CoordMsg;
use crate::coordinator::PeerTable;
use crate::drain::{Drain, Drains};
use crate::lifecycle::{Stage, Stopping, Systemd};
use crate::lookout::Lookout;
use crate::messages::{ArrivalMsg, FibMsg, PeerInput, RibMsg};
use crate::planes::Planes;
use crate::restart::RestartState;

/// docs/PROFILING.md: a profiling build counts every allocation.
#[cfg(feature = "profiling")]
#[global_allocator]
static ALLOCATOR: bgpfc_sys::alloc::Counting = bgpfc_sys::alloc::Counting::new();

/// Messages waiting for the coordinator, connections from neighbors to be
/// among them.
const COORDINATOR_QUEUE: usize = 64;

/// Messages the RIB thread, or the hub before several, may have queued before peers block. One
/// can be all the UPDATEs a peer sent at once, about a hundred while it sends its table, which
/// take some ten times the memory that they had on the wire. The RIB thread is what a load waits
/// for, so that a longer queue only holds more: with 64 a table of a million routes was there no
/// sooner, and took 11 MB more at its peak (69 MB, not 58).
const RIB_QUEUE: usize = 16;

/// What the arguments say in the place of the file.
fn override_with(opts: &args::Args, config: &mut bgpfc_config::Config) {
    if let Some(level) = opts.log_level {
        config.log_level = level;
    }
    if let Some(mode) = opts.fib {
        config.fib.mode = mode;
        for (_, plane) in config.bird.iter_mut().flat_map(|b| &mut b.planes) {
            plane.fib.mode = mode;
        }
    }
    if let Some(path) = &opts.netns {
        config.netns = Some(path.clone());
    }
    config.route_times |= opts.route_times;
    if let Some(bird) = &opts.bird {
        // BIRD has the usual one beside those of the file.
        let usual = config
            .bird
            .as_ref()
            .map(|_| bgpfc_config::bird::SOCKET.into());
        let socket = bird.socket.clone().or(usual);
        config.control.bird_socket = socket.or(config.control.bird_socket.take());
    }
}

/// What `bird` does beside running: go on in the background unless it is told not to, and
/// leave the number of its process. `false` if another process goes on.
fn as_bird(bird: &args::AsBird) -> Result<bool, String> {
    use std::os::unix::process::CommandExt as _;
    if !bird.foreground {
        let own = std::env::current_exe().map_err(|e| format!("cannot find bgpfcd: {e}"))?;
        let mut child = std::process::Command::new(own);
        child
            .arg0("bird")
            .arg("-f")
            .args(std::env::args_os().skip(1))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .process_group(0);
        (child.spawn()).map_err(|e| format!("cannot go on in the background: {e}"))?;
        return Ok(false);
    }
    if let Some(path) = &bird.pid_file {
        std::fs::write(path, format!("{}\n", std::process::id()))
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(true)
}

/// What bgpfcd was started with, by its own name or as `bird`; ends with the usage text if that
/// is nothing it knows.
fn arguments(argv: &[String], is_bird: bool) -> args::Args {
    let parsed = if is_bird {
        args::parse_bird(argv)
    } else {
        args::parse(argv)
    };
    let msg = match parsed {
        Ok(a) => return a,
        Err(msg) => msg,
    };
    if !msg.is_empty() {
        eprintln!("{}: {msg}", if is_bird { "bird" } else { "bgpfcd" });
    }
    if is_bird {
        eprint!("{}", args::BIRD_USAGE);
        std::process::exit(i32::from(!msg.is_empty()));
    }
    eprint!("{}", args::USAGE);
    #[cfg(feature = "profiling")]
    eprint!("{}", args::PROFILING_USAGE);
    std::process::exit(2);
}

/// Have the log go where `config` says.
fn log_to(config: &bgpfc_config::Config) {
    for (target, e) in bgpfc_log::write_to(&config.logs) {
        bgpfc_log::error!(
            "cannot open the log",
            to = format!("{:?}", target.to),
            error = e
        );
    }
}

fn main() {
    bgpfc_sys::keep_little_free_memory();
    let mut argv = std::env::args();
    let program = argv.next().unwrap_or_default();
    let argv: Vec<String> = argv.collect();
    // A link to it with that name (docs/bird.md).
    let is_bird = program.rsplit('/').next() == Some("bird");
    if is_bird && argv.iter().any(|a| a == "--version") {
        let (bird, own) = (bgpfc_birdc::reply::VERSION, env!("CARGO_PKG_VERSION"));
        println!("BIRD version {bird} (bgpfc {own})");
        return;
    }
    #[cfg(feature = "profiling")]
    if argv.iter().any(|a| a == "--print-sizes") {
        profiling::print_sizes();
        return;
    }
    let opts = arguments(&argv, is_bird);
    let (mut config, engine) = load(&opts);
    if opts.check {
        // The namespace must open, and be one, where bgpfcd would start;
        // joining it is the start's business, and needs a privilege that
        // checking does not.
        let netns = match &config.netns {
            Some(path) => match bgpfc_sys::NetNs::open(path) {
                Ok(_) => format!(", netns {}", path.display()),
                Err(e) => {
                    eprintln!("bgpfcd: network namespace {}: {e}", path.display());
                    std::process::exit(1);
                }
            },
            None => String::new(),
        };
        // `bird -p` says nothing of a file that is right.
        if opts.bird.is_some() {
            return;
        }
        println!(
            "{}: ok ({} neighbors, {} policies{netns})",
            opts.config.display(),
            config.neighbors.len(),
            config.policies.len()
        );
        for w in &config.warnings {
            let (file, at) = (opts.config.display(), w.pos);
            eprintln!("{file}:{at} warning: {}", w.message);
        }
        if let Some(warning) = weaker_owner_check(&opts, &config) {
            eprintln!("{warning}");
        }
        return;
    }
    if let Some(bird) = &opts.bird
        && !or_exit(as_bird(bird))
    {
        return;
    }
    // Logging starts no thread, and its sockets are those of this host.
    bgpfc_log::rewrite_lines(bgpfc_wire::scope::show);
    bgpfc_log::init(config.log_level);
    log_to(&config);
    // Before anything that starts a thread or opens a socket, which would
    // stay outside the namespace (docs/config.md, "Network namespace"):
    // the profiling reporter, the name lookups of the `rpki` caches, and
    // everything `run` does.
    // The one socket that belongs outside: systemd is there.
    let systemd = Systemd::from_env();
    if let Some(path) = &config.netns {
        netns::join(path);
    }
    let place = or_exit(Place::of(&config));
    place.hold(&mut config);
    #[cfg(feature = "profiling")]
    profiling::init();
    bgpfc_log::info!(
        "bgpfcd starting",
        version = env!("CARGO_PKG_VERSION"),
        config = opts.config.display(),
        netns = config
            .netns
            .as_deref()
            .map_or_else(|| "-".to_owned(), |p| p.display().to_string()),
        vrf = config.device().unwrap_or("-"),
        local_as = config.local_as,
        router_id = config.router_id,
        fib_mode = config.fib.mode,
        rpki = config.rpki.mode,
        enforcement = config.rpki.enforcement,
        startup = config.rpki.startup
    );
    log_warnings(&config);
    // Issue #60: a cache that cannot be found stops the start, before
    // anything is opened, rather than leaving every route unvalidated.
    if let Err(e) = rpki::resolve(&config.rpki) {
        bgpfc_log::error!("cannot start", error = e);
        std::process::exit(1);
    }
    run((&opts, place), config, engine, systemd);
}

/// What `--check` warns of with `mode sidecar` when the owner check of
/// Routinator's port is weaker where bgpfcd would run
/// ([`owner::weaker_here`]): as the user `--user` names, or else as the
/// user `--check` runs as, in this user namespace. It is a warning, at
/// the `mode sidecar` statement or the `sidecar` block, and the file is
/// still ok: bgpfcd starts all the same, and warns again then.
fn weaker_owner_check(opts: &args::Args, config: &bgpfc_config::Config) -> Option<String> {
    if config.rpki.mode != bgpfc_config::ast::RpkiMode::Sidecar {
        return None;
    }
    let uid = match &opts.user {
        Some(user) => {
            let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
            // A user that is not there stops the start; nothing to judge.
            Some(bgpfc_sys::lookup_user(&passwd, user)?.uid)
        }
        None => None,
    };
    let (uid, found) = owner::weaker_here(uid)?;
    if found.is_empty() {
        return None;
    }
    let at = config
        .rpki
        .sidecar
        .pos
        .map_or_else(String::new, |pos| format!("{pos}:"));
    Some(format!(
        "{}:{at} warning: rpki sidecar: the owner check of Routinator's port is weaker \
         for bgpfcd as uid {uid}: {}; bgpfcd starts all the same (docs/config.md, \
         \"Who serves the sidecar's port\")",
        opts.config.display(),
        owner::reasons(&found)
    ))
}

/// Parse, validate and compile the configuration file, with the command
/// line overrides applied; exits with the errors printed otherwise. The
/// checks of [`rpki::check_config`] are among the validation errors, with
/// their positions in the file.
fn load(opts: &args::Args) -> (bgpfc_config::Config, bgpfc_policy::Engine) {
    let mut config = match bgpfc_config::parse_file_with(&opts.config, &rpki::check_config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    // Policies compile after validation: only AS-path regexes can fail.
    let engine = match bgpfc_policy::Engine::new(&config) {
        Ok(e) => e,
        Err(errors) => {
            for e in errors {
                eprintln!("{}:{e}", opts.config.display());
            }
            std::process::exit(1);
        }
    };
    override_with(opts, &mut config);
    (config, engine)
}

/// What a file calls what `change` is about, for those that are only said to have changed: they
/// are followed further on, and neighbors of a changed range like any other.
fn spelled(change: GlobalChange) -> &'static str {
    match change {
        GlobalChange::Convergence => "convergence",
        GlobalChange::Flowspec => "flowspec",
        GlobalChange::Dynamic => "dynamic-neighbors",
        _ => "our own routes",
    }
}

/// One line for each thing in the file that is allowed and probably not
/// meant (`docs/config.md`, "Validation").
fn log_warnings(config: &bgpfc_config::Config) {
    // The files of the log may have been renamed, for new ones to be begun.
    log_to(config);
    for w in &config.warnings {
        bgpfc_log::warn!("configuration", line = w.pos.line, warning = w.message);
    }
}

/// The router ID of a file in BIRD's language that has none: the lowest IPv4 address of the
/// interfaces that it names, or of all, or `before`, the one there is.
///
/// # Errors
/// There is none.
fn choose_router_id(
    config: &mut bgpfc_config::Config,
    before: Option<bgpfc_wire::types::RouterId>,
) -> Result<(), String> {
    let from = config.bird.as_ref().and_then(|b| b.router_id_from.as_ref());
    let Some(patterns) = from else { return Ok(()) };
    if let Some(id) = before {
        have_router_id(config, id);
        return Ok(());
    }
    let failed = |e: bgpfc_fib::FibError| format!("cannot read the interfaces: {e}");
    let mut watch = bgpfc_fib::interfaces::Watch::open().map_err(failed)?;
    let there = watch
        .next(std::time::Duration::from_secs(2))
        .map_err(failed)?;
    let all = there.into_iter().flat_map(|i| i.all.into_values());
    let addresses = all.filter(|i| i.up).flat_map(|i| {
        let of = |(a, _): (IpAddr, u8)| match a {
            IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_link_local() => {
                Interface::is_among(patterns, &i.name, a).then_some(v4)
            }
            _ => None,
        };
        (i.addresses.into_iter().filter_map(of)).collect::<Vec<_>>()
    });
    let lowest = addresses
        .min()
        .ok_or("Cannot determine router ID, please configure it")?;
    have_router_id(config, lowest.into());
    bgpfc_log::info!("router id from an interface", router_id = lowest);
    Ok(())
}

/// Bring everything up in the order privileges require, then run the
/// coordinator loop.
fn run(
    (opts, place): (&args::Args, Place),
    mut config: bgpfc_config::Config,
    engine: bgpfc_policy::Engine,
    systemd: Systemd,
) {
    or_exit(choose_router_id(&mut config, None));
    // Signals first, so every thread inherits the handlers (AGENTS.md §3).
    // The sidecar and the hooks reap their own children; nothing else may reap
    // or ignore SIGCHLD, or the sidecar loses its child (bgpfc-sidecar,
    // `Sidecar`, "Threads"): no `waitpid(-1)`, no reaper thread, no
    // `SIG_IGN` for SIGCHLD (m14 design §4.4). The self-pipe is
    // close-on-exec, so no child inherits it.
    let signals = bgpfc_sys::Signals::install();
    let signals = or_exit(signals.map_err(|e| format!("cannot install signal handlers: {e}")));
    // Refuses `mode sidecar` as root without `--user` (m14 design §4.2).
    privileges::check(&config, opts.user.as_deref());

    // Before anything is opened, and while still privileged: a session that
    // should be signed never runs unsigned (docs/config.md, "Signed
    // sessions").
    let auths = or_exit(auth::load(&config));
    let watched = or_exit(bfd::load(&config));
    let signing = or_exit(bgpsec::Signing::load(&config));

    // The netlink socket and the listeners are opened while still
    // privileged (README, "Option B"); the FIB thread flushes stale
    // routes right away.
    let restart = Arc::new(RestartState::default());
    let (fib_tx, kept) = start_fib(&config, &restart);
    let mut planes = or_exit(Planes::open(&config));
    place.open_to_vpn(&fib_tx);
    prepare_arrivals(&config, &fib_tx);
    let kernel = open_kernel(&config);
    let (rib_tx, rib_rx) = sync_channel(RIB_QUEUE);
    let table: PeerTable = Arc::new(RwLock::new(HashMap::new()));
    let mut peers = Vec::new();
    for n in &config.neighbors {
        let auth = auths.get(&n.scope());
        peers.push(prepare_peer(&config, n, auth, &rib_tx, &table, &restart));
    }
    let (coord_tx, coord_rx) = sync_channel::<CoordMsg>(COORDINATOR_QUEUE);
    let door = coordinator::Door {
        peers: Arc::clone(&table),
        ranges: Arc::default(),
        coord: coord_tx.clone(),
    };
    door.follow(&config);
    let listeners = open_listeners(&config, &door, &auths);
    // Its files are opened once it is configured, after the privilege drop.
    let (mrt, bmp) = (start_mrt(&config, &rib_tx), bmp::Bmp::new(rib_tx.clone()));
    let (flows, latest) = (start_flows(&config, &rib_tx), Latest::default());
    let igpd = start_igpd(&config, opts, &rib_tx);
    start_control(
        &config,
        control::Ctx {
            peers: Arc::clone(&table),
            rib: rib_tx.clone(),
            fib: fib_tx.clone(),
            coord: coord_tx.clone(),
            mrt: mrt.clone(),
            bmp: bmp.clone(),
            flows: flows.clone(),
            igpd: igpd.clone(),
            latest: latest.clone(),
            fibs: planes.fibs(),
            plane: 0,
            local_as: config.local_as,
            router_id: config.router_id,
            writes: config.control.http.as_ref().is_some_and(|h| h.writes),
            token: read_token(&config),
        },
    );
    drop_root(opts, &fib_tx, &planes, &flows);
    mrt.configure(&config.mrt);

    // No validation source yet (issue #56): every route is `disabled`
    // until the RTR client sends its first full set. The `enforcement` and
    // the `startup` are set before the thread starts, so that no route is
    // judged without them: under `startup hold` every route that arrives
    // before that set is held.
    //
    // The kernel's table goes in first, before any route, so that no
    // route is judged against none (m15 design 3.8): every next hop
    // looking unresolvable would withdraw everything, every one looking
    // resolvable would install routes that fail. Then the kernel thread
    // follows it, before any peer starts; what changed since the table
    // was read waits on its socket.
    let roads = start_planes(&mut planes, (&config, &rib_tx), &table, &kernel);
    let mut ribs = or_exit(ribs(&config, engine));
    defer_selection(&config, &kept, &mut ribs, &restart);
    let kernel = kernel.told(&mut ribs);
    start_rib(&config, ribs, (rib_rx, &table, &fib_tx), &restart, roads);
    before_peers((&config, &planes), &rib_tx, &coord_tx, &flows, &signing);
    bmp.configure(&config.bmp_stations);
    let lookout = Lookout::default();
    kernel.spawn(&rib_tx, &table, &lookout);
    // After the privilege drop, so that Routinator, with `mode sidecar`,
    // is born with the service user's credentials and no capabilities
    // (m14 design §4.1); its version check may take up to ten seconds,
    // which delays only the peers. Before the peers, so that most routes
    // are validated once, on arrival.
    let rpki = start_rpki(&config, &rib_tx);
    // Its ports are above 1023: opened once a BGP session needs them.
    let bfd = start_bfd(&config, &watched, (&table, &rib_tx), (&igpd, &lookout));
    for peer in peers {
        peer.equipped(&bfd, &mrt, &signing).start();
    }
    forward_signals(signals, coord_tx.clone());
    systemd.started(&config.convergence);

    let mut coord = Coordinator {
        opts,
        joined: Joined(config.netns.clone()),
        place,
        drains: Drains::new(&config),
        config,
        table,
        auths,
        watched,
        signing,
        bfd,
        lookout,
        door,
        dynamic: dynamic::Past::default(),
        mrt,
        bmp,
        flows,
        igpd,
        listeners,
        rib_tx,
        fib_tx,
        planes,
        rpki,
        restart,
        systemd,
        inbox: coord_tx,
        stopping: None,
        history: bird::coordinator::History::new(latest),
    };
    coord.run(&coord_rx);
}

/// The main tables, in as many parts as they have.
fn ribs(
    config: &bgpfc_config::Config,
    engine: bgpfc_policy::Engine,
) -> Result<Vec<bgpfc_rib::Rib>, String> {
    let of = cores::decide(config);
    let policies = cores::policies(config, engine)?.0;
    let parts = policies.into_iter().enumerate().map(|(index, policies)| {
        let mut rib = wiring::rib(config, policies);
        rib.set_shard(bgpfc_rib::Shard { index, of });
        rib
    });
    Ok(parts.collect())
}

/// Start the tables beside the main ones, whose RIB thread hears `rib`: the ways between all.
fn start_planes(
    planes: &mut Planes,
    (config, rib): (&bgpfc_config::Config, &SyncSender<RibMsg>),
    peers: &PeerTable,
    kernel: &kernel::Tables,
) -> crossroads::Crossroads {
    let roads = planes.roads(config, rib);
    or_exit(planes.start(peers, |rib| kernel.tell(rib)));
    roads
}

/// The RIB threads of the main tables.
fn start_rib(
    config: &bgpfc_config::Config,
    mut ribs: Vec<bgpfc_rib::Rib>,
    (rx, peers, fib): (Receiver<RibMsg>, &PeerTable, &SyncSender<FibMsg>),
    restart: &Arc<RestartState>,
    roads: crossroads::Crossroads,
) {
    let mut settings = wiring::rib_settings(config);
    settings.roads = roads;
    let feed = || bmp::Feed::new(wiring::ases(config), config.router_id);
    match ribs.pop() {
        Some(rib) if ribs.is_empty() => rib::spawn(
            rib,
            settings,
            rx,
            Arc::clone(peers),
            fib.clone(),
            Arc::clone(restart),
            feed(),
        ),
        last => {
            ribs.extend(last);
            let startup = rpki::startup(&config.rpki);
            cores::spawn(ribs, &settings, (rx, peers, fib), restart, (feed, startup));
        }
    }
}

/// Stop being root, if `--user` says who to be instead.
fn drop_root(
    opts: &args::Args,
    fib: &SyncSender<FibMsg>,
    planes: &Planes,
    flows: &flowspec::Flows,
) {
    if let Some(user) = &opts.user {
        let fibs: Vec<_> = std::iter::once(fib).chain(planes.each_fib()).collect();
        fib::keep_net_admin_over(&fibs, flows, || {
            privileges::drop(user, opts.group.as_deref());
        });
    }
}

/// What the RIB thread is told before any peer starts: where the planes are, our own routes, so
/// that what each is sent first has them, whom to tell of flow specifications, who checks paths,
/// and to say when the neighbors
/// there are now have sent theirs.
fn before_peers(
    (config, planes): (&bgpfc_config::Config, &Planes),
    rib: &SyncSender<RibMsg>,
    coordinator: &SyncSender<CoordMsg>,
    flows: &flowspec::Flows,
    signing: &Arc<bgpsec::Signing>,
) {
    if config.bird.is_some() {
        let _ = rib.send(planes.links());
    }
    let _ = rib.send(RibMsg::TellFlows(flows.bell()));
    let us = config.outside_as();
    let checker = bgpsec::Checker::start(Arc::clone(signing), us, rib.clone());
    let _ = rib.send(RibMsg::CheckWith(checker));
    let own = wiring::origination(config);
    if own != bgpfc_rib::Origination::default() {
        let _ = rib.send(RibMsg::SetOrigination(Box::new(own)));
    }
    let state = convergence::Convergence::new(
        convergence::awaited(config),
        Duration::from_secs(u64::from(config.convergence.startup_wait)),
        Instant::now(),
    );
    let tracker = convergence::Tracker::new(state, coordinator.clone());
    let _ = rib.send(RibMsg::Converge(Box::new(tracker)));
}

/// What a file the configuration names was read for, or the end of bgpfcd.
fn or_exit<T>(read: Result<T, String>) -> T {
    read.unwrap_or_else(|e| {
        bgpfc_log::error!("cannot start", error = e);
        std::process::exit(1);
    })
}

/// The threads that write MRT files. Exits if they cannot start.
fn start_mrt(config: &bgpfc_config::Config, rib: &SyncSender<RibMsg>) -> mrt::Mrt {
    match mrt::Mrt::start(config.router_id, rib.clone()) {
        Ok(m) => m,
        Err(e) => {
            bgpfc_log::error!("cannot start the mrt threads", error = e);
            std::process::exit(1);
        }
    }
}

/// The threads of BFD. Exits if they cannot start.
fn start_bfd(
    config: &bgpfc_config::Config,
    watched: &bfd::Loaded,
    (table, rib): (&PeerTable, &SyncSender<RibMsg>),
    (igpd, lookout): (&igpd::Igpd, &Lookout),
) -> bfd::Bfd {
    let settings = bfd::settings(&config.neighbors, watched);
    let tell = (Arc::clone(table), rib.clone());
    let bfd = bfd::Bfd::start(settings, config.device_of_bfd(), tell);
    let bfd = or_exit(bfd.map_err(|e| format!("bfd: {e}")));
    let links = or_exit(igpd::links(config));
    igpd.watch_with(&bfd, links.clone());
    lookout.configure(or_exit(lookout::wanted(config)), &bfd, links);
    bfd
}

/// The OSPF and RIP of a file in BIRD's language, if it has any, while there are the privileges for its
/// sockets.
fn start_igpd(
    config: &bgpfc_config::Config,
    opts: &args::Args,
    rib: &SyncSender<RibMsg>,
) -> igpd::Igpd {
    let user = opts.user.clone().map(|u| (u, opts.group.clone()));
    let igpd = or_exit(igpd::Igpd::new(rib.clone(), user));
    igpd.configure(config, &opts.config);
    let _ = rib.send(igpd.protocols(config));
    if opts.user.is_some() {
        igpd.unprivileged();
    }
    igpd
}

/// The flowspec thread, with what an earlier run left in the kernel taken out
/// if rules are to be enforced. Exits if it cannot start.
fn start_flows(config: &bgpfc_config::Config, rib: &SyncSender<RibMsg>) -> flowspec::Flows {
    let started = flowspec::Flows::start(rib.clone()).map_err(|e| e.to_string());
    or_exit(started.and_then(|flows| {
        flows.configure(flowspec::settings(config))?;
        Ok(flows)
    }))
}

/// What `rp_filter` is for packets from `interface`, by its files, which `read` reads.
/// `Documentation/networking/ip-sysctl.rst`: "The max value from `conf/{all,interface}/rp_filter` is
/// used".
fn return_path_filter(interface: &str, read: impl Fn(&str) -> Option<String>) -> u32 {
    let of = |name| read(&format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"));
    let value = |name| of(name).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    value("all").max(value(interface))
}

/// Have the labels of the `mpls` block to ourselves, and say what the kernel lacks for them; and
/// have what comes to the SID of the `srv6` block looked up. Exits without its interface.
fn prepare_arrivals(config: &bgpfc_config::Config, fib: &SyncSender<FibMsg>) {
    if let Some((sid, name)) = config.srv6.as_ref().and_then(|s| s.sid.as_ref()) {
        let oif = bgpfc_sys::interface_index(name);
        let oif = or_exit(oif.map_err(|e| format!("srv6: no interface {name}: {e}")));
        let table = config.fib.table;
        let lead = ArrivalMsg::Lead(Arrival::Sid(*sid), Some(Way::Table { oif, table }));
        let _ = fib.send(FibMsg::Arrival(lead));
    }
    let vrf = config.vrf.as_ref();
    if let Some(name) = vrf
        .filter(|v| (v.vpn.as_ref()).is_some_and(|p| matches!(p.service, VpnService::Sid(_))))
        .map(|v| &v.name)
        && let filter @ 1.. = return_path_filter(name, |file| std::fs::read_to_string(file).ok())
    {
        bgpfc_log::warn!(
            "the kernel drops IPv4 packets that come to the SID of the VRF: \
             net.ipv4.conf.all.rp_filter and that of the interface have to be 0",
            interface = name,
            rp_filter = filter
        );
    }
    // Of the kernel's protocol for labels of a file in BIRD's language, those that were left.
    let kernel = config.bird.iter().flat_map(|b| &b.kernel);
    if kernel
        .clone()
        .any(|k| k.family == bgpfc_wire::types::AddressFamily::LABELS)
    {
        let all = bgpfc_wire::vpn::Label::FIRST..=bgpfc_wire::vpn::Label::LAST;
        let _ = fib.send(FibMsg::Arrival(ArrivalMsg::Forget(all)));
    }
    let Some(mpls) = config.mpls else {
        return;
    };
    let last = mpls.srgb.map_or(mpls.last, |b| b.1.max(mpls.last));
    for (first, last) in [Some((mpls.first, mpls.last)), mpls.srgb]
        .into_iter()
        .flatten()
    {
        let _ = fib.send(FibMsg::Arrival(ArrivalMsg::Forget(first..=last)));
    }
    // `Documentation/networking/mpls-sysctl.rst`: "Number of entries in the platform label
    // table".
    let entries = std::fs::read_to_string("/proc/sys/net/mpls/platform_labels");
    let entries: u32 = (entries.ok()).map_or(0, |n| n.trim().parse().unwrap_or(0));
    if entries <= last.to_u32() {
        bgpfc_log::warn!(
            "the kernel does not take all of our labels: it needs the module mpls_router, and \
             net.mpls.platform_labels above the last one",
            platform_labels = entries,
            last = last
        );
    }
}

/// The kernel's routing table, which next hops resolve against (RFC 4271
/// §9.1.2), and the socket that follows it: opened while privileged, for
/// the larger receive buffer `CAP_NET_ADMIN` allows. Exits if the table
/// cannot be read, as a failed FIB sync does: without it no route could
/// be judged. In a VRF that is part of a VPN, the main table too, where the
/// other routers of the VPN are found.
fn open_kernel(config: &bgpfc_config::Config) -> kernel::Tables {
    or_exit(kernel_of(config))
}

fn kernel_of(config: &bgpfc_config::Config) -> Result<kernel::Tables, String> {
    let of = |table| bgpfc_fib::kernel::Of {
        table,
        protocol: config.fib.protocol,
    };
    let failed = |e| format!("cannot read the kernel's routing table: {e}");
    // In BIRD's language where the routes go is said apart.
    if let Some(vrf) = config.vrf.as_ref().filter(|_| config.bird.is_some()) {
        let (oif, table) = vrf_called(&vrf.name)?;
        let own = kernel::Tables::of_vrf(of(table), (oif, &vrf.name));
        return own.map_err(failed);
    }
    let own = config
        .vrf
        .as_ref()
        .map_or(RT_TABLE_MAIN, |_| config.fib.table);
    let in_vpn = config.vrf.as_ref().is_some_and(|v| v.vpn.is_some());
    let opened = kernel::Tables::open(of(own), in_vpn.then_some(of(RT_TABLE_MAIN)));
    opened.map_err(failed)
}

/// The interface of the VRF `name`, and its table.
///
/// # Errors
/// There is none.
fn vrf_called(name: &str) -> Result<(u32, u32), String> {
    let found = bgpfc_fib::interfaces::vrf(name);
    let found = found.map_err(|e| format!("cannot read the interfaces: {e}"))?;
    found.ok_or_else(|| format!("there is no VRF called {name}"))
}

/// Open the netlink socket, flush the routes of our protocol number that
/// are in the kernel, and start the FIB thread. Except, in install mode,
/// the routes of a family a neighbor with `graceful-restart yes` can send
/// again: RFC 4724 §4.1 has a daemon that restarted keep its forwarding
/// state until then (AGENTS.md §3, "FIB"). In dry-run mode nothing was
/// installed, so nothing is kept. The families that have routes kept are
/// returned with the thread's queue.
fn start_fib(
    config: &bgpfc_config::Config,
    restart: &Arc<RestartState>,
) -> (SyncSender<FibMsg>, Vec<bgpfc_wire::types::AddressFamily>) {
    or_exit(fib_of(config, restart).map_err(|e| format!("the fib: {e}")))
}

/// The FIB thread for the table of `config`, and what [`start_fib`] has.
fn fib_of(
    config: &bgpfc_config::Config,
    restart: &Arc<RestartState>,
) -> Result<(SyncSender<FibMsg>, Vec<bgpfc_wire::types::AddressFamily>), bgpfc_fib::FibError> {
    start_fib_of(config, open_fib(config)?, restart)
}

/// The socket for the routes of `config` in the kernel, where it changes nothing so far.
fn open_fib(config: &bgpfc_config::Config) -> Result<bgpfc_fib::Fib, bgpfc_fib::FibError> {
    let mut fib = bgpfc_fib::Fib::new(
        fib::mode_of(config.fib.mode),
        config.fib.table,
        config.fib.protocol,
    )
    .with_metric(config.fib.metric)
    .leaving(fib::place(config).2);
    fib.open()?;
    Ok(fib)
}

/// As [`fib_of`], with what [`open_fib`] has opened.
fn start_fib_of(
    config: &bgpfc_config::Config,
    fib: bgpfc_fib::Fib,
    restart: &Arc<RestartState>,
) -> Result<(SyncSender<FibMsg>, Vec<bgpfc_wire::types::AddressFamily>), bgpfc_fib::FibError> {
    let keep = if config.fib.mode == bgpfc_config::ast::FibMode::Install {
        restart::keepable(config)
    } else {
        Vec::new()
    };
    fib::start(fib, &keep, Arc::clone(restart))
}

/// RFC 4724 §4.1: if we restarted with forwarding state kept (`kept` are
/// the families that have routes in the kernel), route selection waits for
/// the End-of-RIB of the neighbors that can send the routes again, and our
/// OPENs say that we have restarted.
fn defer_selection(
    config: &bgpfc_config::Config,
    kept: &[bgpfc_wire::types::AddressFamily],
    ribs: &mut [bgpfc_rib::Rib],
    restart: &RestartState,
) {
    let Some(deferral) = restart::deferral(config, kept, Instant::now()) else {
        return;
    };
    bgpfc_log::info!(
        "restarted with forwarding state kept, deferring route selection",
        families = kept
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(","),
        neighbors = deferral.waiting.len(),
        seconds = deferral
            .until
            .saturating_duration_since(Instant::now())
            .as_secs()
    );
    for rib in ribs {
        rib.defer_selection(&deferral);
    }
    restart.set_restarting(true);
}

/// Run the `rpki` block, publishing to the RIB thread; exits if it cannot
/// be started (issue #60: fail loudly and early), before any neighbor
/// starts.
fn start_rpki(config: &bgpfc_config::Config, rib_tx: &SyncSender<RibMsg>) -> rpki::Rpki {
    match rpki::Rpki::start(&config.rpki, config.router_id, rib_tx.clone()) {
        Ok(r) => r,
        Err(e) => {
            bgpfc_log::error!("cannot start rpki", error = e);
            std::process::exit(1);
        }
    }
}

/// The bearer token from `token-file`, if configured; exits if the file
/// cannot be read.
fn read_token(config: &bgpfc_config::Config) -> Option<String> {
    let path = config.control.http.as_ref()?.token_file.as_ref()?;
    match std::fs::read_to_string(path) {
        Ok(t) => Some(t.trim().to_owned()),
        Err(e) => {
            bgpfc_log::error!("cannot read token file", path = path.display(), error = e);
            std::process::exit(1);
        }
    }
}

/// Bind the control socket and the HTTP API, if configured.
fn start_control(config: &bgpfc_config::Config, ctx: control::Ctx) {
    if let Some(path) = &config.control.socket
        && let Err(e) = control::serve_unix(path, ctx.clone())
    {
        bgpfc_log::error!(
            "cannot bind control socket",
            path = path.display(),
            error = e
        );
        std::process::exit(1);
    }
    for path in bird::sockets(config) {
        if let Err(e) = bird::serve(path, ctx.clone()) {
            bgpfc_log::error!(
                "cannot bind the socket for bird's commands",
                path = path.display(),
                error = e
            );
            std::process::exit(1);
        }
    }
    if let Some(h) = &config.control.http
        && let Err(e) = control::serve_http(h.listen, ctx)
    {
        bgpfc_log::error!("cannot bind http api", address = h.listen, error = e);
        std::process::exit(1);
    }
}

/// Read the signal pipe on its own thread so the coordinator can wait on
/// one channel.
fn forward_signals(mut signals: bgpfc_sys::Signals, tx: SyncSender<CoordMsg>) {
    let _ = std::thread::Builder::new()
        .name("signals".to_owned())
        .spawn(move || {
            while let Ok(sig) = signals.wait() {
                if tx.send(CoordMsg::Signal(sig)).is_err() {
                    return;
                }
            }
        });
}

/// Build a peer's thread state and register its handle.
fn prepare_peer(
    config: &bgpfc_config::Config,
    n: &bgpfc_config::ast::Neighbor,
    auth: Option<&auth::PeerAuth>,
    rib_tx: &SyncSender<RibMsg>,
    table: &PeerTable,
    restart: &Arc<RestartState>,
) -> peer::Peer {
    let cfg = wiring::peer_config(config, n, auth);
    bgpfc_log::info!(
        "neighbor configured",
        peer = cfg.addr,
        remote_as = cfg.fsm.remote_as,
        passive = cfg.fsm.passive,
        import = n.import,
        export = n.export
    );
    let (handle, peer) = peer::prepare(cfg, rib_tx.clone(), Arc::clone(restart));
    let handle = handle.in_range(n.range);
    if let Ok(mut t) = table.write() {
        t.insert(handle.addr, handle);
    }
    peer.drained(match n.graceful_shutdown {
        _ if n.also.contains(&Also::Disabled) => Drain::Down,
        GracefulShutdown::On => Drain::Draining(None),
        GracefulShutdown::Off => Drain::Off,
    })
}

/// Open a listener on each `listen` address, or end bgpfcd.
fn open_listeners(
    config: &bgpfc_config::Config,
    door: &coordinator::Door,
    auths: &auth::Auths,
) -> Vec<coordinator::Listener> {
    let mut listeners = Vec::new();
    // In BIRD's language each neighbor says in which VRF it is.
    let device = config.device().filter(|_| config.bird.is_none());
    let in_vrfs = config.bird.iter().flat_map(|b| &b.listen);
    let all = (config.listen.iter().map(|a| (a, device)))
        .chain(in_vrfs.map(|(a, vrf)| (a, Some(&**vrf))));
    let all: Vec<(&SocketAddr, Option<&str>)> = all.collect();
    for &(addr, device) in &all {
        let others = all.iter().filter(|(_, d)| *d == device).map(|(a, _)| **a);
        let only_v6 = coordinator::leaves_v4(*addr, others);
        if only_v6 {
            bgpfc_log::info!(
                "listening for IPv6 alone here: another address is for IPv4",
                address = addr
            );
        }
        let free = config.bird.as_ref().is_some_and(|b| b.free.contains(addr));
        match coordinator::listen(*addr, (device, free, only_v6), door.clone(), auths) {
            Ok(listener) => listeners.push(listener),
            Err(e) => {
                bgpfc_log::error!("cannot listen", address = addr, error = e);
                std::process::exit(1);
            }
        }
    }
    secure_listeners(config, &listeners);
    listeners
}

/// Prepare the listeners for `ttl-security` (RFC 5082) once a neighbor has
/// it. A reload that takes it from the last one leaves them prepared: a
/// SYN-ACK with TTL 255 and a kept SYN harm no other neighbor.
fn secure_listeners(config: &bgpfc_config::Config, listeners: &[coordinator::Listener]) {
    if config.neighbor_blocks().any(|n| n.ttl_security.is_some()) {
        for listener in listeners {
            listener.secure_ttl();
        }
    }
}

/// What a reload answers: how many neighbors each kind of change was for,
/// and `notes`.
fn summary(diff: &ConfigDiff, notes: &[String]) -> String {
    format!(
        "added {} removed {} reset {} policy {} interval {} limit {} paths {} unchanged {}{}",
        diff.added.len(),
        diff.removed.len(),
        diff.reset.len(),
        diff.policy_changed.len(),
        diff.interval_changed.len(),
        diff.prefix_limit_changed.len(),
        diff.add_path_send_changed.len(),
        diff.unchanged.len(),
        if notes.is_empty() {
            String::new()
        } else {
            format!("; {}", notes.join("; "))
        }
    )
}

/// The main thread's state: the running configuration and what reload
/// and shutdown need.
struct Coordinator<'a> {
    opts: &'a args::Args,
    /// The network namespace bgpfcd joined at startup, which no reload
    /// changes: `config` follows the file, `netns` included.
    joined: Joined,
    place: Place,
    config: bgpfc_config::Config,
    table: PeerTable,
    /// The neighbors being drained or shut down.
    drains: Drains,
    /// The keys the neighbors' sessions are signed with.
    auths: auth::Auths,
    /// The settings of their BFD sessions.
    watched: bfd::Loaded,
    /// The BFD thread.
    bfd: bfd::Bfd,
    /// What else it watches.
    lookout: Lookout,
    /// Who the listeners take connections from.
    door: coordinator::Door,
    /// What there is to remember of dynamic neighbors.
    dynamic: dynamic::Past,
    /// The keys of signed paths.
    signing: Arc<bgpsec::Signing>,
    /// The `mrt` block at work.
    mrt: mrt::Mrt,
    bmp: bmp::Bmp,
    /// The flowspec thread.
    igpd: igpd::Igpd,
    flows: flowspec::Flows,
    /// The BGP listeners, opened at startup and kept as they are.
    listeners: Vec<coordinator::Listener>,
    rib_tx: SyncSender<RibMsg>,
    planes: Planes,
    fib_tx: SyncSender<FibMsg>,
    /// The `rpki` block at work: the RTR client and Routinator, if they
    /// run.
    rpki: rpki::Rpki,
    /// What the OPENs of new sessions say of a restart.
    restart: Arc<RestartState>,
    /// The service manager, if it wants to know.
    systemd: Systemd,
    /// Where a hook says that it has ended.
    inbox: SyncSender<CoordMsg>,
    /// The stop that is on its way.
    stopping: Option<Stopping>,
    /// The configurations before.
    history: bird::coordinator::History,
}

impl Coordinator<'_> {
    /// Serve `inbox` until bgpfcd is told to stop.
    fn run(&mut self, inbox: &std::sync::mpsc::Receiver<CoordMsg>) {
        loop {
            self.follow_drains(Instant::now());
            self.undo_due(Instant::now());
            self.retire(Instant::now());
            if self.follow_stop(false, Instant::now()) {
                return;
            }
            match inbox.recv_timeout(self.idle_for(Instant::now())) {
                Ok(msg) => match self.seen(msg) {
                    CoordMsg::GracefulShutdown(order, reply) => {
                        let done = self.drains.order(&order, &self.config, Instant::now());
                        if done.is_ok() {
                            let _ = self.rib_tx.send(RibMsg::SetDraining(self.drains.peers()));
                        }
                        let _ = reply.send(done);
                    }
                    CoordMsg::Signal(bgpfc_sys::Signal::Hup) => match self.reload() {
                        Ok(summary) => bgpfc_log::info!("reloaded", summary = summary),
                        Err(e) => bgpfc_log::error!(
                            "reload failed; running configuration kept",
                            error = e
                        ),
                    },
                    CoordMsg::Signal(sig) => {
                        bgpfc_log::info!("shutting down", signal = format!("{sig:?}"));
                        if self.stop(Instant::now()) {
                            return;
                        }
                    }
                    CoordMsg::Converged(report) => self.converged(&report),
                    CoordMsg::HookEnded => {
                        if self.follow_stop(true, Instant::now()) {
                            return;
                        }
                    }
                    CoordMsg::Incoming(stream, from) => {
                        self.welcome(stream, from, Instant::now());
                    }
                    CoordMsg::Rpki(reply) => {
                        let _ = reply.send(self.rpki_report());
                    }
                    CoordMsg::Bird(ask) => {
                        if self.for_bird(ask) {
                            return;
                        }
                    }
                    CoordMsg::Reload(reply) => {
                        let r = self.reload();
                        match &r {
                            Ok(summary) => bgpfc_log::info!("reloaded", summary = summary),
                            Err(e) => {
                                bgpfc_log::error!(
                                    "reload failed; running configuration kept",
                                    error = e
                                );
                            }
                        }
                        let _ = reply.send(r);
                    }
                },
                // Something is due.
                Err(RecvTimeoutError::Timeout) => self.history.may_change(),
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    /// `msg`, which may change what runs unless it only asks.
    fn seen(&mut self, msg: CoordMsg) -> CoordMsg {
        let only_asks = matches!(
            msg,
            CoordMsg::Rpki(_) | CoordMsg::Bird(bird::coordinator::Ask::View(_))
        );
        if !only_asks {
            self.history.may_change();
        }
        msg
    }

    /// How long nothing is due: until a drained session is to close, or a
    /// peer thread whose queue was full is tried again, or a dynamic neighbor
    /// may have gone.
    fn idle_for(&self, now: Instant) -> Duration {
        if !self.drains.untold.is_empty() {
            return Duration::from_millis(200);
        }
        let idle = if self.has_dynamic() {
            dynamic::LOOK
        } else {
            Duration::from_secs(3600)
        };
        (self.drains.next_deadline().into_iter())
            .chain(self.stopping.map(|s| s.until()))
            .chain(self.history.next_deadline())
            .min()
            .map_or(idle, |at| at.saturating_duration_since(now).min(idle))
    }

    /// BGP has converged: tell systemd and the IGP.
    fn converged(&self, report: &convergence::Report) {
        let convergence::Stage::Converged(took) = report.stage else {
            return;
        };
        let late: Vec<String> = report.waiting.iter().map(|w| w.0.to_string()).collect();
        bgpfc_log::info!(
            "bgp converged",
            seconds = took.as_secs(),
            waited_in_vain_for = if late.is_empty() {
                "-".to_owned()
            } else {
                late.join(",")
            }
        );
        if self.stopping.is_some() {
            return;
        }
        self.systemd.notify(&format!(
            "READY=1\nSTATUS=BGP converged in {}s",
            took.as_secs()
        ));
        if let Some(program) = &self.config.convergence.on_converged {
            lifecycle::run_hook(program, "converged", took.as_secs(), None);
        }
    }

    /// Told to stop: begin with what `convergence` has done first, or, told
    /// again, with the end. Whether that was the end.
    fn stop(&mut self, now: Instant) -> bool {
        let c = &self.config.convergence;
        let stopping = Stopping::begin(c, now);
        if self.stopping.is_some() || stopping.stage() == Stage::End {
            self.systemd.notify("STOPPING=1\nSTATUS=Stopping");
            self.shutdown();
            return true;
        }
        stopping.announce(&self.systemd);
        if let (Stage::Hook, Some(program)) = (stopping.stage(), &c.on_stopping) {
            lifecycle::run_hook(program, "stopping", 0, Some(self.inbox.clone()));
        }
        self.stopping = Some(stopping);
        if stopping.stage() == Stage::Drain {
            self.drain_all(now);
        }
        false
    }

    /// Go on with a stop, `ended` saying that its program has. Whether it is
    /// over.
    fn follow_stop(&mut self, ended: bool, now: Instant) -> bool {
        let Some(stopping) = &mut self.stopping else {
            return false;
        };
        match stopping.follow(ended, now) {
            (Stage::Drain, true) => self.drain_all(now),
            (Stage::End, _) => {
                self.shutdown();
                return true;
            }
            _ => {}
        }
        false
    }

    /// RFC 8326 §4.2, for every external session. They close when bgpfcd
    /// ends, not before.
    fn drain_all(&mut self, now: Instant) {
        let order = drain::Order {
            neighbor: None,
            action: drain::Action::Begin {
                wait: Duration::from_secs(u64::from(self.config.convergence.drain) + 60),
                message: None,
            },
        };
        match self.drains.order(&order, &self.config, now) {
            Ok(done) => {
                bgpfc_log::info!("draining", summary = done);
                let _ = self.rib_tx.send(RibMsg::SetDraining(self.drains.peers()));
                self.follow_drains(now);
            }
            Err(e) => bgpfc_log::info!("nothing to drain", reason = e),
        }
    }

    /// Close the drained sessions whose time has come, and tell the peer
    /// threads where their graceful shutdown stands. Never blocks on one:
    /// a thread that does not read its queue is told later.
    fn follow_drains(&mut self, now: Instant) {
        self.drains.close_due(now);
        let Ok(table) = self.table.read() else {
            return;
        };
        let told: Vec<IpAddr> = self
            .drains
            .untold
            .iter()
            .copied()
            .filter(|addr| {
                let Some(handle) = table.get(addr) else {
                    return true;
                };
                let input = PeerInput::Drain {
                    state: self.drains.state(*addr),
                    message: self.drains.message(*addr),
                };
                !matches!(handle.tx.try_send(input), Err(TrySendError::Full(_)))
            })
            .collect();
        for addr in told {
            self.drains.untold.remove(&addr);
        }
    }

    fn stop_peer(&self, addr: IpAddr, subcode: CeaseSubcode) {
        let handle = self.table.write().ok().and_then(|mut t| t.remove(&addr));
        if let Some(h) = handle {
            let _ = h.tx.try_send(PeerInput::Stop(subcode));
        }
    }

    /// A neighbor the configuration no longer has: its session ends with
    /// Cease / Peer De-configured, and, RFC 4724 §4.2 keeping the routes of
    /// a session that ended for a neighbor that is coming back, the RIB
    /// is told that this one is not. For one whose session is up the peer
    /// thread says so itself, with the end of the session; this is for one
    /// that is down.
    fn remove_peer(&self, addr: IpAddr) {
        self.stop_peer(addr, CeaseSubcode::PeerDeconfigured);
        let _ = self.rib_tx.send(RibMsg::PeerDown {
            peer: addr,
            retain: None,
            why: bgpfc_bmp::Down::Deconfigured,
        });
    }

    /// The MRT files, the monitoring stations or `route-times` changed, none of which
    /// touches a session.
    fn observers(&self, change: GlobalChange, new: &bgpfc_config::Config) -> String {
        match change {
            GlobalChange::Mrt => {
                self.mrt.configure(&new.mrt);
                "mrt files changed".to_owned()
            }
            GlobalChange::RouteTimes => {
                let _ = self.rib_tx.send(RibMsg::SetTimes(new.route_times));
                "route-times changed".to_owned()
            }
            _ => {
                self.bmp.configure(&new.bmp_stations);
                "bmp stations changed".to_owned()
            }
        }
    }

    /// Have the flowspec thread go by `new`; why it cannot, if so.
    fn enforce_flows(&self, new: &bgpfc_config::Config) -> Option<String> {
        let failed = self.flows.configure(flowspec::settings(new)).err()?;
        bgpfc_log::error!("flow specifications are not enforced", error = failed);
        Some(failed)
    }

    /// Apply a changed `fib` block: the mode at once, and what to say of the
    /// rest.
    fn fib_changed(&self, new: &bgpfc_config::Config) -> Option<String> {
        // One of BIRD's without routes for the kernel has them out of it already (`leave`).
        let is_out = new.bird.is_some() && new.fib.mode == bgpfc_config::ast::FibMode::DryRun;
        if new.fib.mode != self.config.fib.mode && !is_out {
            let (tx, rx) = sync_channel(1);
            let mode = RibMsg::FibMode(fib::mode_of(new.fib.mode), tx);
            if self.rib_tx.send(mode).is_ok() {
                let _ = rx.recv_timeout(std::time::Duration::from_secs(30));
            }
        }
        let same = new.fib.protocol == self.config.fib.protocol;
        let (was, is) = (fib::place(&self.config), fib::place(new));
        if same && was == is {
            return None;
        }
        if same && (was.0, was.1) == (is.0, is.1) {
            // Another table of the file takes over those of a family there, or gives them back.
            let _ = (self.rib_tx).send(fib::move_to_place(new));
            return None;
        }
        // Which routes are ours others go by as well, and what comes with labels or to a SID is
        // led to the table.
        if !same || new.vrf.is_some() || new.mpls.is_some() || new.srv6.is_some() {
            let text = "fib table, protocol or metric changed: takes effect at the next restart";
            return Some(text.to_owned());
        }
        let _ = (self.rib_tx).send(fib::move_to_place(new));
        let (tx, rx) = sync_channel(1);
        let mode = RibMsg::FibMode(fib::mode_of(new.fib.mode), tx);
        if self.rib_tx.send(mode).is_ok() {
            let _ = rx.recv_timeout(std::time::Duration::from_secs(30));
        }
        Some("fib table or metric changed".to_owned())
    }

    /// Have the kernel get what changed filters for it leave of the routes there are.
    fn kernel_filters(&self, new: &bgpfc_config::Config) -> Option<String> {
        let of = |c: &bgpfc_config::Config| c.bird.as_ref().map(|b| b.kernel.clone());
        let is_installed = new.fib.mode == bgpfc_config::ast::FibMode::Install;
        if of(new) == of(&self.config) || !is_installed {
            return None;
        }
        let (tx, rx) = sync_channel(1);
        let mode = RibMsg::FibMode(fib::mode_of(new.fib.mode), tx);
        if self.rib_tx.send(mode).is_ok() {
            let _ = rx.recv_timeout(std::time::Duration::from_secs(30));
        }
        Some("filters of the kernel changed".to_owned())
    }

    /// Re-read the configuration file and apply the difference
    /// (`docs/config.md`, "Reload"). On any error nothing changes.
    fn reload(&mut self) -> Result<String, String> {
        let (new, engine) = self.steady(load_checked(self.opts)?);
        self.apply(new, engine, false)
    }

    /// Have `new` keep what no reload changes; what to say of that.
    fn keep(&self, new: &mut bgpfc_config::Config) -> Result<Vec<String>, String> {
        let notes = self.place.hold(new).into_iter().collect();
        choose_router_id(new, Some(self.config.router_id))?;
        new.adopt_dynamic(&self.config);
        Ok(notes)
    }

    /// `change` came with `new`: do what is done of it at once. What there is to say of it.
    fn global_changed(&self, change: GlobalChange, new: &bgpfc_config::Config) -> Option<String> {
        match change {
            GlobalChange::Listen
            | GlobalChange::Control
            | GlobalChange::Mpls
            | GlobalChange::Threads
            | GlobalChange::Srv6 => {
                Some(format!("{change:?} changed: takes effect at the next restart"))
            }
            // Applied by `apply` itself: the block from the one in effect, then the
            // keep-alive, once the client the block runs is known. And
            // `netns` is said there, against the namespace bgpfcd is
            // in rather than the file's last value, which no reload
            // applied.
            GlobalChange::Rpki
            | GlobalChange::RpkiKeepalive
            | GlobalChange::Netns
            | GlobalChange::Vrf
            // Which key it is counts, and not where it is.
            | GlobalChange::SigningKey
            | GlobalChange::Identity => None,
            GlobalChange::Mrt | GlobalChange::Bmp | GlobalChange::RouteTimes => {
                Some(self.observers(change, new))
            }
            // Sent to the RIB thread after the policies.
            GlobalChange::RpkiEnforcement => {
                Some(format!("rpki enforcement {}", new.rpki.enforcement))
            }
            GlobalChange::RpkiAspa => Some(format!("rpki aspa {}", new.rpki.aspa)),
            GlobalChange::Multipath => Some(wiring::multipath_note(new)),
            GlobalChange::Convergence
            | GlobalChange::Flowspec
            | GlobalChange::Dynamic
            | GlobalChange::Own => Some(format!("{} changed", spelled(change))),
            // So is the startup setting in effect, whatever changed.
            GlobalChange::NextHops => Some("next hops resolve otherwise".to_owned()),
            GlobalChange::RpkiStartup => Some(rpki::startup_note(&new.rpki)),
            GlobalChange::Log => {
                bgpfc_log::init(new.log_level);
                None
            }
            GlobalChange::Fib => self.fib_changed(new),
        }
    }

    /// Run `new` with the policies of `engine` from now on. With `soft`, routes that are
    /// there are not imported or exported again for policies that changed.
    fn apply(
        &mut self,
        mut new: bgpfc_config::Config,
        engine: bgpfc_policy::Engine,
        soft: bool,
    ) -> Result<String, String> {
        let mut notes = self.keep(&mut new)?;
        let policies = cores::policies(&new, engine)?;
        log_warnings(&new);
        let auths = auth::load(&new)?;
        let (watched, links) = (bfd::load(&new)?, igpd::links(&new)?);
        let wanted = lookout::wanted(&new)?;
        let key = bgpsec::read_key(&new)?;
        let planes = self.planes.next(&self.config, &new)?;
        let mut diff = self.differs(&new, &planes, soft);
        let rekeyed = self.compare_keys(&new, &auths, &mut diff);
        // What the `rpki` block runs now: `mode disabled` if an earlier
        // reload could not start it, so that this one starts it, from an
        // unchanged file too.
        let rpki = self.rpki.in_effect(&self.config.rpki);
        // Issue #60: a changed `rpki` block that cannot run, such as a new
        // cache that cannot be found or a Routinator that would not start
        // (issue #72), fails the reload before anything changes, as it
        // fails the start; a running Routinator goes on (m14 design §5.1).
        rpki::preflight(&rpki, &new.rpki)?;
        is_same(&diff)?;
        self.leave_kernel(&new, &planes);
        for g in &diff.global {
            notes.extend(self.global_changed(*g, &new));
        }
        notes.extend(self.joined.note(&new));
        // A changed block, or an unchanged one an earlier reload could not
        // start.
        if !rpki.same_as(&new.rpki) || !rpki.same_records(&new.rpki) {
            let done = self.rpki.reconfigure(&rpki, &new.rpki);
            notes.push(done.map_or_else(|e| e, str::to_owned));
        }
        // RFC 8210 §9: the connection in use gets it, with no new one.
        if diff.global.contains(&GlobalChange::RpkiKeepalive) {
            notes.push(self.rpki.set_tcp_keepalive(&new.rpki));
        }
        // RFC 4486 §4: de-configured peers and peers whose session
        // parameters changed get the matching Cease subcode.
        for addr in &diff.removed {
            self.remove_peer(*addr);
        }
        for addr in &diff.reset {
            self.stop_peer(*addr, CeaseSubcode::OtherConfigurationChange);
        }
        self.follow_orders(&new);
        let changed = [
            (
                "graceful-shutdown changed for",
                &diff.graceful_shutdown_changed,
            ),
            ("filters sent to", &diff.filters_changed),
            ("bfd changed for", &diff.bfd_changed),
        ];
        let changed = changed.into_iter().filter(|(_, n)| !n.is_empty());
        notes.extend(changed.map(|(what, n)| format!("{what} {}", n.len())));
        self.reload_rib(&new, policies, &diff);
        notes.extend(self.kernel_filters(&new));
        notes.extend(self.follow_planes(&new, planes, &diff, soft)?);
        secure_listeners(&new, &self.listeners);
        if !rekeyed.is_empty() {
            notes.push(format!("tcp-ao keys changed for {}", rekeyed.len()));
        }
        self.change_keys(auths, &rekeyed);
        self.sign_with(key, &new, &diff);
        self.send_filters(&new, &diff.filters_changed);
        self.watch_paths(&new, watched, (links, wanted));
        self.door.follow(&new);
        // A new neighbor's session is let through before it starts.
        notes.extend(self.enforce_flows(&new));
        self.follow_ranges(&new);
        let mut started = Vec::new();
        for addr in diff.added.iter().chain(&diff.reset) {
            if let Some(n) = new.neighbor(*addr) {
                let auth = self.auths.get(&n.scope());
                let peer = prepare_peer(&new, n, auth, &self.rib_tx, &self.table, &self.restart);
                let peer = peer.drained(self.drains.state(*addr));
                started.push(peer.equipped(&self.bfd, &self.mrt, &self.signing));
            }
        }
        for p in started {
            p.start();
        }
        let awaited = convergence::awaited(&new);
        let _ = self.rib_tx.send(RibMsg::SetAwaited(awaited));
        let before = std::mem::replace(&mut self.config, new);
        self.history.changed(before, &self.config);
        Ok(summary(&diff, &notes))
    }

    /// What `new`, with the planes `next`, changes.
    fn differs(&self, new: &bgpfc_config::Config, next: &planes::Next, soft: bool) -> ConfigDiff {
        let mut diff = ConfigDiff::between(&self.config, new);
        for addr in self.planes.moved(&self.config, new, next) {
            if !diff.reset.contains(&addr) {
                diff.reset_too(addr);
            }
        }
        if soft {
            (diff.import_changed, diff.export_changed) = Default::default();
        }
        diff
    }

    /// Have the neighbors that are down or drained be so with `new`.
    fn follow_orders(&mut self, new: &bgpfc_config::Config) {
        self.drains.configure(new);
        if new.bird.is_some() && !self.history.is_switching() {
            self.drains.as_in_file(new);
        }
    }

    fn leave_kernel(&self, new: &bgpfc_config::Config, next: &planes::Next) {
        (self.planes).leave(&self.rib_tx, (&self.config, new), next);
    }

    /// Have the tables beside the main ones be as `new` has them.
    fn follow_planes(
        &mut self,
        new: &bgpfc_config::Config,
        next: planes::Next,
        diff: &ConfigDiff,
        soft: bool,
    ) -> Result<Vec<String>, String> {
        let here = RibMsg::SetHere(planes::reach(new));
        let _ = self.rib_tx.send(here);
        let table = &self.table;
        let done = self.planes.follow(next, soft, &self.rib_tx, |planes| {
            // Of what the kernel does from now on, the main RIB thread tells them.
            let kernel = kernel_of(new)?;
            planes.start(table, |rib| kernel.tell(rib))
        });
        let (was, here) = (planes::reach(&self.config), planes::reach(new));
        let of = |here: planes::Reach| here.unwrap_or_default();
        let again = planes::fed((&self.config, &of(was)), (new, &of(here)), diff);
        let _ = self.rib_tx.send(RibMsg::FeedAgain(0, again));
        self.planes.cross(&self.rib_tx, (&self.config, new));
        done
    }

    /// Have OSPF and RIP run what `new` has of them.
    fn follow_igps(&self, new: &bgpfc_config::Config) {
        if self.history.is_undoing() {
            self.igpd.undo();
        } else {
            self.igpd.configure(new, self.history.file(self.opts));
        }
    }

    /// Have BFD run with the settings of `new`. Always: a key file may have changed.
    fn watch_paths(
        &mut self,
        new: &bgpfc_config::Config,
        watched: bfd::Loaded,
        (links, wanted): (igpd::Links, Vec<lookout::Wanted>),
    ) {
        self.bfd.configure(bfd::settings(&new.neighbors, &watched));
        self.igpd.watch_with(&self.bfd, links.clone());
        self.lookout.configure(wanted, &self.bfd, links);
        self.watched = watched;
    }

    /// Give the neighbors in `changed` the filters that `new` has for them.
    fn send_filters(&self, new: &bgpfc_config::Config, changed: &[IpAddr]) {
        if let Ok(table) = self.table.read() {
            for addr in changed {
                if let (Some(handle), Some(n)) = (table.get(addr), new.neighbor(*addr)) {
                    handle.set_filters(new.filters(n));
                }
            }
        }
    }

    /// Which range each neighbor of `new` is in, for `show neighbor`: a
    /// neighbor whose session goes on may have moved.
    fn follow_ranges(&self, new: &bgpfc_config::Config) {
        if let Ok(mut table) = self.table.write() {
            for handle in table.values_mut() {
                handle.range = new.neighbor(handle.addr).and_then(|n| n.range);
            }
        }
    }

    /// The neighbors whose sessions go on with other keys (RFC 5925 §4), and
    /// those whose sessions cannot, put with the ones `diff` resets. What
    /// counts is the keys, whichever files hold them: a reload brings a
    /// file's new content too.
    fn compare_keys(
        &self,
        config: &bgpfc_config::Config,
        new: &auth::Auths,
        diff: &mut ConfigDiff,
    ) -> Vec<IpAddr> {
        let mut rekeyed = Vec::new();
        for n in &self.config.neighbors {
            let addr = n.addr;
            if diff.removed.contains(&addr) || diff.reset.contains(&addr) {
                continue;
            }
            let becomes = config.neighbor(addr).map_or(n.scope(), Neighbor::scope);
            match auth::change(self.auths.get(&n.scope()), new.get(&becomes)) {
                auth::Change::None => {}
                auth::Change::Keys => rekeyed.push(addr),
                auth::Change::Reset => diff.reset_too(addr),
            }
        }
        rekeyed
    }

    /// Sign paths with `key` from now on: those that neighbors have already as well, but for the
    /// ones whose session ends anyway.
    fn sign_with(
        &self,
        key: Option<Arc<bgpfc_crypto::p256::SigningKey>>,
        new: &bgpfc_config::Config,
        diff: &ConfigDiff,
    ) {
        if !self.signing.sign_with(key) {
            return;
        }
        for n in (new.neighbors.iter()).filter(|n| n.bgpsec.is_some()) {
            if !diff.reset.contains(&n.addr) && !diff.added.contains(&n.addr) {
                let _ = self.rib_tx.send(RibMsg::Resend { peer: n.addr });
            }
        }
    }

    /// Sign with the keys of `new` from now on: the listeners, before a new
    /// session starts, and the running sessions of the neighbors in
    /// `rekeyed`.
    fn change_keys(&mut self, new: auth::Auths, rekeyed: &[IpAddr]) {
        let old = std::mem::replace(&mut self.auths, new);
        let gone = old.keys().filter(|a| !self.auths.contains_key(a));
        for addr in gone.chain(self.auths.keys()) {
            let (old, new) = (old.get(addr), self.auths.get(addr));
            if old == new {
                continue;
            }
            for listener in &self.listeners {
                if let Err(e) = listener.authenticate(*addr, old, new) {
                    bgpfc_log::error!("cannot change the listener's keys", peer = addr, error = e);
                }
            }
        }
        let Ok(mut table) = self.table.write() else {
            return;
        };
        for addr in rekeyed {
            // Never a dynamic one: a range has no TCP-AO.
            let auth = self.auths.get(&Prefix::host(*addr));
            if let (Some(handle), Some(auth)) = (table.get_mut(addr), auth) {
                handle.rekey(auth.clone());
            }
        }
    }

    /// What a reload tells the RIB thread, in this order, after the `rpki`
    /// block is reconfigured and before new peers start: the new
    /// policies, then what acts on the validation state, which judges
    /// routes again under them, then the per-neighbor settings.
    fn reload_rib(
        &self,
        new: &bgpfc_config::Config,
        policies: messages::NewPolicies,
        diff: &ConfigDiff,
    ) {
        // Policies always follow the new file: the engine knows every
        // neighbor's policy names. RFC 4271 §3: the routes of neighbors
        // whose import policy changed are imported again from the
        // Adj-RIBs-In, with no ROUTE-REFRESH but for the routes import
        // policy dropped, which the RIB asks for itself (RFC 2918); those
        // whose export policy changed are sent the difference.
        let _ = self.rib_tx.send(RibMsg::SetPolicies {
            policies: Box::new(policies),
            reimport: diff.import_changed.clone(),
            reexport: diff.export_changed.clone(),
        });
        // RFC 8326 §4.2: on top of the new policies.
        let _ = self.rib_tx.send(RibMsg::SetDraining(self.drains.peers()));
        // RFC 6811 §5: a new `enforcement` judges every route again, under
        // the new import policies, with no restart of the RTR client.
        if diff.global.contains(&GlobalChange::RpkiEnforcement) {
            let _ = self
                .rib_tx
                .send(RibMsg::SetEnforcement(new.rpki.enforcement));
        }
        // draft-ietf-sidrops-aspa-verification-29 §5.7: so does a new
        // `aspa`.
        if diff.global.contains(&GlobalChange::RpkiAspa) {
            let _ = self.rib_tx.send(RibMsg::SetAspa(new.rpki.aspa));
        }
        if diff.global.contains(&GlobalChange::Multipath) {
            let _ = self
                .rib_tx
                .send(RibMsg::SetMultipath(wiring::multipath(new)));
        }
        if diff.global.contains(&GlobalChange::NextHops) {
            let cost = wiring::igp_cost(new);
            let set = RibMsg::SetResolving(cost, new.resolve_via_default);
            let _ = self.rib_tx.send(set);
        }
        // Before those that get labels.
        if diff.global.contains(&GlobalChange::Own) {
            let labelers = RibMsg::SetLabelers(wiring::labelers(new));
            let _ = self.rib_tx.send(labelers);
            let own = RibMsg::SetOrigination(Box::new(wiring::origination(new)));
            let _ = self.rib_tx.send(own);
        }
        // RFC 6811 §2: the startup setting of the block now in effect, so
        // that the routes not validated yet are held or used as it says:
        // `hold` while a client waits for its first full set, `accept` once
        // validation is off, which `Rpki::disable` has already told the
        // RIB before it turned validation off. The same setting again
        // changes nothing; a new one judges those routes again, under the
        // new import policies, with no restart of the RTR client.
        // First, so that whatever a protocol is told by the RIB thread finds it there.
        self.follow_igps(new);
        let _ = self.rib_tx.send(self.igpd.protocols(new));
        let _ = self.rib_tx.send(RibMsg::SetStartup(rpki::startup(
            &self.rpki.in_effect(&new.rpki),
        )));
        self.neighbor_settings(new);
    }

    /// Tell the RIB thread what `new` says of each neighbor, but for its
    /// policies.
    fn neighbor_settings(&self, new: &bgpfc_config::Config) {
        // RFC 4271 §9.2.1.1: the advertisement intervals follow the new
        // file without a reset. Sent before new peers start, so their
        // sessions come up with the new values.
        let _ = self
            .rib_tx
            .send(RibMsg::SetIntervals(wiring::advertisement_intervals(new)));
        // RFC 4271 §6.7: so do the prefix limits; a session already over a
        // lowered limit ends.
        let _ = self
            .rib_tx
            .send(RibMsg::SetPrefixLimits(wiring::prefix_limits(new)));
        // RFC 7911 §5: and the number of paths each ADD-PATH session sends.
        let _ = self
            .rib_tx
            .send(RibMsg::SetAddPathLimits(wiring::add_path_limits(new)));
    }

    /// The running `rpki` block, its client and its sidecar.
    fn rpki_report(&self) -> messages::RpkiReport {
        self.rpki.report(&self.config.rpki)
    }

    /// Stop every session with a Cease (RFC 4486 §4 Administrative
    /// Shutdown), stop the RTR client and, after it, Routinator, and remove
    /// our routes from the kernel while Routinator stops.
    fn shutdown(&mut self) {
        if let Ok(t) = self.table.read() {
            for handle in t.values() {
                let _ = handle
                    .tx
                    .try_send(PeerInput::Stop(CeaseSubcode::AdministrativeShutdown));
            }
        }
        // Issue #70: from here on no Routinator is started again, also one
        // that exits meanwhile. Neither the Ceases nor the FIB cleanup need
        // the block. The client stops now, which may first hand the RIB
        // thread a change (see `rpki`), so that it neither warns about the
        // cache it loses nor changes routes for a FIB that is going;
        // Routinator stops meanwhile, which may take `stop-timeout`.
        let rpki = self.rpki.begin_stop();
        // Give the peer threads a moment to write their NOTIFICATIONs.
        std::thread::sleep(std::time::Duration::from_millis(300));
        // RFC 5880 §6.8.16, once the BGP sessions have ended for the reason
        // they have: FRR takes the end of BFD for one of its own.
        self.bfd.stop();
        self.mrt.stop();
        self.bmp.stop();
        self.flows.stop();
        self.igpd.stop();
        let (done_tx, done_rx) = sync_channel(1);
        if self.config.fib.persist {
            bgpfc_log::info!("the kernel's routes stay");
        } else if self.fib_tx.send(FibMsg::Shutdown(done_tx)).is_ok() {
            let _ = done_rx.recv_timeout(std::time::Duration::from_secs(10));
        }
        self.planes.stop();
        self.remove_sockets();
        if let Some(path) = self.opts.bird.as_ref().and_then(|b| b.pid_file.as_ref()) {
            let _ = std::fs::remove_file(path);
        }
        // Routinator is gone before bgpfcd says it stopped.
        rpki.finish();
        #[cfg(feature = "profiling")]
        profiling::emit(&profiling::report("shutdown", |_| {}));
        bgpfc_log::info!("bgpfcd stopped");
    }
}

/// Have all tables of `config` go by the router ID `id`.
fn have_router_id(config: &mut bgpfc_config::Config, id: bgpfc_wire::types::RouterId) {
    config.router_id = id;
    for (_, plane) in config.bird.iter_mut().flat_map(|b| &mut b.planes) {
        plane.router_id = id;
    }
}

/// Whether we are who we were.
///
/// # Errors
/// We are not, which no reload changes.
fn is_same(diff: &ConfigDiff) -> Result<(), String> {
    if diff.global.contains(&GlobalChange::Identity) {
        return Err("router-id or local-as changed: restart the daemon".to_owned());
    }
    Ok(())
}

/// [`load`] without exiting: for reload, where the running configuration
/// must survive a bad file.
fn load_checked(opts: &args::Args) -> Result<(bgpfc_config::Config, bgpfc_policy::Engine), String> {
    let mut config = bgpfc_config::parse_file_with(&opts.config, &rpki::check_config)
        .map_err(|e| e.to_string())?;
    let engine = bgpfc_policy::Engine::new(&config).map_err(|errors| {
        errors
            .iter()
            .map(|e| format!("{}:{e}", opts.config.display()))
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    override_with(opts, &mut config);
    Ok((config, engine))
}

/// The VRF that bgpfcd is of, and its table, which are found at the start and which no
/// reload changes: the sockets are bound to its interface.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Place(Option<(bgpfc_config::ast::Vrf, Way)>);

impl Place {
    /// Where `config` has bgpfcd be.
    ///
    /// # Errors
    /// There is no such VRF.
    fn of(config: &bgpfc_config::Config) -> Result<Place, String> {
        let Some(vrf) = &config.vrf else {
            return Ok(Place(None));
        };
        let (oif, table) = vrf_called(&vrf.name)?;
        Ok(Place(Some((vrf.clone(), Way::Vrf { oif, table }))))
    }

    /// Have `config` go by where bgpfcd is, whatever it says: the note for one that says
    /// something else.
    fn hold(&self, config: &mut bgpfc_config::Config) -> Option<String> {
        let vrf = self.0.as_ref().map(|(vrf, _)| vrf.clone());
        if let Some((_, Way::Vrf { table, .. })) = self.0.as_ref().filter(|_| config.bird.is_none())
        {
            config.fib.table = *table;
        }
        if config.vrf == vrf {
            return None;
        }
        let name = |v: &bgpfc_config::ast::Vrf| format!("vrf {}", v.name);
        let running = vrf.as_ref().map_or("the default vrf".to_owned(), name);
        config.vrf = vrf;
        Some(format!(
            "vrf changed: takes effect at the next restart; bgpfcd stays in {running}"
        ))
    }

    /// Have what the routers of its VPN put its packets into lead to the VRF.
    fn open_to_vpn(&self, fib: &SyncSender<FibMsg>) {
        if let Some((vrf, way)) = &self.0
            && let Some(vpn) = &vrf.vpn
        {
            let arrival = match vpn.service {
                VpnService::Label(label) => Arrival::Label(label),
                VpnService::Sid(sid) => Arrival::Sid(sid),
            };
            let _ = fib.send(FibMsg::Arrival(ArrivalMsg::Lead(arrival, Some(*way))));
        }
    }
}

/// The network namespace bgpfcd joined at startup (`netns` or `--netns`),
/// or `None` for the one it was started in: where it stays until it
/// restarts, whatever a reload reads.
#[derive(Debug)]
struct Joined(Option<PathBuf>);

impl Joined {
    /// What a reload of `new` says of its `netns` (docs/config.md,
    /// "Reload"): nothing when it names the namespace bgpfcd is in; else
    /// that the change waits for the next restart, and where bgpfcd stays
    /// meanwhile. Against the namespace joined, not the file a reload read
    /// before, which named one bgpfcd never joined: the namespace holds
    /// every socket bgpfcd has, and the capability to move went with the
    /// join.
    fn note(&self, new: &bgpfc_config::Config) -> Option<String> {
        if new.netns == self.0 {
            return None;
        }
        let running = self.0.as_deref().map_or_else(
            || "the namespace it was started in".to_owned(),
            |p| p.display().to_string(),
        );
        Some(format!(
            "netns changed: takes effect at the next restart; bgpfcd stays in {running}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn the_greater_of_the_two_filters_counts() {
        let kernel = |all: &'static str, red: Option<&'static str>| {
            return_path_filter("red", move |file| {
                let n = match file {
                    "/proc/sys/net/ipv4/conf/all/rp_filter" => Some(all),
                    "/proc/sys/net/ipv4/conf/red/rp_filter" => red,
                    other => panic!("{other}"),
                };
                n.map(str::to_owned)
            })
        };
        assert_eq!(kernel("0\n", Some("0\n")), 0);
        assert_eq!(kernel("2\n", Some("0\n")), 2);
        assert_eq!(kernel("1\n", Some("2\n")), 2);
        assert_eq!(kernel("0\n", None), 0);
    }

    /// A config file in a directory of its own, rewritten by each reload,
    /// and the options that read it.
    struct File {
        dir: PathBuf,
        file: PathBuf,
    }

    impl File {
        fn new(name: &str) -> File {
            let dir = std::env::temp_dir().join(format!("bgpfcd-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("bgpfc.conf");
            File { dir, file }
        }

        /// The file, with `netns` (a statement or nothing).
        fn write(&self, netns: &str) {
            std::fs::write(
                &self.file,
                format!(
                    "router-id 192.0.2.1; local-as 65000; {netns}\n\
                     policy ANY {{ term all {{ action accept; }} }}\n\
                     neighbor 192.0.2.2 {{ remote-as 65001; import ANY; export ANY; }}\n"
                ),
            )
            .unwrap();
        }

        fn args(&self, extra: &str) -> args::Args {
            args::parse(
                &format!("-c {} {extra}", self.file.display())
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        }
    }

    impl Drop for File {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Reloads in a row, each with another `netns` in the file: the note
    /// names the namespace bgpfcd joined at startup every time, and none
    /// comes once the file names that one again; never a namespace an
    /// earlier reload read and did not apply.
    #[test]
    fn reloads_name_the_namespace_joined_at_startup() {
        let f = File::new("joined");
        f.write("netns rvA;");
        let (start, _) = load_checked(&f.args("")).unwrap();
        let joined = Joined(start.netns.clone());
        let stays = "netns changed: takes effect at the next restart; bgpfcd stays in \
                     /run/netns/rvA";
        let mut running = start;
        for (netns, note) in [
            ("netns rvC;", Some(stays)),
            ("netns rvR;", Some(stays)),
            ("netns rvA;", None),
            ("netns rvR;", Some(stays)),
            ("netns rvR;", Some(stays)),
            ("", Some(stays)),
        ] {
            f.write(netns);
            let (new, _) = load_checked(&f.args("")).unwrap();
            assert_eq!(joined.note(&new).as_deref(), note, "{netns}");
            // What the reload keeps as its running configuration: the file.
            running = new;
        }
        assert_eq!(running.netns, None);
        // Started in the namespace it was given: any `netns` waits.
        let here = Joined(None);
        f.write("netns blue;");
        let (blue, _) = load_checked(&f.args("")).unwrap();
        assert_eq!(
            here.note(&blue).as_deref(),
            Some(
                "netns changed: takes effect at the next restart; bgpfcd stays in the \
                 namespace it was started in"
            )
        );
        f.write("");
        let (none, _) = load_checked(&f.args("")).unwrap();
        assert_eq!(here.note(&none), None);
    }

    /// `--netns` overrides the statement, at a reload as at the start, so
    /// that a file that changes only `netns` is no change at all.
    #[test]
    fn netns_flag_overrides_the_file() {
        let f = File::new("netns");
        f.write("netns red;");
        let (red, _) = load_checked(&f.args("")).unwrap();
        assert_eq!(red.netns.as_deref(), Some(Path::new("/run/netns/red")));
        let flag = f.args("--netns /proc/1/ns/net");
        let (old, _) = load_checked(&flag).unwrap();
        assert_eq!(old.netns.as_deref(), Some(Path::new("/proc/1/ns/net")));
        f.write("netns blue;");
        let (new, _) = load_checked(&flag).unwrap();
        f.write("");
        let (none, _) = load_checked(&flag).unwrap();
        // The flag names the namespace joined: no note either.
        let joined = Joined(old.netns.clone());
        assert_eq!(joined.note(&new), None);
        assert!(ConfigDiff::between(&old, &new).is_empty());
        assert!(ConfigDiff::between(&old, &none).is_empty());
        // Without the flag, the file's statement is what counts.
        assert_eq!(
            ConfigDiff::between(&red, &new).global,
            vec![GlobalChange::Netns]
        );
    }
}
