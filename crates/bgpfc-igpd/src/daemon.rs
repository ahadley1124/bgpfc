//! The main thread: it gives the engines what comes in and does what they ask.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, sync_channel};
use std::time::{Duration, Instant};

use bgpfc_config::ast::FibMode;
use bgpfc_config::igp::{self, Config};
use bgpfc_control::proto::Response;
use bgpfc_fib::interfaces::Interfaces;
use bgpfc_fib::{Hop, Hops, Weighted};
use bgpfc_ospf::neighbor::State;
use bgpfc_ospf::{Drop, Event, Output, Path};
use bgpfc_policy::PrefixList;
use bgpfc_sys::{Signal, Signals};
use bgpfc_wire::prefix::Prefix;

use crate::fib::{self, FibMsg};
use crate::kernel::{self, KernelRoute, spawn};
use crate::process::{self, Process};
use crate::{control, show};

/// Messages that wait at most: a reader of packets waits then, and the kernel's queues
/// fill.
const QUEUE: usize = 4096;
/// Messages that are taken before what they caused is done.
const TOGETHER: usize = 64;
/// How often the speeds of interfaces are looked at, as nothing tells of a change.
const SPEEDS: Duration = Duration::from_secs(10);
/// How long after interfaces changed the kernel's routes are looked at.
const VERIFY: Duration = Duration::from_secs(1);

/// What comes in.
#[derive(Debug)]
pub(crate) enum Msg {
    /// A packet.
    Packet {
        /// For this process.
        process: usize,
        /// On this interface.
        interface: u32,
        /// From and to.
        between: (IpAddr, IpAddr),
        payload: Vec<u8>,
    },
    /// The interfaces are now these.
    Interfaces(Interfaces),
    /// All routes of the kernel, in place of what was known.
    Table(Vec<((Prefix, u32), u8)>),
    /// Some of them changed.
    Routes(Vec<KernelRoute>),
    /// A command, and where the answer goes.
    Command(Vec<String>, Sender<Response>),
    Signal(Signal),
}

pub(crate) struct Daemon {
    path: PathBuf,
    pub(crate) config: Config,
    /// The first that has a route to a prefix has its way.
    pub(crate) processes: Vec<Process>,
    next_id: usize,
    interfaces: Interfaces,
    /// The kernel's routes, if anything is to be redistributed.
    kernel: Option<BTreeMap<(Prefix, u32), u8>>,
    tx: SyncSender<Msg>,
    pub(crate) fib: Sender<FibMsg>,
    /// Prefixes whose routes changed since the thread that installs them was told.
    changed: BTreeSet<Prefix>,
    speeds_at: Instant,
    verify_at: Option<Instant>,
    drops: Drops,
}

/// See whether `config` can be used: whether the secrets can be read.
///
/// # Errors
/// Why not.
pub(crate) fn check(config: &Config) -> Result<(), String> {
    config
        .ospf
        .iter()
        .try_for_each(|o| process::auths(o).map(drop))
}

/// Run until told to stop.
///
/// # Errors
/// Why it cannot start.
pub(crate) fn run(config: Config, path: PathBuf) -> Result<(), String> {
    let (tx, rx) = sync_channel(QUEUE);
    let mut signals = Signals::install().map_err(|e| format!("cannot take signals: {e}"))?;
    let to = tx.clone();
    spawn("signals", move || {
        while let Ok(signal) = signals.wait() {
            if to.send(Msg::Signal(signal)).is_err() {
                return;
            }
        }
    })?;
    let fib = fib::start(config.fib)?;
    let interfaces = kernel::watch_interfaces(tx.clone())?;
    if let Some(socket) = &config.socket {
        control::serve(socket, tx.clone())?;
    }
    let now = Instant::now();
    let mut daemon = Daemon {
        path,
        processes: Vec::new(),
        next_id: 0,
        interfaces,
        kernel: None,
        tx,
        fib,
        changed: BTreeSet::new(),
        speeds_at: now + SPEEDS,
        verify_at: None,
        drops: Drops::default(),
        config: Config {
            ospf: Vec::new(),
            ..config.clone()
        },
    };
    bgpfc_log::info!(
        "bgpfc-igpd started",
        router_id = config.router_id,
        fib = fib::name(config.fib.mode)
    );
    daemon.configure(config, now)?;
    daemon.run(&rx);
    Ok(())
}

fn lists(config: &Config) -> Vec<(String, PrefixList)> {
    let one = |l: &bgpfc_config::ast::PrefixList| (l.name.clone(), PrefixList::new(&l.entries));
    config.prefix_lists.iter().map(one).collect()
}

impl Daemon {
    fn run(&mut self, rx: &Receiver<Msg>) {
        loop {
            let deadlines = self.processes.iter().filter_map(|p| p.engine.deadline());
            let next = deadlines
                .chain(self.verify_at)
                .fold(self.speeds_at, Instant::min);
            let first = match rx.recv_timeout(next.saturating_duration_since(Instant::now())) {
                Ok(msg) => Some(msg),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            let more = std::iter::from_fn(|| rx.try_recv().ok()).take(TOGETHER);
            for msg in first.into_iter().chain(more) {
                if !self.take(msg) {
                    return;
                }
            }
            self.tick();
            self.install();
        }
    }

    /// Deal with what came in; whether to go on.
    fn take(&mut self, msg: Msg) -> bool {
        let now = Instant::now();
        let mut out = Vec::new();
        match msg {
            Msg::Packet {
                process,
                interface,
                between,
                payload,
            } => {
                if let Some(n) = self.processes.iter().position(|p| p.id == process) {
                    let engine = &mut self.processes[n].engine;
                    engine.receive(interface, between, &payload, now, &mut out);
                    self.carry_out(n, out);
                }
            }
            Msg::Interfaces(all) => {
                if !all.lost.is_empty() {
                    self.verify_at = Some(now + VERIFY);
                }
                self.interfaces = all;
                self.apply_interfaces(now);
                self.interfaces.lost.clear();
            }
            Msg::Table(all) => {
                let new = all.into_iter().collect();
                let old = self.kernel.replace(new).unwrap_or_default();
                let new = self.kernel.iter().flatten().map(|(k, by)| (*k, Some(*by)));
                let known = self.kernel.as_ref();
                let gone = old
                    .into_keys()
                    .filter(|k| known.is_none_or(|n| !n.contains_key(k)));
                let all: Vec<KernelRoute> = gone.map(|k| (k, None)).chain(new).collect();
                self.offer(&all, now);
            }
            Msg::Routes(changed) => {
                let known = self.kernel.get_or_insert_default();
                for (key, by) in &changed {
                    match by {
                        Some(by) => drop(known.insert(*key, *by)),
                        None => drop(known.remove(key)),
                    }
                }
                self.offer(&changed, now);
            }
            Msg::Command(words, reply) => {
                let _ = reply.send(self.command(&words));
            }
            Msg::Signal(Signal::Hup) => {
                if let Err(e) = self.reload() {
                    bgpfc_log::error!("reload failed, nothing changed", error = e);
                }
            }
            Msg::Signal(Signal::Term | Signal::Int) => {
                self.stop();
                return false;
            }
        }
        true
    }

    fn tick(&mut self) {
        let now = Instant::now();
        for n in 0..self.processes.len() {
            if self.processes[n]
                .engine
                .deadline()
                .is_some_and(|at| at <= now)
            {
                let mut out = Vec::new();
                self.processes[n].engine.tick(now, &mut out);
                self.carry_out(n, out);
            }
        }
        if self.speeds_at <= now {
            self.speeds_at = now + SPEEDS;
            self.apply_interfaces(now);
        }
        if self.verify_at.is_some_and(|at| at <= now) {
            self.verify_at = None;
            let _ = self.fib.send(FibMsg::Verify);
        }
    }

    fn apply_interfaces(&mut self, now: Instant) {
        for n in 0..self.processes.len() {
            let mut out = Vec::new();
            self.processes[n].apply(&self.interfaces, now, &mut out);
            self.carry_out(n, out);
        }
    }

    fn offer(&mut self, routes: &[KernelRoute], now: Instant) {
        for n in 0..self.processes.len() {
            let mut out = Vec::new();
            self.processes[n].offer(routes, now, &mut out);
            self.carry_out(n, out);
        }
    }

    /// Do what the engine of process `n` asks.
    fn carry_out(&mut self, n: usize, out: Vec<Output>) {
        let process = &self.processes[n];
        for o in out {
            match o {
                Output::Send {
                    interface,
                    to,
                    packet,
                } => process.send(interface, to, &packet),
                Output::Route(prefix, _) => drop(self.changed.insert(prefix)),
                Output::Event(Event::Dropped {
                    interface,
                    from,
                    why,
                }) => self.drops.note(process, (interface, from, why)),
                Output::Event(e) => log(process, &e),
            }
        }
    }

    /// Tell the thread that installs routes what changed.
    fn install(&mut self) {
        if self.changed.is_empty() {
            return;
        }
        let changed = std::mem::take(&mut self.changed);
        let routes = changed.into_iter().map(|p| (p, self.route(p))).collect();
        if self.fib.send(FibMsg::Set(routes)).is_err() {
            bgpfc_log::error!("the thread that installs routes is gone");
        }
    }

    /// The route to install for `prefix`, and its metric: that of the first process that
    /// has one, unless the kernel has it by itself.
    fn route(&self, prefix: Prefix) -> Option<(Hops, u32)> {
        let mut found = self.processes.iter();
        let found = found.find_map(|p| Some((p, p.engine.table().get(&prefix)?)));
        let (process, path) = found?;
        let hops = hops(process, &path)?;
        let cost = if self.config.fib.plus_cost {
            path.cost.saturating_add(path.external)
        } else {
            0
        };
        Some((hops, self.config.fib.metric.saturating_add(cost)))
    }

    /// Read the configuration again and take what changed.
    ///
    /// # Errors
    /// Why it cannot be used; nothing has changed then.
    pub(crate) fn reload(&mut self) -> Result<(), String> {
        let config = igp::parse_file(&self.path).map_err(|e| e.to_string())?;
        for (what, same) in [
            ("netns", config.netns == self.config.netns),
            ("control", config.socket == self.config.socket),
            ("fib table", config.fib.table == self.config.fib.table),
            (
                "fib metric",
                (config.fib.metric, config.fib.plus_cost)
                    == (self.config.fib.metric, self.config.fib.plus_cost),
            ),
        ] {
            if !same {
                bgpfc_log::warn!("this takes a restart", what = what);
            }
        }
        self.configure(config, Instant::now())?;
        bgpfc_log::info!("configuration reloaded");
        Ok(())
    }

    /// Bring the processes in line with `config`.
    fn configure(&mut self, config: Config, now: Instant) -> Result<(), String> {
        // Before anything changes, as they may fail.
        let auths = (config.ospf.iter().map(process::auths)).collect::<Result<Vec<_>, _>>()?;
        bgpfc_log::init(config.log_level);
        let _ = self.fib.send(FibMsg::Mode(config.fib.mode));
        let key = |o: &igp::Ospf| (o.version, o.instance);
        let gone = |p: &Process| config.ospf.iter().all(|o| key(o) != key(&p.config));
        while let Some(n) = self.processes.iter().position(gone) {
            let mut out = Vec::new();
            self.processes[n].engine.stop(now, &mut out);
            self.carry_out(n, out);
            let process = self.processes.remove(n);
            let table = process.engine.table();
            self.changed.extend(table.iter().map(|(p, _)| p));
        }
        let changed = config.router_id != self.config.router_id
            || config.prefix_lists != self.config.prefix_lists;
        for (o, auths) in config.ospf.iter().zip(auths) {
            let shared = (config.router_id, lists(&config));
            let known = self.processes.iter().position(|p| key(&p.config) == key(o));
            if let Some(n) = known {
                // Secrets are in files of their own, which may have changed alone.
                let mut out = Vec::new();
                let process = &mut self.processes[n];
                if changed || process.config != *o || process.auths != auths {
                    process.reconfigure(o.clone(), shared, auths, now, &mut out);
                    self.carry_out(n, out);
                }
            } else {
                let tx = self.tx.clone();
                let new = Process::new(o.clone(), shared, self.next_id, tx, now)?;
                self.next_id += 1;
                self.processes.push(new);
            }
        }
        // As the file has them.
        let order = |p: &Process| config.ospf.iter().position(|o| key(o) == key(&p.config));
        self.processes.sort_by_key(order);
        self.config = config;
        self.apply_interfaces(now);
        let any = self.config.ospf.iter().any(|o| !o.redistribute.is_empty());
        if any && self.kernel.is_none() {
            self.kernel = Some(BTreeMap::new());
            kernel::watch_routes(self.tx.clone())?;
        }
        let routes = self.kernel.iter().flatten().map(|(k, by)| (*k, Some(*by)));
        let routes: Vec<KernelRoute> = routes.collect();
        self.offer(&routes, now);
        self.install();
        Ok(())
    }

    /// Tell the neighbors that we go, and remove our routes.
    fn stop(&mut self) {
        bgpfc_log::info!("stopping");
        let now = Instant::now();
        for n in 0..self.processes.len() {
            let mut out = Vec::new();
            self.processes[n].engine.stop(now, &mut out);
            self.carry_out(n, out);
        }
        fib::clear(&self.fib);
        if let Some(socket) = &self.config.socket {
            let _ = std::fs::remove_file(socket);
        }
    }

    fn command(&mut self, words: &[String]) -> Response {
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let done = |r: Result<(), String>| match r {
            Ok(()) => Response::ok(Vec::new()),
            Err(e) => Response::error(e),
        };
        match words[..] {
            ["show", "ospf"] => Response::ok(show::summary(self)),
            ["show", "ospf", "interfaces"] => Response::ok(show::interfaces(self)),
            ["show", "ospf", "neighbors"] => Response::ok(show::neighbors(self)),
            ["show", "ospf", "database"] => Response::ok(show::database(self)),
            ["show", "ospf", "routes"] => Response::ok(show::routes(self, None)),
            ["show", "ospf", "routes", prefix] => match prefix.parse() {
                Ok(prefix) => Response::ok(show::routes(self, Some(prefix))),
                Err(_) => Response::error(format!("`{prefix}` is not a prefix")),
            },
            ["show", "fib"] => match show::fib(&self.fib) {
                Some(lines) => Response::ok(lines),
                None => Response::error("the thread that installs routes is gone"),
            },
            ["reload"] => done(self.reload()),
            ["fib", "mode", mode @ ("dry-run" | "install")] => {
                let mode = if mode == "install" {
                    FibMode::Install
                } else {
                    FibMode::DryRun
                };
                self.config.fib.mode = mode;
                let _ = self.fib.send(FibMsg::Mode(mode));
                done(Ok(()))
            }
            ["stub-router", yes @ ("yes" | "no")] => {
                self.stub_router(yes == "yes");
                done(Ok(()))
            }
            _ => Response::error(
                "commands: show ospf [interfaces|neighbors|database|routes [PREFIX]], show fib, \
                 reload, fib mode dry-run|install, stub-router yes|no",
            ),
        }
    }

    /// Have others go around us, or no longer (RFC 6987): while BGP has not converged, for
    /// one.
    fn stub_router(&mut self, yes: bool) {
        let now = Instant::now();
        for n in 0..self.processes.len() {
            let mut config = self.processes[n].engine.config().clone();
            config.stub_router = yes;
            let mut out = Vec::new();
            self.processes[n].engine.reconfigure(config, now, &mut out);
            self.carry_out(n, out);
        }
        bgpfc_log::info!("stub router", on = yes);
    }
}

/// Packets that were dropped, by process, interface, sender and reason: when that was
/// logged last, and how many came since. A neighbor with a wrong key sends one every few
/// seconds.
#[derive(Debug, Default)]
struct Drops(BTreeMap<(usize, u32, IpAddr, Drop), (Instant, u32)>);

/// How often one kind of dropped packet is logged.
const QUIET: Duration = Duration::from_secs(60);
/// Kinds that are told apart. A sender can make up addresses.
const KINDS: usize = 256;

impl Drops {
    fn note(&mut self, process: &Process, (interface, from, why): (u32, IpAddr, Drop)) {
        let now = Instant::now();
        let key = (process.id, interface, from, why);
        if self.0.len() >= KINDS && !self.0.contains_key(&key) {
            self.0.retain(|_, (at, _)| *at + QUIET > now);
            if self.0.len() >= KINDS {
                return;
            }
        }
        let known = self.0.get_mut(&key);
        let again = match known {
            Some((at, count)) if *at + QUIET > now => {
                *count += 1;
                return;
            }
            Some((_, count)) => *count,
            None => 0,
        };
        self.0.insert(key, (now, 0));
        bgpfc_log::warn!(
            "ospf: packet dropped",
            ospf = process.name,
            interface = interface_name(process, interface),
            from = from,
            why = why,
            and_before = again
        );
    }
}

fn interface_name(process: &Process, index: u32) -> String {
    let mut all = process.engine.interfaces();
    let found = all.find(|i| i.config.index == index);
    found.map_or_else(|| index.to_string(), |i| i.config.name.clone())
}

/// The hops of `path` as the kernel takes them; `None` if it has the route by itself, as
/// one to a network that it is on.
fn hops(process: &Process, path: &Path) -> Option<Hops> {
    let on_link = |interface: u32, gateway: IpAddr| {
        let mut all = process.engine.interfaces();
        let i = all.find(|i| i.config.index == interface);
        let mut nets = i.into_iter().flat_map(|i| &i.config.addresses);
        gateway.is_ipv6()
            || nets.any(|(a, len)| {
                Prefix::new(*a, *len).is_some_and(|p| p.contains(&Prefix::host(gateway)))
            })
    };
    let one = |h: &bgpfc_ospf::Hop| {
        let gateway = h.gateway?;
        Some(Weighted {
            hop: Hop {
                gateway,
                oif: Some(h.interface),
                // An unnumbered link, whose other end no route leads to.
                onlink: !on_link(h.interface, gateway),
            },
            weight: 1,
        })
    };
    Hops::new(path.hops.iter().map(one).collect::<Option<Vec<_>>>()?)
}

fn log(process: &Process, event: &Event) {
    let name = |index: u32| interface_name(process, index);
    let ospf = &process.name;
    match event {
        Event::Neighbor {
            interface,
            router,
            from,
            to,
            why,
        } => {
            let interface = name(*interface);
            let (is_up, was_up) = (*to == State::Full, *from == State::Full);
            if is_up {
                bgpfc_log::info!(
                    "ospf: adjacent",
                    ospf = ospf,
                    neighbor = router,
                    interface = interface
                );
            } else if was_up {
                let state = to;
                bgpfc_log::warn!(
                    "ospf: adjacency lost",
                    ospf = ospf,
                    neighbor = router,
                    interface = interface,
                    state = state,
                    why = why
                );
            } else {
                bgpfc_log::debug!(
                    "ospf: neighbor",
                    ospf = ospf,
                    neighbor = router,
                    interface = interface,
                    from = from,
                    to = to,
                    why = why
                );
            }
        }
        Event::Interface {
            interface,
            state,
            designated,
            backup,
        } => bgpfc_log::info!(
            "ospf: interface",
            ospf = ospf,
            interface = name(*interface),
            state = state,
            designated = designated,
            backup = backup
        ),
        // `Drops` has them.
        Event::Dropped { .. } => {}
        Event::Computed {
            routers,
            routes,
            changed,
        } => bgpfc_log::debug!(
            "ospf: routes computed",
            ospf = ospf,
            routers = routers,
            routes = routes,
            changed = changed
        ),
    }
}
