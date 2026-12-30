//! The main thread: it gives the engines what comes in and does what they ask.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, sync_channel};
use std::time::{Duration, Instant, SystemTime};

use bgpfc_birdc::command::{Command, TimeFormat};
use bgpfc_config::ast::FibMode;
use bgpfc_config::igp::{self, Config};
use bgpfc_control::igp::{Asked, Said};
use bgpfc_control::proto::Response;
use bgpfc_fib::interfaces::Interfaces;
use bgpfc_policy::PrefixList;
use bgpfc_sys::{Signal, Signals};
use bgpfc_wire::prefix::Prefix;

use crate::fib::{self, FibMsg, Wanted};
use crate::kernel::{self, KernelRoute, spawn};
use crate::speaker::{Between, Changed, Found, Speaker};
use crate::under::Link;
use crate::{babel, bird, control, isis, ospf, radv, rip, show, show_isis};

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
        /// From whom, and for whom.
        between: Between,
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
    /// One of BIRD's, with how the client wants times.
    Bird(Box<Command>, Option<TimeFormat>, Sender<bird::Answer>),
    Signal(Signal),
    /// What bgpfcd says that we run under.
    Asked(Asked),
    /// It is gone.
    Alone,
}

/// Where the routes go.
pub(crate) enum Outlet {
    /// To the thread that installs them.
    Kernel(Sender<FibMsg>),
    /// To the bgpfcd that we run under.
    Bgpfcd(Link),
}

impl Outlet {
    /// The thread that installs routes, if there is one.
    pub(crate) fn kernel(&self) -> Option<&Sender<FibMsg>> {
        match self {
            Outlet::Kernel(fib) => Some(fib),
            Outlet::Bgpfcd(_) => None,
        }
    }
}

pub(crate) struct Daemon {
    path: PathBuf,
    pub(crate) config: Config,
    /// Of those of OSPF, in the order of the file, that of IS-IS after them, and those of RIP,
    /// the first that has a route to a prefix has its way.
    pub(crate) ospf: Vec<ospf::Process>,
    pub(crate) isis: Option<isis::Process>,
    pub(crate) rip: Vec<rip::Process>,
    /// What sends router advertisements has none.
    pub(crate) radv: Vec<radv::Process>,
    /// In the order of the file. Only bgpfcd has routes of these.
    pub(crate) babel: Vec<babel::Process>,
    next_id: usize,
    interfaces: Interfaces,
    /// The kernel's routes, if anything is to be redistributed.
    kernel: Option<BTreeMap<(Prefix, u32), u8>>,
    tx: SyncSender<Msg>,
    pub(crate) outlet: Outlet,
    /// What ran before, for bgpfcd to go back to.
    before: Option<Config>,
    /// Prefixes whose routes changed since the thread that installs them was told.
    changed: Changed,
    /// When this one started, and when it read the configuration that it has.
    pub(crate) started: SystemTime,
    pub(crate) loaded: SystemTime,
    speeds_at: Instant,
    verify_at: Option<Instant>,
    /// bgpfcd has said what to tell others of, which is to go out.
    told: bool,
}

/// See whether `config` can be used: whether the secrets can be read.
///
/// # Errors
/// Why not.
pub(crate) fn check(config: &Config) -> Result<(), String> {
    (config.ospf.iter()).try_for_each(|o| ospf::auths(o).map(drop))?;
    (config.isis.iter()).try_for_each(|i| isis::auths(i).map(drop))
}

/// Run until told to stop.
///
/// # Errors
/// Why it cannot start.
pub(crate) fn run(config: Config, path: PathBuf, under: bool) -> Result<(), String> {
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
    let outlet = if under {
        Outlet::Bgpfcd(Link::start(tx.clone())?)
    } else {
        Outlet::Kernel(fib::start(config.fib)?)
    };
    let interfaces = kernel::watch_interfaces(tx.clone())?;
    if let Some(socket) = &config.socket {
        control::serve(socket, false, tx.clone())?;
    }
    if let Some(socket) = &config.bird_socket {
        control::serve(socket, true, tx.clone())?;
    }
    let now = Instant::now();
    let mut daemon = Daemon {
        path,
        ospf: Vec::new(),
        isis: None,
        rip: Vec::new(),
        radv: Vec::new(),
        babel: Vec::new(),
        next_id: 0,
        interfaces,
        kernel: None,
        tx,
        outlet,
        before: None,
        changed: Changed::new(),
        started: SystemTime::now(),
        loaded: SystemTime::now(),
        speeds_at: now + SPEEDS,
        verify_at: None,
        told: false,
        config: Config {
            ospf: Vec::new(),
            isis: None,
            rip: Vec::new(),
            radv: Vec::new(),
            babel: Vec::new(),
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
    /// The file of the configuration.
    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub(crate) fn router_id(&self) -> std::net::Ipv4Addr {
        self.config.router_id
    }

    fn run(&mut self, rx: &Receiver<Msg>) {
        loop {
            let deadlines = self.speakers().filter_map(Speaker::deadline);
            let next = deadlines
                .chain(self.verify_at.as_ref().copied())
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
        match msg {
            Msg::Packet {
                process,
                interface,
                between,
                payload,
            } => {
                self.each(|p, changed| {
                    if p.id() == process {
                        p.receive(interface, between, &payload, now, changed);
                    }
                });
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
            Msg::Bird(command, time, reply) => {
                let _ = reply.send(bird::answer(self, &command, time.as_ref()));
                if *command == Command::Down {
                    self.stop();
                    return false;
                }
            }
            Msg::Asked(asked) => self.asked(asked, now),
            Msg::Alone => {
                bgpfc_log::info!("bgpfcd is gone");
                self.stop();
                return false;
            }
            // bgpfcd says when, and with what.
            Msg::Signal(Signal::Hup) if self.outlet.kernel().is_none() => {}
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
        if std::mem::take(&mut self.told) {
            self.each(|p, changed| p.settle(now, changed));
        }
        self.each(|p, changed| {
            if p.deadline().is_some_and(|at| at <= now) {
                p.tick(now, changed);
            }
        });
        if self.speeds_at <= now {
            self.speeds_at = now + SPEEDS;
            self.apply_interfaces(now);
        }
        if self.verify_at.is_some_and(|at| at <= now) {
            // Those that the interface took with it are not to be put back, but replaced.
            let due = self.speakers().filter_map(Speaker::routes_due).max();
            self.verify_at = due.map(|at| at.max(now) + VERIFY);
            if due.is_none() {
                self.to_kernel(FibMsg::Verify);
            }
        }
    }

    fn speakers(&self) -> impl Iterator<Item = &dyn Speaker> {
        let ospf = self.ospf.iter().map(|p| p as &dyn Speaker);
        let isis = self.isis.iter().map(|p| p as &dyn Speaker);
        let rip = self.rip.iter().map(|p| p as &dyn Speaker);
        let radv = self.radv.iter().map(|p| p as &dyn Speaker);
        let babel = self.babel.iter().map(|p| p as &dyn Speaker);
        ospf.chain(isis).chain(rip).chain(radv).chain(babel)
    }

    /// Have every process do something, and note which routes changed.
    fn each(&mut self, mut what: impl FnMut(&mut dyn Speaker, &mut Changed)) {
        for p in &mut self.ospf {
            what(p, &mut self.changed);
        }
        if let Some(p) = &mut self.isis {
            what(p, &mut self.changed);
        }
        for p in &mut self.rip {
            what(p, &mut self.changed);
        }
        for p in &mut self.radv {
            what(p, &mut self.changed);
        }
        for p in &mut self.babel {
            what(p, &mut self.changed);
        }
    }

    fn apply_interfaces(&mut self, now: Instant) {
        let interfaces = std::mem::take(&mut self.interfaces);
        self.each(|p, changed| p.apply(&interfaces, now, changed));
        self.interfaces = interfaces;
    }

    fn offer(&mut self, routes: &[KernelRoute], now: Instant) {
        let mut has_room = false;
        self.each(|p, changed| {
            p.offer(routes, now, changed);
            has_room |= p.has_room();
        });
        if has_room {
            let all = self.kernel.iter().flatten().map(|(k, by)| (*k, Some(*by)));
            let all: Vec<KernelRoute> = all.collect();
            self.each(|p, changed| {
                if p.has_room() {
                    p.offer_again(&all, now, changed);
                }
            });
        }
    }

    /// Have the thread that installs routes do something, if there is one.
    fn to_kernel(&self, msg: FibMsg) {
        if let Some(fib) = self.outlet.kernel()
            && fib.send(msg).is_err()
        {
            bgpfc_log::error!("the thread that installs routes is gone");
        }
    }

    /// Tell whoever has the routes what changed.
    fn install(&mut self) {
        let changed = std::mem::take(&mut self.changed);
        if let Outlet::Bgpfcd(link) = &mut self.outlet {
            let ospf = self.ospf.iter().map(|p| p as &dyn Speaker);
            for p in ospf.chain(self.rip.iter().map(|p| p as &dyn Speaker)) {
                for prefix in &changed {
                    link.say(Said::Route {
                        protocol: p.name().to_owned(),
                        prefix: *prefix,
                        path: p.path(prefix),
                    });
                }
                link.neighbors(p.name(), p.has_neighbors());
                link.watch(p.name(), p.watched());
            }
            for p in &self.radv {
                link.neighbors(p.name(), p.has_neighbors());
            }
            for p in &mut self.babel {
                p.news().for_each(|said| link.say(said));
            }
        } else if !changed.is_empty() {
            let routes = changed.into_iter().map(|p| (p, self.route(p))).collect();
            self.to_kernel(FibMsg::Set(routes));
        }
    }

    /// Do what bgpfcd asks.
    fn asked(&mut self, asked: Asked, now: Instant) {
        match asked {
            Asked::Tell {
                protocol,
                prefix,
                told,
            } => {
                self.each(|p, changed| {
                    if p.name() == protocol {
                        p.tell(prefix, told, now, changed);
                    }
                });
                self.told = true;
            }
            Asked::Lost {
                protocol,
                neighbor,
                interface,
            } => {
                self.each(|p, changed| {
                    if p.name() == protocol {
                        p.lost(interface, neighbor, now, changed);
                    }
                });
            }
            Asked::Configure(router, names, file) => {
                let config = crate::load_bird(std::path::Path::new(&file), router, &names);
                self.switch(config.map_err(|e| e.to_string()), now);
            }
            Asked::Undo => {
                let before = self.before.take().ok_or("nothing ran before".to_owned());
                self.switch(before, now);
            }
        }
    }

    /// Run `config`, which bgpfcd runs too.
    fn switch(&mut self, config: Result<Config, String>, now: Instant) {
        let before = self.config.clone();
        match config.and_then(|c| self.configure(c, now)) {
            Ok(()) => {
                self.before = Some(before);
                self.loaded = SystemTime::now();
            }
            Err(e) => bgpfc_log::error!("cannot run what bgpfcd runs", error = e),
        }
        if let Outlet::Bgpfcd(link) = &self.outlet {
            link.say(Said::Done);
        }
    }

    /// The route to install for `prefix`: that of the first process that has one, unless the
    /// kernel has it by itself.
    fn route(&self, prefix: Prefix) -> Option<Wanted> {
        let Found::Install(found) = self.speakers().find_map(|p| p.route(&prefix))? else {
            return None;
        };
        let cost = if self.config.fib.plus_cost {
            found.cost
        } else {
            0
        };
        Some(Wanted {
            hops: found.hops,
            metric: self.config.fib.metric.saturating_add(cost),
            protocol: found.protocol,
        })
    }

    /// Read the configuration again and take what changed.
    ///
    /// # Errors
    /// Why it cannot be used; nothing has changed then.
    pub(crate) fn reload(&mut self) -> Result<(), String> {
        let config = igp::parse_file(&self.path).map_err(|e| e.to_string())?;
        for (what, same) in [
            ("netns", config.netns == self.config.netns),
            (
                "control",
                (&config.socket, &config.bird_socket)
                    == (&self.config.socket, &self.config.bird_socket),
            ),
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
        self.loaded = SystemTime::now();
        bgpfc_log::info!("configuration reloaded");
        Ok(())
    }

    /// Bring the processes in line with `config`.
    fn configure(&mut self, config: Config, now: Instant) -> Result<(), String> {
        // Before anything changes, as they may fail.
        let auths = (config.ospf.iter().map(ospf::auths)).collect::<Result<Vec<_>, _>>()?;
        let isis = config.isis.as_ref().map(isis::auths).transpose()?;
        bgpfc_log::init(config.log_level);
        self.to_kernel(FibMsg::Mode(config.fib.mode));
        let key = |o: &igp::Ospf| (o.name.clone(), o.version, o.instance);
        let gone = |p: &ospf::Process| config.ospf.iter().all(|o| key(o) != key(&p.config));
        while let Some(n) = self.ospf.iter().position(gone) {
            let mut process = self.ospf.remove(n);
            process.stop(now, &mut self.changed);
            self.changed.extend(process.prefixes());
        }
        let changed = config.router_id != self.config.router_id
            || config.prefix_lists != self.config.prefix_lists;
        for (o, auths) in config.ospf.iter().zip(auths) {
            let shared = (config.router_id, lists(&config));
            let known = self.ospf.iter_mut().find(|p| key(&p.config) == key(o));
            if let Some(process) = known {
                // Secrets are in files of their own, which may have changed alone.
                if changed || process.config != *o || process.auths != auths {
                    process.reconfigure(o.clone(), shared, auths, now, &mut self.changed);
                }
            } else {
                let tx = self.tx.clone();
                let new = ospf::Process::new(o.clone(), shared, self.next_id, tx, now)?;
                self.next_id += 1;
                self.ospf.push(new);
            }
        }
        // As the file has them.
        let order = |p: &ospf::Process| config.ospf.iter().position(|o| key(o) == key(&p.config));
        self.ospf.sort_by_key(order);
        self.configure_isis(&config, isis, changed, now);
        self.configure_rip(&config, now);
        self.configure_radv(&config, now);
        self.configure_babel(&config, now)?;
        self.config = config;
        self.apply_interfaces(now);
        let ospf = self.config.ospf.iter().map(|o| &o.redistribute);
        let mut all = ospf.chain(self.config.isis.iter().map(|i| &i.redistribute));
        if all.any(|r| !r.is_empty()) && self.kernel.is_none() {
            self.kernel = Some(BTreeMap::new());
            kernel::watch_routes(self.tx.clone())?;
        }
        let routes = self.kernel.iter().flatten().map(|(k, by)| (*k, Some(*by)));
        let routes: Vec<KernelRoute> = routes.collect();
        self.offer(&routes, now);
        self.install();
        Ok(())
    }

    fn configure_babel(&mut self, config: &Config, now: Instant) -> Result<(), String> {
        let its = |name: &str| config.babel.iter().find(|b| b.name == name);
        let mut kept = Vec::new();
        for mut p in std::mem::take(&mut self.babel) {
            match its(&p.config.name) {
                Some(new) if *new != p.config => p.reconfigure(new.clone(), now),
                Some(_) => {}
                // Nobody is left who wants to hear of its routes.
                None => {
                    p.stop(now, &mut self.changed);
                    continue;
                }
            }
            kept.push(p);
        }
        self.babel = kept;
        for b in &config.babel {
            if !self.babel.iter().any(|p| p.config.name == b.name) {
                let tx = self.tx.clone();
                let new = babel::Process::new(b.clone(), config.router_id, self.next_id, tx, now)?;
                self.next_id += 1;
                self.babel.push(new);
            }
        }
        // As the file has them.
        let place = |p: &babel::Process| config.babel.iter().position(|b| b.name == p.config.name);
        self.babel.sort_by_key(place);
        Ok(())
    }

    fn configure_isis(
        &mut self,
        config: &Config,
        auths: Option<isis::Auths>,
        changed: bool,
        now: Instant,
    ) {
        let Some((i, auths)) = config.isis.as_ref().zip(auths) else {
            if let Some(mut process) = self.isis.take() {
                process.stop(now, &mut self.changed);
                self.changed.extend(process.prefixes());
            }
            return;
        };
        let shared = (config.router_id, lists(config));
        if let Some(process) = &mut self.isis {
            if changed || process.config != *i || process.auths != auths {
                process.reconfigure(i.clone(), shared, auths, now, &mut self.changed);
            }
        } else {
            let to = (self.next_id, self.tx.clone());
            self.isis = Some(isis::Process::new(i.clone(), shared, auths, to, now));
            self.next_id += 1;
        }
    }

    fn configure_rip(&mut self, config: &Config, now: Instant) {
        let gone = |p: &rip::Process| !config.rip.iter().any(|r| p.is(r));
        while let Some(n) = self.rip.iter().position(gone) {
            let mut process = self.rip.remove(n);
            process.stop(now, &mut self.changed);
            self.changed.extend(process.prefixes());
        }
        for r in &config.rip {
            if let Some(process) = self.rip.iter_mut().find(|p| p.is(r)) {
                process.reconfigure(r.clone(), &mut self.changed);
            } else {
                let tx = self.tx.clone();
                self.rip
                    .push(rip::Process::new(r.clone(), self.next_id, tx, now));
                self.next_id += 1;
            }
        }
        self.rip
            .sort_by_key(|p| config.rip.iter().position(|r| p.is(r)));
    }

    fn configure_radv(&mut self, config: &Config, now: Instant) {
        let gone = |p: &radv::Process| !config.radv.iter().any(|r| p.is(r));
        while let Some(n) = self.radv.iter().position(gone) {
            self.radv.remove(n).stop(now, &mut self.changed);
        }
        for r in &config.radv {
            if let Some(process) = self.radv.iter_mut().find(|p| p.is(r)) {
                process.reconfigure(r.clone(), now);
            } else {
                let (id, tx) = (self.next_id, self.tx.clone());
                self.radv.push(radv::Process::new(r.clone(), id, tx));
                self.next_id += 1;
            }
        }
        self.radv
            .sort_by_key(|p| config.radv.iter().position(|r| p.is(r)));
    }

    /// Tell the neighbors that we go, and remove our routes.
    fn stop(&mut self) {
        bgpfc_log::info!("stopping");
        // Two seconds at the most.
        let now = Instant::now();
        if let Some(at) = self.speakers().filter_map(|p| p.stops_at(now)).max() {
            std::thread::sleep(at.saturating_duration_since(now));
        }
        let now = Instant::now();
        self.each(|p, changed| p.stop(now, changed));
        if let Some(fib) = self.outlet.kernel() {
            fib::clear(fib);
        }
        let sockets = [&self.config.socket, &self.config.bird_socket];
        for socket in sockets.into_iter().flatten() {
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
            ["show", "isis"] => Response::ok(show_isis::summary(self)),
            ["show", "isis", "interfaces"] => Response::ok(show_isis::interfaces(self)),
            ["show", "isis", "neighbors"] => Response::ok(show_isis::neighbors(self)),
            ["show", "isis", "database"] => Response::ok(show_isis::database(self)),
            ["show", "isis", "routes"] => Response::ok(show_isis::routes(self, None)),
            ["show", "isis", "routes", prefix] => match prefix.parse() {
                Ok(prefix) => Response::ok(show_isis::routes(self, Some(prefix))),
                Err(_) => Response::error(format!("`{prefix}` is not a prefix")),
            },
            ["show", "fib"] => match self.outlet.kernel().and_then(show::fib) {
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
                self.to_kernel(FibMsg::Mode(mode));
                done(Ok(()))
            }
            ["stub-router", yes @ ("yes" | "no")] => {
                self.stub_router(yes == "yes");
                done(Ok(()))
            }
            _ => Response::error(
                "unknown command; there are: show ospf|isis [interfaces|neighbors|database|routes [PREFIX]], \
                 show fib, reload, fib mode dry-run|install, stub-router yes|no",
            ),
        }
    }

    /// Have others go around us, or no longer (RFC 6987, RFC 3787 §4): while BGP has not converged, for
    /// one.
    fn stub_router(&mut self, yes: bool) {
        let now = Instant::now();
        self.each(|p, changed| p.stub_router(yes, now, changed));
        bgpfc_log::info!("stub router", on = yes);
    }
}
