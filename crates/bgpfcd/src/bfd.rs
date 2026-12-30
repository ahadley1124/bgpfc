//! BFD for the neighbors with `bfd`: the thread that owns the sessions, its
//! sockets, and what the sessions say to the peer threads
//! (`docs/config.md`, "BFD").
//!
//! One thread owns the `bgpfc-bfd` table and sends; one more for each
//! socket that packets arrive on hands them to it, through a bounded queue.
//! A session begins when the first BGP session of its neighbor comes up,
//! which settles the address of ours it runs from, and goes on through the
//! BGP sessions after that. When it fails, the peer thread ends the BGP
//! session. OSPF has sessions of its own with the neighbors that it finds
//! (`igpd.rs`), and so may a file in BIRD's language (`lookout.rs`).
//!
//! Implements: RFC 5881 §4 and §5, RFC 5883 §5 (ports, TTL); RFC 5882
//! §3.2 (a session that comes up says nothing), §4.2 and §4.3 (one that
//! fails ends the BGP session), §10.2 (BGP starts it); RFC 9384 (the Cease,
//! in `peer.rs`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::num::{NonZeroU8, NonZeroU32};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use bgpfc_bfd::{Arrival, Auth, Change, Diag, Key, Method, Output, Params, Path, State, Table};
use bgpfc_config::Config;
use bgpfc_config::ast::{self, BfdMethod};
use bgpfc_control::igp::Asked;
use bgpfc_rib::nexthop::{KernelChange, KernelTable, KernelUpdate};
use bgpfc_sys::UdpReceiver;
use bgpfc_wire::prefix::Prefix;

use crate::coordinator::PeerTable;
use crate::messages::RibMsg;
use crate::wiring::jitter_seed;

/// Packets that may wait for the thread; more are dropped, as the network
/// would.
const QUEUE: usize = 1024;

/// How soon a socket that could not be opened is tried again.
const RETRY: Duration = Duration::from_secs(10);

/// How long a socket stays open that no session needs any more: the next session often comes
/// at once, and a thread is not told to end but looks, so that the port would still be taken.
const LINGER: Duration = Duration::from_secs(10);

/// How often a receiving thread looks whether it is still wanted.
const LOOK_UP: Duration = Duration::from_secs(1);

/// The DS field of the packets: CS6, as BGP's own traffic is network
/// control (RFC 4594 §3.2).
const NETWORK_CONTROL: u8 = 0xc0;

/// RFC 5881 §4: "The source port MUST be in the range 49152 through 65535."
const SOURCE_PORTS: std::ops::RangeInclusive<u16> = 49152..=65535;

/// `bfd` of a neighbor, its key read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    params: Params,
    multihop: bool,
}

/// The `bfd` of every neighbor; `None` for one without.
pub(crate) type AllSettings = HashMap<IpAddr, Option<Settings>>;

/// The same by the addresses each `neighbor` or `dynamic-neighbors` is for
/// (`Neighbor::scope`), for the neighbors to come.
pub(crate) type Loaded = HashMap<Prefix, Option<Settings>>;

/// The settings of the neighbors `config` has now.
pub(crate) fn settings<'n>(
    neighbors: impl IntoIterator<Item = &'n bgpfc_config::ast::Neighbor>,
    loaded: &Loaded,
) -> AllSettings {
    (neighbors.into_iter())
        .filter_map(|n| Some((n.addr, loaded.get(&n.scope())?.clone())))
        .collect()
}

/// Read the keys `config` names for BFD.
///
/// # Errors
/// What is wrong, naming the file. A session that should be authenticated
/// never runs without.
pub(crate) fn load(config: &Config) -> Result<Loaded, String> {
    let mut out = Loaded::new();
    for n in config.neighbor_blocks() {
        if out.contains_key(&n.scope()) {
            continue;
        }
        let settings = match &n.bfd {
            None => None,
            Some(bfd) => Some(Settings {
                params: params(bfd)?,
                multihop: config.bfd_multihop(n),
            }),
        };
        out.insert(n.scope(), settings);
    }
    Ok(out)
}

/// How a neighbor's BFD session does, for `show neighbor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BfdReport {
    /// Multihop, or a single hop.
    pub(crate) multihop: bool,
    /// Whether its packets are authenticated.
    pub(crate) authenticated: bool,
    /// The session, and how long its state has been held; `None` before
    /// the first BGP session.
    pub(crate) session: Option<(bgpfc_bfd::Report, Duration)>,
    /// Why it cannot send or receive.
    pub(crate) error: Option<String>,
}

#[derive(Debug)]
enum Msg {
    Settings(AllSettings),
    /// A BGP session with `peer` is up, from our address `local`.
    Established {
        peer: IpAddr,
        local: IpAddr,
    },
    /// Sessions for others than the neighbors of BGP: all of this part that there are now.
    Others(Part, Vec<Other>),
    ReportOthers(SyncSender<Vec<OtherReport>>),
    Arrived {
        path: Path,
        ttl: Option<u8>,
        payload: Vec<u8>,
    },
    Report(IpAddr, SyncSender<Option<BfdReport>>),
    Stop(SyncSender<()>),
}

/// Whose the sessions are that are not for the neighbors of BGP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Part {
    /// Those of `bgpfc-igpd`.
    Igp,
    /// The file's own.
    File,
}

/// A session that somebody else wants.
#[derive(Clone, Debug)]
pub(crate) struct Other {
    pub(crate) path: Path,
    pub(crate) params: Params,
    /// The interface that the neighbor is on, if that is known.
    pub(crate) on: Option<String>,
    pub(crate) tell: Tell,
}

/// How a session of those does: the way, the interface, and the rest.
pub(crate) type OtherReport = (Path, Option<String>, BfdReport);

/// Who is told what of a session.
#[derive(Clone, Debug)]
pub(crate) enum Tell {
    /// OSPF and those like it, this once it fails.
    Igp(Sender<Asked>, Asked),
    /// The RIB, whether it is up: there are static routes to this router.
    Routes(IpAddr),
    /// Nobody asks.
    Nobody,
}

/// What sessions run with that `bfd` asks for.
///
/// # Errors
/// The key cannot be read.
pub(crate) fn params(bfd: &ast::Bfd) -> Result<Params, String> {
    let auth = match &bfd.auth {
        None => None,
        Some(a) => Some(auth(a)?),
    };
    // Validation holds it to a minute.
    let micros = |n: NonZeroU32| n.saturating_mul(NonZeroU32::new(1000).unwrap_or(n));
    Ok(Params {
        min_tx: micros(bfd.interval),
        idle_tx: bfd.idle.map_or(0, |n| micros(n).get()),
        min_rx: micros(bfd.receive.unwrap_or(bfd.interval)),
        passive: bfd.passive,
        multiplier: bfd.multiplier,
        auth,
    })
}

fn auth(a: &ast::BfdAuth) -> Result<Auth, String> {
    let method = match a.method {
        BfdMethod::Simple => Method::Simple,
        BfdMethod::Md5 => Method::Md5,
        BfdMethod::Sha1 => Method::Sha1,
    };
    let too_long = |whose: std::fmt::Arguments<'_>| {
        let most = method.longest_key();
        format!("cannot use the key {whose} for bfd: it has more than {most} octets")
    };
    let mut keys = Vec::new();
    for k in &a.keys {
        let key = Key::new(method, k.id, &k.key.0);
        let mut key = key.ok_or_else(|| too_long(format_args!("{}", k.id)))?;
        (key.signs, key.accepted) = (k.signs.clone(), k.accepted.clone());
        keys.push(key);
    }
    if keys.is_empty() {
        let key = Key::new(method, a.key_id, &crate::auth::read_key(&a.file, false)?);
        keys.push(key.ok_or_else(|| too_long(format_args!("in {}", a.file.display())))?);
    }
    Ok(Auth {
        method,
        meticulous: a.meticulous,
        keys,
    })
}

/// The seconds since 1970.
fn wall() -> u64 {
    let since_1970 = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    since_1970.map_or(0, |d| d.as_secs())
}

/// The way to the BFD thread.
#[derive(Clone, Debug)]
pub(crate) struct Bfd(SyncSender<Msg>);

impl Bfd {
    /// Run the sessions `settings` asks for, once their neighbors have a BGP
    /// session, and tell the peer threads in `peers` of failures. The neighbors
    /// are in the VRF whose interface is `device`, if any. Needs no privilege.
    ///
    /// # Errors
    /// That of starting the thread.
    pub(crate) fn start(
        settings: AllSettings,
        device: Option<&str>,
        (peers, rib): (PeerTable, SyncSender<RibMsg>),
    ) -> io::Result<Bfd> {
        let (tx, rx) = sync_channel(QUEUE);
        let alive = tell_rib(rib)?;
        let mut service = Service {
            settings,
            locals: HashMap::new(),
            table: Table::default(),
            senders: HashMap::new(),
            receivers: HashMap::new(),
            idle: HashMap::new(),
            retry_at: None,
            device: device.map(ToOwned::to_owned),
            peers,
            others: BTreeMap::new(),
            strangers: Arc::default(),
            alive: Some(alive),
            told: Vec::new(),
            tx: tx.clone(),
        };
        thread::Builder::new()
            .name("bfd".to_owned())
            // Without it a failed path would go unnoticed.
            .spawn(move || crate::vital::run("bfd", || service.run(&rx)))?;
        Ok(Bfd(tx))
    }

    /// Other settings, from a reload.
    pub(crate) fn configure(&self, settings: AllSettings) {
        let _ = self.0.send(Msg::Settings(settings));
    }

    /// A BGP session with `peer` is up, from our address `local`.
    pub(crate) fn established(&self, peer: IpAddr, local: IpAddr) {
        let _ = self.0.send(Msg::Established { peer, local });
    }

    /// How the session with `peer` does; `None` without `bfd`.
    pub(crate) fn report(&self, peer: IpAddr) -> Option<BfdReport> {
        let (tx, rx) = sync_channel(1);
        self.0.send(Msg::Report(peer, tx)).ok()?;
        rx.recv_timeout(Duration::from_secs(1)).ok()?
    }

    /// Have these sessions beside those with the neighbors of BGP, and no others of this part.
    pub(crate) fn others(&self, of: Part, all: Vec<Other>) {
        let _ = self.0.send(Msg::Others(of, all));
    }

    /// How those do.
    pub(crate) fn report_others(&self) -> Vec<OtherReport> {
        let (tx, rx) = sync_channel(1);
        let _ = self.0.send(Msg::ReportOthers(tx));
        rx.recv_timeout(Duration::from_secs(1)).unwrap_or_default()
    }

    /// Tell every neighbor that its session ends on purpose (RFC 5880
    /// §6.8.16), since bgpfcd does.
    pub(crate) fn stop(&self) {
        let (tx, rx) = sync_channel(1);
        if self.0.send(Msg::Stop(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(1));
        }
    }
}

/// A thread that hands on to the RIB which routers of static routes answer: the thread of the
/// sessions must not wait for the RIB, or they fail. Of what comes meanwhile the last word counts.
fn tell_rib(rib: SyncSender<RibMsg>) -> io::Result<Sender<Vec<IpAddr>>> {
    let (tx, rx) = channel::<Vec<IpAddr>>();
    let run = move || {
        while let Ok(first) = rx.recv() {
            let alive = rx.try_iter().last().unwrap_or(first);
            let update = KernelUpdate::Changes(vec![KernelChange::Alive(alive)]);
            if rib
                .send(RibMsg::Kernel(KernelTable::Own, Box::new(update)))
                .is_err()
            {
                return;
            }
        }
    };
    let named = thread::Builder::new().name("bfd-routes".to_owned());
    named.spawn(move || crate::vital::run("bfd-routes", run))?;
    Ok(tx)
}

/// Which packets a socket takes: of the kind, and of IPv6 or IPv4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Kind {
    multihop: bool,
    ipv6: bool,
}

impl Kind {
    fn of(path: Path) -> Kind {
        Kind {
            multihop: path.multihop,
            ipv6: path.local.is_ipv6(),
        }
    }

    /// RFC 5881 §4, RFC 5883 §5.
    fn port(self) -> u16 {
        if self.multihop {
            bgpfc_bfd::MULTIHOP_PORT
        } else {
            bgpfc_bfd::PORT
        }
    }

    fn any(self) -> SocketAddr {
        let ip: IpAddr = if self.ipv6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        SocketAddr::new(ip, self.port())
    }
}

/// A receiving thread, which ends once this is dropped.
#[derive(Debug)]
struct Receiving(Arc<AtomicBool>);

impl Drop for Receiving {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

struct Service {
    settings: AllSettings,
    /// Our address on the last BGP session of each neighbor.
    locals: HashMap<IpAddr, IpAddr>,
    table: Table,
    /// The socket each session sends from, or why there is none.
    senders: HashMap<Path, Result<UdpSocket, String>>,
    receivers: HashMap<Kind, Result<Receiving, String>>,
    /// Those that no session needs, and since when.
    idle: HashMap<Kind, Instant>,
    /// When to look at the receivers again: to open one, or to close one.
    retry_at: Option<Instant>,
    /// The interface of the VRF that the neighbors are in.
    device: Option<String>,
    peers: PeerTable,
    others: BTreeMap<Part, Vec<Other>>,
    /// The addresses of those.
    strangers: Strangers,
    /// Where to tell which routers of static routes answer, until the end.
    alive: Option<Sender<Vec<IpAddr>>>,
    /// Those that did when it was told last.
    told: Vec<IpAddr>,
    tx: SyncSender<Msg>,
}

/// Who packets are taken from beside the neighbors of BGP.
type Strangers = Arc<RwLock<HashSet<IpAddr>>>;

impl Service {
    fn run(&mut self, rx: &Receiver<Msg>) {
        loop {
            let now = Instant::now();
            let next = [self.table.deadline(), self.retry_at]
                .into_iter()
                .flatten()
                .min();
            let wait = next.map_or(Duration::from_secs(3600), |at| {
                at.saturating_duration_since(now)
            });
            let got = rx.recv_timeout(wait);
            self.table.set_wall(Instant::now(), wall());
            match got {
                Ok(msg) => self.message(msg),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            // What has arrived counts before what has not: after a pause of
            // this thread the packets that came during it are in the queue.
            while let Ok(msg) = rx.try_recv() {
                self.message(msg);
            }
            let now = Instant::now();
            let out = self.table.expire(now);
            self.act(out);
            if self.retry_at.is_some_and(|at| at <= now) {
                self.receive(now);
            }
            for path in self.table.forgotten() {
                if !self.table.has(path) {
                    self.senders.remove(&path);
                }
            }
        }
    }

    fn message(&mut self, msg: Msg) {
        let now = Instant::now();
        match msg {
            Msg::Settings(settings) => {
                self.locals.retain(|peer, _| settings.contains_key(peer));
                self.settings = settings;
                self.reconcile(now);
            }
            Msg::Established { peer, local } => {
                self.established(peer, local, now);
            }
            Msg::Arrived { path, ttl, payload } => {
                let arrival = Arrival {
                    path,
                    ttl,
                    payload: &payload,
                };
                match self.table.receive(arrival, now) {
                    Ok(out) => self.act(out),
                    Err(e) => {
                        bgpfc_log::debug!("not a bfd packet", from = path.remote, error = e);
                    }
                }
            }
            Msg::Others(of, all) => {
                self.others.insert(of, all);
                if let Ok(mut strangers) = self.strangers.write() {
                    let all = self.others.values().flatten();
                    *strangers = all.map(|o| o.path.remote).collect();
                }
                self.reconcile(now);
                if of == Part::File {
                    self.tell_routes(true);
                }
            }
            Msg::ReportOthers(reply) => {
                let one = |o: &Other| {
                    let is_authenticated = o.params.auth.is_some();
                    let how = self.report_path(o.path, is_authenticated, now);
                    (o.path, o.on.clone(), how)
                };
                let all = self.others.values().flatten().map(one);
                let _ = reply.send(all.collect());
            }
            Msg::Report(peer, reply) => {
                let _ = reply.send(self.report(peer, now));
            }
            Msg::Stop(done) => {
                // That is no reason to take the static routes away.
                self.alive = None;
                self.settings.clear();
                self.others.clear();
                self.reconcile(now);
                let _ = done.send(());
            }
        }
    }

    /// The path to `peer`, with what its session is to run with; `None`
    /// without `bfd` or before the first BGP session.
    fn path(&self, peer: IpAddr) -> Option<(Path, &Params)> {
        let settings = self.settings.get(&peer)?.as_ref()?;
        let path = Path {
            local: *self.locals.get(&peer)?,
            remote: peer,
            multihop: settings.multihop,
        };
        Some((path, &settings.params))
    }

    /// The BGP session with `peer` is up, from our address `local`: its path is watched from now
    /// on, and the one that it had before no longer, unless somebody else wants it.
    ///
    /// Time: O(n), n the sessions that are not for BGP, and all of them if a socket is to be opened
    /// or may be closed.
    fn established(&mut self, peer: IpAddr, local: IpAddr, now: Instant) {
        let before = self.path(peer).map(|(path, _)| path);
        self.locals.insert(peer, local);
        let Some((path, params)) = self.path(peer) else {
            return;
        };
        let (path, params) = (path, params.clone());
        if let Some(before) = before.filter(|b| *b != path) {
            let other = self.others.values().flatten().find(|o| o.path == before);
            match other.map(|o| o.params.clone()) {
                Some(params) => self.watch(before, params, now),
                None => self.unwatch(before, now),
            }
            self.watch(path, params, now);
            return self.receive(now);
        }
        self.watch(path, params, now);
        let socket = self.receivers.get(&Kind::of(path));
        if !matches!(socket, Some(Ok(_))) || !self.idle.is_empty() {
            self.receive(now);
        }
    }

    fn unwatch(&mut self, path: Path, now: Instant) {
        bgpfc_log::info!("bfd session ends", peer = path.remote);
        let out = self.table.unwatch(path, now);
        self.act(out);
    }

    /// Watch `path`, or go on doing so with these parameters.
    fn watch(&mut self, path: Path, params: Params, now: Instant) {
        if self.table.report(path).is_none() {
            bgpfc_log::info!(
                "bfd session starts",
                peer = path.remote,
                local = path.local,
                multihop = path.multihop
            );
        }
        self.table
            .watch(path, params, || jitter_seed(&path.remote), now);
    }

    /// Have the sessions the settings and the BGP sessions ask for, and no
    /// others.
    fn reconcile(&mut self, now: Instant) {
        let others = self.others.values().flatten();
        let others = others.map(|o| (o.path, o.params.clone()));
        let of_bgp = (self.settings.keys())
            .filter_map(|peer| self.path(*peer))
            .map(|(path, params)| (path, params.clone()));
        // One session is for all that want it (RFC 5882 §4.4): as BGP has it, if that does.
        let wanted: HashMap<Path, Params> = others.chain(of_bgp).collect();
        let gone: Vec<Path> = self
            .table
            .paths()
            .filter(|p| !wanted.contains_key(p))
            .collect();
        for path in gone {
            self.unwatch(path, now);
        }
        for (path, params) in wanted {
            self.watch(path, params, now);
        }
        self.receive(now);
    }

    /// Open the sockets the sessions need, and close the others.
    fn receive(&mut self, now: Instant) {
        let kinds: Vec<Kind> = self.table.paths().map(Kind::of).collect();
        self.idle.retain(|kind, _| !kinds.contains(kind));
        self.receivers.retain(|kind, socket| {
            kinds.contains(kind)
                || socket.is_ok() && *self.idle.entry(*kind).or_insert(now) + LINGER > now
        });
        self.idle
            .retain(|kind, _| self.receivers.contains_key(kind));
        self.retry_at = self.idle.values().min().map(|since| *since + LINGER);
        for kind in kinds {
            let old = self.receivers.get(&kind);
            if matches!(old, Some(Ok(_))) {
                continue;
            }
            let known = (Arc::clone(&self.peers), Arc::clone(&self.strangers));
            let opened = open_receiver(kind, self.device.as_deref(), known, &self.tx)
                .map_err(|e| e.to_string());
            if let Err(e) = &opened {
                let at = now + RETRY;
                self.retry_at = Some(self.retry_at.map_or(at, |other| other.min(at)));
                if !matches!(old, Some(Err(before)) if before == e) {
                    bgpfc_log::error!(
                        "cannot receive bfd packets, trying again",
                        port = kind.port(),
                        error = e
                    );
                }
            }
            self.receivers.insert(kind, opened);
        }
    }

    fn act(&mut self, out: Vec<Output>) {
        for o in out {
            match o {
                Output::Send(path, packet) => self.send(path, &packet),
                Output::Changed(path, change) => self.changed(path, change),
                Output::NoKey(path) => bgpfc_log::error!(
                    "no key for bfd is for this time, and the neighbor takes no packet",
                    peer = path.remote
                ),
            }
        }
    }

    fn send(&mut self, path: Path, packet: &[u8]) {
        let old = self.senders.remove(&path);
        let had = matches!(old, Some(Err(_)));
        let socket = match old {
            Some(Ok(socket)) => Ok(socket),
            _ => open_sender(path.local, self.device.as_deref()).map_err(|e| e.to_string()),
        };
        match &socket {
            Ok(socket) => {
                let to = SocketAddr::new(path.remote, Kind::of(path).port());
                // One that cannot leave is a packet lost, for the neighbor
                // to notice: `ENETUNREACH` while an interface is down.
                if let Err(e) = socket.send_to(packet, to) {
                    bgpfc_log::debug!("bfd packet not sent", peer = path.remote, error = e);
                }
            }
            Err(e) if !had => {
                bgpfc_log::error!(
                    "cannot send bfd packets, trying again",
                    peer = path.remote,
                    local = path.local,
                    error = e
                );
            }
            Err(_) => {}
        }
        self.senders.insert(path, socket);
    }

    fn changed(&mut self, path: Path, change: Change) {
        let Change {
            from,
            to,
            diag,
            remote,
        } = change;
        let peer = path.remote;
        if change.is_failure() {
            // What the neighbor last gave as its own reason, which says more
            // than that it signaled the failure.
            let theirs = self.table.report(path).map(|r| r.remote_diag);
            bgpfc_log::warn!(
                "bfd session failed",
                peer = peer,
                reason = diag,
                neighbor = remote,
                neighbor_reason = theirs.unwrap_or(Diag::None)
            );
        } else if from == State::Up || to == State::Up {
            bgpfc_log::info!(
                "bfd session state",
                peer = peer,
                from = from,
                to = to,
                neighbor = remote
            );
        } else {
            bgpfc_log::debug!("bfd session state", peer = peer, from = from, to = to);
        }
        if change.is_failure() {
            let all = self.others.values().flatten();
            for o in all.filter(|o| o.path == path) {
                if let Tell::Igp(to, what) = &o.tell {
                    let _ = to.send(what.clone());
                }
            }
        }
        self.tell_routes(false);
        // RFC 5882 §4.2: the failure "SHOULD" be acted on, whichever of
        // the two noticed it. An `AdminDown` is none.
        if change.is_failure()
            && self.path(peer).is_some_and(|(p, _)| p == path)
            && let Ok(peers) = self.peers.read()
            && let Some(handle) = peers.get(&peer)
        {
            handle.path_failed(diag.to_string());
        }
    }

    /// Tell the RIB which routers of static routes answer, if they are others than before, or
    /// `again` whichever they are where there are any such routes.
    ///
    /// RFC 5882 §5: with a neighbor that "is known, or presumed" to have BFD, which `bfd` in the file
    /// says, "and the BFD session is not in Up state, appropriate action SHOULD be taken (such as
    /// withdrawing a static route)"; and §3.2: `AdminDown` too is a failure to who has no other
    /// "means of liveness detection".
    ///
    /// Time: O(n log n), n the sessions that are not for BGP.
    fn tell_routes(&mut self, again: bool) {
        let Some(alive) = &self.alive else { return };
        let up = |o: &Other| match o.tell {
            Tell::Routes(router) => {
                let is_up = self.table.report(o.path)?.state == State::Up;
                is_up.then_some(router)
            }
            _ => None,
        };
        let own = self.others.get(&Part::File);
        let own = || own.into_iter().flatten();
        let again = again && own().any(|o| matches!(o.tell, Tell::Routes(_)));
        let mut now: Vec<IpAddr> = own().filter_map(up).collect();
        now.sort_unstable();
        now.dedup();
        if again || now != self.told {
            let _ = alive.send(now.clone());
            self.told = now;
        }
    }

    fn report(&self, peer: IpAddr, now: Instant) -> Option<BfdReport> {
        let settings = self.settings.get(&peer)?.as_ref()?;
        let is_authenticated = settings.params.auth.is_some();
        Some(match self.path(peer) {
            Some((path, _)) => self.report_path(path, is_authenticated, now),
            None => BfdReport {
                multihop: settings.multihop,
                authenticated: is_authenticated,
                session: None,
                error: None,
            },
        })
    }

    fn report_path(&self, path: Path, is_authenticated: bool, now: Instant) -> BfdReport {
        let receiver = self.receivers.get(&Kind::of(path));
        let sender = self.senders.get(&path);
        let error = (receiver.and_then(|r| r.as_ref().err()))
            .or_else(|| sender.and_then(|s| s.as_ref().err()));
        BfdReport {
            multihop: path.multihop,
            authenticated: is_authenticated,
            session: (self.table.report(path)).map(|r| (r, now.saturating_duration_since(r.since))),
            error: error.cloned(),
        }
    }
}

/// A socket for the packets of one session, with a source port of its own,
/// which "SHOULD be unique among all BFD sessions on the system" (RFC 5881
/// §4).
fn open_sender(local: IpAddr, device: Option<&str>) -> io::Result<UdpSocket> {
    let ports = SOURCE_PORTS.end() - SOURCE_PORTS.start() + 1;
    let first = u16::try_from(jitter_seed(&local) % u64::from(ports)).unwrap_or(0);
    let mut result = Err(io::ErrorKind::AddrInUse.into());
    for n in 0..ports {
        let port = SOURCE_PORTS.start() + (first + n) % ports;
        // RFC 5881 §5: "All received ... MUST be sent with a TTL ... of 255";
        // RFC 5883 does not say, and more is no harm.
        result = bgpfc_sys::udp_sender(
            SocketAddr::new(local, port),
            device,
            NonZeroU8::MAX,
            NETWORK_CONTROL,
        );
        if !matches!(&result, Err(e) if e.kind() == io::ErrorKind::AddrInUse) {
            break;
        }
    }
    result
}

fn open_receiver(
    kind: Kind,
    device: Option<&str>,
    known: (PeerTable, Strangers),
    tx: &SyncSender<Msg>,
) -> io::Result<Receiving> {
    let socket = UdpReceiver::bind(kind.any(), device)?;
    socket.set_read_timeout(Some(LOOK_UP))?;
    let stop = Arc::new(AtomicBool::new(false));
    let receiving = Receiving(Arc::clone(&stop));
    let tx = tx.clone();
    let name = format!("bfd-{}", kind.port());
    thread::Builder::new().name(name).spawn(move || {
        crate::vital::run("bfd receiver", || {
            receive_loop(&socket, kind, &known, &tx, &stop);
        });
    })?;
    Ok(receiving)
}

fn receive_loop(
    socket: &UdpReceiver,
    kind: Kind,
    (peers, strangers): &(PeerTable, Strangers),
    tx: &SyncSender<Msg>,
    stop: &AtomicBool,
) {
    // The Length of a packet is one octet (RFC 5880 §4.1).
    let mut buf = [0; 256];
    while !stop.load(Ordering::Relaxed) {
        let got = match socket.recv(&mut buf) {
            Ok(got) => got,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                bgpfc_log::warn!("receiving bfd packets failed", error = e);
                thread::sleep(LOOK_UP);
                continue;
            }
        };
        let Some(to) = got.to else { continue };
        // Before the queue, so that a stranger's packets do not take the
        // place of a neighbor's in it: RFC 5881 §5 for a single hop. The
        // table looks at the TTL again.
        let far = !kind.multihop && got.ttl != Some(bgpfc_bfd::TTL);
        let remote = got.from.ip();
        let known = peers.read().is_ok_and(|p| p.contains_key(&remote))
            || strangers.read().is_ok_and(|s| s.contains(&remote));
        if far || !known {
            continue;
        }
        let _ = tx.try_send(Msg::Arrived {
            path: Path {
                local: to,
                remote,
                multihop: kind.multihop,
            },
            ttl: got.ttl,
            payload: buf.get(..got.len).unwrap_or_default().to_vec(),
        });
    }
}

#[cfg(test)]
#[path = "bfd_tests.rs"]
mod tests;
