//! BFD for the neighbors with `bfd`: the thread that owns the sessions, its
//! sockets, and what the sessions say to the peer threads
//! (`docs/config.md`, "BFD").
//!
//! One thread owns the `bgpfc-bfd` table and sends; one more for each
//! socket that packets arrive on hands them to it, through a bounded queue.
//! A session begins when the first BGP session of its neighbor comes up,
//! which settles the address of ours it runs from, and goes on through the
//! BGP sessions after that. When it fails, the peer thread ends the BGP
//! session.
//!
//! Implements: RFC 5881 §4 and §5, RFC 5883 §5 (ports, TTL); RFC 5882
//! §3.2 (a session that comes up says nothing), §4.2 and §4.3 (one that
//! fails ends the BGP session), §10.2 (BGP starts it); RFC 9384 (the Cease,
//! in `peer.rs`).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::num::NonZeroU8;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use bgpfc_bfd::{Arrival, Auth, Change, Diag, Key, Output, Params, Path, State, Table};
use bgpfc_config::Config;
use bgpfc_sys::UdpReceiver;
use bgpfc_wire::prefix::Prefix;

use crate::coordinator::PeerTable;
use crate::wiring::jitter_seed;

/// Packets that may wait for the thread; more are dropped, as the network
/// would.
const QUEUE: usize = 1024;

/// How soon a socket that could not be opened is tried again.
const RETRY: Duration = Duration::from_secs(10);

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
pub(crate) fn settings(config: &Config, loaded: &Loaded) -> AllSettings {
    (config.neighbors.iter())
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
            Some(bfd) => {
                let auth = match &bfd.auth {
                    None => None,
                    Some(a) => Some(Auth {
                        key_id: a.key_id,
                        key: Key::new(&match &a.key {
                            Some(k) => k.0.to_vec(),
                            None => crate::auth::read_key(&a.file, false)?,
                        })
                        .ok_or_else(|| {
                            format!(
                                "cannot use the key in {} for bfd: it has more than 20 octets",
                                a.file.display()
                            )
                        })?,
                        meticulous: a.meticulous,
                    }),
                };
                // Validation holds it to a minute.
                let micros = bfd
                    .interval
                    .saturating_mul(std::num::NonZeroU32::new(1000).unwrap_or(bfd.interval));
                Some(Settings {
                    params: Params {
                        min_tx: micros,
                        min_rx: micros,
                        multiplier: bfd.multiplier,
                        auth,
                    },
                    multihop: config.bfd_multihop(n),
                })
            }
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
    Arrived {
        path: Path,
        ttl: Option<u8>,
        payload: Vec<u8>,
    },
    Report(IpAddr, SyncSender<Option<BfdReport>>),
    Stop(SyncSender<()>),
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
        peers: PeerTable,
    ) -> io::Result<Bfd> {
        let (tx, rx) = sync_channel(QUEUE);
        let mut service = Service {
            settings,
            locals: HashMap::new(),
            table: Table::default(),
            senders: HashMap::new(),
            receivers: HashMap::new(),
            retry_at: None,
            device: device.map(ToOwned::to_owned),
            peers,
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

    /// Tell every neighbor that its session ends on purpose (RFC 5880
    /// §6.8.16), since bgpfcd does.
    pub(crate) fn stop(&self) {
        let (tx, rx) = sync_channel(1);
        if self.0.send(Msg::Stop(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(1));
        }
    }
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
    /// When to try the missing receivers again.
    retry_at: Option<Instant>,
    /// The interface of the VRF that the neighbors are in.
    device: Option<String>,
    peers: PeerTable,
    tx: SyncSender<Msg>,
}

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
            match rx.recv_timeout(wait) {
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
            self.senders.retain(|path, _| self.table.has(*path));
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
                self.locals.insert(peer, local);
                self.reconcile(now);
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
            Msg::Report(peer, reply) => {
                let _ = reply.send(self.report(peer, now));
            }
            Msg::Stop(done) => {
                self.settings.clear();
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

    /// Have the sessions the settings and the BGP sessions ask for, and no
    /// others.
    fn reconcile(&mut self, now: Instant) {
        let wanted: HashMap<Path, Params> = self
            .settings
            .keys()
            .filter_map(|peer| self.path(*peer))
            .map(|(path, params)| (path, params.clone()))
            .collect();
        let gone: Vec<Path> = self
            .table
            .paths()
            .filter(|p| !wanted.contains_key(p))
            .collect();
        for path in gone {
            bgpfc_log::info!("bfd session ends", peer = path.remote);
            let out = self.table.unwatch(path, now);
            self.act(out);
        }
        for (path, params) in wanted {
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
        self.receive(now);
    }

    /// Open the sockets the sessions need, and close the others.
    fn receive(&mut self, now: Instant) {
        let kinds: Vec<Kind> = self.table.paths().map(Kind::of).collect();
        self.receivers.retain(|kind, _| kinds.contains(kind));
        self.retry_at = None;
        for kind in kinds {
            let old = self.receivers.get(&kind);
            if matches!(old, Some(Ok(_))) {
                continue;
            }
            let opened = open_receiver(kind, self.device.as_deref(), &self.peers, &self.tx)
                .map_err(|e| e.to_string());
            if let Err(e) = &opened {
                self.retry_at = Some(now + RETRY);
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

    fn changed(&self, path: Path, change: Change) {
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

    fn report(&self, peer: IpAddr, now: Instant) -> Option<BfdReport> {
        let settings = self.settings.get(&peer)?.as_ref()?;
        let path = self.path(peer).map(|(path, _)| path);
        let error = path.and_then(|path| {
            let receiver = self.receivers.get(&Kind::of(path));
            let sender = self.senders.get(&path);
            receiver
                .and_then(|r| r.as_ref().err())
                .or_else(|| sender.and_then(|s| s.as_ref().err()))
                .cloned()
        });
        Some(BfdReport {
            multihop: settings.multihop,
            authenticated: settings.params.auth.is_some(),
            session: path
                .and_then(|path| self.table.report(path))
                .map(|r| (r, now.saturating_duration_since(r.since))),
            error,
        })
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
    peers: &PeerTable,
    tx: &SyncSender<Msg>,
) -> io::Result<Receiving> {
    let socket = UdpReceiver::bind(kind.any(), device)?;
    socket.set_read_timeout(Some(LOOK_UP))?;
    let stop = Arc::new(AtomicBool::new(false));
    let receiving = Receiving(Arc::clone(&stop));
    let (peers, tx) = (Arc::clone(peers), tx.clone());
    let name = format!("bfd-{}", kind.port());
    thread::Builder::new().name(name).spawn(move || {
        crate::vital::run("bfd receiver", || {
            receive_loop(&socket, kind, &peers, &tx, &stop);
        });
    })?;
    Ok(receiving)
}

fn receive_loop(
    socket: &UdpReceiver,
    kind: Kind,
    peers: &PeerTable,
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
        let known = peers.read().is_ok_and(|p| p.contains_key(&remote));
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
