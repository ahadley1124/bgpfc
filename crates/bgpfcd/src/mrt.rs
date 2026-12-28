//! The `mrt` block: files in the format of RFC 6396, which `bgpfc-mrt`
//! writes. Two threads, both there whether or not a file is configured:
//!
//! - `mrt-updates` writes the messages the peer threads received and their
//!   changes of state, which reach it in a queue ([`Log`]) bounded by
//!   octets: a disk that is too slow costs records, counted and logged, and
//!   never holds a session up.
//! - `mrt-table` asks the RIB thread for the Adj-RIBs-In, a page at a time
//!   so that updates go on meanwhile, and writes them to a file that gets
//!   its name when it is whole.
//!
//! Implements: RFC 6396 §4.3 (the attributes as the peer sent them), §4.4
//! (messages received, not those sent); RFC 8050.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bgpfc_config::ast::{Dumps, Mrt as Block, MrtFile};
use bgpfc_mrt::{Message, NewEntry, Peer, PeerIndex, Session, StateChange};
use bgpfc_rib::AttrSet;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Afi, RouterId};

use crate::messages::{PAGE, RibMsg, RibQuery, RibReply};

/// Octets of records that may wait to be written.
const QUEUE_BYTES: usize = 32 << 20;
/// Records are written together, up to so many octets at a time...
const BATCH: usize = 64 << 10;
/// ...or after so long.
const FLUSH: Duration = Duration::from_secs(1);
/// How long after a failure the file is opened again.
const RETRY: Duration = Duration::from_secs(10);
/// How long the RIB thread may take for a page.
const ANSWER: Duration = Duration::from_secs(60);
/// How long `dump mrt` waits for its table: `bgpfcctl` waits 30 seconds.
const PATIENCE: Duration = Duration::from_secs(25);
/// The longest the table thread sleeps: the clock may be set meanwhile.
const LOOK_UP: Duration = Duration::from_secs(30);

/// How `show mrt` finds things.
#[derive(Clone, Debug, Default)]
pub(crate) struct Report {
    /// The running block.
    pub(crate) config: Block,
    /// The file the updates go to now.
    pub(crate) updates: Option<PathBuf>,
    /// Records written to files of updates, and lost.
    pub(crate) written: u64,
    pub(crate) dropped: u64,
    /// The last table written, or what became of it.
    pub(crate) table: Option<(SystemTime, Result<Written, String>)>,
    /// What keeps the updates from being written, if something does.
    pub(crate) error: Option<String>,
}

/// A table that was written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Written {
    pub(crate) path: PathBuf,
    pub(crate) peers: usize,
    pub(crate) prefixes: usize,
    pub(crate) routes: usize,
    pub(crate) took: Duration,
}

impl std::fmt::Display for Written {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: {} routes to {} prefixes from {} neighbors in {:.1} s",
            self.path.display(),
            self.routes,
            self.prefixes,
            self.peers,
            self.took.as_secs_f64()
        )
    }
}

/// Where the peer threads put what happens.
#[derive(Debug)]
pub(crate) struct Log {
    /// Whether anything is wanted.
    on: AtomicBool,
    /// Octets that wait.
    queued: AtomicUsize,
    dropped: AtomicU64,
    /// The neighbors and the ranges of which not everything is.
    only: RwLock<HashMap<Prefix, Dumps>>,
    /// Whether records are to have no microseconds.
    whole_seconds: AtomicBool,
    tx: Sender<Entry>,
}

#[derive(Debug)]
enum Entry {
    /// A whole record.
    Record(Vec<u8>),
    Configure(Option<MrtFile>),
    /// Write everything that came before this.
    Flush(SyncSender<()>),
}

impl Log {
    fn new() -> (Arc<Log>, Receiver<Entry>) {
        let (tx, rx) = channel();
        let log = Log {
            on: AtomicBool::new(false),
            queued: AtomicUsize::new(0),
            dropped: AtomicU64::new(0),
            only: RwLock::default(),
            whole_seconds: AtomicBool::new(false),
            tx,
        };
        (Arc::new(log), rx)
    }

    /// Whether records are wanted: for a caller that has to put one
    /// together first.
    pub(crate) fn on(&self) -> bool {
        self.on.load(Ordering::Relaxed)
    }

    /// What is wanted of `neighbor`.
    ///
    /// Time: O(1), and O(n) for one that is not among those there, n the ranges.
    fn wants(&self, neighbor: IpAddr) -> Dumps {
        const ALL: Dumps = Dumps {
            states: true,
            messages: true,
        };
        let Ok(only) = self.only.read() else {
            return ALL;
        };
        if only.is_empty() {
            return ALL;
        }
        let range = || only.iter().find(|(p, _)| p.covers(neighbor)).map(|o| o.1);
        let its = only.get(&Prefix::host(neighbor)).or_else(range);
        its.copied().unwrap_or(ALL)
    }

    /// A message came over `session`.
    pub(crate) fn message(&self, session: &Session, m: &Message<'_>) {
        if !self.wants(session.peer).messages {
            return;
        }
        self.put(|out| bgpfc_mrt::message(out, SystemTime::now(), session, m));
    }

    /// A session changed its state.
    pub(crate) fn state(&self, change: &StateChange) {
        if !self.wants(change.session.peer).states {
            return;
        }
        self.put(|out| bgpfc_mrt::state_change(out, SystemTime::now(), change));
    }

    fn put(&self, record: impl FnOnce(&mut Vec<u8>)) {
        if !self.on() {
            return;
        }
        let mut out = Vec::new();
        record(&mut out);
        if self.whole_seconds.load(Ordering::Relaxed) {
            bgpfc_mrt::without_microseconds(&mut out);
        }
        let len = out.len();
        if self.queued.fetch_add(len, Ordering::Relaxed) + len > QUEUE_BYTES
            || self.tx.send(Entry::Record(out)).is_err()
        {
            self.queued.fetch_sub(len, Ordering::Relaxed);
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// What the table thread is told.
enum Order {
    Configure(Option<MrtFile>),
    Dump(PathBuf, SyncSender<Result<Written, String>>),
}

/// The `mrt` block at work.
#[derive(Clone)]
pub(crate) struct Mrt {
    log: Arc<Log>,
    tables: SyncSender<Order>,
    report: Arc<Mutex<Report>>,
}

impl Mrt {
    /// Start the threads, for a router with the BGP Identifier `router_id`.
    /// They write nothing before [`Mrt::configure`].
    ///
    /// # Errors
    /// If a thread cannot be started.
    pub(crate) fn start(router_id: RouterId, rib: SyncSender<RibMsg>) -> io::Result<Mrt> {
        let (log, entries) = Log::new();
        let (tables, orders) = sync_channel(4);
        let report = Arc::new(Mutex::new(Report::default()));
        let mut writer = Writer::new(Arc::clone(&log), Arc::clone(&report));
        thread::Builder::new()
            .name("mrt-updates".to_owned())
            .spawn(move || writer.run(&entries))?;
        let mut dumper = Dumper {
            router_id,
            rib,
            report: Arc::clone(&report),
            config: None,
            next: None,
        };
        thread::Builder::new()
            .name("mrt-table".to_owned())
            .spawn(move || dumper.run(&orders))?;
        Ok(Mrt {
            log,
            tables,
            report,
        })
    }

    /// Follow a changed block, at once.
    pub(crate) fn configure(&self, config: &Block) {
        (self.log.whole_seconds).store(config.whole_seconds, Ordering::Relaxed);
        if let Ok(mut only) = self.log.only.write() {
            *only = config.only.iter().copied().collect();
        }
        let _ = self.log.tx.send(Entry::Configure(config.updates.clone()));
        self.log
            .on
            .store(config.updates.is_some(), Ordering::Relaxed);
        let _ = self.tables.send(Order::Configure(config.table.clone()));
        if let Ok(mut r) = self.report.lock() {
            r.config = config.clone();
        }
    }

    /// Where a peer thread puts what happens.
    pub(crate) fn log(&self) -> Arc<Log> {
        Arc::clone(&self.log)
    }

    pub(crate) fn report(&self) -> Report {
        let mut r = self.report.lock().map_or_default(|r| r.clone());
        r.dropped = self.log.dropped.load(Ordering::Relaxed);
        r
    }

    /// Write the table to `path` now, and say how that went.
    ///
    /// # Errors
    /// What went wrong.
    pub(crate) fn dump(&self, path: &Path) -> Result<Written, String> {
        let (tx, rx) = sync_channel(1);
        self.tables
            .try_send(Order::Dump(path.to_owned(), tx))
            .map_err(|_| "too many tables wait to be written".to_owned())?;
        match rx.recv_timeout(PATIENCE) {
            Ok(done) => done,
            Err(RecvTimeoutError::Timeout) => {
                Err("the table is still being written: `show mrt` will tell".to_owned())
            }
            Err(RecvTimeoutError::Disconnected) => Err("the mrt-table thread is gone".to_owned()),
        }
    }

    /// Write what waits, as bgpfcd stops.
    pub(crate) fn stop(&self) {
        let (tx, rx) = sync_channel(1);
        self.log.on.store(false, Ordering::Relaxed);
        if self.log.tx.send(Entry::Flush(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(5));
        }
    }
}

/// The name of the file for the period that began at `start`, in seconds
/// since 1970: `docs/config.md` lists the conversions.
fn expand(name: &str, start: u64) -> PathBuf {
    let mut time = String::new();
    // 2026-10-03T12:34:56.789Z
    bgpfc_log::push_timestamp(&mut time, UNIX_EPOCH + Duration::from_secs(start));
    let mut out = String::new();
    let mut chars = name.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        out.push_str(match chars.next() {
            Some('Y') => &time[..4],
            Some('m') => &time[5..7],
            Some('d') => &time[8..10],
            Some('H') => &time[11..13],
            Some('M') => &time[14..16],
            Some('S') => &time[17..19],
            // The configuration takes no other.
            _ => "%",
        });
    }
    PathBuf::from(out)
}

/// When the period of `seconds` that `now` is in began, counted from
/// midnight, UTC: a day of 86400 seconds is a whole number of days since
/// 1970, and what is left of one that `seconds` does not divide is a period
/// of its own.
fn period_start(now: SystemTime, seconds: u32) -> u64 {
    let now = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let day = now - now % 86_400;
    let period = u64::from(seconds.max(1));
    day + (now - day) / period * period
}

/// When the period that began at `start` ends.
fn period_end(start: u64, seconds: u32) -> SystemTime {
    let day = start - start % 86_400;
    let end = (start + u64::from(seconds)).min(day + 86_400);
    UNIX_EPOCH + Duration::from_secs(end)
}

/// The file of updates in use.
struct Open {
    file: File,
    path: PathBuf,
    /// The period it is for.
    start: u64,
    /// How long it is with whole records only.
    len: u64,
}

/// The `mrt-updates` thread.
struct Writer {
    log: Arc<Log>,
    report: Arc<Mutex<Report>>,
    config: Option<MrtFile>,
    open: Option<Open>,
    /// Whole records that wait, and how many.
    buffer: Vec<u8>,
    records: u64,
    /// Not before this after a failure.
    retry: Option<Instant>,
    /// Records lost that were already logged.
    told: u64,
}

impl Writer {
    fn new(log: Arc<Log>, report: Arc<Mutex<Report>>) -> Writer {
        Writer {
            log,
            report,
            config: None,
            open: None,
            buffer: Vec::new(),
            records: 0,
            retry: None,
            told: 0,
        }
    }

    fn run(&mut self, entries: &Receiver<Entry>) {
        loop {
            let entry = if self.buffer.is_empty() {
                entries.recv().map_err(|_| RecvTimeoutError::Disconnected)
            } else {
                entries.recv_timeout(FLUSH)
            };
            match entry {
                Ok(Entry::Record(r)) => {
                    self.log.queued.fetch_sub(r.len(), Ordering::Relaxed);
                    self.record(&r, SystemTime::now());
                }
                Ok(Entry::Configure(config)) => {
                    self.flush();
                    self.config = config;
                    self.open = None;
                    self.retry = None;
                    self.say(None);
                }
                Ok(Entry::Flush(done)) => {
                    self.flush();
                    let _ = done.send(());
                }
                Err(RecvTimeoutError::Timeout) => self.flush(),
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    /// Take a record, into the file of the period it comes in.
    fn record(&mut self, record: &[u8], now: SystemTime) {
        let Some(config) = &self.config else {
            return;
        };
        let start = period_start(now, config.period);
        if self.open.as_ref().is_none_or(|o| o.start != start) {
            self.flush();
            self.open = None;
            if self.retry.is_none_or(|at| at <= Instant::now()) {
                self.open(start);
            }
        }
        if self.open.is_none() {
            self.log.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.buffer.extend(record);
        self.records += 1;
        if self.buffer.len() >= BATCH {
            self.flush();
        }
    }

    /// Open the file of the period that began at `start`: to go on with one
    /// that is there, from before a restart.
    fn open(&mut self, start: u64) {
        let Some(config) = &self.config else {
            return;
        };
        let path = expand(&config.name, start);
        let opened = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .and_then(|file| Ok((file.metadata()?.len(), file)));
        match opened {
            Ok((len, file)) => {
                bgpfc_log::debug!("mrt: writing updates", file = path.display());
                self.retry = None;
                self.open = Some(Open {
                    file,
                    path,
                    start,
                    len,
                });
                self.say(None);
            }
            Err(e) => self.failed(&path, &e),
        }
    }

    fn failed(&mut self, path: &Path, e: &io::Error) {
        self.open = None;
        self.retry = Some(Instant::now() + RETRY);
        let error = format!("{}: {e}", path.display());
        let known = self
            .report
            .lock()
            .is_ok_and(|r| r.error.as_ref() == Some(&error));
        if !known {
            bgpfc_log::error!("mrt: cannot write updates, records are lost", error = error);
        }
        self.say(Some(error));
    }

    /// Write what waits, whole records or, as far as that can be undone,
    /// none.
    fn flush(&mut self) {
        let dropped = self.log.dropped.load(Ordering::Relaxed);
        if self.open.is_some() && dropped > self.told {
            bgpfc_log::warn!("mrt: records lost", records = dropped - self.told);
            self.told = dropped;
        }
        let Some(open) = self.open.as_mut().filter(|_| !self.buffer.is_empty()) else {
            return;
        };
        let written = open.file.write_all(&self.buffer);
        let octets = self.buffer.len();
        self.buffer.clear();
        self.buffer.shrink_to(2 * BATCH);
        let records = std::mem::take(&mut self.records);
        match written {
            Ok(()) => {
                open.len += u64::try_from(octets).unwrap_or(u64::MAX);
                if let Ok(mut r) = self.report.lock() {
                    r.written += records;
                }
            }
            Err(e) => {
                let _ = open.file.set_len(open.len);
                let path = open.path.clone();
                self.log.dropped.fetch_add(records, Ordering::Relaxed);
                self.failed(&path, &e);
            }
        }
    }

    /// Tell `show mrt` where the updates go, or why nowhere.
    fn say(&self, error: Option<String>) {
        if let Ok(mut r) = self.report.lock() {
            r.updates = self.open.as_ref().map(|o| o.path.clone());
            r.error = error;
        }
    }
}

/// The `mrt-table` thread.
struct Dumper {
    router_id: RouterId,
    rib: SyncSender<RibMsg>,
    report: Arc<Mutex<Report>>,
    config: Option<MrtFile>,
    /// When the next table is due.
    next: Option<SystemTime>,
}

impl Dumper {
    fn run(&mut self, orders: &Receiver<Order>) {
        loop {
            let now = SystemTime::now();
            let wait = self.next.map_or(LOOK_UP, |at| {
                at.duration_since(now).unwrap_or_default().min(LOOK_UP)
            });
            match orders.recv_timeout(wait) {
                Ok(Order::Configure(config)) => {
                    self.config = config;
                    self.next = None;
                }
                Ok(Order::Dump(path, reply)) => {
                    let _ = reply.send(self.dump(&path));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            self.due(SystemTime::now());
        }
    }

    /// Write the table if it is time, and find out when the next is due:
    /// at the start of a period, never in the middle of one.
    fn due(&mut self, now: SystemTime) {
        let Some(config) = &self.config else {
            return;
        };
        let start = period_start(now, config.period);
        let end = period_end(start, config.period);
        let Some(at) = self.next else {
            self.next = Some(end);
            return;
        };
        // The clock may have been set back.
        if now >= at || end < at {
            self.next = Some(end);
        }
        if now >= at {
            let path = expand(&config.name, start);
            let _ = self.dump(&path);
        }
    }

    /// Write the table to `path`, and log and keep how that went.
    fn dump(&self, path: &Path) -> Result<Written, String> {
        let at = SystemTime::now();
        let partial = partial_name(path);
        let done = self.write(path, &partial, at);
        match &done {
            Ok(w) => bgpfc_log::info!(
                "mrt: table written",
                file = path.display(),
                neighbors = w.peers,
                prefixes = w.prefixes,
                routes = w.routes,
                milliseconds = w.took.as_millis()
            ),
            Err(e) => {
                bgpfc_log::error!(
                    "mrt: cannot write the table",
                    file = path.display(),
                    error = e
                );
            }
        }
        if let Ok(mut r) = self.report.lock() {
            r.table = Some((at, done.clone()));
        }
        done
    }

    fn write(&self, path: &Path, partial: &Path, at: SystemTime) -> Result<Written, String> {
        let begun = Instant::now();
        let io = |e: io::Error| format!("{}: {e}", partial.display());
        let mut file = File::create(partial).map_err(io)?;
        let mut table = TableWriter {
            at,
            sequence: 0,
            prefixes: 0,
            routes: 0,
        };
        let done = self
            .records(&mut table, |octets| file.write_all(octets).map_err(io))
            .and_then(|peers| {
                file.sync_all().map_err(io)?;
                std::fs::rename(partial, path).map_err(|e| format!("{}: {e}", path.display()))?;
                Ok(peers)
            });
        match done {
            Ok(peers) => Ok(Written {
                path: path.to_owned(),
                peers,
                prefixes: table.prefixes,
                routes: table.routes,
                took: begun.elapsed(),
            }),
            Err(e) => {
                let _ = std::fs::remove_file(partial);
                Err(e)
            }
        }
    }

    /// Every record of the table, a page of the RIB at a time, handed to
    /// `out`; how many neighbors have routes in it.
    fn records(
        &self,
        table: &mut TableWriter,
        mut out: impl FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<usize, String> {
        let RibReply::Sources(peers) = self.ask(RibQuery::Sources)? else {
            return Err("unexpected reply from the rib thread".to_owned());
        };
        let index = PeerIndex {
            collector: std::net::Ipv4Addr::from(self.router_id.to_u32()),
            view: String::new(),
            peers: peers
                .iter()
                .map(|p| Peer {
                    bgp_id: std::net::Ipv4Addr::from(p.router_id.to_u32()),
                    addr: p.addr,
                    asn: p.remote_as,
                })
                .collect(),
        };
        // The first record: "PEER_INDEX_TABLE" (RFC 6396 §4.3.1). A
        // neighbor that comes up from here on is not in it, nor in the dump.
        let mut octets = Vec::new();
        bgpfc_mrt::peer_index(&mut octets, table.at, &index).map_err(|e| e.to_string())?;
        out(&octets)?;
        let numbers: HashMap<IpAddr, u16> =
            index.peers.iter().map(|p| p.addr).zip(0u16..).collect();
        for family in [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST] {
            let mut after = None;
            loop {
                let query = RibQuery::AdjRibsIn { family, after };
                let RibReply::AdjRibsIn(page) = self.ask(query)? else {
                    return Err("unexpected reply from the rib thread".to_owned());
                };
                octets.clear();
                table.page(&mut octets, &page, &numbers)?;
                out(&octets)?;
                match page.last() {
                    Some((prefix, _)) if page.len() >= PAGE => after = Some(*prefix),
                    _ => break,
                }
            }
        }
        Ok(peers.len())
    }

    fn ask(&self, query: RibQuery) -> Result<RibReply, String> {
        let (tx, rx) = sync_channel(1);
        self.rib
            .send(RibMsg::Query(Box::new(query), tx))
            .map_err(|_| "the rib thread is gone".to_owned())?;
        rx.recv_timeout(ANSWER)
            .map_err(|_| "the rib thread did not answer".to_owned())
    }
}

/// `path` with `.partial` at the end: the file until it is whole.
fn partial_name(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".partial");
    PathBuf::from(name)
}

/// A table dump under way.
struct TableWriter {
    at: SystemTime,
    sequence: u32,
    prefixes: usize,
    routes: usize,
}

impl TableWriter {
    /// Append the records of a page.
    fn page(
        &mut self,
        out: &mut Vec<u8>,
        page: &[crate::messages::AdjRibsInRow],
        numbers: &HashMap<IpAddr, u16>,
    ) -> Result<(), String> {
        // A neighbor's routes share their attributes, most of the time with
        // the prefixes next to them.
        let mut encoded: HashMap<(*const AttrSet, Afi), Vec<u8>> = HashMap::new();
        for (prefix, routes) in page {
            let afi = prefix.afi();
            for r in routes {
                let key = (Arc::as_ptr(&r.received), afi);
                if let std::collections::hash_map::Entry::Vacant(v) = encoded.entry(key) {
                    let a = r.received.unpack();
                    v.insert(
                        bgpfc_mrt::attributes(afi, a.next_hop, (&a.attributes(), a.partial))
                            .map_err(|e| format!("a route to {prefix}: {e}"))?,
                    );
                }
            }
            let entries: Vec<NewEntry<'_>> = routes
                .iter()
                .filter_map(|r| {
                    Some(NewEntry {
                        peer: *numbers.get(&r.peer)?,
                        path_id: r.path_id,
                        // NOTE: when a route came is not kept, to keep
                        // routes small.
                        originated: self.at,
                        attributes: encoded.get(&(Arc::as_ptr(&r.received), afi))?,
                    })
                })
                .collect();
            if entries.is_empty() {
                continue;
            }
            bgpfc_mrt::ribs(out, self.at, &mut self.sequence, *prefix, &entries)
                .map_err(|e| format!("{prefix}: {e}"))?;
            self.prefixes += 1;
            self.routes += entries.len();
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "mrt_tests.rs"]
mod tests;
