//! The `bmp-station` blocks: BGP Monitoring Protocol sessions (RFC 7854).
//!
//! A thread for each station connects to it, "active" in the words of RFC
//! 7854 §3.2, and writes what the RIB thread puts into its queue
//! ([`feed`]). The queue is bounded by octets and the RIB thread never waits
//! for it: a station that is too slow loses its session, not messages, and
//! gets everything again on the next one.
//!
//! Implements: RFC 7854 §3.2 (connecting, with backoff), §3.3 (the life of a
//! session), §4.3 to §4.5.

mod feed;

use std::io::{self, Read as _, Write as _};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{
    Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError, channel, sync_channel,
};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use bgpfc_bmp::Termination;
use bgpfc_config::ast::{BmpStation, BmpView};

pub(crate) use feed::Feed;

use crate::messages::RibMsg;

/// Octets that may wait for a station.
const QUEUE_BYTES: usize = 64 << 20;
/// Messages are written together, up to so many octets at a time.
const BATCH: usize = 64 << 10;
/// How long the station's thread waits for something to do before it looks
/// at the connection.
const LOOK_UP: Duration = Duration::from_secs(1);
/// How long a station has to answer a connection attempt.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// RFC 7854 §3.2: "Exponential backoff with a default initial backoff of 30
/// seconds and a maximum of 720 seconds is suggested."
const BACKOFF: Duration = Duration::from_secs(30);
const MAX_BACKOFF: Duration = Duration::from_mins(12);
/// How long bgpfcd waits for the stations' threads as it stops.
const PARTING: Duration = Duration::from_secs(2);
/// A station whose host is gone is found out within two minutes.
const KEEPALIVE: bgpfc_sys::TcpKeepalive = bgpfc_sys::TcpKeepalive {
    idle: Duration::from_secs(60),
    interval: Duration::from_secs(10),
    probes: 6,
};

/// The number of the next session of any station: no two have the same.
static NEXT_SESSION: AtomicU64 = AtomicU64::new(0);

/// What a station asks the RIB thread for, by the number of its session.
#[derive(Debug)]
pub(crate) enum Request {
    /// Everything from now on, with the tables as they are first.
    Subscribe {
        id: u64,
        views: Vec<BmpView>,
        queue: Arc<Queue>,
    },
    /// The next page of the tables.
    More(u64),
    /// A Statistics Report for each peer.
    Statistics(u64),
    /// Nothing more.
    Unsubscribe(u64),
}

/// What waits for a station.
#[derive(Debug)]
enum Event {
    /// A whole BMP message.
    Message(Arc<[u8]>),
    /// The end of a page of a table.
    More,
}

/// The queue of one BMP session.
#[derive(Debug)]
pub(crate) struct Queue {
    tx: Sender<Event>,
    /// Octets that wait.
    octets: AtomicUsize,
    limit: usize,
    /// It was full: from then on it takes nothing.
    overrun: AtomicBool,
}

impl Queue {
    fn new(limit: usize) -> (Arc<Queue>, Receiver<Event>) {
        let (tx, rx) = channel();
        let queue = Queue {
            tx,
            octets: AtomicUsize::new(0),
            limit,
            overrun: AtomicBool::new(false),
        };
        (Arc::new(queue), rx)
    }

    /// Add a message, never waiting. One the queue has no room for ends the
    /// session: a station that missed it would be wrong for good.
    fn put(&self, message: &Arc<[u8]>) {
        if self.overrun() {
            return;
        }
        let len = message.len();
        if self.octets.fetch_add(len, Ordering::Relaxed) + len > self.limit {
            self.overrun.store(true, Ordering::Relaxed);
            return;
        }
        let _ = self.tx.send(Event::Message(Arc::clone(message)));
    }

    fn more(&self) {
        let _ = self.tx.send(Event::More);
    }

    fn overrun(&self) -> bool {
        self.overrun.load(Ordering::Relaxed)
    }
}

/// How `show bmp` finds a station.
#[derive(Clone, Debug)]
pub(crate) struct Report {
    pub(crate) config: BmpStation,
    /// Since when it is connected.
    pub(crate) connected: Option<SystemTime>,
    /// Messages and octets written to it, over all its sessions.
    pub(crate) messages: u64,
    pub(crate) octets: u64,
    /// Octets that wait for it.
    pub(crate) queued: u64,
    /// Sessions ended because it was too slow.
    pub(crate) overruns: u64,
    /// Why there is no session, or why the last one ended.
    pub(crate) error: Option<String>,
}

/// A count as a number of 64 bits.
fn num(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// A station's thread.
struct Running {
    config: BmpStation,
    report: Arc<Mutex<Report>>,
    stop: SyncSender<Termination>,
    thread: JoinHandle<()>,
}

/// The stations, as the coordinator and the control plane have them.
#[derive(Clone)]
pub(crate) struct Bmp {
    rib: SyncSender<RibMsg>,
    running: Arc<Mutex<Vec<Running>>>,
}

impl Bmp {
    pub(crate) fn new(rib: SyncSender<RibMsg>) -> Bmp {
        Bmp {
            rib,
            running: Arc::default(),
        }
    }

    /// Follow the configuration: a station that is no longer in it, or
    /// changed, loses its session, and one that is new gets one.
    pub(crate) fn configure(&self, stations: &[BmpStation]) {
        let Ok(mut running) = self.running.lock() else {
            return;
        };
        running.retain(|r| {
            let same = stations.contains(&r.config);
            if !same {
                let again = stations.iter().any(|s| s.name == r.config.name);
                // RFC 7854 §4.5: "The session might be re-initiated", or not.
                let _ = r.stop.try_send(if again {
                    Termination::Closed
                } else {
                    Termination::PermanentlyClosed
                });
            }
            same
        });
        for config in stations {
            if running.iter().any(|r| r.config == *config) {
                continue;
            }
            match start(config, &self.rib) {
                Ok(r) => running.push(r),
                Err(e) => bgpfc_log::error!(
                    "bmp: cannot start a thread",
                    station = config.name,
                    error = e
                ),
            }
        }
    }

    /// The stations in the order of their names.
    pub(crate) fn report(&self) -> Vec<Report> {
        let mut all: Vec<Report> = self
            .running
            .lock()
            .map(|running| {
                (running.iter())
                    .filter_map(|r| Some(r.report.lock().ok()?.clone()))
                    .collect()
            })
            .unwrap_or_default();
        all.sort_by(|a, b| a.config.name.cmp(&b.config.name));
        all
    }

    /// Say goodbye to every station, as bgpfcd stops.
    pub(crate) fn stop(&self) {
        let Ok(mut running) = self.running.lock() else {
            return;
        };
        let running = std::mem::take(&mut *running);
        for r in &running {
            let _ = r.stop.try_send(Termination::Closed);
        }
        let until = Instant::now() + PARTING;
        while running.iter().any(|r| !r.thread.is_finished()) && Instant::now() < until {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

fn start(config: &BmpStation, rib: &SyncSender<RibMsg>) -> io::Result<Running> {
    let (stop, stopped) = sync_channel(1);
    let report = Arc::new(Mutex::new(Report {
        config: config.clone(),
        connected: None,
        messages: 0,
        octets: 0,
        queued: 0,
        overruns: 0,
        error: None,
    }));
    let mut station = Station {
        config: config.clone(),
        rib: rib.clone(),
        report: Arc::clone(&report),
        stopped,
        limit: QUEUE_BYTES,
    };
    let thread = thread::Builder::new()
        .name(format!("bmp-{}", config.name))
        .spawn(move || station.run())?;
    Ok(Running {
        config: config.clone(),
        report,
        stop,
        thread,
    })
}

/// Why a session ended.
#[derive(Debug)]
enum End {
    /// We are done with the station, for this reason.
    Stopped(Termination),
    /// The station was too slow.
    Overrun,
    /// The station closed the connection, or it failed.
    Failed(String),
}

/// The thread of one station.
struct Station {
    config: BmpStation,
    rib: SyncSender<RibMsg>,
    report: Arc<Mutex<Report>>,
    stopped: Receiver<Termination>,
    /// See [`QUEUE_BYTES`].
    limit: usize,
}

/// How long to wait before the next attempt, after a wait of `last` and a
/// session, if there was one, of `lasted`: one that outlived the wait before
/// it starts the backoff over.
fn backoff(last: Option<Duration>, lasted: Option<Duration>) -> Duration {
    match last {
        Some(last) if lasted.is_none_or(|l| l < last) => (last * 2).min(MAX_BACKOFF),
        _ => BACKOFF,
    }
}

impl Station {
    fn run(&mut self) {
        let mut wait = None;
        loop {
            let (end, lasted) = match self.connect() {
                Ok(stream) => {
                    let since = Instant::now();
                    let end = self.serve(stream);
                    (end, Some(since.elapsed()))
                }
                Err(e) => (End::Failed(e.to_string()), None),
            };
            let error = match end {
                End::Stopped(_) => {
                    bgpfc_log::info!("bmp: session closed", station = self.config.name);
                    return;
                }
                End::Overrun => "the station was too slow".to_owned(),
                End::Failed(e) => e,
            };
            wait = Some(backoff(wait, lasted));
            let wait = wait.unwrap_or(BACKOFF);
            self.failed(&error, lasted.is_some(), wait);
            match self.stopped.recv_timeout(wait) {
                Err(RecvTimeoutError::Timeout) => {}
                _ => return,
            }
        }
    }

    /// Say why there is no session, once for each reason.
    fn failed(&self, error: &str, was_up: bool, wait: Duration) {
        let Ok(mut r) = self.report.lock() else {
            return;
        };
        r.connected = None;
        r.queued = 0;
        let known = !was_up && r.error.as_deref() == Some(error);
        r.error = Some(error.to_owned());
        let level = if known {
            bgpfc_log::Level::Debug
        } else {
            bgpfc_log::Level::Warn
        };
        let msg = if was_up {
            "bmp: session lost"
        } else {
            "bmp: cannot connect"
        };
        crate::rib::log_line(
            level,
            msg,
            &[
                ("station", self.config.name.clone()),
                ("address", self.config.address.to_string()),
                ("error", error.to_owned()),
                ("retry_in", wait.as_secs().to_string()),
            ],
        );
    }

    fn connect(&self) -> io::Result<TcpStream> {
        let stream = TcpStream::connect_timeout(&self.config.address, CONNECT_TIMEOUT)?;
        // Nothing is lost if either fails.
        let _ = bgpfc_sys::set_tcp_keepalive(&stream, KEEPALIVE);
        let _ = stream.set_nodelay(true);
        stream.set_write_timeout(Some(LOOK_UP))?;
        stream.set_read_timeout(Some(Duration::from_millis(1)))?;
        Ok(stream)
    }

    /// A session, from its Initiation to its end.
    fn serve(&self, stream: TcpStream) -> End {
        let (queue, events) = Queue::new(self.limit);
        let mut link = Link {
            stream,
            queue: Arc::clone(&queue),
            whole: true,
        };
        bgpfc_log::info!(
            "bmp: connected",
            station = self.config.name,
            address = self.config.address
        );
        if let Ok(mut r) = self.report.lock() {
            r.connected = Some(SystemTime::now());
            r.error = None;
        }
        let id = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
        let end = self.session(id, &mut link, &events);
        let _ = self.rib.send(RibMsg::Bmp(Request::Unsubscribe(id)));
        // RFC 7854 §4.5: the reason, then the end. In the middle of a
        // message the station could not read it.
        let reason = match &end {
            End::Stopped(reason) => Some(*reason),
            End::Overrun => {
                if let Ok(mut r) = self.report.lock() {
                    r.overruns += 1;
                }
                Some(Termination::OutOfResources)
            }
            End::Failed(_) => None,
        };
        if let Some(reason) = reason.filter(|_| link.whole) {
            let mut m = Vec::new();
            bgpfc_bmp::termination(&mut m, reason);
            let _ = link.stream.write_all(&m);
        }
        end
    }

    fn session(&self, id: u64, link: &mut Link, events: &Receiver<Event>) -> End {
        // RFC 7854 §3.3: "It MUST begin by sending an Initiation message."
        let mut hello = Vec::new();
        bgpfc_bmp::initiation(&mut hello, &sys_descr(), &sys_name());
        if let Err(end) = self.write(link, &hello, 1) {
            return end;
        }
        let subscribe = Request::Subscribe {
            id,
            views: self.config.monitor.clone(),
            queue: Arc::clone(&link.queue),
        };
        if self.rib.send(RibMsg::Bmp(subscribe)).is_err() {
            return End::Failed("the rib thread is gone".to_owned());
        }
        let every = match self.config.statistics_interval {
            0 => None,
            n => Some(Duration::from_secs(n.into())),
        };
        let mut report_at = every.map(|e| Instant::now() + e);
        let mut looked = Instant::now();
        loop {
            match self.stopped.try_recv() {
                Err(TryRecvError::Empty) => {}
                stopped => return End::Stopped(stopped.unwrap_or(Termination::Closed)),
            }
            if link.queue.overrun() {
                return End::Overrun;
            }
            if looked.elapsed() >= LOOK_UP {
                looked = Instant::now();
                if let Err(e) = link.look() {
                    return End::Failed(e.to_string());
                }
            }
            if let (Some(at), Some(every)) = (report_at, every)
                && at <= Instant::now()
            {
                report_at = Some(Instant::now() + every);
                let _ = self.rib.send(RibMsg::Bmp(Request::Statistics(id)));
            }
            let Ok(event) = events.recv_timeout(LOOK_UP) else {
                continue;
            };
            if let Err(end) = self.pass_on(id, link, event, events) {
                return end;
            }
        }
    }

    /// Write `event` and what waits behind it, as much as goes together.
    fn pass_on(
        &self,
        id: u64,
        link: &mut Link,
        event: Event,
        events: &Receiver<Event>,
    ) -> Result<(), End> {
        let mut buffer = Vec::new();
        let mut messages = 0;
        let mut more = false;
        let mut next = Some(event);
        while let Some(event) = next {
            match event {
                Event::Message(m) => {
                    link.queue.octets.fetch_sub(m.len(), Ordering::Relaxed);
                    buffer.extend_from_slice(&m);
                    messages += 1;
                }
                Event::More => more = true,
            }
            next = if buffer.len() < BATCH && !more {
                events.try_recv().ok()
            } else {
                None
            };
        }
        self.write(link, &buffer, messages)?;
        if more {
            let _ = self.rib.send(RibMsg::Bmp(Request::More(id)));
        }
        Ok(())
    }

    /// Write whole messages, waiting for a slow station as long as its queue
    /// holds and nobody asks us to stop.
    fn write(&self, link: &mut Link, mut octets: &[u8], messages: u64) -> Result<(), End> {
        let all = octets.len();
        while !octets.is_empty() {
            match link.stream.write(octets) {
                Ok(0) => return Err(End::Failed("connection closed".to_owned())),
                Ok(n) => {
                    octets = &octets[n..];
                    link.whole = octets.is_empty();
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if link.queue.overrun() {
                        return Err(End::Overrun);
                    }
                    if let Ok(reason) = self.stopped.try_recv() {
                        return Err(End::Stopped(reason));
                    }
                }
                Err(e) => return Err(End::Failed(e.to_string())),
            }
        }
        if let Ok(mut r) = self.report.lock() {
            r.messages += messages;
            r.octets += num(all);
            r.queued = num(link.queue.octets.load(Ordering::Relaxed));
        }
        Ok(())
    }
}

/// The connection of a session.
struct Link {
    stream: TcpStream,
    queue: Arc<Queue>,
    /// What was written so far ends with a whole message.
    whole: bool,
}

impl Link {
    /// Whether the station is still there. It has nothing to say: "No BMP message
    /// is ever sent from the monitoring station to the monitored router" (RFC
    /// 7854 §3.2), so what comes is thrown away.
    fn look(&mut self) -> io::Result<()> {
        let mut nothing = [0; 4096];
        match self.stream.read(&mut nothing) {
            Ok(0) => Err(io::Error::other("the station closed the connection")),
            Ok(_) => Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

/// RFC 1213, sysDescr: "the full name and version identification of the
/// system's hardware type, software operating-system, and networking
/// software", as far as we know it.
fn sys_descr() -> String {
    format!(
        "bgpfc {} ({} {})",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

/// RFC 1213, sysName: the host's name.
fn sys_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map_or_else(|_| "unknown".to_owned(), |s| s.trim().to_owned())
}

/// A connection for the tests of other modules.
#[cfg(test)]
pub(crate) fn transport() -> bgpfc_bmp::Session {
    let id = bgpfc_wire::types::RouterId::new(1).expect("not zero");
    let open = feed::open_of(bgpfc_wire::types::Asn(65_000), id);
    bgpfc_bmp::Session {
        local: std::net::Ipv4Addr::new(192, 0, 2, 254).into(),
        local_port: 179,
        remote_port: 1025,
        sent_open: open.clone(),
        received_open: open,
    }
}

#[cfg(test)]
mod tests;
