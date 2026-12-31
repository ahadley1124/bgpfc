//! One thread per configured neighbour: owns the TCP connection and the
//! peer's FSM, turns bytes and timers into events, and executes the
//! actions the FSM returns (AGENTS.md §3).
//!
//! Implements: RFC 4271 §1, §4.5 (a NOTIFICATION is delivered before the TCP
//! connection is closed), §6.8 (collision resolution between this peer's two
//! connections), §8.2.1 (one FSM per connection; a second connection is
//! tracked until its OPEN), §8.2.2 (Idle refuses connections); RFC 4760 §7
//! (AFI/SAFI disable is reported to the RIB, the session kept); RFC 7606
//! §6 (a malformed UPDATE is logged whole, see `malformed`); RFC 2918
//! §4 (ROUTE-REFRESH for an unadvertised family is ignored); RFC 9003 §2
//! (a received Shutdown Communication is logged); RFC 4724 §2, §4.2, §5 and
//! RFC 8538 §4 (the End-of-RIB marker goes to the RIB, a session that ends
//! gracefully leaves its routes there as stale ones, and a connection from a
//! peer that restarted replaces the established session); RFC 7313 §3.2,
//! §4, §5 (the Message Subtype of a ROUTE-REFRESH is read only on a session
//! with Enhanced Route Refresh, where a `BoRR` and an `EoRR` go to the RIB, an
//! unknown subtype is ignored and logged, and a wrong length is a
//! ROUTE-REFRESH Message Error).
//!
//! Its own connections go out with the neighbor's TTL and from its
//! `local-address` (`bgpfc_sys::TcpConnect`); a connection that fails, or
//! closes with a socket error before the session is up, is kept as the
//! peer's last error, logged at warn when it differs from the one before,
//! with a hint when TTL 1 is the likely cause (`docs/config.md`,
//! "Neighbors").

use std::io;
use std::net::{IpAddr, Shutdown, TcpStream};
use std::num::NonZeroU8;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, SyncSender, TrySendError, channel, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bgpfc_bmp::Down;
use bgpfc_fsm::{Action, Event, Fsm, SendHoldTime, Session, State, TimerKind};
use bgpfc_log::Level;
use bgpfc_wire::attribute::PathAttribute;
use bgpfc_wire::bgpsec::SignedFamilies;
use bgpfc_wire::capability::Capability;
use bgpfc_wire::error::{CeaseSubcode, DecodeError, ErrorCode, OpenSubcode};
use bgpfc_wire::header::{
    HEADER_LEN, MAX_EXTENDED_MESSAGE_LEN, MAX_MESSAGE_LEN, MessageType, frame,
};
use bgpfc_wire::keepalive::KEEPALIVE;
use bgpfc_wire::notification::{NotificationMessage, max_data_len};
use bgpfc_wire::open::OpenMessage;
use bgpfc_wire::orf::{Change, FilterMessage, PrefixEntry, When};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::role::Role;
use bgpfc_wire::route_refresh::{ROUTE_REFRESH_LEN, RefreshSubtype, RouteRefreshMessage};
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::{
    DecodeContext, DecodedUpdate, ExternalLocalPref, NextHops, PeerKind, UpdateError, UpdateMessage,
};

use crate::auth::PeerAuth;
use crate::bfd::Bfd;
use crate::bgpsec::Signing;
use crate::cores::{self, Joint};
use crate::drain::Drain;
use crate::ended::Ended;
use crate::link::{Loss, Watch};
use crate::malformed::Malformed;
use crate::messages::PrefixLimitHit;
use crate::messages::{
    Bodies, ConnId, Inbound, Initiator, NeighborSettings, PeerInput, PeerReport, RibMsg,
};
use crate::outbox::Sending;
use crate::reader;
use crate::restart::RestartState;
use crate::seat::{Ear, Seat};
use crate::spent::{Spent, WayBack};

/// How long an outgoing TCP connect may take; RFC 4271 §8.2.2 asks the
/// `ConnectRetryTime` to leave room for it, and 120 s does.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a NOTIFICATION waits for a neighbor that takes nothing, behind what it has not
/// taken yet: the connection is closed after that without it (RFC 9687 §4.3 has it so for
/// one that has not read for long: "the NOTIFICATION message can't be sent").
const LAST_WORDS: Duration = Duration::from_secs(1);

/// How soon to try again to write what a neighbor did not take, first and at the most.
const TRY_AGAIN: (Duration, Duration) = (Duration::from_millis(1), Duration::from_millis(50));

/// How long a neighbor whose thread panicked stays without a session: a
/// message that brought the panic about may well come again.
const PANIC_PAUSE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });

/// How long a dynamic neighbor stays in one state on the way to a session
/// before it can go. A connection that comes to nothing takes a place for
/// as long.
const UNUSED: Duration = Duration::from_secs(60);

/// Inputs a peer thread will queue before its producers block. One can be all the
/// UPDATEs of a read.
const INPUT_QUEUE: usize = 16;

/// How long the connection of an Established session stays open after the
/// NOTIFICATION that ends it, for the neighbor to read the NOTIFICATION
/// and close first; see [`Linger`].
const NOTIFICATION_LINGER: Duration = Duration::from_secs(3);

/// Octets of UPDATEs that wait for a peer thread to write them when the peer counts as
/// behind: from then on it is told of the latest of each route alone, once it has read them
/// (AGENTS.md §3, backpressure; `bgpfc-rib`, `behind.rs`). Room for two full tables of UPDATEs
/// (7.4 MB for a million IPv4 prefixes), which another peer's table load can produce faster
/// than a peer reads.
const BEHIND_ABOVE: usize = 16 << 20;

/// How many may wait at all. What still comes for a peer that is behind is what is withdrawn,
/// once for each destination, and the rest of what was being done: should that be more, its
/// session is reset, for nothing is dropped silently.
const OUTBOX_BYTES: usize = 3 * BEHIND_ABOVE;

/// How little of that a peer has waiting when it is sent the next page of a
/// table, so that there is always something to write and most of the room is
/// left for what changes meanwhile.
const ROOM_BELOW: usize = 1 << 20;

/// How many octets of UPDATEs are written at once, about: a system call takes longer
/// than copying a few of them.
const WRITE_AT_ONCE: usize = 1 << 16;

/// Address Prefix filters by family (RFC 5292).
pub(crate) type Filters = Vec<(AddressFamily, Vec<PrefixEntry>)>;

/// What the daemon knows about one neighbour.
#[derive(Clone, Debug)]
pub(crate) struct PeerConfig {
    /// The neighbour's address.
    pub(crate) addr: IpAddr,
    /// TCP port to connect to (179 unless testing).
    pub(crate) port: u16,
    /// FSM configuration.
    pub(crate) fsm: bgpfc_fsm::Config,
    /// Accept `AS_SET` in UPDATEs (RFC 9774 §3 override).
    pub(crate) allow_as_set: bool,
    /// The subcodes of a Cease from it after which it stays down until a command starts it;
    /// none is any of them.
    pub(crate) disable_after: Option<Vec<u8>>,
    /// The TTL every segment to the neighbor is sent with, on our
    /// connections and on accepted ones; `None` keeps the system's.
    pub(crate) ttl: Option<NonZeroU8>,
    /// `ttl-security`: the lowest TTL a segment from the neighbor is taken
    /// with (RFC 5082 §3); `None` takes any.
    pub(crate) min_ttl: Option<NonZeroU8>,
    /// What of the link that its session goes over ends it.
    pub(crate) watch: Watch,
    /// `local-address`: our connections are bound to it, and accepted
    /// ones to another local address refused.
    pub(crate) local: Option<IpAddr>,
    /// The interface of the VRF that our connections are made in.
    pub(crate) device: Option<String>,
    /// Whether `local` may be an address that the host does not have (`free bind`).
    pub(crate) free_bind: bool,
    /// `password-file` or `tcp-ao`: the keys its sessions are signed with.
    pub(crate) auth: Option<PeerAuth>,
    /// An external neighbor without `multihop`, sent TTL 1: one that
    /// cannot be reached may simply be more than one hop away, which the
    /// log then says.
    pub(crate) single_hop: bool,
    /// The filters it is asked to put on what it sends (RFC 5291).
    pub(crate) filters: Filters,
    /// The settings the RIB needs of it.
    pub(crate) settings: NeighborSettings,
}

/// Who waits for a peer thread to say how it does.
type Asked = Arc<Mutex<Vec<SyncSender<PeerReport>>>>;

/// How other threads reach a peer thread.
#[derive(Clone, Debug)]
pub(crate) struct PeerHandle {
    /// The neighbour's address.
    pub(crate) addr: IpAddr,
    /// Its input queue.
    pub(crate) tx: SyncSender<PeerInput>,
    /// The TTL the listener sets on a connection from the neighbor
    /// ([`PeerConfig::ttl`]).
    pub(crate) ttl: Option<NonZeroU8>,
    /// The lowest TTL the listener takes a connection from the neighbor
    /// with ([`PeerConfig::min_ttl`]).
    pub(crate) min_ttl: Option<NonZeroU8>,
    /// The only local address the listener takes a connection from the
    /// neighbor on ([`PeerConfig::local`]).
    pub(crate) local: Option<IpAddr>,
    /// The interface of the VRF that it is in ([`PeerConfig::device`]).
    pub(crate) device: Option<Arc<str>>,
    /// The keys a connection from the neighbor is signed with
    /// ([`PeerConfig::auth`]).
    pub(crate) auth: Option<PeerAuth>,
    /// The prefix of the `dynamic-neighbors` block it comes from.
    pub(crate) range: Option<Prefix>,
    /// See [`PeerHandle::unused_from`].
    unused: Arc<Mutex<Option<Instant>>>,
    /// TCP-AO keys a reload changed, for the peer thread to give the running
    /// session after its current input: here and not in the queue, which may
    /// be full.
    new_auth: Arc<Mutex<Option<PeerAuth>>>,
    /// Filters to send from now on ([`PeerHandle::set_filters`]), likewise.
    new_filters: Arc<Mutex<Option<Filters>>>,
    /// UPDATEs for the peer, from the RIB thread: see [`Outbox`].
    outbox: Sender<(u64, Sending)>,
    /// Where the peer is, to be written to at once.
    seat: Arc<Seat>,
    /// Shared with the peer thread.
    state: Arc<Outbox>,
    /// Set by the RIB thread when the peer exceeded a prefix limit and
    /// [`PeerInput::PrefixLimit`] did not fit in the full queue: the peer
    /// thread, busy with what fills it, ends the session after its
    /// current input (RFC 4271 §6.7), with the right Cease rather than
    /// the overrun's.
    pub(crate) prefix_limit: Arc<Mutex<Option<PrefixLimitHit>>>,
    /// Families the RIB thread asks the peer for again, when
    /// [`PeerInput::RequestRoutes`] did not fit in the full queue: the
    /// peer thread sends their ROUTE-REFRESH after its current input (RFC
    /// 2918 §4), as it ends the session for [`PeerHandle::prefix_limit`].
    pub(crate) refresh: Arc<Mutex<Vec<AddressFamily>>>,
    /// See [`PeerHandle::watch`].
    watch: Watch,
    /// See [`PeerHandle::path_failed`].
    path_failure: Arc<Mutex<Option<Failure>>>,
    /// See [`PeerHandle::ask`].
    asked: Asked,
    /// See [`PeerHandle::brief`].
    brief: Arc<Mutex<Brief>>,
}

/// What a list of all neighbors says of one, which its thread leaves here whenever it
/// changes: with thousands of them, asking each would take longer than all else.
#[derive(Clone, Debug)]
pub(crate) struct Brief {
    /// The FSM's state, and since when.
    pub(crate) state: State,
    pub(crate) since: Instant,
    /// Where its graceful shutdown stands.
    pub(crate) drain: Drain,
    /// As in [`PeerReport`].
    pub(crate) admin_down: bool,
    pub(crate) restart_limit_reached: bool,
    /// The neighbor's AS.
    pub(crate) remote_as: Asn,
    /// The neighbor's BGP Identifier, with a session.
    pub(crate) router_id: Option<RouterId>,
    /// The last error of a connection, and when it was.
    pub(crate) last_error: Option<(String, Instant)>,
    /// Why the last session ended.
    pub(crate) ended: Option<Ended>,
}

impl Brief {
    fn new(remote_as: Asn, now: Instant) -> Brief {
        Brief {
            state: State::Idle,
            since: now,
            drain: Drain::Off,
            admin_down: false,
            restart_limit_reached: false,
            remote_as,
            router_id: None,
            last_error: None,
            ended: None,
        }
    }
}

/// UPDATEs the RIB thread has encoded and the peer thread has not written
/// yet travel apart from the input queue. That queue is full whenever the
/// peer sends a table (its reader fills it), and a route the RIB sends
/// the peer meanwhile must not find it full. They are bounded by octets
/// rather than by messages: one entry can be a whole table (the initial
/// Adj-RIB-Out, RFC 2918 refresh).
#[derive(Debug, Default)]
struct Outbox {
    /// The number of the session: what is of another is not sent.
    session: AtomicU64,
    /// Octets queued.
    queued: AtomicUsize,
    /// Set when UPDATEs had to be dropped: the peer thread resets the
    /// session rather than leave the peer with a partial view (AGENTS.md
    /// §3, backpressure).
    overrun: AtomicBool,
    /// The peer is behind by what waits: said once, until it has read that.
    behind: AtomicBool,
    /// The RIB thread waits for room: the peer thread says when there is
    /// ([`RibMsg::Room`]).
    awaited: AtomicBool,
}

/// Octets that a RIB thread writes itself at the most: a few UPDATEs, not a page of a table,
/// which takes the kernel longer to copy than a thread to wake.
const AT_ONCE: usize = 1 << 12;

/// Why UPDATEs were not queued.
#[derive(Debug)]
pub(crate) enum SendError {
    /// The peer is too far behind; its session will be reset.
    Overrun,
    /// The peer thread has ended.
    Gone,
}

impl PeerHandle {
    /// A handle on the input queue `tx` alone, with no peer thread behind
    /// it, for tests that watch what a peer is told.
    #[cfg(test)]
    pub(crate) fn on(addr: IpAddr, tx: SyncSender<PeerInput>) -> PeerHandle {
        PeerHandle {
            seat: Arc::default(),
            addr,
            tx,
            ttl: None,
            min_ttl: None,
            local: None,
            device: None,
            auth: None,
            range: None,
            unused: Arc::default(),
            new_auth: Arc::default(),
            new_filters: Arc::default(),
            outbox: channel().0,
            state: Arc::default(),
            prefix_limit: Arc::default(),
            refresh: Arc::default(),
            path_failure: Arc::default(),
            watch: Watch::default(),
            asked: Arc::default(),
            brief: Arc::new(Mutex::new(Brief::new(Asn(0), Instant::now()))),
        }
    }

    /// How the neighbor does, without waiting for its thread, which may be busy: as it was
    /// when that last had nothing to do.
    pub(crate) fn brief(&self) -> Brief {
        let brief = self.brief.lock();
        brief
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Have the peer thread say how it does. Asked for here if the queue is
    /// full, as it is while the peer sends a table or the RIB has much to send
    /// it, for the thread to answer after its current input.
    pub(crate) fn ask(&self, reply: SyncSender<PeerReport>) {
        let Err(TrySendError::Full(PeerInput::Report(reply))) =
            self.tx.try_send(PeerInput::Report(reply))
        else {
            return;
        };
        if let Ok(mut asked) = self.asked.lock() {
            asked.push(reply);
        }
        // A wake-up; a thread whose queue is full is awake.
        let _ = self.tx.try_send(PeerInput::Updates);
    }

    /// The handle of a neighbor from the `dynamic-neighbors` for `range`.
    pub(crate) fn in_range(self, range: Option<Prefix>) -> PeerHandle {
        PeerHandle { range, ..self }
    }

    /// When a dynamic neighbor that has no session until then can go: `None`
    /// while it has one, or is kept from having one, by a pause after a
    /// failure (RFC 4271 §8.1.1, `IdleHoldTimer`) or the restart limit (RFC
    /// 4486 §4), which must not end with the neighbor's going.
    pub(crate) fn unused_from(&self) -> Option<Instant> {
        self.unused.lock().ok().and_then(|at| *at)
    }

    /// Say that the neighbor can go from `at` on.
    #[cfg(test)]
    pub(crate) fn set_unused(&self, at: Instant) {
        *self.unused.lock().unwrap() = Some(at);
    }

    /// BFD says that the path to the neighbor has failed, and why: its
    /// session, if there is one, ends (RFC 5882 §4.2). Said here and not in
    /// the queue, which may be full.
    pub(crate) fn path_failed(&self, why: String) {
        self.failed(Failure::Bfd(why));
    }

    /// The link that the session goes over has failed: it ends.
    pub(crate) fn link_failed(&self, loss: Loss) {
        self.failed(Failure::Link(loss));
    }

    /// What of its link ends the session.
    pub(crate) fn watch(&self) -> Watch {
        self.watch
    }

    fn failed(&self, why: Failure) {
        if let Ok(mut failure) = self.path_failure.lock() {
            *failure = Some(why);
        }
        // A wake-up; a thread whose queue is full is awake.
        let _ = self.tx.try_send(PeerInput::Updates);
    }

    /// Why the path failed, if BFD said so and the peer thread has not seen
    /// it.
    #[cfg(test)]
    pub(crate) fn path_failure(&self) -> Option<String> {
        match self.path_failure.lock().unwrap().take()? {
            Failure::Bfd(why) => Some(why),
            Failure::Link(loss) => Some(loss.as_str().to_owned()),
        }
    }

    /// Sign the neighbor's sessions with the keys of `auth`, the running one
    /// included ([`crate::auth::Change::Keys`]).
    pub(crate) fn rekey(&mut self, auth: PeerAuth) {
        self.auth = Some(auth.clone());
        if let Ok(mut new) = self.new_auth.lock() {
            *new = Some(auth);
        }
        // A wake-up; a thread whose queue is full is awake.
        let _ = self.tx.try_send(PeerInput::Updates);
    }

    /// Ask the peer for the routes of these filters from now on, on the running
    /// session (RFC 5291 §6).
    pub(crate) fn set_filters(&self, filters: Filters) {
        if let Ok(mut new) = self.new_filters.lock() {
            *new = Some(filters);
        }
        let _ = self.tx.try_send(PeerInput::Updates);
    }

    /// Whether the peer has room for the next page of a table. If not, the RIB
    /// thread is told when it has.
    pub(crate) fn has_room(&self) -> bool {
        let room = || self.state.queued.load(Ordering::SeqCst) < ROOM_BELOW;
        if room() {
            return true;
        }
        self.state.awaited.store(true, Ordering::SeqCst);
        // It may have written the last of it meanwhile, and seen nobody
        // waiting. Others that have a part of the table may wait as well: it still tells
        // everyone the next time.
        room()
    }

    /// Queue UPDATEs for the peer thread to write, and say whether the peer is behind by now:
    /// in order, in the session with the number
    /// `session` ([`Joint::session`](crate::cores::Joint)) and in no later one, which begins
    /// with what there is then. Never blocks the caller (a RIB thread), which writes them itself
    /// if they are few, nothing waits before them, and it has the time for that: `at_once` is
    /// for how many peers more.
    ///
    /// # Errors
    /// [`SendError::Overrun`] when more than [`OUTBOX_BYTES`] already
    /// wait: the UPDATEs are dropped and the session is reset. Whatever
    /// its size, a batch is taken when nothing waits.
    pub(crate) fn send_updates(
        &self,
        session: u64,
        sending: Sending,
        at_once: &mut usize,
    ) -> Result<bool, SendError> {
        let is_over = self.state.session.load(Ordering::SeqCst) != session;
        if is_over || self.state.overrun.load(Ordering::Relaxed) {
            // Said already: the session is about to end, or has, and these are of it.
            return Ok(false);
        }
        let octets = sending.octets();
        // The peer thread subtracts, and only the RIB threads add: what they do at the same
        // time may go beyond the bound by that much.
        let queued = self.state.queued.load(Ordering::Relaxed);
        let result = if queued > 0 && queued + octets > OUTBOX_BYTES {
            self.state.overrun.store(true, Ordering::Relaxed);
            Err(SendError::Overrun)
        } else {
            self.state.queued.fetch_add(octets, Ordering::Relaxed);
            let sent = self.outbox.send((session, sending));
            let is_behind = queued + octets > BEHIND_ABOVE;
            if is_behind && !self.state.behind.swap(true, Ordering::SeqCst) {
                bgpfc_log::warn!(
                    "rib: a neighbor is behind with reading, and is sent the latest of each route \
                     once it has read what waits",
                    peer = self.addr,
                    octets = queued + octets
                );
            }
            sent.map(|()| is_behind).map_err(|_| SendError::Gone)
        };
        if queued == 0 && octets <= AT_ONCE && *at_once > 0 && result.is_ok() {
            *at_once -= 1;
            if self.seat.write_at_once() {
                return result;
            }
        }
        // A wake-up for a thread waiting on its input queue. When the
        // queue is full the thread is busy, and it looks at the outbox
        // after every input.
        let _ = self.tx.try_send(PeerInput::Updates);
        result
    }
}

struct Conn {
    id: ConnId,
    stream: TcpStream,
    /// Whether its reader takes messages of more than 4096 octets.
    extended: Arc<AtomicBool>,
    initiator: Initiator,
    /// Our address on it.
    local: Option<IpAddr>,
    /// The two ports, ours first.
    ports: (u16, u16),
    /// The OPENs sent and received on it, framed.
    sent_open: Vec<u8>,
    received_open: Vec<u8>,
    /// What is still to be written on it, before anything else is: the neighbor did not take
    /// it at once. The thread does not wait for that, so that it goes on dealing with what the
    /// neighbor sends: two that send each other a table and read nothing meanwhile would
    /// wait for each other.
    unsent: Unsent,
    /// Whether BFD says that its path has failed: nothing waits to be
    /// written then.
    path_failed: bool,
    /// Whether the session came up on it: a socket error it closes with
    /// before then is the peer's last error.
    up: bool,
}

/// Whether the connection of `session`, which ends with our NOTIFICATION, waits for the neighbor
/// to close it. Only for a neighbor with Graceful Restart, on both sides, is there a difference
/// between the NOTIFICATION and a failure of the transport (RFC 4724 §4.2).
fn lingers_after_notification(session: &Session) -> bool {
    (session.restart.as_ref()).is_some_and(|r| r.peer.is_some())
}

/// What a neighbor has not taken yet.
#[derive(Default)]
struct Unsent {
    /// The octets, of which those before `at` have been written.
    octets: Vec<u8>,
    at: usize,
    /// How much of the outbox they count for ([`Outbox::queued`]).
    counted: usize,
    /// When to try again, and how long after that once more.
    again: Option<(Instant, Duration)>,
}

impl Unsent {
    fn left(&self) -> &[u8] {
        self.octets.get(self.at..).unwrap_or_default()
    }

    /// `written` octets of it are gone; whether that is all.
    fn advance(&mut self, written: usize) -> bool {
        self.at += written;
        let done = self.at >= self.octets.len();
        if done {
            self.at = 0;
            // One page of a table is kept no longer than it has to be.
            self.octets = Vec::new();
            self.again = None;
        }
        done
    }
}

/// A connection a NOTIFICATION was written on, kept open until the
/// neighbor closes it or `until` passes.
///
/// RFC 4271 §4.5 closes the connection after a NOTIFICATION, and RFC 4724
/// §4.2 has a neighbor that sees the TCP connection fail keep our routes
/// where it would delete them on a NOTIFICATION. Closing at once puts the
/// FIN right behind the NOTIFICATION, and a neighbor that reads both in
/// one go may take the end for a failure of the transport: the Hard Reset
/// of RFC 8538 §3.2, which exists to have the routes deleted, is then
/// lost. The neighbor closes when it has processed the NOTIFICATION
/// (RFC 4271 §6), so waiting for that close delivers the NOTIFICATION
/// as such. A reader thread goes on reading the connection and reports its
/// end, which is also what keeps unread data from turning our close into
/// a reset.
///
/// NOTE(interop): FRR 8.4 reads the NOTIFICATION and the FIN in one pass
/// of its I/O thread under load, queues the connection closing for its main
/// thread and never processes the NOTIFICATION behind it: it keeps the
/// routes for its restart time after a Hard Reset that came with the FIN.
struct Linger {
    id: ConnId,
    stream: TcpStream,
    until: Instant,
}

/// One neighbour's thread state.
pub(crate) struct Peer {
    cfg: PeerConfig,
    fsm: Fsm,
    /// Its thread has it once that runs.
    rx: Option<Receiver<PeerInput>>,
    tx: SyncSender<PeerInput>,
    seat: Arc<Seat>,
    /// Until when its thread sleeps if nobody wakes it.
    pub(crate) sleeps_until: Instant,
    pub(crate) course: Course,
    /// What the RIB thread is to hear at the end of the turn: that there is room.
    to_say: Option<RibMsg>,
    /// What it has told the RIB that waits in front of the hub.
    waiting: Arc<AtomicUsize>,
    rib: SyncSender<RibMsg>,
    /// The connection the FSM runs on.
    conn: Option<Conn>,
    /// A second connection, tracked until its OPEN arrives (RFC 4271
    /// §8.2.2 OpenSent/OpenConfirm) and then resolved per §6.8.
    pending: Option<Conn>,
    /// The connection of the session that just ended with a NOTIFICATION
    /// of ours, while it waits for the neighbor to close it.
    lingering: Option<Linger>,
    /// An outgoing connection the FSM asked for while `lingering`: made
    /// once the old connection is gone, so that the neighbor has dealt
    /// with the old session when the new OPEN reaches it (RFC 4271 §6.8
    /// would otherwise have it resolve a collision with a session that is
    /// ending).
    connect_waits: bool,
    next_conn: ConnId,
    attempt: u64,
    session: Option<Session>,
    write_failed: bool,
    outbox: Receiver<(u64, Sending)>,
    outbox_state: Arc<Outbox>,
    prefix_limit: Arc<Mutex<Option<PrefixLimitHit>>>,
    refresh: Arc<Mutex<Vec<AddressFamily>>>,
    /// See [`PeerHandle::path_failed`].
    path_failure: Arc<Mutex<Option<Failure>>>,
    /// See [`PeerHandle::ask`].
    asked: Asked,
    /// See [`PeerHandle::brief`].
    brief: Arc<Mutex<Brief>>,
    /// The BFD thread, to be told of each session.
    bfd: Option<Bfd>,
    /// The log of the `mrt` block.
    mrt: Option<Arc<crate::mrt::Log>>,
    /// The keys of signed paths.
    signing: Option<Arc<Signing>>,
    /// See [`PeerHandle::unused_from`].
    unused: Arc<Mutex<Option<Instant>>>,
    /// How long the RIB keeps the routes of the last session for the next
    /// one (RFC 4724 §4.2).
    kept_until: Option<Instant>,
    /// What the next OPEN says of a restart, kept by the FIB and RIB
    /// threads (RFC 4724 §3).
    /// See [`PeerHandle::rekey`].
    new_filters: Arc<Mutex<Option<Filters>>>,
    new_auth: Arc<Mutex<Option<PeerAuth>>>,
    restart: Arc<RestartState>,
    /// Where the neighbor's graceful shutdown stands (RFC 8326).
    drain: Drain,
    /// When to feed the FSM the `ManualStart` it begins with: at once, or
    /// after a panic once [`PANIC_PAUSE`] is over.
    start_at: Option<Instant>,
    /// When the FSM last changed state.
    state_since: Instant,
    /// The last connection error, and when it happened: a failed
    /// connect, or a socket error a connection closed with before the
    /// session came up on it. Cleared when a session comes up.
    last_error: Option<(String, Instant)>,
    /// Why the last session ended, until another is up.
    ended: Option<Ended>,
    /// The last shutdown communication of the neighbor (RFC 9003), until a command
    /// starts the session again.
    message: Option<String>,
    /// The log has said that the session brings a metric it is not to.
    aigp_said: bool,
    updates_in: u64,
    /// UPDATEs for the RIB thread, while several are handled one after the other.
    bundle: Option<Vec<RibMsg>>,
    /// Those that the RIB threads are done with, to be freed here, and the way they come
    /// (`crate::spent`).
    spent: Receiver<Vec<Spent>>,
    back: WayBack,
    updates_out: u64,
    /// The malformed ones among `updates_in` (RFC 7606 §6).
    malformed: Malformed,
    #[cfg(feature = "profiling")]
    open_timer: crate::profiling::OpenTimer,
}

/// Why the path to a neighbor is of no use.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Failure {
    /// BFD says so, for this reason.
    Bfd(String),
    /// The link that it goes over has failed.
    Link(Loss),
}

/// What is to become of a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Course {
    /// It goes on.
    On,
    /// A panic has left it half changed: it begins anew.
    Broken,
    /// bgpfcd ends its thread.
    Ends,
}

/// Prepare a peer: its handle can go into the peer table before the
/// thread runs (listeners bind and privileges drop in between).
pub(crate) fn prepare(
    cfg: PeerConfig,
    rib: SyncSender<RibMsg>,
    restart: Arc<RestartState>,
) -> (PeerHandle, Peer) {
    let (tx, rx) = sync_channel(INPUT_QUEUE);
    // Unbounded in entries: send_updates bounds it by octets.
    let (outbox_tx, outbox) = channel();
    let state = Arc::new(Outbox::default());
    let prefix_limit = Arc::new(Mutex::new(None));
    let refresh = Arc::default();
    let new_auth = Arc::default();
    let new_filters = Arc::default();
    let path_failure = Arc::default();
    let asked = Asked::default();
    let unused = Arc::default();
    let brief = Brief::new(cfg.fsm.remote_as, Instant::now());
    let (back, spent) = WayBack::to(tx.clone());
    let brief = Arc::new(Mutex::new(brief));
    let seat = Arc::<Seat>::default();
    let handle = PeerHandle {
        seat: Arc::clone(&seat),
        addr: cfg.addr,
        tx: tx.clone(),
        ttl: cfg.ttl,
        min_ttl: cfg.min_ttl,
        local: cfg.local,
        device: cfg.device.as_deref().map(Into::into),
        auth: cfg.auth.clone(),
        range: None,
        unused: Arc::clone(&unused),
        new_auth: Arc::clone(&new_auth),
        new_filters: Arc::clone(&new_filters),
        outbox: outbox_tx,
        state: Arc::clone(&state),
        prefix_limit: Arc::clone(&prefix_limit),
        refresh: Arc::clone(&refresh),
        path_failure: Arc::clone(&path_failure),
        watch: cfg.watch,
        asked: Arc::clone(&asked),
        brief: Arc::clone(&brief),
    };
    let fsm = Fsm::new(cfg.fsm.clone());
    let peer = Peer {
        cfg,
        fsm,
        rx: Some(rx),
        tx,
        seat,
        sleeps_until: Instant::now(),
        course: Course::On,
        to_say: None,
        waiting: Arc::default(),
        rib,
        conn: None,
        pending: None,
        lingering: None,
        connect_waits: false,
        next_conn: 1,
        attempt: 0,
        session: None,
        write_failed: false,
        outbox,
        outbox_state: state,
        prefix_limit,
        refresh,
        path_failure,
        asked,
        brief,
        bfd: None,
        mrt: None,
        signing: None,
        unused,
        kept_until: None,
        new_auth,
        new_filters,
        restart,
        drain: Drain::Off,
        start_at: None,
        state_since: Instant::now(),
        last_error: None,
        ended: None,
        message: None,
        aigp_said: false,
        updates_in: 0,
        bundle: None,
        spent,
        back,
        updates_out: 0,
        malformed: Malformed::default(),
        #[cfg(feature = "profiling")]
        open_timer: crate::profiling::OpenTimer::default(),
    };
    (handle, peer)
}

impl Peer {
    /// The peer with its graceful shutdown at `state` before it starts: one
    /// that is down stays down.
    pub(crate) fn drained(mut self, state: Drain) -> Peer {
        self.drain = state;
        self
    }

    /// The peer, telling `bfd` of its sessions, putting what it receives into the log of `mrt`,
    /// and checking and signing paths with the keys of `signing`.
    pub(crate) fn equipped(
        mut self,
        bfd: &Bfd,
        mrt: &crate::mrt::Mrt,
        signing: &Arc<Signing>,
    ) -> Peer {
        self.bfd = Some(bfd.clone());
        self.mrt = Some(mrt.log());
        self.signing = Some(Arc::clone(signing));
        self
    }

    /// Start the peer thread; it begins with a `ManualStart`, unless the
    /// neighbor is shut down.
    pub(crate) fn start(self) {
        let name = format!("peer-{}", self.cfg.addr);
        thread::Builder::new()
            .name(name)
            .spawn(move || self.run())
            .expect("spawning a peer thread");
    }

    /// Serve the neighbor until bgpfcd ends the thread. After a panic it starts again, once
    /// [`PANIC_PAUSE`] is over ([`Peer::recover`]).
    fn run(mut self) {
        self.start_at = Some(Instant::now());
        let seat = Arc::clone(&self.seat);
        if let Some(rx) = self.rx.take() {
            seat.serve(self, &rx);
        }
    }

    /// Put the peer back to where it began, with no session, after a panic: the state that may
    /// be left half changed is thrown away.
    pub(crate) fn recover(&mut self, now: Instant) {
        bgpfc_log::error!(
            "bug: the peer thread panicked; resetting the session",
            peer = self.cfg.addr,
            restart_in = PANIC_PAUSE.as_secs()
        );
        for conn in [self.conn.take(), self.pending.take()]
            .into_iter()
            .flatten()
        {
            // RFC 4486 §4: the session is reset for a reason of ours.
            close_with_cease(&conn, CeaseSubcode::AdministrativeReset);
        }
        if let Some(l) = self.lingering.take() {
            let _ = l.stream.shutdown(Shutdown::Both);
        }
        self.connect_waits = false;
        self.write_failed = false;
        self.fsm = Fsm::new(self.cfg.fsm.clone());
        self.say_unused(now);
        self.state_since = now;
        self.start_at = Some(now + PANIC_PAUSE);
        if self.session.take().is_some() {
            self.rib_send(RibMsg::PeerDown {
                peer: self.cfg.addr,
                retain: None,
                why: pdu(&NotificationMessage::cease(
                    CeaseSubcode::AdministrativeReset,
                ))
                .map_or(Down::LocalEvent(0), Down::LocalNotification),
            });
        }
    }

    /// Deal with `input`, if there is one, and with the timers that have expired.
    pub(crate) fn turn(&mut self, input: Option<PeerInput>) {
        self.spent.try_iter().for_each(drop);
        if let Some(input) = input {
            self.input(input);
        }
        self.expire();
        let now = Instant::now();
        let again = self.conn.as_ref().and_then(|c| Some(c.unsent.again?.0));
        if again.is_some_and(|at| at <= now) {
            self.flags(now);
        }
        if self.start_at.is_some_and(|at| at <= now) {
            self.start_at = None;
            if self.drain != Drain::Down && self.course != Course::Ends {
                self.event(Event::ManualStart, now);
            }
        }
        if let Some(msg) = self.to_say.take() {
            self.rib_send(msg);
        }
        self.leave_brief();
    }

    /// When there is something to do though nothing has come.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let all = [
            self.start_at,
            self.fsm.next_deadline(),
            self.lingering.as_ref().map(|l| l.until),
            self.conn.as_ref().and_then(|c| Some(c.unsent.again?.0)),
        ];
        all.into_iter().flatten().min()
    }

    /// Whether its thread sleeps for longer than the peer can wait, after another thread has
    /// dealt with it.
    pub(crate) fn wakes_early(&self) -> bool {
        self.course == Course::Broken
            || self.write_failed
            || self.to_say.is_some()
            || (self.next_deadline()).is_some_and(|at| at < self.sleeps_until)
    }

    /// Whether the thread is to end: bgpfcd has said so, and the neighbor has closed the
    /// connection or has had the time to.
    pub(crate) const fn is_over(&self) -> bool {
        matches!(self.course, Course::Ends) && self.lingering.is_none()
    }

    /// Whether the paths it sends are signed, which takes its time.
    pub(crate) fn signs(&self) -> bool {
        (self.session.as_ref()).is_some_and(|s| s.signed_send.any())
    }

    /// Do what the timers that have expired ask for.
    fn expire(&mut self) {
        self.expire_linger(Instant::now());
        // Every timer expiry either stops or restarts its timer, so a
        // handful of rounds drains them; the bound guards a bug.
        for _ in 0..8 {
            let now = Instant::now();
            let Some(kind) = self.fsm.expired(now) else {
                break;
            };
            self.event(kind.event(), now);
        }
    }

    /// Leave how the neighbor does for [`PeerHandle::brief`], if that has changed.
    ///
    /// Time: O(1).
    fn leave_brief(&self) {
        let (state, admin_down) = (self.fsm.state(), self.fsm.is_admin_down());
        let restart_limit_reached = !self.fsm.automatic_start_allowed();
        let failed = |e: &Option<(String, Instant)>| e.as_ref().map(|(_, at)| *at);
        let brief = self.brief.lock();
        let mut b = brief.unwrap_or_else(std::sync::PoisonError::into_inner);
        if b.since == self.state_since
            && b.state == state
            && b.drain == self.drain
            && b.admin_down == admin_down
            && b.restart_limit_reached == restart_limit_reached
            && failed(&b.last_error) == failed(&self.last_error)
            && b.ended == self.ended
        {
            return;
        }
        *b = Brief {
            state,
            since: self.state_since,
            drain: self.drain,
            admin_down,
            restart_limit_reached,
            remote_as: self.cfg.fsm.remote_as,
            router_id: self.session.as_ref().map(|s| s.peer_router_id),
            last_error: self.last_error.clone(),
            ended: self.ended.clone(),
        };
    }

    /// Feed one event to the FSM and execute what it asks for.
    fn event(&mut self, event: Event, now: Instant) {
        let before = self.fsm.state();
        if self.cfg.fsm.graceful_restart.is_some() && before != State::Established {
            // RFC 4724 §3, §4.1: the OPEN this event may send says whether
            // we have restarted and for which families the forwarding
            // state has been preserved, as of now.
            self.fsm.set_restart_advert(self.restart.advert());
        }
        let number = event.number();
        let why = ended_by(&event);
        self.note_end(&event);
        let actions = self.fsm.handle(event, now);
        let after = self.fsm.state();
        if before == after {
            bgpfc_log::trace!(
                "fsm event",
                peer = self.cfg.addr,
                state = after,
                event = number
            );
        } else {
            self.state_since = now;
            self.log_state(before, after);
            bgpfc_log::info!(
                "session state",
                peer = self.cfg.addr,
                from = before,
                to = after,
                event = number
            );
        }
        self.apply(actions, why);
        if self.write_failed {
            self.write_failed = false;
            if self.conn.is_some() {
                self.event(Event::TcpConnectionFails, now);
            }
        }
        if after == State::Established
            && let Some(p) = self.pending.take()
        {
            // RFC 4271 §6.8: a collision with an Established connection
            // closes the new one.
            close_with_cease(&p, CeaseSubcode::ConnectionCollisionResolution);
        }
        if before != after {
            self.say_unused(now);
        }
    }

    /// Keep [`PeerHandle::unused_from`] up to date with a new state.
    fn say_unused(&self, now: Instant) {
        let from = match self.fsm.state() {
            State::Established | State::Idle => None,
            _ => Some((now + UNUSED).max(self.kept_until.unwrap_or(now))),
        };
        if let Ok(mut unused) = self.unused.lock() {
            *unused = from;
        }
    }

    /// Keep what `event` says of why the session ends.
    fn note_end(&mut self, event: &Event) {
        match event {
            Event::NotifMsg(n) => {
                self.ended = Some(Ended::received(n));
                if let Some(Ok(text)) = n.shutdown_communication() {
                    self.message = Some(text.to_owned());
                }
            }
            Event::NotifMsgVerErr => {
                let subcode = OpenSubcode::UnsupportedVersionNumber as u8;
                self.ended = Some(Ended::Received(ErrorCode::Open, subcode));
            }
            Event::TcpConnectionFails if self.session.is_some() => {
                self.ended = Some(Ended::Connection("Connection closed".to_owned()));
            }
            Event::ManualStop(_) | Event::ManualStart => {
                self.ended = None;
                self.message = None;
            }
            _ => {}
        }
    }

    /// Execute what the FSM asks for. `why` is why a session ends, if one
    /// does without a NOTIFICATION of ours.
    fn apply(&mut self, actions: Vec<Action>, why: Down) {
        // The session is over by the time the connection is dropped (the
        // `SessionDown` action comes first), so whether the NOTIFICATION
        // ends an Established session is settled here.
        let lingers = self
            .session
            .as_ref()
            .is_some_and(lingers_after_notification);
        let mut notified = false;
        let mut why = down_reason(&actions, why);
        for action in actions {
            match action {
                Action::Connect if self.lingering.is_some() => self.connect_waits = true,
                Action::Connect => self.start_connect(),
                Action::DropConnection => {
                    self.drop_conn(notified && lingers);
                    notified = false;
                }
                Action::RejectConnection => {}
                Action::SendOpen(open) => {
                    #[cfg(feature = "profiling")]
                    self.open_timer.open();
                    match open.encode() {
                        Ok(body) => {
                            if let (Some(c), Ok(m)) =
                                (&mut self.conn, frame(MessageType::Open, &body))
                            {
                                c.sent_open = m;
                                // RFC 8654 §4: "An implementation that advertises the BGP
                                // Extended Message Capability MUST be capable of receiving a
                                // message with a length up to and including 65,535 octets",
                                // whatever the neighbor advertised, and from now on: its first
                                // UPDATE may be right behind the KEEPALIVE that brings the
                                // session up.
                                let ours = open.has(&Capability::ExtendedMessage);
                                c.extended.store(ours, Ordering::Relaxed);
                            }
                            self.write_message(MessageType::Open, &body);
                        }
                        Err(e) => {
                            bgpfc_log::error!(
                                "cannot encode OPEN",
                                peer = self.cfg.addr,
                                error = e
                            );
                        }
                    }
                }
                Action::SendKeepalive => self.write_raw(&KEEPALIVE),
                Action::SendNotification(n) => {
                    self.ended = Ended::sent(&n).or(self.ended.take());
                    notified |= self.send_notification(&n);
                }
                Action::SessionUp(session) => self.session_up(*session),
                Action::SessionDown { retain } => {
                    self.kept_until = retain.as_ref().map(|r| {
                        let long = r.long_lived.iter().map(|(_, secs)| *secs).max();
                        let secs = u64::from(r.restart_time.secs());
                        Instant::now() + Duration::from_secs(secs + u64::from(long.unwrap_or(0)))
                    });
                    #[cfg(feature = "profiling")]
                    bgpfc_prof::metrics::SESSIONS_DROPPED.inc();
                    bgpfc_log::info!(
                        "session down",
                        peer = self.cfg.addr,
                        routes_kept = retain.is_some()
                    );
                    self.session = None;
                    self.rib_send(RibMsg::PeerDown {
                        peer: self.cfg.addr,
                        retain: retain.map(Box::new),
                        why: std::mem::replace(&mut why, Down::LocalEvent(0)),
                    });
                }
                Action::LogError(msg) => bgpfc_log::error!(msg, peer = self.cfg.addr),
                // RFC 4486 §4: automatic retries stop until the operator
                // intervenes; say so, and how.
                Action::RestartLimitReached { failures } => bgpfc_log::error!(
                    "restart limit reached, peer stays idle until `bgpfcctl clear neighbor`",
                    peer = self.cfg.addr,
                    damped_failures = failures,
                    restart_limit = self
                        .fsm
                        .config()
                        .damping
                        .and_then(|d| d.restart_limit)
                        .unwrap_or_default()
                ),
            }
        }
    }

    /// The session reached Established: tell who has to know.
    fn session_up(&mut self, session: Session) {
        #[cfg(feature = "profiling")]
        self.open_timer.established();
        bgpfc_log::info!(
            "session established",
            peer = self.cfg.addr,
            remote_as = session.peer_as,
            router_id = session.peer_router_id,
            hold = session.hold_time,
            families = session.families.len()
        );
        // RFC 8205 §7.1: "It is RECOMMENDED that an implementation log the failure to
        // properly negotiate a BGPsec session."
        let ours = &self.cfg.fsm.capabilities;
        let wanted = ours.iter().any(|c| matches!(c, Capability::Bgpsec(_)));
        if wanted && !session.signed_receive.any() && !session.signed_send.any() {
            bgpfc_log::warn!(
                "the neighbor has no bgpsec: paths are unsigned",
                peer = self.cfg.addr
            );
        }
        if let Some(c) = &mut self.conn {
            c.up = true;
        }
        self.last_error = None;
        self.ended = None;
        self.aigp_said = false;
        // What is still to come of the session before is for nobody.
        let number = 1 + self.outbox_state.session.fetch_add(1, Ordering::SeqCst);
        self.outbox_state.overrun.store(false, Ordering::Relaxed);
        self.session = Some(session.clone());
        let conn = self.conn.as_ref();
        let local_addr = conn.and_then(|c| c.local).unwrap_or(self.cfg.addr);
        let (local_port, remote_port) = conn.map_or((0, 0), |c| c.ports);
        let transport = bgpfc_bmp::Session {
            local: local_addr,
            local_port,
            remote_port,
            sent_open: conn.map_or_default(|c| c.sent_open.clone()),
            received_open: conn.map_or_default(|c| c.received_open.clone()),
        };
        self.rib_send(RibMsg::PeerUp {
            peer: self.cfg.addr,
            local_addr,
            session: Box::new(session),
            settings: Box::new(self.cfg.settings),
            transport: Box::new(transport),
            joint: Arc::new(Joint::of_session(number, self.back.clone())),
        });
        // The lifetime of a filter is that of the session (RFC 5291 §6).
        self.send_filters(&Vec::new(), Instant::now());
        // RFC 5882 §10.2: BGP starts the BFD session, "after"
        // which it knows both addresses.
        if let Some(bfd) = &self.bfd {
            bfd.established(self.cfg.addr, local_addr);
        }
    }

    /// The neighbor's graceful shutdown is now at `state`. RFC 8326 §4.2:
    /// once drained, the operator "shuts down the EBGP session, optionally
    /// using RFC 8203 to communicate the reason", now RFC 9003.
    fn set_drain(&mut self, state: Drain, message: Option<&str>, now: Instant) {
        let was = std::mem::replace(&mut self.drain, state);
        match (was, state) {
            (Drain::Down, Drain::Down) | (Drain::Off, Drain::Off) => {}
            (_, Drain::Down) => {
                bgpfc_log::info!("graceful shutdown: closing", peer = self.cfg.addr);
                let plain = NotificationMessage::cease(CeaseSubcode::AdministrativeShutdown);
                let cease = message
                    .and_then(|m| {
                        NotificationMessage::shutdown(CeaseSubcode::AdministrativeShutdown, m).ok()
                    })
                    .unwrap_or(plain);
                let cease = self.hard_if_suggested(cease);
                self.event(Event::ManualStop(cease), now);
                self.connect_waits = false;
                self.drop_pending();
            }
            (Drain::Down, _) => {
                bgpfc_log::info!("graceful shutdown: cancelled", peer = self.cfg.addr);
                self.event(Event::ManualStart, now);
            }
            (_, Drain::Draining(_)) => {
                bgpfc_log::info!("graceful shutdown: draining", peer = self.cfg.addr);
            }
            (Drain::Draining(_), Drain::Off) => {
                bgpfc_log::info!("graceful shutdown: cancelled", peer = self.cfg.addr);
            }
        }
    }

    /// Write a NOTIFICATION on the FSM's connection. Whether it was framed
    /// and written.
    fn send_notification(&mut self, n: &NotificationMessage) -> bool {
        bgpfc_log::warn!(
            "sending notification",
            peer = self.cfg.addr,
            notification = n
        );
        let extended = self.session.as_ref().is_some_and(|s| s.extended_messages);
        match n.encode(extended) {
            Ok(body) => {
                self.write_message(MessageType::Notification, &body);
                self.write_last()
            }
            Err(e) => {
                bgpfc_log::error!(
                    "cannot encode NOTIFICATION",
                    peer = self.cfg.addr,
                    error = e
                );
                false
            }
        }
    }

    /// Reset the session as the operator asked, by a Hard Reset if `hard`.
    /// Not one that is shut down, which the reset would start again.
    fn reset(&mut self, message: Option<&str>, hard: bool, now: Instant) {
        if self.drain == Drain::Down {
            bgpfc_log::warn!("shut down, not reset", peer = self.cfg.addr);
            return;
        }
        // RFC 8538 §4: a Hard Reset goes only to a peer that sent
        // the Graceful Notification bit ("SHOULD NOT" otherwise);
        // any other NOTIFICATION ends the session the old way for
        // a peer that did not, which is what a Hard Reset is for.
        let hard_reset = hard && self.graceful_notification();
        bgpfc_log::info!(
            "session reset by operator",
            peer = self.cfg.addr,
            hard_reset = hard_reset
        );
        if hard && !hard_reset {
            bgpfc_log::info!(
                "the neighbor did not exchange the graceful notification bit, so the \
                 reset is the usual one",
                peer = self.cfg.addr
            );
        }
        for event in reset_events(message, hard_reset) {
            self.event(event, now);
        }
    }

    /// Handle one input.
    fn input(&mut self, input: PeerInput) {
        let now = Instant::now();
        let (input, _turn) = match input {
            PeerInput::InTurn(input, turn) => (*input, Some(turn)),
            input => (input, None),
        };
        if self.course == Course::Ends && !matches!(input, PeerInput::Closed { .. }) {
            // The thread is ending; nothing else is of interest.
            return;
        }
        match input {
            PeerInput::Connected { attempt, result } => {
                if attempt != self.attempt {
                    // An attempt the FSM gave up on; the stream closes on drop.
                    return;
                }
                match result {
                    Ok(stream) => self.accept_stream(stream, Initiator::Local, now),
                    Err(e) => {
                        self.connection_failed("connect failed", "error", &e, now);
                        if self.conn.is_none() {
                            self.event(Event::TcpConnectionFails, now);
                        }
                    }
                }
            }
            PeerInput::Incoming(stream) => self.accept_stream(stream, Initiator::Remote, now),
            PeerInput::Message { conn, message } => {
                self.log_message(conn, &message);
                self.keep_open(conn, &message);
                if self.conn.as_ref().is_some_and(|c| c.id == conn) {
                    self.primary_message(message, now);
                } else if self.pending.as_ref().is_some_and(|c| c.id == conn) {
                    self.pending_message(message, now);
                }
                // Otherwise a reader of a connection already dropped.
            }
            PeerInput::UpdatesReceived { conn, bodies } => {
                self.updates_received(conn, &bodies, now);
            }
            PeerInput::Closed { conn } => {
                if self.conn.as_ref().is_some_and(|c| c.id == conn) {
                    self.event(Event::TcpConnectionFails, now);
                } else if self.pending.as_ref().is_some_and(|c| c.id == conn) {
                    self.drop_pending();
                } else if self.lingering.as_ref().is_some_and(|l| l.id == conn) {
                    // The neighbor has read the NOTIFICATION and closed.
                    self.end_linger();
                }
            }
            // The outbox is written below, after every input.
            PeerInput::Updates => {}
            PeerInput::Stop(subcode) => {
                // RFC 4271 §8.2.2 ManualStop: the operator's doing, by
                // `bgpfcctl`, a reload or a shutdown, with the RFC 4486 §4
                // Cease for it (Administrative Shutdown, Peer De-configured,
                // Other Configuration Change). No failure of the peer, so
                // nothing is damped or counted toward the restart limit.
                let cease = self.hard_if_suggested(NotificationMessage::cease(subcode));
                self.event(Event::ManualStop(cease), now);
                self.drop_conn(false);
                self.connect_waits = false;
                self.start_at = None;
                self.course = Course::Ends;
                return;
            }
            PeerInput::Drain { state, message } => self.set_drain(state, message.as_deref(), now),
            PeerInput::Reset { message, hard } => self.reset(message.as_deref(), hard, now),
            PeerInput::SoftReset => {
                if self.request_routes(None, now) {
                    self.rib_send(RibMsg::Resend {
                        peer: self.cfg.addr,
                    });
                }
            }
            PeerInput::RequestRoutes(families) => {
                self.request_routes(Some(&families), now);
            }
            PeerInput::Report(reply) => {
                let _ = reply.send(self.report(now));
            }
            PeerInput::PrefixLimit(hit) => self.prefix_limit(hit, now),
            // It is never one in another.
            PeerInput::InTurn(..) => {}
            #[cfg(test)]
            PeerInput::Panic => panic!("a test"),
        }
        self.flags(now);
    }

    /// UPDATEs read together: the RIB thread gets them together.
    fn updates_received(&mut self, conn: ConnId, bodies: &Bodies, now: Instant) {
        self.bundle = Some(Vec::new());
        for body in bodies.iter() {
            if self.mrt.as_ref().is_some_and(|l| l.on()) {
                self.log_message(conn, &Ok(Inbound::Update(body.to_vec())));
            }
            if self.conn.as_ref().is_some_and(|c| c.id == conn) {
                self.update_received(body, now);
            } else if self.pending.as_ref().is_some_and(|c| c.id == conn) {
                self.pending_message(Ok(Inbound::Update(body.to_vec())), now);
            }
            // One before it may have ended the connection.
        }
        self.send_bundle();
        self.bundle = None;
    }

    /// Whether both sides set the Graceful Notification bit on this
    /// session (RFC 8538 §2): a NOTIFICATION other than a Hard Reset leaves
    /// the routes of both as stale ones.
    fn graceful_notification(&self) -> bool {
        self.session
            .as_ref()
            .and_then(Session::peer_restart)
            .is_some_and(|r| r.notification)
    }

    /// `cease` as RFC 8538 §5.1 suggests sending it: a Hard Reset
    /// carrying it for the reasons that are no short-term matter, when the
    /// peer exchanged the Graceful Notification bit.
    fn hard_if_suggested(&self, cease: NotificationMessage) -> NotificationMessage {
        suggested_hard_reset(cease, self.graceful_notification())
    }

    /// Sign with the keys of `auth` from now on (RFC 5925 §4). A connection
    /// that cannot be given them goes on as it is until the neighbor drops
    /// its key.
    fn rekey(&mut self, auth: PeerAuth) {
        let old = self.cfg.auth.replace(auth);
        let (Some(old), Some(new)) = (&old, &self.cfg.auth) else {
            return;
        };
        for c in self.conn.iter().chain(&self.pending) {
            if let Err(e) = crate::auth::rekey(&c.stream, old, new) {
                bgpfc_log::error!(
                    "cannot change the keys of the session",
                    peer = self.cfg.addr,
                    error = e
                );
            }
        }
    }

    /// What `show neighbor` says of the session.
    fn report(&self, now: Instant) -> PeerReport {
        PeerReport {
            addr: self.cfg.addr,
            local_as: self.fsm.local_as(),
            remote_as: self.cfg.fsm.remote_as,
            range: None,
            state: self.fsm.state(),
            since: now.saturating_duration_since(self.state_since),
            local_addr: self
                .conn
                .as_ref()
                .and_then(|c| c.stream.local_addr().ok())
                .map(crate::coordinator::address_of)
                .or(self.cfg.local),
            ttl: self.cfg.ttl,
            min_ttl: self.cfg.min_ttl,
            bfd: self.bfd.as_ref().and_then(|b| b.report(self.cfg.addr)),
            auth: self
                .cfg
                .auth
                .as_ref()
                .map(|a| a.report(self.conn.as_ref().map(|c| &c.stream))),
            drain: self.drain,
            ended: self.ended.clone(),
            message: self.message.clone(),
            last_error: self
                .last_error
                .as_ref()
                .map(|(e, at)| (e.clone(), now.saturating_duration_since(*at))),
            session: self.session.clone(),
            updates_in: self.updates_in,
            updates_out: self.updates_out,
            malformed: self.malformed.report(now),
            admin_down: self.fsm.is_admin_down(),
            restart_limit_reached: !self.fsm.automatic_start_allowed(),
            restart_time: self.cfg.fsm.graceful_restart.map(|g| g.restart_time),
            reflector: self.cfg.settings.reflector,
            timers: [
                TimerKind::Hold,
                TimerKind::Keepalive,
                TimerKind::SendHold,
                TimerKind::IdleHold,
            ]
            .map(|k| {
                let deadline = self.fsm.timer(k).deadline()?;
                Some(deadline.saturating_duration_since(now))
            }),
            unsent: self.outbox_state.queued.load(Ordering::SeqCst),
            send_hold_time: self
                .session
                .as_ref()
                .and_then(|s| match self.cfg.fsm.send_hold_time {
                    // RFC 9687 §6.
                    SendHoldTime::Default => {
                        let twice = Duration::from_secs(2 * u64::from(s.hold_time.secs()));
                        Some(twice.max(Duration::from_secs(480)))
                    }
                    SendHoldTime::Twice => {
                        Some(Duration::from_secs(2 * u64::from(s.hold_time.secs())))
                    }
                    SendHoldTime::Fixed(d) => Some(d),
                    SendHoldTime::Disabled => None,
                }),
            opens: self.opens(),
        }
    }

    /// The OPENs of the session that is up.
    fn opens(&self) -> Option<Box<crate::messages::Opens>> {
        let c = self.conn.as_ref().filter(|_| self.session.is_some())?;
        // Both begin with the header (RFC 4271 §4.1).
        let read = |m: &[u8]| OpenMessage::decode(m.get(HEADER_LEN..)?).ok();
        Some(Box::new((read(&c.sent_open)?, read(&c.received_open)?)))
    }

    /// What the RIB thread flagged because the queue was full when it had
    /// something to say, and the keys a reload changed.
    fn flags(&mut self, now: Instant) {
        let auth = self.new_auth.lock().ok().and_then(|mut a| a.take());
        if let Some(auth) = auth {
            self.rekey(auth);
        }
        let filters = self.new_filters.lock().ok().and_then(|mut f| f.take());
        if let Some(filters) = filters {
            let old = std::mem::replace(&mut self.cfg.filters, filters);
            self.send_filters(&old, now);
        }
        // Before what waits to be written, and after it for a failure that
        // cut that short.
        self.check_path(now);
        let asked = self.asked.lock().map(|mut a| std::mem::take(&mut *a));
        for reply in asked.unwrap_or_default() {
            let _ = reply.send(self.report(now));
        }
        let families = self
            .refresh
            .lock()
            .map_or_default(|mut f| std::mem::take(&mut *f));
        if !families.is_empty() {
            self.request_routes(Some(&families), now);
        }
        let pending = self.prefix_limit.lock().ok().and_then(|mut p| p.take());
        if let Some(hit) = pending {
            self.prefix_limit(hit, now);
        }
        self.write_outbox(now);
        self.check_path(now);
        if std::mem::take(&mut self.write_failed) && self.conn.is_some() {
            self.event(Event::TcpConnectionFails, now);
        }
        // It stays set until the next session, so that it is said once.
        if self.outbox_state.overrun.load(Ordering::Relaxed)
            && self.fsm.state() == State::Established
        {
            // RFC 4486 §4: Out of Resources. The peer restarts and gets a
            // complete Adj-RIB-Out again.
            bgpfc_log::error!(
                "output queue overrun, resetting session",
                peer = self.cfg.addr
            );
            self.event(
                Event::AutomaticStop(NotificationMessage::cease(CeaseSubcode::OutOfResources)),
                now,
            );
        }
    }

    /// End the session if BFD said that the path has failed. RFC 5882
    /// §4.3.2: with Graceful Restart too, since our BFD shares the fate of
    /// the control plane (the C bit is clear) and the neighbor cannot have
    /// kept its forwarding state through a failure of the path. A failure
    /// outside Established is of no session: the next one finds out by
    /// itself whether it can come up.
    fn check_path(&mut self, now: Instant) {
        let failure = self.path_failure.lock().ok().and_then(|mut f| f.take());
        let Some(why) = failure else { return };
        if self.fsm.state() != State::Established {
            return;
        }
        let (cease, error, ended) = self.failure(why);
        // What cannot be written at once will not be.
        if let Some(c) = &mut self.conn {
            c.path_failed = true;
        }
        let cease = self.hard_if_suggested(NotificationMessage::cease(cease));
        self.event(Event::AutomaticStop(cease), now);
        self.last_error = Some((error, now));
        self.ended = Some(ended);
    }

    /// What the neighbor and people are told of the failure `why`.
    fn failure(&self, why: Failure) -> (CeaseSubcode, String, Ended) {
        let peer = self.cfg.addr;
        match why {
            // RFC 9384 §3; §4 for the Hard Reset around it, and "BGP speakers
            // SHOULD provide this reason as part of their operational state".
            Failure::Bfd(why) => {
                bgpfc_log::error!(
                    "path to the neighbor failed, closing session",
                    peer = peer,
                    bfd = why
                );
                let error = format!("BFD session down: {why}");
                (CeaseSubcode::BfdDown, error, Ended::Path)
            }
            // The nearest of what RFC 4486 §4 has; it hardly gets there.
            Failure::Link(loss) => {
                let why = loss.as_str();
                bgpfc_log::error!(
                    "link to the neighbor failed, closing session",
                    peer = peer,
                    why = why
                );
                let subcode = CeaseSubcode::OtherConfigurationChange;
                (subcode, why.to_owned(), Ended::Link(loss))
            }
        }
    }

    /// The RIB dropped this peer's routes for exceeding its `maximum-prefix`
    /// for `family`: end the session (RFC 4271 §6.7 (b)). Only while
    /// Established; otherwise the session it was about has ended already.
    fn prefix_limit(&mut self, hit: PrefixLimitHit, now: Instant) {
        if self.fsm.state() != State::Established {
            return;
        }
        let (family, limit) = (hit.family, hit.max);
        if hit.counted == bgpfc_rib::Counted::Sent {
            bgpfc_log::error!(
                "maximum prefixes sent, closing session",
                peer = self.cfg.addr,
                family = family,
                limit = limit
            );
            // The neighbor did not reach anything: it is we that shut the peering down.
            let cease = NotificationMessage::cease(CeaseSubcode::AdministrativeShutdown);
            self.event(Event::AutomaticStop(self.hard_if_suggested(cease)), now);
            self.ended = Some(Ended::Limit(family, hit.counted));
            if let Some(after) = hit.restart() {
                self.fsm.restart_after(after, now);
            }
            return;
        }
        // RFC 4271 §6.7: "The speaker MAY also log this locally."
        bgpfc_log::error!(
            "maximum prefixes reached, closing session",
            peer = self.cfg.addr,
            family = family,
            limit = limit
        );
        // RFC 4486 §4: Cease / Maximum Number of Prefixes Reached, with the
        // AFI, SAFI and upper bound of Figure 1 as its data. The FSM goes
        // to Idle through AutomaticStop (RFC 4271 §8.2.2), damped, so the
        // restart-limit bounds a peer that keeps sending too much.
        let cease =
            self.hard_if_suggested(NotificationMessage::max_prefixes_reached(family, limit));
        self.event(Event::AutomaticStop(cease), now);
        self.ended = Some(Ended::Limit(family, hit.counted));
        if let Some(after) = hit.restart() {
            self.fsm.restart_after(after, now);
        }
    }

    /// Tell the peer which routes we want of the families that it takes filters
    /// for (RFC 5291 §6), where it was told `old` before.
    ///
    /// NOTE(interop): the old ones go with a message of their own, all together.
    /// FRR 8.4 takes a removal at the start of a message for one of everything,
    /// reads no further, and takes one behind that for an addition.
    fn send_filters(&mut self, old: &Filters, now: Instant) {
        let Some(session) = &self.session else {
            return;
        };
        let max = usize::from(if session.extended_messages {
            MAX_EXTENDED_MESSAGE_LEN
        } else {
            MAX_MESSAGE_LEN
        });
        let mut frames = Vec::new();
        for (family, entries) in &self.cfg.filters {
            let before = old.iter().find(|(f, _)| f == family).map(|(_, e)| e);
            if !session.filters_send.contains(family) || before == Some(entries) {
                continue;
            }
            if before.is_some() {
                let all = [Change::RemoveAll];
                frames.extend(FilterMessage::frames(*family, When::Defer, &all, max));
            }
            let new: Vec<Change> = entries.iter().copied().map(Change::Add).collect();
            frames.extend(FilterMessage::frames(*family, When::Immediate, &new, max));
            bgpfc_log::info!(
                "filters sent",
                peer = self.cfg.addr,
                family = family,
                entries = entries.len()
            );
        }
        for f in &frames {
            self.write_raw(f);
        }
        if !frames.is_empty() {
            self.fsm.message_sent(now);
        }
    }

    /// RFC 2918 §4: ask for every negotiated family again, or for those
    /// of `only` that were negotiated, only if the peer advertised the
    /// capability: "The <AFI, SAFI> carried in the ROUTE-REFRESH message
    /// should be one of the <AFI, SAFI> that the peer advertised". Without
    /// it the request is refused rather than turned into a hard reset.
    /// Whether anything was sent.
    fn request_routes(&mut self, only: Option<&[AddressFamily]>, now: Instant) -> bool {
        let Some(session) = self.session.clone() else {
            bgpfc_log::warn!(
                "route refresh: session not established",
                peer = self.cfg.addr
            );
            return false;
        };
        if !session.route_refresh.peer_advertised() {
            bgpfc_log::warn!(
                "route refresh: peer did not advertise the capability",
                peer = self.cfg.addr
            );
            return false;
        }
        let mut sent = false;
        for family in &session.families {
            if only.is_some_and(|o| !o.contains(family)) {
                continue;
            }
            let body = RouteRefreshMessage::request(*family).encode();
            self.write_message(MessageType::RouteRefresh, &body);
            bgpfc_log::info!("route refresh sent", peer = self.cfg.addr, family = family);
            sent = true;
        }
        if sent {
            self.fsm.message_sent(now);
        }
        sent
    }

    /// A TCP connection completed, ours or theirs.
    fn accept_stream(&mut self, stream: TcpStream, initiator: Initiator, now: Instant) {
        match self.fsm.state() {
            // RFC 4271 §8.2.2 Idle: refuses all incoming connections.
            State::Idle => {
                bgpfc_log::debug!("connection while idle, closing", peer = self.cfg.addr);
                drop(stream);
            }
            State::Connect | State::Active => {
                if self.conn.is_some() {
                    // Cannot happen: the FSM has no connection in these states.
                    self.drop_conn(false);
                }
                self.conn = Some(self.new_conn(stream, initiator));
                let event = match initiator {
                    Initiator::Local => Event::TcpCrAcked,
                    Initiator::Remote => Event::TcpConnectionConfirmed,
                };
                self.event(event, now);
            }
            // RFC 4271 §8.2.2 OpenSent/OpenConfirm: track the second
            // connection until an OPEN arrives on it.
            State::OpenSent | State::OpenConfirm => self.track_pending(stream, initiator),
            State::Established if self.fsm.takes_over_on_connection() => {
                self.take_over(stream, initiator, now);
            }
            State::Established => {
                if self.fsm.config().collision_detect_established {
                    self.track_pending(stream, initiator);
                } else {
                    // RFC 4271 §6.8: closes the newly created connection.
                    bgpfc_log::debug!(
                        "connection while established, closing",
                        peer = self.cfg.addr
                    );
                    let conn = self.new_conn_untracked(stream, initiator);
                    close_with_cease(&conn, CeaseSubcode::ConnectionCollisionResolution);
                }
            }
        }
    }

    /// RFC 4724 §4.2: a connection from a peer that advertised Graceful
    /// Restart while its session is Established means it has restarted
    /// and we have not noticed. "The previous TCP session MUST be closed,
    /// and the new one retained", with no NOTIFICATION, and the routes of
    /// the peer are kept. The FSM does that, ending in Connect (§5); the
    /// event of the new connection is then fed again for it to go on.
    fn take_over(&mut self, stream: TcpStream, initiator: Initiator, now: Instant) {
        bgpfc_log::info!(
            "connection from a restarted peer replaces the session",
            peer = self.cfg.addr
        );
        // The pending second connection of RFC 4271 §6.8 is moot.
        self.drop_pending();
        let new = self.new_conn(stream, initiator);
        let event = match initiator {
            Initiator::Local => Event::TcpCrAcked,
            Initiator::Remote => Event::TcpConnectionConfirmed,
        };
        // Drops the old connection, which is `self.conn`, as an action.
        self.event(event.clone(), now);
        self.conn = Some(new);
        self.event(event, now);
    }

    fn track_pending(&mut self, stream: TcpStream, initiator: Initiator) {
        if self.pending.is_some() {
            bgpfc_log::debug!("third connection, closing", peer = self.cfg.addr);
            drop(stream);
            return;
        }
        bgpfc_log::debug!("second connection, tracking", peer = self.cfg.addr);
        self.pending = Some(self.new_conn(stream, initiator));
    }

    /// Close the second connection. Its reader has a descriptor of its own, and would wait at it
    /// for as long as the other side likes.
    fn drop_pending(&mut self) {
        if let Some(c) = self.pending.take() {
            let _ = c.stream.shutdown(Shutdown::Both);
        }
    }

    /// Wrap a stream and start its reader thread.
    fn new_conn(&mut self, stream: TcpStream, initiator: Initiator) -> Conn {
        let conn = self.new_conn_untracked(stream, initiator);
        if let Ok(reader) = conn.stream.try_clone() {
            let ear = Ear::new(Arc::clone(&self.seat), self.tx.clone());
            let id = conn.id;
            let extended = Arc::clone(&conn.extended);
            let name = format!("read-{}-{id}", self.cfg.addr);
            if thread::Builder::new()
                .name(name)
                .spawn(move || {
                    // A reader that panics ends its connection, as one that
                    // reads the end of it does.
                    let hear = |input, more| ear.hear(input, more);
                    let read = || reader::run(reader, id, &extended, &hear);
                    if catch_unwind(AssertUnwindSafe(read)).is_err() {
                        bgpfc_log::error!("bug: a reader thread panicked", connection = id);
                        hear(PeerInput::Closed { conn: id }, false);
                    }
                })
                .is_err()
            {
                bgpfc_log::error!("cannot spawn reader thread", peer = self.cfg.addr);
                let _ = self.tx.try_send(PeerInput::Closed { conn: id });
            }
        } else {
            let _ = self.tx.try_send(PeerInput::Closed { conn: conn.id });
        }
        conn
    }

    fn new_conn_untracked(&mut self, stream: TcpStream, initiator: Initiator) -> Conn {
        let id = self.next_conn;
        self.next_conn += 1;
        // RFC 4271 Appendix E: each message pushed, none held back to fill a
        // segment, and marked as routing traffic whoever connected.
        let _ = stream.set_nodelay(true);
        let _ = bgpfc_sys::mark_routing_traffic(&stream);
        let local = stream.local_addr().ok();
        Conn {
            id,
            local: local.map(crate::coordinator::address_of),
            ports: (
                local.map_or(0, |a| a.port()),
                stream.peer_addr().map_or(0, |a| a.port()),
            ),
            sent_open: Vec::new(),
            received_open: Vec::new(),
            stream,
            extended: Arc::new(AtomicBool::new(false)),
            initiator,
            unsent: Unsent::default(),
            path_failed: false,
            up: false,
        }
    }

    /// Connect with the neighbor's TTL, from its `local-address`, on a
    /// thread of its own (one code path for every neighbor, with or
    /// without them).
    fn start_connect(&mut self) {
        self.attempt += 1;
        let attempt = self.attempt;
        let (addr, port) = (self.cfg.addr, self.cfg.port);
        let tx = self.tx.clone();
        let connect = bgpfc_sys::TcpConnect {
            ttl: self.cfg.ttl,
            min_ttl: self.cfg.min_ttl,
            local: self.cfg.local,
            device: self.cfg.device.clone(),
            free_bind: self.cfg.free_bind,
            auth: self.cfg.auth.as_ref().map(|a| a.keys.clone()),
        };
        let spawned = thread::Builder::new()
            .name(format!("connect-{}", self.cfg.addr))
            .spawn(move || {
                let result = crate::coordinator::target_of(addr, port)
                    .and_then(|target| connect.connect(target, CONNECT_TIMEOUT));
                let _ = tx.send(PeerInput::Connected { attempt, result });
            });
        if spawned.is_err() {
            let _ = self.tx.try_send(PeerInput::Connected {
                attempt,
                result: Err(std::io::Error::other("cannot spawn connect thread")),
            });
        }
    }

    /// Close the FSM's connection, or with `linger` leave it open for the
    /// neighbor to close first (see [`Linger`]).
    fn drop_conn(&mut self, linger: bool) {
        #[cfg(feature = "profiling")]
        self.open_timer.reset();
        let Some(c) = self.conn.take() else {
            return;
        };
        self.written(c.unsent.counted);
        // An ICMP error for what we sent leaves a soft error on the
        // socket and nothing else: with TTL 1 to a neighbor two hops
        // away, an accepted connection's OPEN and KEEPALIVE die at the
        // router, while the neighbor's OPEN arrives, so the session
        // waits in OpenConfirm for the negotiated hold time.
        if !c.up
            && let Ok(Some(e)) = c.stream.take_error()
        {
            self.connection_failed(
                "connection closed with a socket error",
                "socket_error",
                &e,
                Instant::now(),
            );
        }
        if linger && !self.write_failed {
            // One at a time: an older one, still waiting, goes now.
            if let Some(old) = self.lingering.take() {
                let _ = old.stream.shutdown(Shutdown::Both);
            }
            self.lingering = Some(Linger {
                id: c.id,
                stream: c.stream,
                until: Instant::now() + NOTIFICATION_LINGER,
            });
        } else {
            let _ = c.stream.shutdown(Shutdown::Both);
        }
    }

    /// Log a connection error, folded, and keep it as the last one.
    fn connection_failed(&mut self, msg: &str, key: &'static str, error: &io::Error, now: Instant) {
        let text = error.to_string();
        let previous = self.last_error.as_ref().map(|(e, _)| e.as_str());
        let (level, hint) = failure(
            previous,
            error,
            self.cfg.single_hop,
            self.cfg.auth.is_some(),
        );
        let mut fields = vec![
            ("peer", self.cfg.addr.to_string()),
            (key, text.clone()),
            ("ttl", ttl_text(self.cfg.ttl)),
        ];
        if let Some(hint) = hint {
            fields.push(("hint", hint.to_owned()));
        }
        crate::rib::log_line(level, msg, &fields);
        self.ended = Some(Ended::Connection(text.clone()));
        self.last_error = Some((text, now));
    }

    /// Close the connection that waited for the neighbor, and make the
    /// connection the FSM asked for meanwhile.
    fn end_linger(&mut self) {
        if let Some(l) = self.lingering.take() {
            let _ = l.stream.shutdown(Shutdown::Both);
        }
        if std::mem::take(&mut self.connect_waits) && self.fsm.state() == State::Connect {
            self.start_connect();
        }
    }

    /// Close the connection that waited for the neighbor if the time is up.
    fn expire_linger(&mut self, now: Instant) {
        if self.lingering.as_ref().is_some_and(|l| l.until <= now) {
            bgpfc_log::debug!(
                "the neighbor did not close after the notification, closing",
                peer = self.cfg.addr
            );
            self.end_linger();
        }
    }

    /// Write the UPDATEs waiting in the outbox, or drop them outside
    /// Established (RFC 4271 §9.2: UPDATEs go out only then; a new
    /// session starts from a full Adj-RIB-Out), and those of a session that is over.
    pub(crate) fn write_outbox(&mut self, now: Instant) {
        // What the neighbor does not take now stays in the outbox, whose bound is there for
        // a neighbor that takes nothing.
        while self.write_unsent(now)
            && let Ok((session, sending)) = self.outbox.try_recv()
        {
            let octets = sending.octets();
            let mut waits = false;
            let is_current = self.outbox_state.session.load(Ordering::SeqCst) == session;
            if is_current && self.fsm.state() == State::Established {
                self.write_updates(sending);
                self.updates_out += 1;
                if let Some(c) = &mut self.conn {
                    waits = !c.unsent.left().is_empty();
                    c.unsent.counted += if waits { octets } else { 0 };
                }
                self.fsm.message_sent(now);
            }
            if !waits {
                self.written(octets);
            }
        }
    }

    /// `octets` of the outbox have left it.
    fn written(&mut self, octets: usize) {
        let before = self.outbox_state.queued.fetch_sub(octets, Ordering::SeqCst);
        if before - octets >= ROOM_BELOW {
            return;
        }
        if self.outbox_state.behind.swap(false, Ordering::SeqCst) {
            bgpfc_log::info!(
                "rib: the neighbor has read what waited",
                peer = self.cfg.addr
            );
        }
        // Said at the end of the turn, never by a RIB thread that writes.
        if self.outbox_state.awaited.swap(false, Ordering::SeqCst) {
            self.to_say = Some(RibMsg::Room);
        }
    }

    /// Write what the neighbor did not take before, as far as it does now. Whether there is
    /// nothing left of it.
    fn write_unsent(&mut self, now: Instant) -> bool {
        let Some(c) = self.conn.as_mut().filter(|_| !self.write_failed) else {
            return true;
        };
        if c.unsent.left().is_empty() {
            return true;
        }
        let taken = match bgpfc_sys::send_at_once(&c.stream, c.unsent.left()) {
            Ok(n) => n,
            Err(e) if is_not_now(&e) => 0,
            Err(e) => {
                bgpfc_log::warn!("write failed", peer = self.cfg.addr, error = e);
                self.write_failed = true;
                let counted = std::mem::take(&mut c.unsent).counted;
                self.written(counted);
                return true;
            }
        };
        let done = c.unsent.advance(taken);
        if !done {
            let wait = match c.unsent.again {
                Some((_, wait)) if taken == 0 => (wait * 2).min(TRY_AGAIN.1),
                _ => TRY_AGAIN.0,
            };
            c.unsent.again = Some((now + wait, wait));
        }
        let counted = if done {
            std::mem::take(&mut c.unsent.counted)
        } else {
            0
        };
        self.fsm.sending_waits(!done);
        if taken > 0 {
            // RFC 9687 §4.3: the peer reads.
            self.fsm.sending_waits(false);
            self.fsm.message_sent(now);
            self.fsm.sending_waits(!done);
        }
        self.written(counted);
        done
    }

    /// Write UPDATEs, as many as fit in [`WRITE_AT_ONCE`] at a time.
    fn write_updates(&mut self, sending: Sending) {
        let shared = match sending {
            Sending::Own(messages) => {
                #[cfg(feature = "profiling")]
                bgpfc_prof::metrics::UPDATES_SENT.add(messages.len());
                let mut some = Vec::new();
                for m in messages {
                    let m = self.signed(&m).unwrap_or(m);
                    if some.is_empty() {
                        some = m;
                    } else {
                        some.extend_from_slice(&m);
                    }
                    if some.len() >= WRITE_AT_ONCE {
                        self.write_raw(&std::mem::take(&mut some));
                    }
                }
                self.write_raw(&some);
                return;
            }
            Sending::Shared(shared) => shared,
        };
        #[cfg(feature = "profiling")]
        bgpfc_prof::metrics::UPDATES_SENT.add(shared.messages(self.cfg.addr));
        for piece in shared.pieces(self.cfg.addr) {
            for some in piece.chunks(WRITE_AT_ONCE) {
                self.write_raw(some);
            }
        }
    }

    /// The message with the signature that its path is to have, if it is to.
    fn signed(&self, message: &[u8]) -> Option<Vec<u8>> {
        let session = self.session.as_ref();
        let session = session.filter(|s| s.signed_send.any() && s.peer == PeerKind::External)?;
        self.signing.as_ref()?.sign(message, session)
    }

    fn write_message(&mut self, kind: MessageType, body: &[u8]) {
        match frame(kind, body) {
            Ok(bytes) => self.write_raw(&bytes),
            Err(e) => bgpfc_log::error!("cannot frame message", peer = self.cfg.addr, error = e),
        }
    }

    /// Write `bytes`, whole messages or the next part of some, as far as the neighbor takes
    /// them at once; the rest follows ([`Peer::write_unsent`]).
    fn write_raw(&mut self, bytes: &[u8]) {
        let Some(c) = self.conn.as_mut().filter(|_| !self.write_failed) else {
            return;
        };
        // Counted as attempted: a failed write ends the session anyway.
        #[cfg(feature = "profiling")]
        bgpfc_prof::metrics::BYTES_SENT.add(bytes.len());
        let mut rest = bytes;
        while c.unsent.left().is_empty() && !rest.is_empty() {
            match bgpfc_sys::send_at_once(&c.stream, rest) {
                Ok(n) => rest = rest.get(n..).unwrap_or_default(),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if is_not_now(&e) => break,
                Err(e) => {
                    bgpfc_log::warn!("write failed", peer = self.cfg.addr, error = e);
                    self.write_failed = true;
                    return;
                }
            }
        }
        if !rest.is_empty() {
            c.unsent.octets.extend_from_slice(rest);
            let (first, _) = TRY_AGAIN;
            (c.unsent.again).get_or_insert_with(|| (Instant::now() + first, first));
            self.fsm.sending_waits(true);
        }
    }

    /// Write what is left, waiting for the neighbor to take it, but no longer than
    /// [`LAST_WORDS`] while it takes nothing. Whether it took all.
    fn write_last(&mut self) -> bool {
        let mut since = Instant::now();
        while let Some(c) = self.conn.as_mut().filter(|c| !c.unsent.left().is_empty()) {
            if self.write_failed || c.path_failed {
                return false;
            }
            let before = c.unsent.left().len();
            let now = Instant::now();
            if self.write_unsent(now) {
                break;
            }
            let left = self.conn.as_ref().map_or(0, |c| c.unsent.left().len());
            if left < before {
                since = now;
            } else if now.saturating_duration_since(since) >= LAST_WORDS {
                return false;
            }
            thread::sleep(TRY_AGAIN.0);
        }
        !self.write_failed
    }

    fn rib_send(&mut self, msg: RibMsg) {
        if let (Some(bundle), RibMsg::Update { .. }) = (&mut self.bundle, &msg) {
            bundle.push(msg);
            return;
        }
        self.send_bundle();
        self.rib_send_now(msg);
    }

    /// Send the RIB thread the UPDATEs that wait to go together.
    fn send_bundle(&mut self) {
        let bundle = self.bundle.as_mut().map_or_default(std::mem::take);
        match (bundle.len(), cores::count()) {
            (0, _) => {}
            (1, 1) => bundle.into_iter().for_each(|msg| self.rib_send_now(msg)),
            (_, parts) => self.rib_send_now(cores::apart(bundle, parts)),
        }
    }

    fn rib_send_now(&mut self, msg: RibMsg) {
        let since = Instant::now();
        // A bounded channel: a RIB that cannot keep up blocks this peer
        // rather than letting memory grow (AGENTS.md §3 backpressure).
        if !cores::tell(&self.rib, &self.waiting, msg) {
            bgpfc_log::error!("rib thread gone", peer = self.cfg.addr);
        }
        self.fsm.held_up(since.elapsed());
    }

    /// The session as the files of the `mrt` block name it, over `conn`.
    fn mrt_session(&self, conn: Option<&Conn>) -> bgpfc_mrt::Session {
        bgpfc_mrt::Session {
            peer_as: self.cfg.fsm.remote_as,
            local_as: self.fsm.local_as(),
            peer: self.cfg.addr,
            local: conn.and_then(|c| c.local),
        }
    }

    /// Keep the OPEN received on a connection as it came: Peer Up has "the
    /// full OPEN message received" (RFC 7854 §4.10).
    fn keep_open(&mut self, conn: ConnId, message: &Result<Inbound, DecodeError>) {
        let Ok(Inbound::Open(_, body)) = message else {
            return;
        };
        let mut conns = self.conn.iter_mut().chain(&mut self.pending);
        if let (Some(c), Ok(m)) = (conns.find(|c| c.id == conn), frame(MessageType::Open, body)) {
            c.received_open = m;
        }
    }

    /// Put a message into the log of the `mrt` block. One whose framing was
    /// wrong is no message.
    fn log_message(&self, conn: ConnId, message: &Result<Inbound, DecodeError>) {
        let (Some(log), Ok(message)) = (self.mrt.as_ref().filter(|l| l.on()), message) else {
            return;
        };
        let conns = [&self.conn, &self.pending];
        let Some(conn) = conns.into_iter().flatten().find(|c| c.id == conn) else {
            return;
        };
        let framed = match message {
            Inbound::Open(_, body) => frame(MessageType::Open, body),
            Inbound::Update(body) => frame(MessageType::Update, body),
            Inbound::Notification(n) => n
                .encode(true)
                .and_then(|body| frame(MessageType::Notification, &body)),
            Inbound::Keepalive => Ok(KEEPALIVE.to_vec()),
            Inbound::RouteRefresh(body) => frame(MessageType::RouteRefresh, body),
        };
        let Ok(octets) = framed else {
            return;
        };
        let session = self.session.as_ref();
        let message = bgpfc_mrt::Message {
            octets: &octets,
            // RFC 6793 §4.1: what an UPDATE's ASNs are. Before there is a
            // session nothing depends on it.
            four_octet_as: session.is_none_or(|s| s.four_octet_as),
            add_path: session.map_or(&[], |s| &s.add_path_receive),
        };
        log.message(&self.mrt_session(Some(conn)), &message);
    }

    /// Put a change of state into the log of the `mrt` block, by the
    /// numbers of RFC 6396 §4.4.1.
    fn log_state(&self, old: State, new: State) {
        let Some(log) = self.mrt.as_ref().filter(|l| l.on()) else {
            return;
        };
        let number = |s| match s {
            State::Idle => 1,
            State::Connect => 2,
            State::Active => 3,
            State::OpenSent => 4,
            State::OpenConfirm => 5,
            State::Established => 6,
        };
        log.state(&bgpfc_mrt::StateChange {
            session: self.mrt_session(self.conn.as_ref()),
            old: number(old),
            new: number(new),
        });
    }

    /// A message (or framing error) on the FSM's connection.
    fn primary_message(&mut self, message: Result<Inbound, DecodeError>, now: Instant) {
        match message {
            Ok(Inbound::Open(open, _)) => {
                #[cfg(feature = "profiling")]
                self.open_timer.open();
                self.event(Event::BgpOpen(open), now);
            }
            Ok(Inbound::Update(body)) => self.update_received(&body, now),
            Ok(Inbound::Notification(n)) => {
                match n.shutdown_communication() {
                    Some(Ok(text)) => bgpfc_log::warn!(
                        "notification received",
                        peer = self.cfg.addr,
                        notification = n,
                        shutdown_communication = text
                    ),
                    Some(Err(e)) => bgpfc_log::warn!(
                        "notification received",
                        peer = self.cfg.addr,
                        notification = n,
                        shutdown_communication_error = e
                    ),
                    None => bgpfc_log::warn!(
                        "notification received",
                        peer = self.cfg.addr,
                        notification = n
                    ),
                }
                // RFC 4271 §8.1.5: event 24 for a version error, 25 otherwise.
                if n.code == ErrorCode::Open
                    && n.subcode == OpenSubcode::UnsupportedVersionNumber as u8
                {
                    self.event(Event::NotifMsgVerErr, now);
                } else {
                    let is_one =
                        |subcodes: &Vec<u8>| subcodes.is_empty() || subcodes.contains(&n.subcode);
                    let stays = n.code == ErrorCode::Cease
                        && self.cfg.disable_after.as_ref().is_some_and(is_one);
                    self.event(Event::NotifMsg(n), now);
                    if stays {
                        // Until a command starts it.
                        self.fsm.restart_after(crate::wiring::NEVER, now);
                    }
                }
            }
            Ok(Inbound::Keepalive) => self.event(Event::KeepAliveMsg, now),
            Ok(Inbound::RouteRefresh(body)) => self.route_refresh(&body, now),
            Err(e) => {
                // RFC 4271 §8.1.5: event 22 for an OPEN that failed §6.2,
                // event 21 for anything the header checks rejected.
                if e.code == ErrorCode::Open {
                    self.event(Event::BgpOpenMsgErr(e), now);
                } else {
                    self.event(Event::BgpHeaderErr(e), now);
                }
            }
        }
    }

    /// Whether `body` is a ROUTE-REFRESH with filters, from a peer that may send
    /// some (RFC 5291 §4: told by its length); then they go to the RIB. From any
    /// other it is one of a wrong length.
    fn take_filters(&mut self, body: &[u8], now: Instant) -> bool {
        let may = (self.session.as_ref()).is_some_and(|s| !s.filters_receive.is_empty());
        // RFC 7313 §3.2: a request is what filters come with.
        if !may || body.len() <= ROUTE_REFRESH_LEN || body[2] != 0 {
            return false;
        }
        let Some(message) = FilterMessage::decode(body) else {
            return false;
        };
        self.event(Event::RouteRefreshMsg, now);
        let peer = self.cfg.addr;
        self.rib_send(RibMsg::Filter { peer, message });
        true
    }

    /// A ROUTE-REFRESH. The RFC 7313 §3.2 Message Subtype is read only on a
    /// session that negotiated Enhanced Route Refresh; on any other the
    /// octet is the Reserved one of RFC 2918 §3, which the receiver ignores,
    /// and the message is a request.
    fn route_refresh(&mut self, body: &[u8], now: Instant) {
        let established = self.fsm.state() == State::Established;
        // RFC 7313 §5: the error for a wrong length is for a session with the
        // capability, and carries the message as far as a NOTIFICATION to the
        // peer can hold it.
        let enhanced = established
            && self
                .session
                .as_ref()
                .is_some_and(|s| s.route_refresh.enhanced());
        let echo = self
            .session
            .as_ref()
            .filter(|_| enhanced)
            .map(|s| max_data_len(s.extended_messages));
        if established && self.take_filters(body, now) {
            return;
        }
        let message = match RouteRefreshMessage::decode(body, echo) {
            Ok(m) => m,
            // RFC 7313 §5, or RFC 4271 §6.1 where it does not apply.
            Err(e) => {
                self.event(Event::BgpHeaderErr(e), now);
                return;
            }
        };
        self.event(Event::RouteRefreshMsg, now);
        if !established {
            return;
        }
        bgpfc_log::debug!(
            "route refresh received",
            peer = self.cfg.addr,
            family = message.family,
            subtype = message.subtype.to_u8(),
            enhanced = enhanced
        );
        let family = message.family;
        let subtype = if enhanced {
            message.subtype
        } else {
            RefreshSubtype::Request
        };
        let Some(session) = &self.session else {
            return;
        };
        // RFC 2918 §4: a request for a family we did not negotiate is
        // ignored. The brackets of the peer's own refresh are for the routes
        // it sends, those of any family we advertised.
        let known = match subtype {
            RefreshSubtype::Request => session.families.contains(&family),
            _ => session.receive_families.contains(&family),
        };
        if !known {
            bgpfc_log::debug!(
                "route refresh for unadvertised family",
                peer = self.cfg.addr,
                family = family
            );
            return;
        }
        let peer = self.cfg.addr;
        match subtype {
            RefreshSubtype::Request => self.rib_send(RibMsg::RouteRefresh { peer, family }),
            RefreshSubtype::BeginOfRefresh => self.rib_send(RibMsg::RefreshBegin { peer, family }),
            RefreshSubtype::EndOfRefresh => self.rib_send(RibMsg::RefreshEnd { peer, family }),
            // RFC 7313 §5: "it MUST ignore the received ROUTE-REFRESH
            // message. It SHOULD log an error for further analysis."
            RefreshSubtype::Unknown(subtype) => bgpfc_log::error!(
                "route refresh with an unknown message subtype ignored",
                peer = peer,
                family = family,
                subtype = subtype
            ),
        }
    }

    /// See to the signatures of the path of a route received.
    fn check_signatures(&self, decoded: &mut DecodedUpdate) {
        if let (Some(signing), Some(s)) = (&self.signing, &self.session) {
            // RFC 8205 §7.2: a count of 0 is an error unless a route server is expected.
            let transparent = s.role == Some(Role::RouteServerClient);
            signing.received(decoded, s, self.fsm.local_as(), transparent);
        }
    }

    /// How an UPDATE of the peer is read.
    fn reading(&self) -> DecodeContext {
        DecodeContext {
            // The RIB finds the link of a neighbor on one.
            next_hops: if bgpfc_wire::scope::is_scoped(self.cfg.addr)
                || matches!(
                    self.cfg.settings.options.link,
                    bgpfc_rib::peer::Link::Shared(_)
                ) {
                NextHops::LinkLocal
            } else {
                NextHops::Global
            },
            confederation: self.cfg.fsm.confederation,
            local_pref: if self.cfg.settings.options.passes.local_pref {
                ExternalLocalPref::Taken
            } else {
                ExternalLocalPref::Discarded
            },
            ..decode_context(self.session.as_ref(), self.cfg.allow_as_set)
        }
    }

    fn update_received(&mut self, body: &[u8], now: Instant) {
        #[cfg(feature = "profiling")]
        let started = bgpfc_prof::now();
        #[cfg(feature = "profiling")]
        bgpfc_prof::metrics::UPDATES_RECEIVED.inc();
        let ctx = self.reading();
        let families = (self.session.as_ref()).map_or(&[][..], |s| &s.receive_families);
        let decoded = UpdateMessage::decode(body, &ctx);
        match decoded.and_then(|d| unless_lost(d, families)) {
            Ok(mut decoded) => {
                self.check_signatures(&mut decoded);
                let established = self.fsm.state() == State::Established;
                self.event(Event::UpdateMsg, now);
                if established {
                    self.updates_in += 1;
                    self.malformed.decoded(self.cfg.addr, &decoded, body, now);
                    for d in &decoded.disabled {
                        // RFC 4760 §7: the RIB drops the family and the
                        // session stays; the rest of the UPDATE is used.
                        bgpfc_log::warn!(
                            "disabling address family after malformed update",
                            peer = self.cfg.addr,
                            family = d.family,
                            error = d.error
                        );
                    }
                    // None are left of a session that ended with this message.
                    let taken = self.session.as_ref().map(|s| &s.receive_families[..]);
                    let not_taken = taken.map(|taken| unadvertised(&decoded.message, taken));
                    for family in not_taken.into_iter().flatten() {
                        // RFC 4760 §8: the RIB ignores them.
                        bgpfc_log::warn!(
                            "ignoring routes of a family we did not advertise",
                            peer = self.cfg.addr,
                            family = family
                        );
                    }
                    // RFC 7311 §3.3: "the fact that the attribute was
                    // received SHOULD be logged (in a rate-limited manner)".
                    let aigp = |a: &PathAttribute| matches!(a, PathAttribute::Aigp(_));
                    if !self.aigp_said
                        && !self.cfg.settings.options.aigp
                        && decoded.message.attributes.iter().any(aigp)
                    {
                        self.aigp_said = true;
                        bgpfc_log::info!(
                            "accumulated igp metric ignored, as aigp is off",
                            peer = self.cfg.addr
                        );
                    }
                    // RFC 9552 §8.2.2: "SHOULD log a message for any errors
                    // found during syntax validation".
                    let passed_over = decoded.message.nlri_discarded();
                    if passed_over > 0 {
                        bgpfc_log::warn!(
                            "malformed nlri passed over",
                            peer = self.cfg.addr,
                            routes = passed_over
                        );
                    }
                    for d in &decoded.discarded {
                        bgpfc_log::debug!(
                            "attribute discarded",
                            peer = self.cfg.addr,
                            code = d.code,
                            reason = format!("{:?}", d.reason)
                        );
                    }
                    #[cfg(feature = "profiling")]
                    {
                        use bgpfc_prof::metrics::{PREFIXES_ANNOUNCED, PREFIXES_WITHDRAWN};
                        PREFIXES_ANNOUNCED.add(decoded.announcements().count());
                        PREFIXES_WITHDRAWN.add(decoded.withdrawals().count());
                    }
                    // RFC 4724 §2: an UPDATE that announces and withdraws
                    // nothing ends the initial update of a family. It
                    // carries no routes, and the RIB wants it as what it
                    // is. A damaged one (RFC 7606) is no marker.
                    let marker = decoded.message.end_of_rib_family().filter(|_| {
                        decoded.disabled.is_empty() && decoded.treated_as_withdraw.is_none()
                    });
                    if let Some(family) = marker {
                        bgpfc_log::debug!("end-of-rib", peer = self.cfg.addr, family = family);
                        self.rib_send(RibMsg::EndOfRib {
                            peer: self.cfg.addr,
                            family,
                        });
                        return;
                    }
                    self.rib_send(RibMsg::Update {
                        peer: self.cfg.addr,
                        update: Arc::new(decoded),
                        common: None,
                        #[cfg(feature = "profiling")]
                        started,
                        #[cfg(feature = "profiling")]
                        counts: true,
                    });
                }
            }
            // RFC 7606 §2: session reset.
            Err(e) => {
                self.malformed
                    .reset(self.cfg.addr, &e.notification, body, now);
                self.event(Event::UpdateMsgErr(e.notification), now);
            }
        }
    }

    /// A message on the tracked second connection: only its OPEN matters.
    fn pending_message(&mut self, message: Result<Inbound, DecodeError>, now: Instant) {
        match message {
            Ok(Inbound::Open(open, _)) => self.resolve_collision(&open, now),
            other => {
                bgpfc_log::debug!(
                    "unexpected traffic on second connection, closing",
                    peer = self.cfg.addr,
                    what = format!("{other:?}")
                );
                self.drop_pending();
            }
        }
    }

    /// RFC 4271 §6.8: keep one of the two connections, as
    /// [`preserved_initiator`] says.
    fn resolve_collision(&mut self, open: &OpenMessage, now: Instant) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let config = self.fsm.config();
        let keep_pending = preserved_initiator(
            (config.router_id, self.fsm.local_as()),
            (open.router_id, open.asn()),
        ) == Some(pending.initiator);
        bgpfc_log::info!(
            "connection collision",
            peer = self.cfg.addr,
            local_id = self.fsm.config().router_id,
            remote_id = open.router_id,
            keep = if keep_pending { "new" } else { "existing" }
        );
        if keep_pending {
            let [dump, restart @ ..] = collision_events(open);
            self.event(dump, now);
            self.conn = Some(pending);
            for event in restart {
                self.event(event, now);
            }
        } else {
            close_with_cease(&pending, CeaseSubcode::ConnectionCollisionResolution);
        }
    }
}

/// A NOTIFICATION with its header, as a monitoring station gets it.
fn pdu(n: &NotificationMessage) -> Option<Vec<u8>> {
    let body = n.encode(true).ok()?;
    frame(MessageType::Notification, &body).ok()
}

/// Why `event` ends a session, if it does and no NOTIFICATION of ours
/// follows (RFC 7854 §4.9).
fn ended_by(event: &Event) -> Down {
    match event {
        Event::NotifMsg(n) => pdu(n).map_or(Down::RemoteClosed, Down::RemoteNotification),
        Event::TcpConnectionFails => Down::RemoteClosed,
        other => Down::LocalEvent(other.number().into()),
    }
}

/// Why the session that `actions` ends does: with the NOTIFICATION in them,
/// else as `why` says.
fn down_reason(actions: &[Action], why: Down) -> Down {
    let ours = actions.iter().find_map(|a| match a {
        Action::SendNotification(n) => pdu(n),
        _ => None,
    });
    ours.map_or(why, Down::LocalNotification)
}

/// What an external neighbor without `multihop` is told when it cannot be
/// reached (`docs/config.md`, "Neighbors").
pub(crate) const MULTIHOP_HINT: &str = "external neighbor: more than one hop away needs multihop";

/// What is said when a connection that is signed gets no answer: RFC 2385
/// §2.0 and RFC 5925 §7.5 have the neighbor drop what is signed wrongly
/// without a word.
pub(crate) const SIGNED_HINT: &str =
    "signed session: also what a different key at the neighbor, or none, looks like";

/// How a connection error is logged: at warn when it differs from the
/// `previous` one, at debug when it repeats it, so that a neighbor that
/// stays unreachable gives one warning and not one per retry; and with
/// [`MULTIHOP_HINT`] when the neighbor is sent TTL 1 (`single_hop`) and the
/// error is what an expired TTL gives: an ICMP Time Exceeded makes Linux
/// fail a connect with `EHOSTUNREACH`, a router may answer
/// `ENETUNREACH`, and one that answers nothing leaves a timeout. A timeout
/// of a `signed` session has [`SIGNED_HINT`] instead.
fn failure(
    previous: Option<&str>,
    error: &io::Error,
    single_hop: bool,
    signed: bool,
) -> (Level, Option<&'static str>) {
    let repeated = previous.is_some_and(|p| p == error.to_string());
    let level = if repeated { Level::Debug } else { Level::Warn };
    let ttl_expired = matches!(
        error.kind(),
        io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::TimedOut
    );
    let hint = if signed && error.kind() == io::ErrorKind::TimedOut {
        Some(SIGNED_HINT)
    } else {
        (single_hop && ttl_expired).then_some(MULTIHOP_HINT)
    };
    (level, hint)
}

/// A neighbor's TTL as the log and `show neighbor` write it.
pub(crate) fn ttl_text(ttl: Option<NonZeroU8>) -> String {
    ttl.map_or_else(|| "system default".to_owned(), |t| t.to_string())
}

/// What the FSM is fed for `bgpfcctl clear neighbor`: a `ManualStop` with
/// RFC 4486 §4 Administrative Reset, carrying the RFC 9003 communication
/// when one was given, then a `ManualStart`. With `hard_reset` the Cease is
/// the data of a Hard Reset (RFC 8538 §3.1, §5.2), which has both sides
/// delete the other's routes instead of keeping them as stale ones. The stop
/// is the operator's, not a failure of the peer, so it is neither damped nor
/// counted toward the restart limit, and the start is the "administrative
/// intervention" that ends a run of failures (RFC 4486 §4).
fn reset_events(message: Option<&str>, hard_reset: bool) -> [Event; 2] {
    let cease = match message {
        Some(m) => NotificationMessage::shutdown(CeaseSubcode::AdministrativeReset, m)
            .unwrap_or_else(|_| NotificationMessage::cease(CeaseSubcode::AdministrativeReset)),
        None => NotificationMessage::cease(CeaseSubcode::AdministrativeReset),
    };
    let cease = if hard_reset {
        NotificationMessage::hard_reset(&cease)
    } else {
        cease
    };
    [Event::ManualStop(cease), Event::ManualStart]
}

/// Whether a write failed only as there is no room now.
fn is_not_now(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

/// `cease` wrapped in a Hard Reset where RFC 8538 §5.1 suggests one and
/// `exchanged` says the peer can read it: Maximum Number of Prefixes
/// Reached, Administrative Shutdown and Peer De-configured end a session
/// for good, or for long, so "there is no realistic hope that forwarding
/// can continue or that the session will be re-established within the
/// deadline". BFD Down is one of ours: the path that failed carries the
/// traffic too, so the routes must go (RFC 5882 §4.3.2, RFC 9384 §4). The
/// others (Other Configuration Change, Collision
/// Resolution, Out of Resources, Administrative Reset) stay graceful
/// Ceases; Administrative Reset is the operator's choice.
fn suggested_hard_reset(cease: NotificationMessage, exchanged: bool) -> NotificationMessage {
    let hard = exchanged
        && cease.code == ErrorCode::Cease
        && [
            CeaseSubcode::MaxPrefixesReached,
            CeaseSubcode::AdministrativeShutdown,
            CeaseSubcode::PeerDeconfigured,
            CeaseSubcode::BfdDown,
        ]
        .iter()
        .any(|s| *s as u8 == cease.subcode);
    if hard {
        NotificationMessage::hard_reset(&cease)
    } else {
        cease
    }
}

/// Whose connection of two colliding ones is kept, of the speakers `local`
/// and `remote`: RFC 4271 §6.8, the one "initiated by the BGP speaker with
/// the higher-valued BGP Identifier"; between equal identifiers, RFC 6286
/// §2.3, the one "initiated by the BGP speaker with the larger AS number".
/// Both speakers so keep the same connection. `None` when the AS numbers are
/// equal too, which the FSM refuses in the OPEN (RFC 6286 §2.2).
fn preserved_initiator(local: (RouterId, Asn), remote: (RouterId, Asn)) -> Option<Initiator> {
    let value = |(id, asn): (RouterId, Asn)| (id.to_u32(), asn.0);
    match value(local).cmp(&value(remote)) {
        std::cmp::Ordering::Greater => Some(Initiator::Local),
        std::cmp::Ordering::Less => Some(Initiator::Remote),
        std::cmp::Ordering::Equal => None,
    }
}

/// What the FSM is fed when the connection it runs on loses a collision
/// to one whose OPEN was `open` (RFC 4271 §6.8). `OpenCollisionDump` on the
/// losing connection sends the Cease and drops it (§8.2.2 event 23); the
/// FSM then goes on with the winner, which carries the OPEN already read.
/// That restart is automatic and passive (event 5): a `ManualStart` would be
/// the "administrative intervention" of RFC 4486 §4 and end the run of
/// damped failures, so that a peer whose restarts collide would never
/// reach the restart limit.
fn collision_events(open: &OpenMessage) -> [Event; 4] {
    [
        Event::OpenCollisionDump,
        Event::AutomaticStartPassive,
        Event::TcpConnectionConfirmed,
        Event::BgpOpen(open.clone()),
    ]
}

/// RFC 4271 §6.8: the losing connection is closed with a Cease.
fn close_with_cease(conn: &Conn, subcode: CeaseSubcode) {
    let n = NotificationMessage::cease(subcode);
    // Not in the middle of another message, and nothing waits for a neighbor that takes
    // nothing.
    if conn.unsent.left().is_empty()
        && let Ok(body) = n.encode(false)
        && let Ok(bytes) = frame(MessageType::Notification, &body)
    {
        let _ = bgpfc_sys::send_at_once(&conn.stream, &bytes);
    }
    let _ = conn.stream.shutdown(Shutdown::Both);
}

/// How to decode UPDATEs on `session`.
fn decode_context(session: Option<&Session>, allow_as_set: bool) -> DecodeContext {
    match session {
        Some(s) => DecodeContext {
            local_pref: ExternalLocalPref::Discarded,
            next_hops: bgpfc_wire::update::NextHops::Global,
            four_octet_as: s.four_octet_as,
            peer: s.peer,
            confederation: bgpfc_wire::update::Confederation::Outside,
            allow_as_set,
            // RFC 8950 §3, §4: once we advertised the capability, whether
            // or not the peer did; without it RFC 7606 §7.11 expects four
            // octets of next hop for IPv4 unicast.
            extended_next_hop: s
                .extended_next_hop_receive
                .contains(&AddressFamily::IPV4_UNICAST),
            // RFC 7911 §5: the peer sends Path Identifiers for the
            // families we advertised Receive for and it advertised Send.
            add_path: bgpfc_wire::update::AddPathFamilies::of(&s.add_path_receive),
            // RFC 8205 §2.2.
            signed_paths: s.signed_receive,
        },
        None => DecodeContext {
            local_pref: ExternalLocalPref::Discarded,
            next_hops: bgpfc_wire::update::NextHops::Global,
            four_octet_as: false,
            peer: PeerKind::External,
            confederation: bgpfc_wire::update::Confederation::Outside,
            allow_as_set,
            extended_next_hop: false,
            add_path: bgpfc_wire::update::AddPathFamilies::NONE,
            signed_paths: SignedFamilies::NONE,
        },
    }
}

/// `update`, or a session reset where one of the `families` of the session is lost with it and
/// that is to end it ([`DisabledFamily::ends_session`](bgpfc_wire::update::DisabledFamily)), or
/// is the only one, and one of those that say so: RFC 9552 §8.2.2, "the router
/// MUST perform a 'session reset' when the session is only being used for
/// BGP-LS".
fn unless_lost(
    update: DecodedUpdate,
    families: &[AddressFamily],
) -> Result<DecodedUpdate, UpdateError> {
    let lost = update.disabled.iter().find(|d| {
        let is_only = families == [d.family] && !d.family.is_unicast();
        is_only || d.ends_session && families.contains(&d.family)
    });
    match lost {
        Some(lost) => Err(UpdateError {
            notification: lost.error.clone(),
        }),
        None => Ok(update),
    }
}

/// The families `m` carries routes of, announced or withdrawn, that are not
/// among `taken`, the families we advertised (RFC 4760 §8), each once.
fn unadvertised(m: &UpdateMessage, taken: &[AddressFamily]) -> Vec<AddressFamily> {
    let ipv4 =
        (!m.withdrawn.is_empty() || !m.nlri.is_empty()).then_some(AddressFamily::IPV4_UNICAST);
    let mut out = Vec::new();
    for family in ipv4
        .into_iter()
        .chain(m.mp_reach.as_ref().map(|r| r.family))
        .chain(m.mp_unreach.as_ref().map(|u| u.family))
    {
        if !taken.contains(&family) && !out.contains(&family) {
            out.push(family);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bgpfc_wire::capability::Capability;
    use bgpfc_wire::mp::{MpReach, MpUnreach, NextHop};
    use std::assert_matches;

    /// docs/config.md, "Neighbors": one warning per new error, with the
    /// hint where TTL 1 is the likely cause, and debug while it repeats.
    #[test]
    fn connect_errors_are_folded_with_a_hint() {
        let unreachable = io::Error::from_raw_os_error(113); // EHOSTUNREACH
        let no_network = io::Error::from_raw_os_error(101); // ENETUNREACH
        let refused = io::Error::from_raw_os_error(111); // ECONNREFUSED
        let timed_out = io::Error::new(io::ErrorKind::TimedOut, "connection timed out");
        let hint = Some(MULTIHOP_HINT);
        // The first of its kind: a warning, with the hint for a
        // single-hop neighbor and the errors an expired TTL gives.
        assert_eq!(
            failure(None, &unreachable, true, false),
            (Level::Warn, hint)
        );
        assert_eq!(failure(None, &no_network, true, false), (Level::Warn, hint));
        assert_eq!(failure(None, &timed_out, true, false), (Level::Warn, hint));
        assert_eq!(
            failure(None, &timed_out, true, true),
            (Level::Warn, Some(SIGNED_HINT))
        );
        assert_eq!(failure(None, &unreachable, true, true), (Level::Warn, hint));
        assert_eq!(failure(None, &refused, true, false), (Level::Warn, None));
        // With `multihop`, or an internal neighbor: no hint.
        assert_eq!(
            failure(None, &unreachable, false, false),
            (Level::Warn, None)
        );
        // The same again: debug, hint and all.
        let same = unreachable.to_string();
        assert_eq!(
            failure(Some(&same), &unreachable, true, false),
            (Level::Debug, hint)
        );
        // Another error: a warning again.
        assert_eq!(
            failure(Some(&same), &refused, true, false),
            (Level::Warn, None)
        );
        assert_eq!(
            failure(Some(&refused.to_string()), &unreachable, true, false),
            (Level::Warn, hint)
        );
        assert_eq!(ttl_text(NonZeroU8::new(1)), "1");
        assert_eq!(ttl_text(Some(NonZeroU8::MAX)), "255");
        assert_eq!(ttl_text(None), "system default");
    }

    #[test]
    fn families_we_did_not_advertise_are_named_once() {
        let v4 = AddressFamily::IPV4_UNICAST;
        let v6 = AddressFamily::IPV6_UNICAST;
        let p = |s: &str| s.parse().unwrap();
        let mut m = UpdateMessage {
            withdrawn: vec![p("192.0.2.0/24")],
            mp_reach: Some(MpReach {
                objects: bgpfc_wire::nlri::Objects::default(),
                family: v6,
                next_hop: NextHop::Ipv6 {
                    global: "2001:db8::1".parse().unwrap(),
                    link_local: None,
                },
                nlri: vec![p("2001:db8:1::/48")],
            }),
            mp_unreach: Some(MpUnreach {
                objects: bgpfc_wire::nlri::Objects::default(),
                family: v6,
                withdrawn: vec![p("2001:db8:2::/48")],
            }),
            ..UpdateMessage::default()
        };
        assert_eq!(unadvertised(&m, &[v4]), vec![v6]);
        assert_eq!(unadvertised(&m, &[v6]), vec![v4]);
        assert_eq!(unadvertised(&m, &[v4, v6]), vec![]);
        assert_eq!(unadvertised(&m, &[]), vec![v4, v6]);
        m.withdrawn.clear();
        assert_eq!(unadvertised(&m, &[]), vec![v6]);
        assert_eq!(unadvertised(&UpdateMessage::default(), &[]), vec![]);
    }

    /// Two speakers keep the same connection, whichever opened it: the
    /// larger BGP Identifier's (RFC 4271 §6.8), then the larger AS's (RFC
    /// 6286 §2.3).
    #[test]
    fn both_sides_of_a_collision_keep_the_same_connection() {
        let speaker = |id, asn| (RouterId::new(id).unwrap(), Asn(asn));
        for (winner, loser) in [
            (speaker(2, 65_001), speaker(1, 65_002)),
            (speaker(0x8000_0000, 1), speaker(0x7fff_ffff, 2)),
            (speaker(1, 65_002), speaker(1, 65_001)),
            (speaker(1, 4_200_000_000), speaker(1, 65_001)),
        ] {
            assert_eq!(preserved_initiator(winner, loser), Some(Initiator::Local));
            assert_eq!(preserved_initiator(loser, winner), Some(Initiator::Remote));
        }
        let one = speaker(1, 65_001);
        assert_eq!(preserved_initiator(one, one), None);
    }

    #[test]
    fn a_collision_keeps_the_run_of_damped_failures() {
        use bgpfc_wire::types::{Asn, HoldTime, RouterId};
        // RFC 4486 §4: one automatic restart allowed, and one damped
        // failure behind us.
        let mut cfg = bgpfc_fsm::Config::new(Asn(65_000), RouterId::new(1).unwrap(), Asn(65_001));
        cfg.damping = Some(bgpfc_fsm::Damping {
            restart_limit: Some(1),
            ..bgpfc_fsm::Damping::default()
        });
        let mut fsm = Fsm::new(cfg);
        let now = Instant::now();
        fsm.handle(Event::ManualStart, now);
        fsm.handle(Event::TcpCrAcked, now);
        fsm.handle(Event::HoldTimerExpires, now);
        fsm.handle(Event::IdleHoldTimerExpires, now);
        fsm.handle(Event::TcpCrAcked, now);
        assert_eq!(fsm.damped_failures(), 1);
        // The peer's connection wins the collision.
        let open = OpenMessage::new(
            Asn(65_001),
            HoldTime::new(90).unwrap(),
            RouterId::new(2).unwrap(),
            Vec::new(),
        );
        for event in collision_events(&open) {
            let actions = fsm.handle(event, now);
            assert!(
                !actions
                    .iter()
                    .any(|a| matches!(a, Action::RestartLimitReached { .. })),
                "{actions:?}"
            );
        }
        // On with the winner, the run neither grown nor ended.
        assert_eq!(fsm.state(), State::OpenConfirm);
        assert_eq!(fsm.damped_failures(), 1);
        assert!(fsm.automatic_start_allowed());
    }

    #[test]
    fn a_hard_clear_is_no_failure_and_restarts_the_peer() {
        use bgpfc_wire::types::{Asn, RouterId};
        // RFC 4486 §4: no automatic restart allowed at all; the operator's
        // reset must neither count as a failure nor claim the peer stays
        // down.
        let mut cfg = bgpfc_fsm::Config::new(Asn(65_000), RouterId::new(1).unwrap(), Asn(65_001));
        cfg.damping = Some(bgpfc_fsm::Damping {
            restart_limit: Some(0),
            ..bgpfc_fsm::Damping::default()
        });
        for message in [None, Some("maintenance")] {
            let mut fsm = Fsm::new(cfg.clone());
            let now = Instant::now();
            fsm.handle(Event::ManualStart, now);
            fsm.handle(Event::TcpCrAcked, now);
            assert_eq!(fsm.state(), State::OpenSent);
            let actions: Vec<Action> = reset_events(message, false)
                .into_iter()
                .flat_map(|e| fsm.handle(e, now))
                .collect();
            assert!(
                !actions
                    .iter()
                    .any(|a| matches!(a, Action::RestartLimitReached { .. })),
                "{actions:?}"
            );
            let sent: Vec<&NotificationMessage> = actions
                .iter()
                .filter_map(|a| match a {
                    Action::SendNotification(n) => Some(n),
                    _ => None,
                })
                .collect();
            assert_eq!(sent.len(), 1, "{actions:?}");
            assert_eq!(
                (sent[0].code, sent[0].subcode),
                (ErrorCode::Cease, CeaseSubcode::AdministrativeReset as u8)
            );
            assert_eq!(
                sent[0].shutdown_communication().and_then(Result::ok),
                message
            );
            assert_eq!(fsm.state(), State::Connect);
            assert_eq!(fsm.damped_failures(), 0);
            assert!(fsm.automatic_start_allowed());
        }
    }

    #[test]
    fn a_hard_clear_carries_the_reset_in_a_hard_reset() {
        // RFC 8538 §3.1: the Hard Reset encapsulates the NOTIFICATION that
        // says why; §5.2: a Shutdown Communication goes inside, with the
        // Administrative Reset.
        let [stop, start] = reset_events(Some("maintenance"), true);
        let Event::ManualStop(n) = stop else {
            panic!("{stop:?}");
        };
        assert!(n.is_hard_reset());
        let inner = n.hard_reset_inner().unwrap();
        assert_eq!(
            (inner.code, inner.subcode),
            (ErrorCode::Cease, CeaseSubcode::AdministrativeReset as u8)
        );
        assert_eq!(
            n.shutdown_communication().and_then(Result::ok),
            Some("maintenance")
        );
        assert_eq!(start, Event::ManualStart);
        let [stop, _] = reset_events(None, true);
        assert_matches!(stop, Event::ManualStop(n) if n.is_hard_reset());
    }

    #[test]
    fn hard_resets_are_suggested_for_the_reasons_rfc_8538_gives() {
        // RFC 8538 §5.1, the table: Hard Reset for Maximum Number of
        // Prefixes Reached, Administrative Shutdown and Peer De-configured,
        // a graceful Cease for the others.
        for (subcode, hard) in [
            (CeaseSubcode::MaxPrefixesReached, true),
            (CeaseSubcode::AdministrativeShutdown, true),
            (CeaseSubcode::PeerDeconfigured, true),
            // RFC 9384 §4.
            (CeaseSubcode::BfdDown, true),
            (CeaseSubcode::AdministrativeReset, false),
            (CeaseSubcode::ConnectionRejected, false),
            (CeaseSubcode::OtherConfigurationChange, false),
            (CeaseSubcode::ConnectionCollisionResolution, false),
            (CeaseSubcode::OutOfResources, false),
        ] {
            let cease = NotificationMessage::cease(subcode);
            let sent = suggested_hard_reset(cease.clone(), true);
            assert_eq!(sent.is_hard_reset(), hard, "{subcode:?}");
            if hard {
                assert_eq!(sent.hard_reset_inner(), Some(cease.clone()));
            } else {
                assert_eq!(sent, cease);
            }
            // RFC 8538 §4: a peer that did not send the bit gets the
            // Cease as it was, which ends the session for it all the same.
            assert_eq!(suggested_hard_reset(cease.clone(), false), cease);
        }
        // The data of a Maximum Number of Prefixes Reached goes along.
        let max = NotificationMessage::max_prefixes_reached(AddressFamily::IPV4_UNICAST, 9);
        assert_eq!(
            suggested_hard_reset(max.clone(), true).hard_reset_inner(),
            Some(max)
        );
        // No other code, and no Hard Reset already, is touched.
        let hold = NotificationMessage::hold_timer_expired();
        assert_eq!(suggested_hard_reset(hold.clone(), true), hold);
        let already = NotificationMessage::hard_reset(&NotificationMessage::cease(
            CeaseSubcode::AdministrativeShutdown,
        ));
        assert_eq!(suggested_hard_reset(already.clone(), true), already);
    }

    /// The session an FSM advertising `ours` negotiates with a peer
    /// advertising `theirs`.
    fn negotiated(ours: Vec<Capability>, theirs: Vec<Capability>) -> Session {
        use bgpfc_wire::types::{Asn, HoldTime, RouterId};
        let mut cfg = bgpfc_fsm::Config::new(Asn(65_000), RouterId::new(1).unwrap(), Asn(65_001));
        cfg.capabilities = ours;
        let mut fsm = Fsm::new(cfg);
        let now = Instant::now();
        fsm.handle(Event::ManualStart, now);
        fsm.handle(Event::TcpCrAcked, now);
        let open = OpenMessage::new(
            Asn(65_001),
            HoldTime::new(90).unwrap(),
            RouterId::new(2).unwrap(),
            theirs,
        );
        fsm.handle(Event::BgpOpen(open), now);
        fsm.session().cloned().unwrap()
    }

    /// A peer thread's state, not running, whose neighbor is `listener`.
    fn idle_peer(graceful_restart: bool) -> (Peer, std::net::TcpListener) {
        use bgpfc_wire::types::{Asn, RestartTime, RouterId};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut fsm = bgpfc_fsm::Config::new(Asn(65_000), RouterId::new(1).unwrap(), Asn(65_001));
        if graceful_restart {
            fsm.graceful_restart = Some(bgpfc_fsm::GracefulRestart {
                aware: false,
                restart_time: RestartTime::new(120).unwrap(),
            });
        }
        let cfg = PeerConfig {
            watch: crate::link::Watch::Nothing,
            disable_after: None,
            filters: Vec::new(),
            addr: "127.0.0.1".parse().unwrap(),
            port: listener.local_addr().unwrap().port(),
            fsm,
            allow_as_set: false,
            settings: NeighborSettings::default(),
            ttl: None,
            min_ttl: None,
            local: None,
            device: None,
            free_bind: false,
            auth: None,
            single_hop: false,
        };
        let (rib, _) = sync_channel(4);
        let (_, peer) = prepare(cfg, rib, Arc::default());
        (peer, listener)
    }

    /// Give `peer` a connection to `listener` as the FSM's, with the
    /// neighbor's end of it.
    fn connect(peer: &mut Peer, listener: &std::net::TcpListener) -> (ConnId, TcpStream) {
        let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (theirs, _) = listener.accept().unwrap();
        let conn = peer.new_conn(ours, Initiator::Local);
        let id = conn.id;
        peer.conn = Some(conn);
        (id, theirs)
    }

    /// Whether `theirs` has been closed by the other end (EOF or reset)
    /// within `wait`, whatever was sent before.
    fn closed_within(theirs: &mut TcpStream, wait: Duration) -> bool {
        use std::io::Read;
        theirs.set_read_timeout(Some(wait)).unwrap();
        loop {
            match theirs.read(&mut [0; 64]) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(e) => {
                    return !matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    );
                }
            }
        }
    }

    /// `docs/config.md`, "Dynamic neighbors": what decides when one goes.
    #[test]
    fn a_neighbor_is_unused_while_it_waits_and_not_while_idle() {
        let (mut peer, _listener) = idle_peer(true);
        let unused = Arc::clone(&peer.unused);
        let from = || *unused.lock().unwrap();
        let now = Instant::now();
        assert_eq!(from(), None);
        peer.event(Event::ManualStart, now);
        assert_eq!(from(), Some(now + UNUSED));
        // RFC 4271 §8.2.2: the stop leaves it Idle.
        let stop = || {
            Event::ManualStop(NotificationMessage::cease(
                CeaseSubcode::AdministrativeReset,
            ))
        };
        peer.event(stop(), now);
        assert_eq!(from(), None);
        // The routes of its last session are kept for longer, or not.
        for (kept, until) in [(120, 120), (1, 60)] {
            peer.kept_until = Some(now + Duration::from_secs(kept));
            peer.event(Event::ManualStart, now);
            assert_eq!(from(), Some(now + Duration::from_secs(until)));
            peer.event(stop(), now);
        }
    }

    #[test]
    fn a_lingering_connection_stays_open_until_the_neighbor_closes_it() {
        let (mut peer, listener) = idle_peer(true);
        let (id, mut theirs) = connect(&mut peer, &listener);
        peer.drop_conn(true);
        assert!(peer.conn.is_none());
        assert!(peer.lingering.as_ref().is_some_and(|l| l.id == id));
        assert!(!closed_within(&mut theirs, Duration::from_millis(200)));
        // The reader thread reports the neighbor's close, which ends the
        // wait, and the connection goes with it.
        drop(theirs);
        let closed = peer
            .rx
            .as_ref()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_matches!(closed, PeerInput::Closed { conn } if conn == id);
        peer.input(closed);
        assert!(peer.lingering.is_none());
    }

    #[test]
    fn a_lingering_connection_is_closed_when_its_time_is_up() {
        let (mut peer, listener) = idle_peer(true);
        let (_, mut theirs) = connect(&mut peer, &listener);
        peer.drop_conn(true);
        let until = peer.lingering.as_ref().unwrap().until;
        peer.expire_linger(Instant::now());
        assert!(peer.lingering.is_some());
        assert!(!closed_within(&mut theirs, Duration::from_millis(100)));
        peer.expire_linger(until);
        assert!(peer.lingering.is_none());
        assert!(closed_within(&mut theirs, Duration::from_secs(5)));
    }

    #[test]
    fn a_connection_is_made_after_the_lingering_one_is_gone() {
        let (mut peer, listener) = idle_peer(true);
        let (_, _theirs) = connect(&mut peer, &listener);
        peer.drop_conn(true);
        // RFC 4271 §8.2.2: the start brings the FSM to Connect and asks for
        // a connection, which waits for the neighbor to close the old one.
        peer.event(Event::ManualStart, Instant::now());
        assert_eq!(peer.fsm.state(), State::Connect);
        assert!(peer.connect_waits);
        listener.set_nonblocking(true).unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(listener.accept().is_err());
        peer.end_linger();
        assert!(!peer.connect_waits);
        let deadline = Instant::now() + Duration::from_secs(5);
        while listener.accept().is_err() {
            assert!(Instant::now() < deadline, "no connection was made");
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn no_connection_is_made_after_the_fsm_has_gone_idle() {
        let (mut peer, listener) = idle_peer(true);
        let (_, _theirs) = connect(&mut peer, &listener);
        peer.drop_conn(true);
        peer.event(Event::ManualStart, Instant::now());
        let stop = NotificationMessage::cease(CeaseSubcode::AdministrativeShutdown);
        peer.event(Event::ManualStop(stop), Instant::now());
        assert_eq!(peer.fsm.state(), State::Idle);
        assert!(peer.connect_waits);
        peer.end_linger();
        assert!(!peer.connect_waits);
        listener.set_nonblocking(true).unwrap();
        thread::sleep(Duration::from_millis(100));
        assert!(listener.accept().is_err());
    }

    #[test]
    fn only_a_notification_that_ends_an_established_session_of_a_gr_neighbor_lingers() {
        use bgpfc_wire::capability::Capability;
        let session = negotiated(
            vec![Capability::Multiprotocol(AddressFamily::IPV4_UNICAST)],
            vec![Capability::Multiprotocol(AddressFamily::IPV4_UNICAST)],
        );
        let stop = || NotificationMessage::cease(CeaseSubcode::AdministrativeReset);
        // (graceful restart on, session up, NOTIFICATION sent, lingers)
        for (gr, up, notified, lingers) in [
            (true, true, true, true),
            // RFC 4724 §4.2: without the capability a NOTIFICATION and a
            // failure of the transport are the same to the neighbor.
            (false, true, true, false),
            // Nothing is kept of a session that never came up.
            (true, false, true, false),
            // A failure of the transport has no NOTIFICATION to deliver.
            (true, true, false, false),
        ] {
            let (mut peer, listener) = idle_peer(gr);
            let (_, mut theirs) = connect(&mut peer, &listener);
            let restart = bgpfc_fsm::PeerRestart {
                restart_time: bgpfc_wire::types::RestartTime::MAX,
                restarting: false,
                notification: true,
                families: Vec::new(),
                takes_long_lived: false,
                long_lived: Vec::new(),
            };
            peer.session = up.then(|| Session {
                restart: Some(Box::new(bgpfc_fsm::Restart {
                    peer: gr.then_some(restart),
                })),
                ..session.clone()
            });
            let mut actions = Vec::new();
            if notified {
                actions.push(Action::SendNotification(stop()));
            }
            actions.push(Action::SessionDown { retain: None });
            actions.push(Action::DropConnection);
            peer.apply(actions, Down::LocalEvent(0));
            let case = (gr, up, notified);
            assert_eq!(peer.lingering.is_some(), lingers, "{case:?}");
            assert_eq!(
                closed_within(&mut theirs, Duration::from_millis(200)),
                !lingers,
                "{case:?}"
            );
        }
    }

    /// RFC 4271 §9.2: a session begins with the routes there are then. The RIB thread may not
    /// know yet that the one before is over, and go on with that.
    #[test]
    fn what_was_for_the_session_before_is_not_sent() {
        let (mut peer, _rib, mut theirs) = established(&[], &[]);
        assert_eq!(peer.outbox_state.session.load(Ordering::SeqCst), 1);
        // It ended, and the neighbor was back at once.
        peer.outbox_state.session.store(2, Ordering::SeqCst);
        let update = |n: u8| {
            let body = [0, 4, 24, 192, 0, n, 0, 0];
            frame(MessageType::Update, &body).unwrap()
        };
        let (outbox, waits) = channel();
        peer.outbox = waits;
        for (session, n) in [(1, 1), (2, 2), (1, 3), (2, 4)] {
            let sending = Sending::Own(vec![update(n)]);
            (peer.outbox_state.queued).fetch_add(sending.octets(), Ordering::SeqCst);
            outbox.send((session, sending)).unwrap();
        }
        peer.write_outbox(Instant::now());
        let updates: Vec<u8> = (received(&mut theirs).iter())
            .filter(|(kind, _)| *kind == 2)
            .map(|(_, body)| body[5])
            .collect();
        assert_eq!(updates, [2, 4]);
        assert_eq!(peer.outbox_state.queued.load(Ordering::SeqCst), 0);
    }

    /// RFC 4271 §6.5: what the neighbor has sent counts though nobody has looked at it yet, as
    /// when we have waited for the RIB thread longer than the Hold Time.
    #[test]
    fn the_time_that_the_rib_takes_is_not_the_neighbors() {
        let (mut peer, rib, _theirs) = established(&[], &[]);
        // Of its Hold Time of 90 seconds it has half a second left.
        let then = Instant::now().checked_sub(Duration::from_millis(89_500));
        peer.event(Event::KeepAliveMsg, then.unwrap());
        while peer.rib.try_send(RibMsg::Room).is_ok() {}
        let busy = thread::spawn(move || {
            thread::sleep(Duration::from_secs(1));
            rib.recv().unwrap();
            rib
        });
        peer.rib_send(RibMsg::Room);
        peer.expire();
        assert_eq!(peer.fsm.state(), State::Established);
        // Nothing comes after that either: the session ends as ever.
        thread::sleep(Duration::from_millis(600));
        let rib = busy.join().unwrap();
        thread::spawn(move || while rib.recv().is_ok() {});
        peer.expire();
        assert_eq!(peer.fsm.state(), State::Idle);
    }

    /// What is read while there is much goes by the queue, and nothing overtakes it.
    #[test]
    fn what_a_neighbor_says_is_heard_in_order() {
        let caps = refresh_caps(true);
        let (mut peer, rib, theirs) = established(&caps, &caps);
        let conn = peer.conn.as_ref().unwrap().id;
        let (rx, seat, tx) = (
            peer.rx.take().unwrap(),
            Arc::clone(&peer.seat),
            peer.tx.clone(),
        );
        let ear = Ear::new(Arc::clone(&seat), tx.clone());
        let served = thread::spawn(move || seat.serve(peer, &rx));
        let net = move |n: u8| {
            let mut bodies = Bodies::default();
            // Withdrawn, 10.0.n.0/24.
            bodies.push(&[0, 4, 24, 10, 0, n, 0, 0]);
            PeerInput::UpdatesReceived { conn, bodies }
        };
        let says = thread::spawn(move || {
            for n in 0..200 {
                assert!(ear.hear(net(n), n % 3 == 0));
            }
        });
        for n in 0..200 {
            let Ok(RibMsg::Update { update, .. }) = rib.recv_timeout(Duration::from_secs(20))
            else {
                panic!("no update {n}");
            };
            let is: Vec<_> = update.withdrawals().map(|w| format!("{w:?}")).collect();
            assert_eq!(is.len(), 1);
            assert!(is[0].contains(&format!("10.0.{n}.0")), "{is:?} for {n}");
        }
        says.join().unwrap();
        tx.send(PeerInput::Stop(CeaseSubcode::AdministrativeShutdown))
            .unwrap();
        drop(theirs);
        thread::spawn(move || while rib.recv().is_ok() {});
        served.join().unwrap();
    }

    /// A RIB thread writes an UPDATE itself, and leaves alone a peer that another thread has.
    #[test]
    fn an_update_is_written_by_the_thread_that_has_it() {
        let caps = refresh_caps(false);
        let (mut peer, _rib, mut theirs) = established(&caps, &caps);
        assert_eq!(received(&mut theirs).len(), 2);
        let (outbox, waits) = channel();
        peer.outbox = waits;
        peer.outbox_state.session.store(1, Ordering::SeqCst);
        let (tx, woken) = sync_channel(4);
        let handle = PeerHandle {
            seat: Arc::clone(&peer.seat),
            state: Arc::clone(&peer.outbox_state),
            outbox,
            ..PeerHandle::on(peer.cfg.addr, tx)
        };
        let (rx, seat) = (peer.rx.take().unwrap(), Arc::clone(&peer.seat));
        let tx = peer.tx.clone();
        let served = thread::spawn(move || seat.serve(peer, &rx));
        // Until it sits there, and sleeps.
        let (reply, report) = sync_channel(1);
        tx.send(PeerInput::Report(reply)).unwrap();
        report.recv().unwrap();
        thread::sleep(Duration::from_millis(50));
        let update = || Sending::Own(vec![KEEPALIVE.to_vec()]);
        let mut at_once = 1;
        handle.send_updates(1, update(), &mut at_once).unwrap();
        assert_eq!(at_once, 0);
        assert!(woken.try_recv().is_err(), "its thread was woken");
        assert_eq!(received(&mut theirs).len(), 1);
        // No more of them: the thread is to write it.
        handle.send_updates(1, update(), &mut at_once).unwrap();
        assert_matches!(woken.try_recv(), Ok(PeerInput::Updates));
        assert_eq!(received(&mut theirs).len(), 0);
        tx.send(PeerInput::Updates).unwrap();
        assert_eq!(received(&mut theirs).len(), 1);
        tx.send(PeerInput::Stop(CeaseSubcode::AdministrativeShutdown))
            .unwrap();
        drop(theirs);
        served.join().unwrap();
        // Nobody sits there any more.
        assert!(!handle.seat.write_at_once());
    }

    /// A peer thread with its session Established, whatever `ours` and
    /// `theirs` advertise, the RIB messages it sent so far read, and the
    /// neighbor's end of the connection.
    fn established(
        ours: &[Capability],
        theirs: &[Capability],
    ) -> (Peer, Receiver<RibMsg>, TcpStream) {
        use bgpfc_wire::types::{Asn, HoldTime, RouterId};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut fsm = bgpfc_fsm::Config::new(Asn(65_000), RouterId::new(1).unwrap(), Asn(65_001));
        fsm.capabilities = ours.to_vec();
        let cfg = PeerConfig {
            watch: crate::link::Watch::Nothing,
            disable_after: None,
            filters: Vec::new(),
            addr: "127.0.0.1".parse().unwrap(),
            port: listener.local_addr().unwrap().port(),
            fsm,
            allow_as_set: false,
            settings: NeighborSettings::default(),
            ttl: None,
            min_ttl: None,
            local: None,
            device: None,
            free_bind: false,
            auth: None,
            single_hop: false,
        };
        let (rib_tx, rib) = sync_channel(16);
        let (_, mut peer) = prepare(cfg, rib_tx, Arc::default());
        let (_, stream) = connect(&mut peer, &listener);
        let now = Instant::now();
        peer.event(Event::ManualStart, now);
        peer.event(Event::TcpCrAcked, now);
        let open = OpenMessage::new(
            Asn(65_001),
            HoldTime::new(90).unwrap(),
            RouterId::new(2).unwrap(),
            theirs.to_vec(),
        );
        peer.event(Event::BgpOpen(open), now);
        peer.event(Event::KeepAliveMsg, now);
        assert_eq!(peer.fsm.state(), State::Established);
        assert_matches!(rib.try_recv(), Ok(RibMsg::PeerUp { .. }));
        (peer, rib, stream)
    }

    /// The messages `theirs` has been sent, as (type, body), read until the
    /// connection is quiet or closed.
    fn received(theirs: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
        use std::io::Read;
        theirs
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut all = Vec::new();
        loop {
            let mut header = [0u8; 19];
            if theirs.read_exact(&mut header).is_err() {
                return all;
            }
            let mut body = vec![0; usize::from(u16::from_be_bytes([header[16], header[17]])) - 19];
            if theirs.read_exact(&mut body).is_err() {
                return all;
            }
            all.push((header[18], body));
        }
    }

    #[test]
    fn a_panic_ends_the_session_and_the_thread_starts_it_again() {
        let caps = refresh_caps(false);
        let (peer, rib, mut theirs) = established(&caps, &caps);
        let tx = peer.tx.clone();
        thread::spawn(move || peer.run());
        let state = || {
            let (reply, report) = sync_channel(1);
            tx.send(PeerInput::Report(reply)).unwrap();
            report.recv_timeout(Duration::from_secs(5)).unwrap().state
        };
        assert_eq!(state(), State::Established);
        tx.send(PeerInput::Panic).unwrap();
        // RFC 4486 §4: Cease / Administrative Reset, then the end.
        let cease = received(&mut theirs).pop().unwrap();
        assert_eq!(cease, (3, vec![6, 4]));
        assert!(closed_within(&mut theirs, Duration::from_secs(5)));
        assert_matches!(
            rib.recv_timeout(Duration::from_secs(5)),
            Ok(RibMsg::PeerDown { retain: None, .. })
        );
        // It connects again after the pause.
        let listener = std::net::TcpListener::bind(theirs.local_addr().unwrap()).unwrap();
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while listener.accept().is_err() {
            assert!(Instant::now() < deadline, "the neighbor stays idle");
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_question_is_answered_though_the_queue_is_full() {
        let caps = refresh_caps(false);
        let (mut peer, _rib, _theirs) = established(&caps, &caps);
        let handle = PeerHandle {
            asked: Arc::clone(&peer.asked),
            ..PeerHandle::on(peer.cfg.addr, peer.tx.clone())
        };
        while handle.tx.try_send(PeerInput::Updates).is_ok() {}
        let (reply, report) = sync_channel(1);
        handle.ask(reply);
        assert!(report.try_recv().is_err());
        // After whatever comes next.
        peer.input(PeerInput::Updates);
        assert_eq!(report.try_recv().unwrap().state, State::Established);
    }

    /// RFC 5882 §4.2, RFC 9384 §3.
    #[test]
    fn a_failed_path_ends_the_session_with_bfd_down() {
        let caps = refresh_caps(false);
        let (mut peer, rib, mut theirs) = established(&caps, &caps);
        let failure = Arc::clone(&peer.path_failure);
        let fail = || *failure.lock().unwrap() = Some(Failure::Bfd("a test".to_owned()));
        fail();
        peer.check_path(Instant::now());
        assert_ne!(peer.fsm.state(), State::Established);
        assert_eq!(received(&mut theirs).pop().unwrap(), (3, vec![6, 10]));
        assert_matches!(
            rib.try_iter().last(),
            Some(RibMsg::PeerDown { retain: None, .. })
        );
        let (error, _) = peer.last_error.clone().unwrap();
        assert_eq!(error, "BFD session down: a test");
        // Without a session there is nothing to end, now or later.
        fail();
        peer.check_path(Instant::now());
        assert_eq!(*failure.lock().unwrap(), None);
    }

    /// The same for the link, which BIRD has its own words for.
    #[test]
    fn a_failed_link_ends_the_session() {
        let caps = refresh_caps(false);
        let (mut peer, rib, _theirs) = established(&caps, &caps);
        *peer.path_failure.lock().unwrap() = Some(Failure::Link(Loss::Carrier));
        peer.check_path(Instant::now());
        assert_ne!(peer.fsm.state(), State::Established);
        assert_matches!(
            rib.try_iter().last(),
            Some(RibMsg::PeerDown { retain: None, .. })
        );
        let text = peer.ended.as_ref().map(Ended::text);
        assert_eq!(text.as_deref(), Some("Error: Link down"));
    }

    /// The neighbor takes nothing more, as once the path to it is gone: nothing waits for it,
    /// and what is left does not hold up the end.
    #[test]
    fn a_neighbor_that_takes_nothing_holds_up_nothing() {
        let caps = refresh_caps(false);
        for path_failed in [true, false] {
            let (mut peer, _rib, _theirs) = established(&caps, &caps);
            let start = Instant::now();
            peer.write_raw(&vec![0; 64 << 20]);
            // A copy of the octets, which takes its time where much else is done.
            assert!(start.elapsed() < Duration::from_secs(20));
            let unsent = &peer.conn.as_ref().unwrap().unsent;
            assert!(!unsent.left().is_empty() && unsent.again.is_some());
            if path_failed {
                *peer.path_failure.lock().unwrap() = Some(Failure::Bfd("a test".to_owned()));
                peer.check_path(Instant::now());
            } else {
                peer.reset(None, false, Instant::now());
            }
            assert_ne!(peer.fsm.state(), State::Established);
            let most = if path_failed { 1 } else { 5 };
            assert!(start.elapsed() < Duration::from_secs(most));
        }
    }

    /// What does not go at once goes later, in order, and counts for the outbox until then.
    #[test]
    fn what_a_neighbor_does_not_take_at_once_follows_in_order() {
        use std::io::Read as _;
        let caps = refresh_caps(false);
        let (mut peer, _rib, mut theirs) = established(&caps, &caps);
        let handle = PeerHandle {
            state: Arc::clone(&peer.outbox_state),
            ..PeerHandle::on(peer.cfg.addr, peer.tx.clone())
        };
        let queued = || handle.state.queued.load(Ordering::SeqCst);
        // The OPEN and the KEEPALIVE.
        assert_eq!(received(&mut theirs).len(), 2);
        let page: Vec<u8> = (0..24_u32 << 20).map(|n| n.to_be_bytes()[2]).collect();
        handle.state.queued.store(page.len(), Ordering::SeqCst);
        peer.write_raw(&page);
        peer.conn.as_mut().unwrap().unsent.counted = page.len();
        peer.write_raw(&KEEPALIVE);
        assert_eq!(queued(), page.len());
        let reader = thread::spawn(move || {
            theirs
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            let mut all = vec![0; (24 << 20) + KEEPALIVE.len()];
            theirs.read_exact(&mut all).unwrap();
            all
        });
        let start = Instant::now();
        while !peer.write_unsent(Instant::now()) {
            assert!(start.elapsed() < Duration::from_secs(20));
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(queued(), 0);
        let all = reader.join().unwrap();
        assert!(all[..page.len()] == page[..] && all[page.len()..] == KEEPALIVE);
        assert_eq!(peer.conn.as_ref().unwrap().unsent.octets.capacity(), 0);
    }

    /// RFC 7606 §6: every malformed UPDATE of the session is counted, and
    /// the last one kept whole, over the reset it causes.
    #[test]
    fn a_malformed_update_is_kept_with_its_routes_and_octets() {
        use crate::malformed::Approach;
        let caps = refresh_caps(false);
        let (mut peer, rib, _theirs) = established(&caps, &caps);
        let now = Instant::now();
        // ORIGIN 9 (RFC 7606 §7.1), AS_PATH 65001, NEXT_HOP 198.51.100.1,
        // announcing 192.0.2.0/24.
        let bad_origin = [
            0, 0, 0, 20, 0x40, 1, 1, 9, 0x40, 2, 6, 2, 1, 0, 0, 0xfd, 0xe9, 0x40, 3, 4, 198, 51,
            100, 1, 24, 192, 0, 2,
        ];
        peer.primary_message(Ok(Inbound::Update(bad_origin.to_vec())), now);
        assert_matches!(rib.try_recv(), Ok(RibMsg::Update { .. }));
        let r = peer.malformed.report(now);
        let (last, _) = r.last.unwrap();
        assert_eq!((r.count, last.approach), (1, Approach::TreatAsWithdraw));
        assert_eq!(last.nlri_text(), "192.0.2.0/24");
        assert_eq!(last.error, "Invalid ORIGIN Attribute (3/6)");
        assert_eq!(last.message[19..], bad_origin);
        // A prefix length of 33 resets the session (RFC 7606 §5.3, §3 j).
        let bad_nlri = [0, 0, 0, 0, 33, 192, 0, 2, 0, 0];
        peer.primary_message(Ok(Inbound::Update(bad_nlri.to_vec())), now);
        let r = peer.malformed.report(now);
        let (last, _) = r.last.unwrap();
        assert_eq!((r.count, last.approach), (2, Approach::SessionReset));
        assert_eq!(last.message[19..], bad_nlri);
        assert_ne!(peer.fsm.state(), State::Established);
    }

    fn refresh_caps(enhanced: bool) -> Vec<Capability> {
        let mut caps = vec![
            Capability::Multiprotocol(AddressFamily::IPV4_UNICAST),
            Capability::RouteRefresh,
        ];
        if enhanced {
            caps.push(Capability::EnhancedRouteRefresh);
        }
        caps
    }

    #[test]
    fn the_subtypes_of_a_route_refresh_reach_the_rib_when_both_sides_have_the_capability() {
        let v4 = AddressFamily::IPV4_UNICAST;
        let caps = refresh_caps(true);
        let (mut peer, rib, _theirs) = established(&caps, &caps);
        assert!(peer.session.as_ref().unwrap().route_refresh.enhanced());
        let now = Instant::now();
        let mut sent = |body: &[u8]| {
            peer.primary_message(Ok(Inbound::RouteRefresh(body.to_vec())), now);
            rib.try_iter().collect::<Vec<_>>()
        };
        // RFC 7313 §3.2: 0 request, 1 BoRR, 2 EoRR.
        assert_matches!(sent(&[0, 1, 0, 1])[..], [RibMsg::RouteRefresh { family, .. }] if family == v4);
        assert_matches!(sent(&[0, 1, 1, 1])[..], [RibMsg::RefreshBegin { family, .. }] if family == v4);
        assert_matches!(sent(&[0, 1, 2, 1])[..], [RibMsg::RefreshEnd { family, .. }] if family == v4);
        // RFC 7313 §5: any other subtype is ignored (and logged), and the
        // session goes on.
        for subtype in [3, 100, 255] {
            assert!(sent(&[0, 1, subtype, 1]).is_empty());
        }
        // RFC 2918 §4: a request for a family we did not negotiate, and the
        // brackets of one we do not take routes of, are ignored.
        for subtype in [0, 1, 2] {
            assert!(sent(&[0, 2, subtype, 1]).is_empty());
        }
        assert_eq!(peer.fsm.state(), State::Established);
    }

    #[test]
    fn filters_are_taken_where_both_sides_agreed_on_them() {
        use bgpfc_wire::capability::{AddPathMode, FilterTuple};

        // RFC 5291 §5, §6: ours say that we take them, theirs that they have
        // some, and the length of the message that there are.
        let with = |mode| {
            let mut caps = refresh_caps(true);
            caps.push(Capability::RouteFilters(vec![FilterTuple {
                family: AddressFamily::IPV4_UNICAST,
                kind: bgpfc_wire::orf::ADDRESS_PREFIX,
                mode,
            }]));
            caps
        };
        let body = [0, 1, 0, 1, 1, 64, 0, 1, 0x80];
        let receive = with(AddPathMode::Receive);
        let (mut peer, rib, _theirs) = established(&receive, &with(AddPathMode::Send));
        peer.primary_message(Ok(Inbound::RouteRefresh(body.to_vec())), Instant::now());
        assert_matches!(rib.try_iter().collect::<Vec<_>>()[..], [RibMsg::Filter { ref message, .. }]
                if message.changes == Some(vec![Change::RemoveAll]));
        // From any other peer it is a message of a wrong length.
        let (mut peer, _rib, _theirs) = established(&receive, &receive);
        peer.primary_message(Ok(Inbound::RouteRefresh(body.to_vec())), Instant::now());
        assert_ne!(peer.fsm.state(), State::Established);
    }

    #[test]
    fn without_the_capability_on_both_sides_the_subtype_is_ignored_and_it_is_a_request() {
        // RFC 2918 §3: the receiver ignores the Reserved octet.
        for (ours, theirs) in [
            (refresh_caps(true), refresh_caps(false)),
            (refresh_caps(false), refresh_caps(true)),
            (refresh_caps(false), refresh_caps(false)),
        ] {
            let (mut peer, rib, _theirs) = established(&ours, &theirs);
            assert!(!peer.session.as_ref().unwrap().route_refresh.enhanced());
            for subtype in [0, 1, 2, 77] {
                peer.primary_message(
                    Ok(Inbound::RouteRefresh(vec![0, 1, subtype, 1])),
                    Instant::now(),
                );
                assert_matches!(
                    rib.try_iter().collect::<Vec<_>>()[..],
                    [RibMsg::RouteRefresh { .. }],
                    "subtype {subtype}"
                );
            }
        }
    }

    #[test]
    fn a_borr_or_eorr_of_the_wrong_length_is_answered_with_a_route_refresh_message_error() {
        let caps = refresh_caps(true);
        for subtype in [1u8, 2] {
            let (mut peer, rib, mut theirs) = established(&caps, &caps);
            let body = vec![0, 1, subtype, 1, 0];
            peer.primary_message(Ok(Inbound::RouteRefresh(body.clone())), Instant::now());
            // RFC 7313 §5: code 7, subcode 1, "the complete ROUTE-REFRESH
            // message" as data, and the session ends.
            let notification = received(&mut theirs)
                .into_iter()
                .find(|(kind, _)| *kind == 3)
                .expect("a NOTIFICATION")
                .1;
            let mut whole = vec![0xff; 16];
            whole.extend_from_slice(&[0, 24, 5]);
            whole.extend_from_slice(&body);
            assert_eq!(notification[..2], [7, 1]);
            assert_eq!(notification[2..], whole[..]);
            assert_ne!(peer.fsm.state(), State::Established);
            assert_matches!(
                rib.try_iter().collect::<Vec<_>>()[..],
                [RibMsg::PeerDown { .. }]
            );
        }
        // A request of the wrong length, or the same where the capability is
        // not in use, is the header error it always was.
        for (caps, body) in [
            (refresh_caps(true), vec![0, 1, 0, 1, 0]),
            (refresh_caps(false), vec![0, 1, 1, 1, 0]),
        ] {
            let (mut peer, _rib, mut theirs) = established(&caps, &caps);
            peer.primary_message(Ok(Inbound::RouteRefresh(body)), Instant::now());
            let notification = received(&mut theirs)
                .into_iter()
                .find(|(kind, _)| *kind == 3)
                .expect("a NOTIFICATION")
                .1;
            // Message Header Error / Bad Message Length, with the Length
            // field as data.
            assert_eq!(notification, [1, 2, 0, 24]);
        }
    }

    #[test]
    fn path_identifiers_are_decoded_where_we_receive_them_and_only_there() {
        // RFC 7911 §5: for IPv4 unicast both sides agreed, so the NLRI
        // field carries an identifier before each prefix; for IPv6 unicast
        // the peer advertised Send but we never advertised Receive.
        use bgpfc_wire::capability::{AddPathMode, AddPathTuple};
        use bgpfc_wire::types::PathId;
        let v4 = AddressFamily::IPV4_UNICAST;
        let v6 = AddressFamily::IPV6_UNICAST;
        let tuple = |family, mode| AddPathTuple { family, mode };
        let ours = vec![
            Capability::Multiprotocol(v4),
            Capability::Multiprotocol(v6),
            Capability::AddPath(vec![tuple(v4, AddPathMode::Receive)]),
        ];
        let theirs = vec![
            Capability::Multiprotocol(v4),
            Capability::Multiprotocol(v6),
            Capability::AddPath(vec![
                tuple(v4, AddPathMode::Send),
                tuple(v6, AddPathMode::Send),
            ]),
        ];
        let s = negotiated(ours, theirs);
        assert_eq!(s.add_path_receive, vec![v4]);
        let ctx = decode_context(Some(&s), false);
        assert!(ctx.add_path.contains(v4));
        assert!(!ctx.add_path.contains(v6));
        // Before the session is up there are none.
        assert!(decode_context(None, false).add_path.is_empty());
        // 0 attributes, NLRI: id 7, 192.0.2.0/24.
        let body = [0, 0, 0, 0, 0, 0, 0, 7, 24, 192, 0, 2];
        let d = UpdateMessage::decode(&body, &ctx).unwrap();
        assert_eq!(d.message.nlri, vec!["192.0.2.0/24".parse().unwrap()]);
        assert_eq!(d.message.path_ids.unwrap().nlri, vec![PathId(7)]);
    }

    #[test]
    fn ipv6_next_hops_for_ipv4_routes_are_taken_once_we_advertised_rfc8950() {
        use bgpfc_wire::as_path::AsPath;
        use bgpfc_wire::attribute::Origin;
        use bgpfc_wire::capability::NextHopEncoding;
        use bgpfc_wire::types::Asn;
        use bgpfc_wire::update::EncodeContext;
        let v4 = AddressFamily::IPV4_UNICAST;
        let enh = Capability::ExtendedNextHop(vec![NextHopEncoding::IPV4_UNICAST_VIA_IPV6]);
        let mp = Capability::Multiprotocol(v4);
        let attrs = bgpfc_rib::PathAttrs {
            signed: None,
            partial: bgpfc_wire::attribute::Partial::NONE,
            extra: None,
            nlri_rest: Box::default(),
            aigp: None,
            marks: bgpfc_rib::Marks::default(),
            origin: Origin::Igp,
            as_path: AsPath::sequence(&[Asn(65_001)]),
            next_hop: NextHop::Ipv6 {
                global: "2001:db8::1".parse().unwrap(),
                link_local: None,
            },
            med: None,
            local_pref: None,
            atomic_aggregate: false,
            aggregator: None,
            communities: Box::default(),
            ext_communities: Box::default(),
            large_communities: Box::default(),
            unknown: Box::default(),
            otc: None,
            reflection: None,
        };
        let body = attrs
            .to_update(v4, vec!["192.0.2.0/24".parse().unwrap()])
            .encode(&EncodeContext {
                four_octet_as: true,
                extended_next_hop: true,
                add_path: bgpfc_wire::update::AddPathFamilies::NONE,
            })
            .unwrap();
        let decode = |s: &Session| UpdateMessage::decode(&body, &decode_context(Some(s), false));
        // RFC 8950 §4: our triple tells the peer it may send us an IPv6
        // next hop, whether or not it listed one itself (§3: the length
        // says which protocol the next hop is of).
        for theirs in [vec![mp.clone()], vec![mp.clone(), enh.clone()]] {
            let s = negotiated(vec![mp.clone(), enh.clone()], theirs);
            let d = decode(&s).unwrap();
            assert!(d.disabled.is_empty(), "{:?}", d.disabled);
            assert_eq!(d.message.mp_reach.unwrap().next_hop, attrs.next_hop);
        }
        // Without ours, only four octets are expected (RFC 7606 §7.11), even
        // when the peer listed the triple.
        let s = negotiated(vec![mp.clone()], vec![mp, enh]);
        let d = decode(&s).unwrap();
        assert_eq!(
            d.disabled.iter().map(|x| x.family).collect::<Vec<_>>(),
            vec![v4]
        );
    }

    #[test]
    fn a_lost_family_ends_the_session_where_it_is_said_to() {
        // RFC 9552 §8.2.2.
        let (ls, v4) = (AddressFamily::LINK_STATE, AddressFamily::IPV4_UNICAST);
        let lost = |family| DecodedUpdate {
            disabled: vec![bgpfc_wire::update::DisabledFamily {
                family,
                ends_session: false,
                error: DecodeError::update(
                    bgpfc_wire::error::UpdateSubcode::OptionalAttributeError,
                    vec![1],
                ),
            }],
            ..DecodedUpdate::default()
        };
        let error = unless_lost(lost(ls), &[ls]).unwrap_err();
        assert_eq!(error.notification, lost(ls).disabled[0].error);
        assert!(unless_lost(lost(ls), &[v4, ls]).is_ok());
        assert!(unless_lost(lost(v4), &[v4]).is_ok());
        // RFC 4760 §7, where the attribute says so, and the session has the family.
        let mut bad = lost(v4);
        bad.disabled[0].ends_session = true;
        assert!(unless_lost(bad.clone(), &[v4, ls]).is_err());
        assert!(unless_lost(bad, &[ls]).is_ok());
    }

    #[test]
    fn the_peer_thread_frees_the_updates_that_the_rib_thread_hands_back() {
        let (peer, _listener) = idle_peer(true);
        let (joint, input) = (Joint::of_session(1, peer.back.clone()), peer.tx.clone());
        let addr = peer.cfg.addr;
        let joints = [(addr, Arc::new(joint))].into();
        let thread = thread::spawn(move || peer.run());
        let update = Arc::new(bgpfc_wire::update::DecodedUpdate::default());
        let mut done = crate::spent::Done::default();
        let msg = || RibMsg::Update {
            peer: addr,
            update: Arc::clone(&update),
            common: None,
            #[cfg(feature = "profiling")]
            started: None,
            #[cfg(feature = "profiling")]
            counts: true,
        };
        for _ in 0..100 {
            done.before(&msg(), &joints);
        }
        // It waits for something to do, and is woken.
        done.hand_back(&joints);
        let until = Instant::now() + Duration::from_secs(20);
        while Arc::strong_count(&update) > 1 && Instant::now() < until {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(Arc::strong_count(&update), 1);
        // Nor does it matter to the RIB thread that it ends.
        let stop = PeerInput::Stop(CeaseSubcode::AdministrativeShutdown);
        input.send(stop).unwrap();
        thread.join().unwrap();
        done.before(&msg(), &joints);
        done.hand_back(&joints);
        assert_eq!(Arc::strong_count(&update), 1);
    }
}
