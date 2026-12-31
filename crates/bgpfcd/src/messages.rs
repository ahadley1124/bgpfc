//! Messages between the daemon's threads (AGENTS.md §3).
//!
//! Each peer thread owns one channel of [`PeerInput`]; connection reader
//! threads, the coordinator and the control plane write to it. Peer
//! threads send [`RibMsg`] to the RIB thread over a bounded channel so
//! that a flooding peer blocks instead of growing memory, and so do the
//! RTR client with its validation changes and the kernel thread with the
//! kernel's routing table.

use std::collections::HashMap;
use std::net::{IpAddr, TcpStream};
use std::num::NonZeroU8;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant, SystemTime};

use bgpfc_fsm::Session;
use bgpfc_rib::nexthop::IgpCost;
use bgpfc_rib::{Origination, PrefixLimit, Reflector, SessionOptions};
use bgpfc_wire::error::{CeaseSubcode, DecodeError};
use bgpfc_wire::notification::NotificationMessage;
use bgpfc_wire::open::OpenMessage;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::DecodedUpdate;

/// Identifies one TCP connection of a peer, so that a reader thread of a
/// connection that was dropped meanwhile cannot confuse the peer thread.
pub(crate) type ConnId = u64;

/// Who opened a TCP connection (RFC 4271 §6.8 keeps the one initiated by
/// the speaker with the higher BGP Identifier).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Initiator {
    /// We connected to the peer.
    Local,
    /// The peer connected to us.
    Remote,
}

/// A message read and decoded from a connection by its reader thread.
#[derive(Debug)]
pub(crate) enum Inbound {
    /// A syntactically valid OPEN, with its body as it came.
    Open(OpenMessage, Vec<u8>),
    /// The body of an UPDATE; decoded by the peer thread, which knows the
    /// session parameters RFC 7606 handling depends on.
    Update(Vec<u8>),
    /// A NOTIFICATION.
    Notification(NotificationMessage),
    /// A KEEPALIVE.
    Keepalive,
    /// The body of a ROUTE-REFRESH; decoded by the peer thread, which knows
    /// whether Enhanced Route Refresh was negotiated, on which the error for
    /// a body of the wrong length depends (RFC 7313 §5).
    RouteRefresh(Vec<u8>),
}

/// Bodies of messages, one after the other.
#[derive(Debug, Default)]
pub(crate) struct Bodies {
    octets: Vec<u8>,
    ends: Vec<usize>,
}

impl Bodies {
    /// Whether there is none.
    pub(crate) fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// Add `body`.
    pub(crate) fn push(&mut self, body: &[u8]) {
        self.octets.extend_from_slice(body);
        self.ends.push(self.octets.len());
    }

    /// Each of them.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &[u8]> {
        let mut from = 0;
        self.ends.iter().map(move |to| {
            // invariant: the ends are in order, within the octets.
            let body = &self.octets[from..*to];
            from = *to;
            body
        })
    }
}

/// Something that waits in a queue, counted until it is dealt with: what comes after it from the
/// same source is not to go before it.
#[derive(Debug)]
pub(crate) struct Turn(Arc<AtomicUsize>);

impl Turn {
    /// One more of those that `waiting` counts.
    pub(crate) fn of(waiting: &Arc<AtomicUsize>) -> Turn {
        waiting.fetch_add(1, Ordering::SeqCst);
        Turn(Arc::clone(waiting))
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Everything that can wake a peer thread.
#[derive(Debug)]
pub(crate) enum PeerInput {
    /// What was read from a connection while there was much to read ([`crate::seat::Ear`]).
    InTurn(Box<PeerInput>, Turn),
    /// Our outgoing connection attempt finished.
    Connected {
        /// The attempt this answers.
        attempt: u64,
        /// The stream, or why connecting failed.
        result: Result<TcpStream, std::io::Error>,
    },
    /// The coordinator accepted a connection from this peer's address.
    Incoming(TcpStream),
    /// A message, or a header/OPEN/ROUTE-REFRESH decode error, from the
    /// reader of connection `conn`.
    Message {
        /// Which connection.
        conn: ConnId,
        /// What was read.
        message: Result<Inbound, DecodeError>,
    },
    /// UPDATEs, as many as were there, from the reader of connection `conn`: for the
    /// peer thread to decode, as [`Inbound::Update`].
    UpdatesReceived {
        /// Which connection.
        conn: ConnId,
        /// What was read.
        bodies: Bodies,
    },
    /// The reader of connection `conn` hit EOF or an I/O error.
    Closed {
        /// Which connection.
        conn: ConnId,
    },
    /// UPDATEs from the RIB thread wait in the peer's outbox (a wake-up;
    /// see `peer::PeerHandle::send_updates`).
    Updates,
    /// Shut the session down with this Cease subcode (a `ManualStop`, RFC
    /// 4271 §8.1.2 event 2, with the RFC 4486 §4 subcode for the reason)
    /// and end the thread.
    Stop(CeaseSubcode),
    /// Reset the session: Cease / Administrative Reset, with a shutdown
    /// communication when given (RFC 9003), then start again. A Hard Reset
    /// (RFC 8538 §3) carries that Cease in the data of another, which has
    /// the peer delete our routes at once instead of keeping them as stale
    /// ones, where the peer sent the Graceful Notification bit.
    Reset {
        /// The Shutdown Communication.
        message: Option<String>,
        /// Send a Hard Reset.
        hard: bool,
    },
    /// Where the neighbor's graceful shutdown stands (`crate::drain`): going
    /// down closes the session with Cease / Administrative Shutdown (RFC
    /// 4486 §4) and keeps it closed; coming back from there starts it.
    Drain {
        /// The state from here on.
        state: crate::drain::Drain,
        /// The Shutdown Communication to close with (RFC 9003).
        message: Option<String>,
    },
    /// Soft reset: ask the peer for its routes again with ROUTE-REFRESH
    /// (RFC 2918 §4) for every negotiated family; the RIB re-sends ours.
    SoftReset,
    /// Ask the peer for its routes of these families again with
    /// ROUTE-REFRESH (RFC 2918 §4): import policy dropped some of them,
    /// which the Adj-RIB-In does not keep, and the policy a reload brought
    /// may take them (`bgpfc_rib::Output::RequestRoutes`).
    RequestRoutes(Vec<AddressFamily>),
    /// Report the session's state on the sender.
    Report(SyncSender<PeerReport>),
    /// The RIB found more routes of `family` than the neighbor's
    /// `maximum-prefix` allows and dropped them (RFC 4271 §6.7): end the
    /// session with Cease / Maximum Number of Prefixes Reached (RFC 4486
    /// §4).
    PrefixLimit(PrefixLimitHit),
    /// Panic, to test what becomes of the session.
    #[cfg(test)]
    Panic,
}

/// What a peer thread reports about itself.
#[derive(Clone, Debug)]
pub(crate) struct PeerReport {
    /// The neighbour's address.
    pub(crate) addr: IpAddr,
    /// Configured remote AS.
    pub(crate) remote_as: bgpfc_wire::types::Asn,
    /// The AS our next OPEN to it names, or the last one did (RFC 7705).
    pub(crate) local_as: bgpfc_wire::types::Asn,
    /// The prefix of its `dynamic-neighbors`, if it comes from one: what the
    /// peer table says, as a reload may move it.
    pub(crate) range: Option<Prefix>,
    /// FSM state.
    pub(crate) state: bgpfc_fsm::State,
    /// How long the state has been held.
    pub(crate) since: Duration,
    /// Our address on the connection the FSM runs on, else the configured
    /// `local-address`, if any.
    pub(crate) local_addr: Option<IpAddr>,
    /// The TTL sent to the neighbor; `None` for the system's.
    pub(crate) ttl: Option<NonZeroU8>,
    /// The lowest TTL taken from it (`ttl-security`, RFC 5082).
    pub(crate) min_ttl: Option<NonZeroU8>,
    /// How its sessions are signed, if they are.
    pub(crate) auth: Option<crate::auth::AuthReport>,
    /// How its BFD session does, with `bfd`.
    pub(crate) bfd: Option<crate::bfd::BfdReport>,
    /// Where its graceful shutdown stands.
    pub(crate) drain: crate::drain::Drain,
    /// The last connection error and how long ago it was, until a session
    /// comes up: a failed connect, or a socket error a connection closed
    /// with before its session was up (`docs/config.md`, "Neighbors").
    pub(crate) last_error: Option<(String, Duration)>,
    /// Why the last session ended, until another is up, for the commands of BIRD.
    pub(crate) ended: Option<crate::ended::Ended>,
    /// What the neighbor said as it shut a session down (RFC 9003).
    pub(crate) message: Option<String>,
    /// Negotiated session, when Established.
    pub(crate) session: Option<Session>,
    /// UPDATEs received since the thread started.
    pub(crate) updates_in: u64,
    /// UPDATE batches sent.
    pub(crate) updates_out: u64,
    /// The malformed UPDATEs among those received (RFC 7606 §6).
    pub(crate) malformed: crate::malformed::MalformedReport,
    /// Administratively stopped (a `ManualStop` with no restart).
    pub(crate) admin_down: bool,
    /// Left Idle by the restart limit (RFC 4486 §4) until cleared.
    pub(crate) restart_limit_reached: bool,
    /// The Restart Time we advertise, for a neighbor with `graceful-restart
    /// yes` (RFC 4724 §3).
    pub(crate) restart_time: Option<bgpfc_wire::types::RestartTime>,
    /// What we are to it as a route reflector (RFC 4456 §6); `None` if we
    /// are none, or the neighbor is external.
    pub(crate) reflector: Option<Reflector>,
    /// In how long the session ends unless something comes, in how long we send something,
    /// in how long it ends unless what we sent leaves (RFC 4271 §4.4, §6.5, RFC 9687),
    /// and in how long another is tried (§8.1.1, `IdleHoldTimer`); `None` for one that does not
    /// run.
    pub(crate) timers: [Option<Duration>; 4],
    /// Octets that wait for the neighbor to take them.
    pub(crate) unsent: usize,
    /// What the last of them runs for.
    pub(crate) send_hold_time: Option<Duration>,
    /// The OPENs of the session, ours and the neighbor's.
    pub(crate) opens: Option<Box<Opens>>,
}

/// The two OPENs of a session.
pub(crate) type Opens = (bgpfc_wire::open::OpenMessage, bgpfc_wire::open::OpenMessage);

/// How far the end of root is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RootEnds {
    /// About to come.
    Soon,
    /// It has come.
    Now,
}

/// What the FIB thread is told of packets that come with labels and to SIDs of ours.
#[derive(Debug)]
pub(crate) enum ArrivalMsg {
    /// Have what comes with these labels go there, and nothing that comes with any other.
    Only(Vec<(bgpfc_wire::vpn::Label, bgpfc_fib::arrivals::Way)>),
    /// Remove what an earlier run left in the kernel for the labels of this range, which are
    /// ours.
    Forget(std::ops::RangeInclusive<bgpfc_wire::vpn::Label>),
    /// Have those that come with this go this way from now on, or nowhere.
    Lead(
        bgpfc_fib::arrivals::Arrival,
        Option<bgpfc_fib::arrivals::Way>,
    ),
}

/// What the RIB thread tells the FIB thread, and what the control plane
/// asks it.
#[derive(Debug)]
pub(crate) enum FibMsg {
    /// Loc-RIB changes, in order (RFC 4271 §9.3): a batch of what the
    /// RIB made of one of its inputs.
    Changes {
        /// The changes.
        changes: Vec<bgpfc_rib::FibChange>,
        /// Whether more batches of the same input follow. The FIB thread
        /// writes the line of an input that comes alone once its last
        /// batch is in, and bounds its error lines per input (see
        /// `crate::fib`, "Logging"); an input whose changes all went in
        /// batches marked so ends with an empty one.
        more: bool,
    },
    /// Switch between dry-run and install. Sent by the RIB thread only
    /// (`RibMsg::FibMode`): going to install, a reconcile of its routes
    /// follows; either way `ReconcileEnd` ends the switch.
    SetMode(bgpfc_fib::Mode),
    /// Remove every installed route, go on in dry-run and answer: another FIB thread may have
    /// the table next.
    Leave(SyncSender<()>),
    /// Have the routes in this table, with this metric, and leave these families there alone, from
    /// now on (`bgpfc_fib::Fib::move_to`). Comes after `Leave`, and before a switch to install.
    Move((u32, u32, Vec<bgpfc_wire::types::Afi>)),
    /// Begin reconciling the routes of one family, or of all for `None`,
    /// against the RIB's, which follow as `Reconcile`; one in progress ends
    /// first. Sent for a switch to install, and when the RIB's route
    /// selection for a family stops being deferred (RFC 4724 §4.1), which
    /// removes the routes kept across a restart and not learned again.
    ReconcileFamily(bgpfc_rib::Shard, Option<bgpfc_wire::types::Afi>),
    /// The RIB's routes, continuing in prefix order those sent since
    /// `ReconcileFamily`.
    Reconcile(bgpfc_rib::Shard, Vec<(Prefix, bgpfc_fib::Hops)>),
    /// The end of a reconcile; the reply says how many operations it and
    /// the ones before it since `SetMode` took.
    ReconcileEnd(bgpfc_rib::Shard, SyncSender<usize>),
    /// Report the mode on the sender.
    Mode(SyncSender<bgpfc_fib::Mode>),
    /// Report the mode and a page of the installed routes: at most
    /// [`PAGE`], after `after`, in prefix order.
    Query {
        /// The last route of the page before, if any.
        after: Option<Prefix>,
        /// Where the report goes.
        reply: SyncSender<FibReport>,
    },
    /// What is done with packets that come with a label or to a SID of ours.
    Arrival(ArrivalMsg),
    /// bgpfcd stops being root: keep what installing routes takes
    /// (`crate::fib::keep_net_admin_over`), and answer.
    RootEnds(RootEnds, SyncSender<()>),
    /// Check that the kernel holds the routes installed, and install again
    /// those it lost (`bgpfc_fib::Fib::verify`).
    Verify,
    /// Remove every installed route and reply on the sender.
    Shutdown(SyncSender<()>),
}

/// Routes in one page of a long listing (`show routes`, `show fib`): the
/// control plane takes a full table a page at a time, so that answering
/// costs a page of memory rather than copies of the table.
pub(crate) const PAGE: usize = 4096;

/// The FIB manager's mode and a page of its installed routes. What the
/// RIB wants is the RIB's to say (`RibQuery::FibRoutes`).
#[derive(Clone, Debug)]
pub(crate) struct FibReport {
    /// The mode.
    pub(crate) mode: bgpfc_fib::Mode,
    /// Routes believed installed, each with its hop: a page.
    pub(crate) installed: Vec<(Prefix, bgpfc_fib::Hops)>,
    /// How many of IPv4 and of IPv6 there are in all.
    pub(crate) counts: (usize, usize),
}

/// Which routes [`RibQuery::Routes`] asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Which {
    /// Those in use, or of one destination all of them.
    Used,
    /// Only the routes held, for their validation state (RFC 6811 §2) or an
    /// unresolvable next hop (RFC 4271 §9.1.2), which are no candidates: of
    /// the destination, or without `prefix`, a page of the family's after
    /// `after`, which ends between two destinations.
    Held,
    /// The routes in use that export policy keeps from this neighbor, with
    /// the state they would leave with (RFC 8893 §4). Only without `prefix`.
    Refused(IpAddr),
    /// Every route, held ones after the candidates of their destination, as [`Which::Held`]
    /// pages them.
    Every,
    /// Every route to the longest prefix that covers `prefix`.
    Longest,
    /// The routes in use that may go to this neighbor, but for export policy.
    Offered(IpAddr),
    /// Those of them that export policy accepts, with the attributes it gives them.
    Exported(IpAddr),
    /// The routes in use that the kernel is given.
    Installed,
    /// Those that it is not.
    NotInstalled,
    /// The routes in use that the IGP in this place among all tells others of.
    Told(usize),
    /// Those that it does not, but for those of its own, which are of the source with this number,
    /// that it could not: all, or with `true` those that lead nowhere.
    NotTold(usize, u16, bool),
}

/// A question for the RIB thread.
#[derive(Clone, Debug)]
pub(crate) enum RibQuery {
    /// The next routes of these neighbors as they came ([`crate::planes::page`]).
    Page {
        /// The family.
        family: AddressFamily,
        /// The neighbors.
        peers: std::sync::Arc<[IpAddr]>,
        /// After this destination.
        after: Option<bgpfc_wire::prefix::Prefix>,
    },
    /// Per-peer route counts and session facts.
    Peers(Option<IpAddr>),
    /// Loc-RIB routes of a family, a page after `after`; or one prefix
    /// with every route the Adj-RIBs-In hold for it.
    Routes {
        /// The family.
        family: AddressFamily,
        /// Only this destination.
        prefix: Option<Prefix>,
        /// Without `prefix`: the last route of the page before, if any.
        after: Option<Prefix>,
        /// Which of them.
        which: Which,
    },
    /// The number of the destination that the octets name, or of the longest one with it in
    /// it if so asked, of a VPN.
    Find(AddressFamily, Box<[u8]>, bool),
    /// How many routes of a family there are.
    Totals(AddressFamily),
    /// Whether BGP has converged since the start.
    Convergence,
    /// The routes that flapped lately, of a neighbor or of all.
    Damped(Option<IpAddr>),
    /// What the memory goes to.
    Memory,
    /// Every flow specification chosen.
    FlowRules,
    /// Every route of our own.
    Own,
    /// How many of them there are of each kind.
    OwnCounts,
    /// How many routes go to other tables, and to labels in the kernel's.
    Crossed,
    /// How many labels there are of each of these ranges, and the last one.
    LabelsGiven(Vec<(u32, u32)>),
    /// How many routes each of so many IGPs tells others of.
    Told(usize),
    /// The peers with routes in the Adj-RIBs-In.
    Sources,
    /// The Adj-RIBs-In of a family, the destinations after `after`: a page.
    AdjRibsIn {
        /// The family.
        family: AddressFamily,
        /// The last destination of the page before, if any.
        after: Option<Prefix>,
    },
    /// The hop of the destinations after `after`, gateway and interface,
    /// as the FIB is to install them: a page.
    FibRoutes {
        /// The last route of the page before, if any.
        after: Option<Prefix>,
    },
    /// The most recent changes of a route's RFC 6811 state (issue #59).
    Transitions,
    /// Every next hop the routes use, and what it resolves to (RFC 4271
    /// §9.1.2).
    NextHops,
    /// Graceful Restart: the families whose route selection waits for
    /// End-of-RIB markers, and the peers whose routes are kept as stale
    /// ones (RFC 4724 §4.1, §4.2), or of those `Some` one alone.
    Restart(Option<IpAddr>),
}

/// What names a destination that is no IP prefix.
pub(crate) type Name = (bgpfc_wire::types::AddressFamily, std::sync::Arc<[u8]>);

/// One route in a reply: of the Loc-RIB, a candidate, or a route held
/// for its validation state.
#[derive(Clone, Debug)]
pub(crate) struct RouteReport {
    /// The destination.
    pub(crate) prefix: bgpfc_wire::prefix::Prefix,
    /// Its family and the octets that name it, if it is no IP prefix.
    pub(crate) name: Option<Name>,
    /// The peer it came from.
    pub(crate) peer: IpAddr,
    /// Its attributes.
    pub(crate) attrs: std::sync::Arc<bgpfc_rib::AttrSet>,
    /// Those that it is used with, where `attrs` are what a neighbor is sent.
    pub(crate) used: std::sync::Arc<bgpfc_rib::AttrSet>,
    /// The Path Identifier its peer sent it with (RFC 7911 §3), for a
    /// family the peer sends them for.
    pub(crate) path_id: Option<bgpfc_wire::types::PathId>,
    /// Whether it is the chosen route.
    pub(crate) best: bool,
    /// Whether traffic is shared between it and others of its destination
    /// (`maximum-paths`); told only for one destination.
    pub(crate) multipath: bool,
    /// Its peer's session ended and the route is kept until the peer
    /// sends it again (RFC 4724 §4.2).
    pub(crate) stale: bool,
    /// Its RFC 6811 §2 origin validation state, judged on the route as
    /// received; `Disabled` while there is no validation source.
    pub(crate) rov: bgpfc_rib::RovState,
    /// The state import policy set, which the route is used with in
    /// place of `rov` (RFC 6811 §3), if it set one.
    pub(crate) rov_set: Option<bgpfc_rib::RovState>,
    /// The ASPA verdict on its path as received; `Disabled` while paths are
    /// not verified, or not those of its peer.
    pub(crate) aspa: bgpfc_rib::AspaState,
    /// Why the Adj-RIB-In holds it while it is no candidate, if it does.
    pub(crate) held: Option<bgpfc_rib::Held>,
    /// Where the kernel's own route goes that it stands for, if it does for one.
    pub(crate) kernel: Option<bgpfc_rib::nexthop::Via>,
    /// When it last changed, if that is kept.
    pub(crate) changed: Option<Instant>,
}

/// A destination and every route the Adj-RIBs-In hold for it.
pub(crate) type AdjRibsInRow = (Prefix, Vec<AdjRibsInRoute>);

/// A route in the Adj-RIBs-In.
#[derive(Clone, Debug)]
pub(crate) struct AdjRibsInRoute {
    /// The peer it came from.
    pub(crate) peer: IpAddr,
    /// The Path Identifier it came with (RFC 7911 §3).
    pub(crate) path_id: Option<bgpfc_wire::types::PathId>,
    /// Its attributes as the peer sent them.
    pub(crate) received: std::sync::Arc<bgpfc_rib::AttrSet>,
}

/// The RIB's answer.
#[derive(Clone, Debug)]
pub(crate) enum RibReply {
    /// Answers [`RibQuery::Page`].
    Page(crate::planes::Page),
    /// Answer to [`RibQuery::Peers`].
    Peers(Vec<(bgpfc_rib::PeerInfo, bgpfc_rib::PeerStats)>),
    /// Answer to [`RibQuery::Routes`].
    Routes(Vec<RouteReport>),
    /// Answer to [`RibQuery::Find`].
    Found(Option<Prefix>),
    /// Answer to [`RibQuery::Totals`].
    Totals(bgpfc_rib::Totals),
    /// Answer to [`RibQuery::Told`].
    Told(Vec<[usize; 2]>),
    /// Answer to [`RibQuery::Own`].
    Own(Vec<RouteReport>),
    /// Answer to [`RibQuery::OwnCounts`]. A part of the table has its own of a kind.
    OwnCounts(Vec<OwnCount>),
    /// Answer to [`RibQuery::Crossed`]: by the protocol and the family, and those of the kernel.
    Crossed(Vec<(u16, AddressFamily, usize)>, usize),
    /// Answer to [`RibQuery::LabelsGiven`].
    LabelsGiven(Vec<(usize, Option<u32>)>),
    /// Answer to [`RibQuery::Sources`].
    Sources(Vec<bgpfc_rib::PeerInfo>),
    /// Answer to [`RibQuery::AdjRibsIn`].
    AdjRibsIn(Vec<AdjRibsInRow>),
    /// Answer to [`RibQuery::FibRoutes`].
    FibRoutes(Vec<(Prefix, bgpfc_fib::Hops)>),
    /// Answer to [`RibQuery::Transitions`].
    Transitions(TransitionsReport),
    /// Answer to [`RibQuery::NextHops`].
    NextHops(NextHopsReport),
    /// Answer to [`RibQuery::Restart`].
    Restart(RestartReport),
    /// Answer to [`RibQuery::Memory`].
    Memory(bgpfc_rib::memory::MemoryUse),
    /// Answer to [`RibQuery::Damped`].
    Damped(Vec<(String, bgpfc_rib::Damped)>),
    /// Answer to [`RibQuery::FlowRules`].
    FlowRules(Vec<bgpfc_fib::filter::Rule>),
    /// Answer to [`RibQuery::Convergence`]; `None` before bgpfcd follows it.
    Convergence(Option<crate::convergence::Report>),
}

/// The next hops the RIB's routes use, and the size of its copy of the
/// kernel's routing table they resolve against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NextHopsReport {
    /// Each next hop in use, in address order.
    pub(crate) next_hops: Vec<bgpfc_rib::nexthop::NextHopReport>,
    /// Routes in the copy of the kernel's table; `None` without one, when
    /// every next hop resolves to itself (never in bgpfcd, which gives
    /// the RIB a table before any route).
    pub(crate) kernel_routes: Option<usize>,
}

/// A route's move from one RFC 6811 state to another, as the RIB thread
/// keeps it (issue #59: "An operator needs to see that a prefix went
/// Valid → Invalid at a specific time").
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Recorded {
    /// When the RIB thread applied the change (a log timestamp, AGENTS.md
    /// §3): the time of its log lines, give or take the moment it took to
    /// write them.
    pub(crate) at: SystemTime,
    /// The same moment on the monotonic clock, for how long ago it was.
    pub(crate) when: Instant,
    /// The route, its move, and what became of it.
    pub(crate) transition: bgpfc_rib::Transition,
}

/// The changes of state the RIB thread keeps: the most recent of those
/// the RIB listed (`bgpfc_rib::Revalidation::transitions`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TransitionsReport {
    /// The most it keeps.
    pub(crate) capacity: usize,
    /// Changes of state it was never given, since it started: those
    /// beyond what the RIB lists for one change of the validation source.
    pub(crate) unrecorded: u64,
    /// The changes kept, oldest first.
    pub(crate) entries: Vec<Recorded>,
}

/// A peer whose routes are kept as stale ones, and how many per family.
#[derive(Clone, Debug)]
pub(crate) struct StaleReport {
    /// What the RIB knows of it.
    pub(crate) peer: bgpfc_rib::StalePeer,
    /// Stale routes held, for each family that has some.
    pub(crate) routes: Vec<(AddressFamily, usize)>,
}

/// A route refresh a peer has begun and not ended, with how many routes
/// are still stale in it (RFC 7313 §4).
#[derive(Clone, Debug)]
pub(crate) struct RefreshingReport {
    /// What the RIB knows of it.
    pub(crate) refresh: bgpfc_rib::RefreshReport,
    /// Routes of the family still stale.
    pub(crate) routes: usize,
}

/// The Graceful Restart state of the RIB (RFC 4724 §4.1, §4.2), and the
/// route refreshes under way (RFC 7313 §4), which leave routes stale the
/// same way.
#[derive(Clone, Debug, Default)]
pub(crate) struct RestartReport {
    /// Families whose route selection is deferred, with how many peers
    /// are waited for and for how much longer at most.
    pub(crate) deferred: Vec<(AddressFamily, usize, Duration)>,
    /// Peers with stale routes.
    pub(crate) stale: Vec<StaleReport>,
    /// Route refreshes begun and not ended.
    pub(crate) refreshing: Vec<RefreshingReport>,
}

/// What the coordinator reports about the `rpki` block.
#[derive(Clone, Debug)]
pub(crate) struct RpkiReport {
    /// The running block.
    pub(crate) config: bgpfc_config::ast::Rpki,
    /// The RTR client's status, if one runs. Its VRPs are the data the
    /// RIB validates with.
    pub(crate) status: Option<bgpfc_rtr::client::Status>,
    /// Since when every route has waited, `disabled`, for the client's
    /// first full set, while it still does (issue #71; m14 design §3.3).
    pub(crate) waiting_since: Option<Instant>,
    /// Routinator, while a sidecar runs (`mode sidecar`).
    pub(crate) sidecar: Option<SidecarReport>,
}

/// What the coordinator reports about Routinator, read from the sidecar
/// at each request: its version may change at a restart, after the binary
/// was replaced (`bgpfc_sidecar::Sidecar::version`).
#[derive(Clone, Debug)]
pub(crate) struct SidecarReport {
    /// Where supervision stands, and the address Routinator serves RTR on.
    pub(crate) status: bgpfc_sidecar::SidecarStatus,
    /// The version the binary reported when it was last checked.
    pub(crate) version: bgpfc_sidecar::Version,
    /// The binary, as the `sidecar` block names it.
    pub(crate) binary: PathBuf,
}

/// Each neighbor's configured `advertisement-interval` (RFC 4271
/// §9.2.1.1); `None` takes the RFC 4271 §10 default for the session type.
pub(crate) type Intervals = HashMap<IpAddr, Option<Duration>>;

/// The family and number of a prefix limit the neighbor went past, and how
/// long its session is to stay down, if configured.
pub(crate) type PrefixLimitHit = bgpfc_rib::PrefixLimit;

/// Each neighbor's `maximum-prefix` limits per family (RFC 4271 §6.7).
pub(crate) type PrefixLimits = HashMap<IpAddr, Vec<PrefixLimit>>;

/// Each neighbor's `add-path send` limits per family (RFC 7911 §5).
pub(crate) type AddPathLimits = HashMap<IpAddr, Vec<(AddressFamily, bgpfc_rib::PathLimit)>>;

/// What the RIB is told of one neighbor that has come to those there are: its places in
/// [`Intervals`], [`PrefixLimits`] and [`AddPathLimits`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NewNeighbor {
    pub(crate) addr: IpAddr,
    pub(crate) interval: Option<Duration>,
    pub(crate) prefix_limits: Vec<PrefixLimit>,
    pub(crate) add_path_send: Vec<(AddressFamily, bgpfc_rib::PathLimit)>,
}

/// The per-neighbor settings the RIB thread applies to sessions as they
/// come up, and to running ones after a reload.
#[derive(Clone, Debug, Default)]
pub(crate) struct RibSettings {
    /// `advertisement-interval`s.
    pub(crate) intervals: Intervals,
    /// `maximum-prefix` limits.
    pub(crate) prefix_limits: PrefixLimits,
    /// `add-path send` limits.
    pub(crate) add_path_send: AddPathLimits,
    /// What of each neighbor concerns the thread.
    pub(crate) here: crate::planes::Reach,
    /// Which table it is for: 0 for the main ones, or the number of a plane.
    pub(crate) plane: usize,
    /// The ways to the tables of the other threads.
    pub(crate) roads: crate::crossroads::Crossroads,
    /// Which part of the table, if it is over several cores.
    pub(crate) part: Option<crate::cores::Part>,
}

impl RibSettings {
    /// Whether the thread is the one that logs what all parts of a table do alike.
    pub(crate) fn speaks(&self) -> bool {
        self.part.as_ref().is_none_or(|p| p.shard.index == 0)
    }
}

/// The settings of a neighbor that its peer thread hands the RIB with each
/// session: session parameters, so a change of one resets it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NeighborSettings {
    /// `stale-time`, with `graceful-restart yes` (RFC 8538 §4.1): the RIB
    /// bounds the wait for the End-of-RIB marker with it.
    pub(crate) stale_time: Option<Duration>,
    /// `refresh-stale-time`, with `enhanced-refresh yes` (RFC 7313 §4): the
    /// RIB bounds the wait for an `EoRR` with it.
    pub(crate) refresh_stale_time: Option<Duration>,
    /// How many entries its filters may have, if they are taken (RFC 5291).
    pub(crate) filter_entries: Option<u32>,
    /// How its routes are damped (RFC 2439).
    pub(crate) damping: Option<bgpfc_rib::Damping>,
    /// What we are to the neighbor as a route reflector (RFC 4456 §6);
    /// `None` if we are none, or the neighbor is external.
    pub(crate) reflector: Option<Reflector>,
    /// The rest of what the RIB acts on.
    pub(crate) options: SessionOptions,
}

/// How many routes of our own there are of a family and from a source, which has the number of
/// the protocol if one of a file in BIRD's language has made them, and how many of them are the
/// best ones.
pub(crate) type OwnCount = (
    AddressFamily,
    bgpfc_rib::LocalSource,
    Option<u16>,
    [usize; 2],
);

/// What peer threads tell the RIB thread.
#[derive(Debug)]
pub(crate) enum RibMsg {
    /// A session reached Established.
    PeerUp {
        /// Peer address.
        peer: IpAddr,
        /// Our address on the connection: the next hop for external
        /// peers (RFC 4271 §5.1.3).
        local_addr: IpAddr,
        /// Negotiated parameters.
        session: Box<Session>,
        /// What the file says of the neighbor that the RIB reads when its
        /// session comes up.
        settings: Box<NeighborSettings>,
        /// The connection and the OPENs, for the monitoring stations
        /// (RFC 7854 §4.10).
        transport: Box<bgpfc_bmp::Session>,
        /// What all threads with routes of the session have in common.
        joint: Arc<crate::cores::Joint>,
    },
    /// A decoded UPDATE (announcements, withdrawals, treat-as-withdraw, and
    /// the families an incorrect MP attribute disabled, RFC 4760 §7).
    Update {
        /// Peer address.
        peer: IpAddr,
        /// The decoded message, all of it for each part of a table over several cores.
        update: Arc<DecodedUpdate>,
        /// Where the parts of a table over several cores that have routes of it leave the
        /// attributes they make of it for each other.
        common: Option<Arc<bgpfc_rib::Common>>,
        /// When the peer thread started decoding it, for `update_total`
        /// (`docs/PROFILING.md`); `None` with spans off.
        #[cfg(feature = "profiling")]
        started: Option<Instant>,
        /// Whether reports count it with this part: each counts with one.
        #[cfg(feature = "profiling")]
        counts: bool,
    },
    /// Several messages, each a [`RibMsg::Update`]: what a thread has at once, so that
    /// it wakes the RIB thread once.
    Updates(Vec<RibMsg>),
    /// The same, taken apart for the parts of a table over several cores, by their numbers
    /// ([`crate::cores::apart`]).
    Parts(Vec<(usize, Vec<RibMsg>)>),
    /// One that every part of the table is given, with a number by which what they say of it is
    /// put together ([`crate::cores`]).
    Counted(u64, Box<RibMsg>),
    /// One of a peer, for the hub, whose next ones wait until it has handed this one on.
    InTurn(Box<RibMsg>, Turn),
    /// The peer asked for its Adj-RIB-Out of a family again (RFC 2918 §4).
    RouteRefresh {
        /// Peer address.
        peer: IpAddr,
        /// The family.
        family: AddressFamily,
    },
    /// The peer began a route refresh of a family with a `BoRR` (RFC 7313
    /// §4).
    RefreshBegin {
        /// Peer address.
        peer: IpAddr,
        /// The family.
        family: AddressFamily,
    },
    /// The peer ended a route refresh of a family with an `EoRR` (RFC 7313
    /// §4).
    RefreshEnd {
        /// Peer address.
        peer: IpAddr,
        /// The family.
        family: AddressFamily,
    },
    /// The peer sent its End-of-RIB marker for a family (RFC 4724 §2): the
    /// initial update of the family is complete.
    EndOfRib {
        /// Peer address.
        peer: IpAddr,
        /// The family.
        family: AddressFamily,
    },
    /// The session left Established: delete its routes, or keep those the
    /// FSM names as stale ones until the peer is back (RFC 4724 §4.2,
    /// RFC 8538 §4).
    PeerDown {
        /// Peer address.
        peer: IpAddr,
        /// The routes to keep, if any.
        retain: Option<Box<bgpfc_fsm::Retain>>,
        /// Why, for the monitoring stations (RFC 7854 §4.9).
        why: bgpfc_bmp::Down,
    },
    /// Follow the start until BGP has converged.
    Converge(Box<crate::convergence::Tracker>),
    /// Whom to tell when a flow specification came, went or changed.
    TellFlows(crate::flowspec::Bell),
    /// Who checks the paths of routes again.
    CheckWith(crate::bgpsec::Checker),
    /// Something for the RIB thread of a plane, by its number: in this way it comes in its turn
    /// among what all are told.
    Plane(usize, Box<RibMsg>),
    /// The planes there are from now on, which the main RIB thread hands on what concerns them.
    SetPlanes(Vec<crate::planes::Link>),
    /// What of each neighbor concerns the thread from now on.
    SetHere(crate::planes::Reach),
    /// Something has crossed from the table of another thread ([`crate::crossroads`]).
    Crossed,
    /// Who gives labels from now on.
    SetLabelers(Vec<bgpfc_rib::fec::Labeler>),
    /// What goes to the tables of others from now on, all of it once more.
    SetCrossings(Vec<bgpfc_rib::crossing::Crossing>),
    /// Have the plane with this number, or the main tables for 0, take these again from where the
    /// neighbors' channels are.
    FeedAgain(usize, Vec<(IpAddr, AddressFamily)>),
    /// The paths of some were.
    Checked(crate::bgpsec::Checked),
    /// The neighbors there are to wait for, after a reload.
    SetAwaited(Vec<IpAddr>),
    /// What a monitoring station asks for.
    Bmp(crate::bmp::Request),
    /// A control-plane question.
    Query(Box<RibQuery>, SyncSender<RibReply>),
    /// New policies after a reload: `reexport` lists the peers whose
    /// export policy changed and whose Adj-RIB-Out is recomputed from the
    /// Loc-RIB, then `reimport` those whose import policy changed and
    /// whose routes are imported again from the Adj-RIB-In (RFC 4271 §3),
    /// with ROUTE-REFRESH only for the families of what it did not keep
    /// (RFC 2918).
    SetPolicies {
        /// The compiled policies.
        policies: Box<NewPolicies>,
        /// Peers to import from again.
        reimport: Vec<IpAddr>,
        /// Peers to re-export to.
        reexport: Vec<IpAddr>,
    },
    /// The advertisement intervals after a reload: sessions that are up
    /// follow at once, without a reset; later sessions start with them.
    SetIntervals(Intervals),
    /// There is one more neighbor, of a range, with these settings. It has no session yet.
    AddNeighbor(Box<NewNeighbor>),
    /// The prefix limits after a reload, applied like the intervals; a
    /// session already over a new limit ends (RFC 4271 §6.7).
    SetPrefixLimits(PrefixLimits),
    /// The `add-path send` limits after a reload: a running session sends
    /// the number of paths it now says, without a reset (RFC 7911 §5);
    /// which families have ADD-PATH is a session parameter and resets.
    SetAddPathLimits(AddPathLimits),
    /// The neighbors being drained (RFC 8326 §4.2), these and no others:
    /// their routes are marked, both ways.
    SetDraining(std::collections::BTreeSet<IpAddr>),
    /// Re-send the Adj-RIB-Out of every family to `peer` in full (a soft
    /// reset, RFC 2918 §4).
    Resend {
        /// Peer address.
        peer: IpAddr,
    },
    /// The validation source changed (issue #56): validate again the
    /// routes the change affects (RFC 6811 §4). The RTR client sends it on
    /// the same bounded channel as the peers, so it waits behind what is
    /// queued and cannot outrun the RIB thread (AGENTS.md §3); so does the
    /// coordinator when a reload turns validation off.
    Validation(Box<bgpfc_rpki::ValidationChange>),
    /// The `rpki` block's `enforcement` after a reload changed it: judge
    /// every route again under it (RFC 6811 §5), holding or releasing
    /// routes and choosing again, with no UPDATE and no ROUTE-REFRESH.
    SetEnforcement(bgpfc_rpki::Enforcement),
    /// The `rpki` block's `aspa` after a reload changed it: verify every
    /// path again and judge every route by the verdict
    /// (draft-ietf-sidrops-aspa-verification-29 §5.7), as for
    /// [`RibMsg::SetEnforcement`].
    SetAspa(bgpfc_rpki::AspaMode),
    /// The startup setting in effect (`rpki::startup`), after a reload or
    /// before validation is turned off: judge again every route not
    /// validated yet, `disabled`, holding it under `hold` and releasing it
    /// under `accept` (RFC 6811 §2: only "explicitly configured" routes
    /// leave the decision process for their state), with no UPDATE and no
    /// ROUTE-REFRESH. The same setting again changes nothing.
    SetStartup(bgpfc_rpki::Startup),
    /// `maximum-paths` and `multipath-relax` after a reload changed them:
    /// the FIB gets each destination whose routes in use change, and no
    /// peer hears of it.
    SetMultipath(bgpfc_rib::Multipath),
    /// Whether it is kept from now on when each route last changed.
    SetTimes(bool),
    /// Where the interior cost to a next hop comes from from now on, and whether one may
    /// resolve through a default route.
    SetResolving(IgpCost, bool),
    /// What is to be known of the protocols of `bgpfc-igpd`.
    Igp(crate::igpd::IgpMsg),
    /// The routes of our own from now on; sent after a change of the
    /// policies as well.
    SetOrigination(Box<Origination>),
    /// Switch the FIB between dry-run and install: the RIB thread passes
    /// it on, with its routes for the reconcile going to install. The
    /// FIB replies with the number of operations it took.
    FibMode(bgpfc_fib::Mode, SyncSender<usize>),
    /// Passed on to the FIB in its turn: `FibMsg::Leave` or `FibMsg::Move`.
    ToFib(Box<FibMsg>),
    /// One of the kernel's routing tables, whole or what changed in it, from the
    /// kernel thread (`crate::kernel`): resolve again the next hops it may
    /// change, and decide again the destinations of those whose
    /// resolution it changed (RFC 4271 §9.1.2). On the same bounded
    /// channel as the peers, so a busy RIB slows the kernel thread, whose
    /// socket may then overflow and is read again whole.
    Kernel(
        bgpfc_rib::nexthop::KernelTable,
        Box<bgpfc_rib::nexthop::KernelUpdate>,
    ),
    /// Forget what the routes of a neighbor, or of all, did, and use those that
    /// damping holds: how many there were.
    ClearDamping(Option<IpAddr>, SyncSender<usize>),
    /// A ROUTE-REFRESH of `peer` with filters of what it wants (RFC 5291).
    Filter {
        /// The peer.
        peer: IpAddr,
        /// What it says.
        message: bgpfc_wire::orf::FilterMessage,
    },
    /// A peer that is being sent a table has room for more of it: a wake-up
    /// ([`PeerHandle::has_room`](crate::peer::PeerHandle::has_room)).
    Room,
    /// Have the FIB check that the kernel still holds the routes it
    /// installed (`FibMsg::Verify`), after the RIB's changes so far: the
    /// kernel thread asks once it has read the whole table again after
    /// something that may remove routes without a notification each.
    VerifyFib,
}

// Thousands of these wait at once, nearly all of them UPDATEs: what is larger, and comes now
// and then, is in a box.
const _: () = assert!(size_of::<RibMsg>() <= 72);

/// A policy set on its way to the RIB thread (`dyn Policies` has no
/// `Debug`, and the message enum wants one).
///
/// One for each part of the table ([`crate::cores`]), and what the parts share while they put
/// their routes through them, where there are several.
pub(crate) struct NewPolicies(
    pub(crate) Vec<Box<dyn bgpfc_rib::Policies>>,
    pub(crate) Option<Arc<bgpfc_rib::Common>>,
);

impl std::fmt::Debug for NewPolicies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NewPolicies")
    }
}
