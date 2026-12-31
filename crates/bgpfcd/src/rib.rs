//! The RIB thread: the only owner of RIB state (AGENTS.md §3). It turns
//! peer messages into `bgpfc_rib::Rib` calls and delivers what comes out
//! as the RIB produces it: UPDATEs to peer threads, route changes to the
//! FIB thread in batches. Between messages it sleeps until the next RFC
//! 4271 §9.2.1.1 deadline and then releases the advertisements that were
//! held back; the pacing itself is `bgpfc_rib`'s. A peer over its RFC 4271
//! §6.7 prefix limit is told to end its session. Routes the RIB ignored
//! for a semantically incorrect next hop are logged (RFC 4271 §6.3), and
//! so is what a change of the validation source did to the routes' RFC
//! 6811 states, in one line per change, and what a change of the `rpki`
//! block's `enforcement` did to their use (RFC 6811 §5), in one line too,
//! as does a change of its `startup` (RFC 6811 §2), and what importing a
//! peer's routes again after its import policy changed did (RFC 4271 §3),
//! after which the peer is asked for the routes import policy dropped
//! earlier, if any, with ROUTE-REFRESH (RFC 2918 §4).
//!
//! Issue #59: "An operator needs to see that a prefix went Valid → Invalid
//! at a specific time." After the line of a change of the validation
//! source come the routes it moved among valid, invalid and not-found, a
//! line each: the first [`LOGGED`] at info, the rest the RIB lists at
//! debug. The thread also keeps the latest [`KEPT`] of them, with their
//! time, for `show rpki transitions` ([`RibQuery::Transitions`]). Moves
//! to and from `disabled`, validation being switched on or off, are only
//! counted, as is what the RIB does not list.
//!
//! Graceful Restart (RFC 4724): a session that ended with its routes kept
//! leaves them in the RIB as stale ones, the peer's End-of-RIB marker
//! arrives as [`RibMsg::EndOfRib`], and the RIB's timers for both run from
//! the loop below. A Restarting Speaker's deferred route selection ends
//! with [`Output::SelectionDone`]: the FIB is then brought in line with the
//! RIB's routes of the family, which removes the kernel routes that were
//! kept across the restart and not learned again (AGENTS.md §3, "FIB").
//!
//! Changes of the validation source arrive on the same channel, as
//! [`RibMsg::Validation`], and go the way an UPDATE goes (RFC 6811 §4):
//! the RIB validates the affected routes again, and what follows is
//! delivered like any other output. The RIB starts with no source (every
//! route `disabled`) and keeps it until a change says otherwise.
//!
//! So do the kernel's routing table and its changes, from the kernel
//! thread, as [`RibMsg::Kernel`] (RFC 4271 §9.1.2): the RIB resolves again
//! the next hops a change may move, holds the routes whose next hop no
//! longer resolves and releases those whose next hop does again, and what
//! follows is delivered like any other output, after one line that counts
//! it. The RIB is given the first table before the thread starts
//! (`crate::kernel::open`), so that no route is judged without one.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use bgpfc_fib::arrivals::{Arrival, Way};
use bgpfc_fsm::Session;
use bgpfc_log::Level;
use bgpfc_rib::nexthop::{KernelChange, KernelTable, KernelUpdate, NextHopsChanged, Resolution};
use bgpfc_rib::{
    AspaRejudged, EnhancedRefresh, FibChange, Forward, Output, PathLimit, PeerInfo, RefreshIgnored,
    Reimport, Rejudged, Revalidation, Rib, RouteStatus, Shard, Sink, StartupChange, Transition,
};
use bgpfc_rib::{Cleared, Counted, LimitReport, Over, PrefixLimit};
use bgpfc_rpki::AffectedPrefixes;
use bgpfc_wire::capability::Capability;
use bgpfc_wire::mp::NextHop;
use bgpfc_wire::orf::FilterMessage;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::PeerKind;
use bgpfc_wire::vpn::{Label, labeled_key, labeled_parts};

use crate::bmp::Feed;
use crate::convergence::Tracker;
use crate::coordinator::PeerTable;
use crate::cores::{Joint, Part, Said};
use crate::crossroads::Crossroads;
use crate::fib_queue::FibQueue;
use crate::igpd::Igps;
use crate::messages::{
    AdjRibsInRoute, ArrivalMsg, FibMsg, Intervals, NeighborSettings, NewPolicies, NextHopsReport,
    PAGE, PeerInput, Recorded, RefreshingReport, RestartReport, RibMsg, RibQuery, RibReply,
    RibSettings, RouteReport, StaleReport, TransitionsReport,
};
use crate::messages::{PrefixLimitHit, Which};
use crate::outbox::{Sending, Shared};
use crate::peer::SendError;
use crate::planes::{self, Links, Reach};
use crate::restart::{self, RestartState};
use crate::shrink::Shrink;
use crate::spent::Done;

/// Start the RIB thread on `rib`, with the configured per-neighbor
/// settings.
pub(crate) fn spawn(
    rib: Rib,
    settings: RibSettings,
    rx: Receiver<RibMsg>,
    peers: PeerTable,
    fib: SyncSender<FibMsg>,
    restart: Arc<RestartState>,
    feed: Feed,
) {
    let name = match (settings.plane, &settings.part) {
        (0, None) => "rib".to_owned(),
        (0, Some(part)) => format!("rib/{}", part.shard.index),
        (n, _) => format!("rib-{n}"),
    };
    thread::Builder::new()
        .name(name)
        .spawn(move || {
            let fib = FibQueue::new(fib);
            crate::vital::run("rib", || {
                run(rib, settings, feed, &rx, &peers, &fib, &restart);
            });
        })
        .expect("spawning the rib thread");
}

/// Whether `msg` may be about all routes of a neighbor, or of the table.
fn is_large(msg: &RibMsg) -> bool {
    matches!(
        msg,
        RibMsg::PeerDown { .. }
            | RibMsg::SetPolicies { .. }
            | RibMsg::Validation(_)
            | RibMsg::SetEnforcement(_)
    )
}

fn run(
    mut rib: Rib,
    mut settings: RibSettings,
    mut feed: Feed,
    rx: &Receiver<RibMsg>,
    peers: &PeerTable,
    fib: &FibQueue,
    restart: &RestartState,
) {
    let mut out = Deliver::new(peers, fib, &settings);
    let mut inbox = Inbox::default();
    let mut pages = Pages {
        next: Instant::now(),
        turn: 0,
    };
    let mut transitions = Transitions::default();
    let mut start: Option<Box<Tracker>> = None;
    let mut shrink = Shrink::of(rib.shard());
    let mut bell: Option<crate::flowspec::Bell> = None;
    let mut checker: Option<crate::bgpsec::Checker> = None;
    let mut planes = Links::default();
    #[cfg(feature = "profiling")]
    let mut loads = crate::profiling::Loads::from_env(rib.shard());
    loop {
        let msg = if let Some(msg) = inbox.take(&rib, rx) {
            Some(msg)
        } else {
            let start = start.as_deref();
            let due = next_due((&rib, &planes), &out, start, &shrink, fib);
            #[cfg(not(feature = "profiling"))]
            let Ok(msg) = next(rx, due) else {
                return;
            };
            #[cfg(feature = "profiling")]
            let Ok(msg) = loads.recv(rx, &rib, due) else {
                return;
            };
            if let Some(msg) = msg {
                inbox.put(msg);
            }
            inbox.next(&rib)
        };
        let (number, msg) = numbered(msg, &mut planes);
        let now = Instant::now();
        let update = matches!(msg, Some(RibMsg::Update { .. }));
        let idle = msg.is_none();
        #[cfg(feature = "profiling")]
        let seen = msg.as_ref().map(|m| loads.before(m));
        if let Some(msg) = msg {
            shrink.changed(now, is_large(&msg));
            out.follow(&msg);
            feed.before(&rib, &msg);
            if let Some(start) = &mut start {
                start.before(&msg, now);
            }
            match msg {
                RibMsg::Bmp(request) => feed.request(&mut rib, request),
                RibMsg::Converge(tracker) => start = Some(tracker),
                RibMsg::TellFlows(b) => bell = Some(b),
                RibMsg::CheckWith(c) => checker = Some(c),
                RibMsg::SetPlanes(links) => planes.set(links, &rib),
                RibMsg::FeedAgain(to, routes) => planes.feed(to, &routes, &settings.here),
                RibMsg::SetHere(here) => (out.here, settings.here) = (here.clone(), here),
                RibMsg::Query(query, reply) if matches!(*query, RibQuery::Convergence) => {
                    let _ = reply.send(converged(start.as_deref(), now));
                }
                RibMsg::Igp(m) => (out.igps.take(m)).heed(&mut rib, now, &mut feed.tee(&mut out)),
                msg => {
                    let said = handle(
                        (&mut rib, checker.as_ref()),
                        &mut settings,
                        &mut transitions,
                        msg,
                        now,
                        fib,
                        &mut feed.tee(&mut out),
                    );
                    out.say(said);
                }
            }
        }
        take_crossed(&mut rib, &settings, now, &mut feed.tee(&mut out));
        // RFC 4271 §9.2.1.1: release what is due. After a message too, so
        // that a busy channel cannot starve the deadlines.
        rib.flush(now, &mut feed.tee(&mut out));
        let kept = settings.part.is_none().then_some(&mut transitions);
        pages.send(
            (&mut rib, &mut planes),
            idle,
            now,
            (&mut feed, &mut out, kept),
        );
        feed.after(&mut rib);
        if let Some(bell) = bell.as_ref().filter(|_| rib.flows_changed()) {
            bell.ring();
        }
        if !(update && inbox.update_waits(rx) && out.may_hold(now)) {
            out.flush_with(if inbox.is_empty(rx) { AT_ONCE } else { 0 });
            selection_done(&rib, &mut out, restart);
            if let Some(start) = &mut start {
                start.after(&rib, fib, now);
            }
        }
        out.said(number, rib.is_importing());
        fib.look();
        shrink.go_on(&rib, now);
        #[cfg(feature = "profiling")]
        if let Some(seen) = seen {
            loads.after(seen, &rib);
        }
    }
}

/// Do as `msg` says about labels and what goes to other tables.
fn relabel(rib: &mut Rib, msg: RibMsg, now: Instant, out: &mut impl Sink) {
    match msg {
        RibMsg::SetLabelers(all) => rib.set_labelers(all, now, out),
        RibMsg::SetCrossings(all) => rib.set_crossings(all, out),
        // What there is, is taken after each message ([`take_crossed`]).
        _ => {}
    }
}

/// Take what has come from other tables.
fn take_crossed(rib: &mut Rib, settings: &RibSettings, now: Instant, out: &mut impl Sink) {
    let crossed = settings.roads.take(settings.plane);
    if !crossed.is_empty() {
        rib.take_crossed(crossed, now, out);
    }
}

/// Paths were checked again.
fn checked(
    (rib, checker): (&mut Rib, Option<&crate::bgpsec::Checker>),
    done: crate::bgpsec::Checked,
    now: Instant,
    out: &mut impl Sink,
) {
    if let Some(c) = checker {
        c.checked(rib, done, now, out);
    }
}

/// `msg`, and its number if it is one that all parts of the table say something of.
/// What the thread has to do itself of what is for the `planes` too.
fn numbered(msg: Option<RibMsg>, planes: &mut Links) -> (Option<u64>, Option<RibMsg>) {
    match msg {
        // There is one table then.
        Some(RibMsg::Counted(number, msg)) => (Some(number), Some(*msg)),
        msg => (None, msg.and_then(|m| planes.pass_on(m))),
    }
}

/// When something is to be done if no message comes before.
fn next_due(
    (rib, planes): (&Rib, &Links),
    out: &Deliver<'_>,
    start: Option<&Tracker>,
    shrink: &Shrink,
    fib: &FibQueue,
) -> Option<Instant> {
    // A page of a table for each peer that has room for one goes out
    // between the messages, and without waiting for one.
    let page = out.next_page(rib)
        || out.with_change(rib).next().is_some()
        || rib.is_importing()
        || planes.is_feeding();
    let now = Instant::now();
    (rib.next_deadline().into_iter())
        .chain(page.then_some(now))
        .chain(start.and_then(|s| s.next_deadline(now)))
        .chain(shrink.next_deadline())
        .chain(fib.next_deadline(now))
        .min()
}

/// How many routes of our own that are not held there are of each kind.
///
/// Time: as [`Rib::own_routes`].
fn own_counts(rib: &Rib) -> Vec<crate::messages::OwnCount> {
    let mut all: HashMap<_, [usize; 2]> = HashMap::new();
    for (prefix, r, is_best) in rib.own_routes().filter(|(_, r, _)| r.held.is_none()) {
        let Some(from) = bgpfc_rib::LocalSource::of(r.peer) else {
            continue;
        };
        let source = r.attrs.extra().and_then(|e| e.source);
        let [n, best] = all
            .entry((rib.names().family(prefix), from, source))
            .or_default();
        *n += 1;
        *best += usize::from(is_best);
    }
    let one = |((family, from, source), n)| (family, from, source, n);
    all.into_iter().map(one).collect()
}

fn converged(start: Option<&Tracker>, now: Instant) -> RibReply {
    RibReply::Convergence(start.map(|s| s.report(now)))
}

/// How long at least other messages are handled between two pages of routes that are
/// imported again, while there are any.
const IMPORT_PAUSE: Duration = Duration::from_millis(5);

/// How long neighbors are told of changed policies at a time: several of them, or several pages.
const CHANGE_SLICE: Duration = Duration::from_millis(4);

/// When routes are imported again after a reload, and exported again: as long as it takes, a
/// page when there is nothing else to do, and one between the messages now and then.
struct Pages {
    /// Not before then, while messages come.
    next: Instant,
    /// Whose turn it is of the neighbors that are told of changed policies.
    turn: usize,
}

impl Pages {
    /// The next page of each table that a neighbor is being sent, and of what is done again.
    fn send(
        &mut self,
        (rib, planes): (&mut Rib, &mut Links),
        idle: bool,
        now: Instant,
        (feed, out, transitions): (&mut Feed, &mut Deliver<'_>, Option<&mut Transitions>),
    ) {
        for peer in out.with_room(rib) {
            rib.more(peer, now, &mut feed.tee(out));
        }
        for peer in out.caught_up(rib) {
            rib.catch_up(peer, now, &mut feed.tee(out));
        }
        let changed: Vec<IpAddr> = out.with_change(rib).collect();
        // The report of a change of the validation source that takes several pages comes here.
        let mut out = Recording {
            transitions,
            out: &mut feed.tee(out),
            when: now,
        };
        self.go_on((rib, planes, &changed), idle, now, &mut out);
    }

    fn go_on(
        &mut self,
        (rib, planes, changed): (&mut Rib, &mut Links, &[IpAddr]),
        idle: bool,
        now: Instant,
        out: &mut impl Sink,
    ) {
        if planes.is_feeding() && (idle || now >= self.next) {
            for (peer, update) in planes.feed_more(rib) {
                rib.update(peer, &update, now, out);
            }
            self.next = Instant::now() + IMPORT_PAUSE;
        }
        if !idle && now < self.next {
            return;
        }
        if rib.is_importing() {
            rib.import_more(now, out);
            self.next = Instant::now() + IMPORT_PAUSE;
        }
        // Whether there is room is asked again each time, so each has one page.
        let until = now + CHANGE_SLICE;
        for peer in changed.iter().skip(self.turn % changed.len().max(1)) {
            rib.more(*peer, now, out);
            self.turn = self.turn.wrapping_add(1);
            self.next = Instant::now() + IMPORT_PAUSE;
            if Instant::now() >= until {
                break;
            }
        }
    }
}

/// Messages taken from the channel at once at the most.
const BURST: usize = 16;

/// Messages the inbox keeps room for when none is there. One that takes more consists of so
/// many UPDATEs that the memory for them is nothing beside the work.
const ROOM: usize = 4 * BURST;

/// Messages taken from the channel and not handled yet. A full channel has
/// threads waiting for room, and each message taken wakes one of them, which costs
/// more than an UPDATE takes to handle. One woken while a burst is taken finds
/// room for as many.
#[derive(Default)]
struct Inbox {
    taken: VecDeque<RibMsg>,
    /// How many of them, from the first, need nothing more from main memory.
    fetched: usize,
}

impl Inbox {
    /// The next message, if there is one now.
    fn take(&mut self, rib: &Rib, rx: &Receiver<RibMsg>) -> Option<RibMsg> {
        self.fill(rx);
        self.next(rib)
    }

    /// The next message of those taken. While it is handled, what comes after it is fetched.
    fn next(&mut self, rib: &Rib) -> Option<RibMsg> {
        let msg = self.taken.pop_front();
        self.look_ahead(rib);
        msg
    }

    /// Take a burst if there is nothing. If there still is not, give back the room that a
    /// table took.
    fn fill(&mut self, rx: &Receiver<RibMsg>) {
        if self.taken.is_empty() {
            for msg in rx.try_iter().take(BURST) {
                self.put(msg);
            }
            if self.taken.is_empty() {
                self.taken.shrink_to(ROOM);
            }
        }
    }

    /// Add `msg` as the last one, or what it consists of.
    fn put(&mut self, msg: RibMsg) {
        match msg {
            RibMsg::Updates(several) => self.taken.extend(several),
            msg => self.taken.push_back(msg),
        }
    }

    /// Have what the next UPDATEs look at fetched from main memory, a group of them at a time
    /// ([`Rib::look_ahead`]).
    fn look_ahead(&mut self, rib: &Rib) {
        self.fetched = self.fetched.saturating_sub(1);
        // One alone gains nothing: it is looked at next.
        if self.fetched > 0 || self.taken.len() < 2 {
            return;
        }
        let updates = self.taken.iter().map_while(|m| match m {
            RibMsg::Update { update, .. } => Some(&**update),
            _ => None,
        });
        self.fetched = rib.look_ahead(updates);
    }

    /// Whether there is nothing to do.
    fn is_empty(&mut self, rx: &Receiver<RibMsg>) -> bool {
        self.fill(rx);
        self.taken.is_empty()
    }

    /// Whether the next message is there, and an UPDATE.
    fn update_waits(&mut self, rx: &Receiver<RibMsg>) -> bool {
        self.fill(rx);
        matches!(self.taken.front(), Some(RibMsg::Update { .. }))
    }
}

/// To how many peers the RIB thread writes itself what one input changes, if nothing waits for
/// it. That is as much work as to wake their threads, and sooner done; past that the others wait
/// longer for their turn than for a thread to wake.
const AT_ONCE: usize = 8;

/// Every sender to the RIB thread is gone.
#[derive(Debug)]
pub(crate) struct Closed;

/// Wait for the next message (`Some`), or until `deadline`, when there is
/// one, passes first (`None`).
pub(crate) fn next(
    rx: &Receiver<RibMsg>,
    deadline: Option<Instant>,
) -> Result<Option<RibMsg>, Closed> {
    let Some(deadline) = deadline else {
        return rx.recv().map(Some).map_err(|_| Closed);
    };
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(m) => Ok(Some(m)),
        Err(RecvTimeoutError::Timeout) => Ok(None),
        Err(RecvTimeoutError::Disconnected) => Err(Closed),
    }
}

/// Apply one message to the RIB, its outputs going to `out`; the routes
/// a change of the validation source moved are kept in `transitions`. What there is to say of it.
fn handle(
    (rib, checker): (&mut Rib, Option<&crate::bgpsec::Checker>),
    settings: &mut RibSettings,
    transitions: &mut Transitions,
    msg: RibMsg,
    now: Instant,
    fib: &FibQueue,
    out: &mut impl Sink,
) -> Option<Said> {
    let speaks = settings.speaks();
    match msg {
        RibMsg::PeerUp {
            peer,
            local_addr,
            session,
            settings: neighbor,
            transport: _,
            joint,
        } => {
            let mut info = session_up(
                settings,
                &SessionUp {
                    peer,
                    local_addr,
                    session: &session,
                    neighbor: *neighbor,
                },
            );
            planes::restrict(&mut info, &settings.here);
            rib.peer_up(info, now, out);
            if settings.part.is_some() {
                rib.share_limits(peer, Arc::clone(&joint.limits));
            }
        }
        msg @ RibMsg::Update { .. } => update_from((rib, checker), settings, msg, now, out),
        // One of another table.
        RibMsg::RouteRefresh { peer, family } if !planes::sends(&settings.here, peer, family) => {}
        msg @ (RibMsg::RouteRefresh { .. }
        | RibMsg::Filter { .. }
        | RibMsg::RefreshBegin { .. }
        | RibMsg::RefreshEnd { .. }
        | RibMsg::EndOfRib { .. }) => return route_refresh((rib, speaks), msg, now, out),
        RibMsg::ClearDamping(peer, reply) => {
            let _ = reply.send(rib.clear_damping(peer, now, out));
        }
        RibMsg::PeerDown { peer, retain, .. } => {
            return Some(peer_down(rib, peer, retain.as_deref(), now, out));
        }
        // `Inbox` takes the first apart, the hub the next two, and `run` hands the others to the
        // feed.
        RibMsg::Updates(_)
        | RibMsg::Parts(_)
        | RibMsg::Counted(..)
        | RibMsg::InTurn(..)
        | RibMsg::Bmp(_)
        | RibMsg::Converge(_)
        | RibMsg::TellFlows(_)
        | RibMsg::CheckWith(_)
        | RibMsg::SetAwaited(_)
        | RibMsg::Igp(_)
        | RibMsg::Plane(..)
        | RibMsg::SetPlanes(_)
        | RibMsg::SetHere(_)
        | RibMsg::FeedAgain(..)
        | RibMsg::Room => {}
        RibMsg::Checked(done) => checked((rib, checker), done, now, out),
        msg @ (RibMsg::Crossed | RibMsg::SetLabelers(_) | RibMsg::SetCrossings(_)) => {
            relabel(rib, msg, now, out);
        }
        RibMsg::Query(q, reply) => {
            let _ = reply.send(answer(rib, transitions, &q));
        }
        RibMsg::SetPolicies {
            policies,
            reimport,
            reexport,
        } => {
            set_policies((rib, speaks), *policies, (&reimport, &reexport), now, out);
        }
        msg @ (RibMsg::AddNeighbor(_)
        | RibMsg::SetIntervals(_)
        | RibMsg::SetPrefixLimits(_)
        | RibMsg::SetAddPathLimits(_)
        | RibMsg::SetDraining(_)) => follow(rib, settings, msg, now, out),
        RibMsg::Resend { peer } => resend((rib, speaks), peer, now, out),
        RibMsg::Validation(change) => {
            let mut out = Recording {
                transitions: settings.part.is_none().then_some(transitions),
                out,
                when: now,
            };
            validation_changed((rib, checker), *change, now, &mut out);
        }
        msg @ (RibMsg::SetEnforcement(_) | RibMsg::SetAspa(_) | RibMsg::SetStartup(_)) => {
            judge(rib, &msg, now, out);
        }
        RibMsg::SetMultipath(multipath) => return Some(set_multipath(rib, multipath, out)),
        RibMsg::SetResolving(cost, on) => rib.set_resolving(cost, on, now, out),
        RibMsg::SetTimes(on) => rib.set_times(on, now),
        RibMsg::SetOrigination(config) => rib.set_origination(*config, now, out),
        // The changes of earlier messages went to the FIB first: the loop
        // hands them on after each.
        RibMsg::ToFib(msg) => drop(fib.send(*msg)),
        RibMsg::FibMode(mode, reply) => fib_mode(rib, fib, mode, reply),
        RibMsg::Kernel(table, update) => kernel(rib, table, *update, now, out),
        // After the changes of the table it follows, which went first.
        RibMsg::VerifyFib => verify_fib(fib),
    }
    None
}

/// What a reload says of the neighbors but for their policies, for the sessions that are up and
/// later ones.
fn follow(
    rib: &mut Rib,
    settings: &mut RibSettings,
    msg: RibMsg,
    now: Instant,
    out: &mut impl Sink,
) {
    match msg {
        RibMsg::AddNeighbor(new) => {
            settings.intervals.insert(new.addr, new.interval);
            settings.prefix_limits.insert(new.addr, new.prefix_limits);
            settings.add_path_send.insert(new.addr, new.add_path_send);
        }
        RibMsg::SetIntervals(new) => {
            settings.intervals = new;
            follow_intervals(rib, settings, now, out);
        }
        RibMsg::SetPrefixLimits(new) => {
            settings.prefix_limits = new;
            follow_prefix_limits(rib, settings, now, out);
        }
        RibMsg::SetAddPathLimits(new) => {
            settings.add_path_send = new;
            follow_add_path_limits(rib, settings, now, out);
        }
        RibMsg::SetDraining(peers) => {
            bgpfc_log::debug!("rib: graceful shutdown", neighbors = peers.len());
            rib.set_draining(peers, now, out);
        }
        _ => {}
    }
}

fn update_from(
    (rib, checker): (&mut Rib, Option<&crate::bgpsec::Checker>),
    settings: &RibSettings,
    msg: RibMsg,
    now: Instant,
    out: &mut impl Sink,
) {
    let RibMsg::Update {
        peer,
        update,
        common,
        ..
    } = msg
    else {
        return;
    };
    if !planes::takes(&settings.here, peer, &update) {
        return;
    }
    log_update(rib.shard(), peer, &update);
    rib.set_common(common);
    rib.update(peer, &update, now, out);
    rib.set_common(None);
    if let Some(c) = checker {
        c.taken(rib, peer, &update);
    }
}

/// What a reload says of routes by their validation state.
fn judge(rib: &mut Rib, msg: &RibMsg, now: Instant, out: &mut impl Sink) {
    match msg {
        RibMsg::SetEnforcement(mode) => {
            bgpfc_log::debug!("rib: rpki enforcement", mode = mode);
            rib.set_enforcement(*mode, now, out);
        }
        RibMsg::SetAspa(mode) => {
            bgpfc_log::debug!("rib: rpki aspa", mode = mode);
            rib.set_aspa(*mode, now, out);
        }
        RibMsg::SetStartup(startup) => {
            bgpfc_log::debug!("rib: rpki startup", startup = startup);
            rib.set_startup(*startup, now, out);
        }
        _ => {}
    }
}

/// A ROUTE-REFRESH of a peer, of whichever kind (RFC 2918, RFC 5291, RFC 7313), or the end of
/// what it sends without being asked. `speaks` as [`RibSettings::speaks`].
fn route_refresh(
    (rib, speaks): (&mut Rib, bool),
    msg: RibMsg,
    now: Instant,
    out: &mut impl Sink,
) -> Option<Said> {
    let log = |msg: &str, peer: IpAddr, family: AddressFamily| {
        if speaks {
            bgpfc_log::info!(msg, peer = peer, family = family);
        }
    };
    match msg {
        RibMsg::RouteRefresh { peer, family } => {
            log("rib: route refresh", peer, family);
            rib.refresh(peer, family, now, out);
        }
        RibMsg::Filter { peer, message } => filter((rib, speaks), peer, &message, now, out),
        RibMsg::EndOfRib { peer, family } => {
            log("rib: end-of-rib", peer, family);
            rib.end_of_rib(peer, family, now, out);
        }
        RibMsg::RefreshBegin { peer, family } => {
            let stale = rib.refresh_begin(peer, family, now, out);
            return Some(Said::RefreshBegins {
                peer,
                family,
                stale,
            });
        }
        RibMsg::RefreshEnd { peer, family } => {
            log("rib: route refresh ends", peer, family);
            rib.refresh_end(peer, family, now, out);
        }
        _ => {}
    }
    None
}

/// Judge the routes a change of the validation source affects again.
fn validation_changed(
    (rib, checker): (&mut Rib, Option<&crate::bgpsec::Checker>),
    change: bgpfc_rpki::ValidationChange,
    now: Instant,
    out: &mut impl Sink,
) {
    bgpfc_log::debug!(
        "rib: validation change",
        affected = describe_affected(&change.affected)
    );
    if let Some(c) = checker.filter(|_| change.keys) {
        c.follow(&*change.source, rib);
    }
    rib.validation_changed(change, now, out);
}

/// Use as many routes to a destination as a reload says.
fn set_multipath(rib: &mut Rib, multipath: bgpfc_rib::Multipath, out: &mut impl Sink) -> Said {
    Said::Multipath(multipath, rib.set_multipath(multipath, out))
}

/// Send `peer` every family of its session again (a soft reset).
fn resend((rib, speaks): (&mut Rib, bool), peer: IpAddr, now: Instant, out: &mut impl Sink) {
    let families: Vec<_> = rib.peer(peer).map_or_default(|p| p.families.clone());
    for family in families {
        if speaks {
            bgpfc_log::info!("rib: resend", peer = peer, family = family);
        }
        rib.refresh(peer, family, now, out);
    }
}

/// A session that reached Established, with the per-neighbor settings its
/// configuration gives it that the RIB reads when it comes up.
struct SessionUp<'a> {
    peer: IpAddr,
    local_addr: IpAddr,
    session: &'a Session,
    neighbor: NeighborSettings,
}

/// What the RIB is told of a session that came up, with the settings its
/// neighbor has in the file; logged.
fn session_up(settings: &RibSettings, up: &SessionUp<'_>) -> PeerInfo {
    let SessionUp {
        peer,
        local_addr,
        session,
        neighbor,
    } = *up;
    let interval = advertisement_interval(configured(&settings.intervals, peer), session.peer);
    let limits = prefix_limits(settings, peer);
    if settings.speaks() {
        log_session_up(up, interval);
    }
    let mut info = peer_info(peer, local_addr, session, interval);
    info.prefix_limits = limits;
    info.restart = restart::rib_restart(session, neighbor.stale_time);
    info.damping = neighbor.damping;
    info.reflector = neighbor.reflector;
    info.options = neighbor.options;
    info.options.signing.sends = session.signed_send;
    info.options.long_lived.theirs =
        bgpfc_wire::capability::long_lived(&session.peer_capabilities).is_some();
    info.enhanced_refresh = enhanced_refresh(session, neighbor.refresh_stale_time);
    if let Some(most) = neighbor
        .filter_entries
        .and_then(|n| usize::try_from(n).ok())
    {
        info.filters = session.filters_receive.iter().map(|f| (*f, most)).collect();
    }
    info.add_path_send = add_path_send(settings, peer, &session.add_path_send);
    let has_paths = !info.add_path_receive.is_empty() || !info.add_path_send.is_empty();
    if has_paths && settings.speaks() {
        bgpfc_log::info!(
            "rib: add-path",
            peer = peer,
            receive = families(&info.add_path_receive),
            send = describe_path_limits(&info.add_path_send)
        );
    }
    info
}

/// The line for a session that reached Established.
fn log_session_up(up: &SessionUp<'_>, interval: Duration) {
    let session = up.session;
    let list = |f: &[AddressFamily]| {
        f.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    bgpfc_log::info!(
        "rib: peer up",
        peer = up.peer,
        local = up.local_addr,
        families = list(&session.families),
        extended_next_hop_send = list(&session.extended_next_hop_send),
        role = session
            .role
            .map_or_else(|| "none".to_owned(), |r| r.to_string()),
        route_reflector = match up.neighbor.reflector {
            None => "no",
            Some(r) if r.client => "client",
            Some(_) => "non-client",
        },
        advertisement_interval = interval.as_secs()
    );
}

/// What the RIB needs of a session's Enhanced Route Refresh (RFC 7313 §4):
/// `None` unless both sides advertised the capability. The neighbor's
/// `refresh-stale-time` bounds the wait for an `EoRR`, and whether it
/// advertised Graceful Restart (whether or not we did) decides whether its
/// `BoRR` waits for its End-of-RIB.
fn enhanced_refresh(session: &Session, stale_time: Option<Duration>) -> Option<EnhancedRefresh> {
    session.route_refresh.enhanced().then(|| EnhancedRefresh {
        stale_time: stale_time.unwrap_or_else(|| {
            Duration::from_secs(u64::from(bgpfc_config::ast::DEFAULT_REFRESH_STALE_TIME))
        }),
        peer_graceful_restart: session
            .peer_capabilities
            .iter()
            .any(|c| matches!(c, Capability::GracefulRestart(_))),
    })
}

/// RFC 4724 §4.2: the routes of a restarted neighbor that were kept and are now
/// deleted. The FIB changes and the UPDATEs for other peers have come out with
/// it.
fn stale_removed(
    peer: IpAddr,
    family: Option<AddressFamily>,
    routes: usize,
    why: bgpfc_rib::StaleEnd,
) {
    bgpfc_log::info!(
        "rib: stale routes removed",
        peer = peer,
        family = family.map_or_else(|| "all".to_owned(), |f| f.to_string()),
        routes = routes,
        why = why
    );
}

/// RFC 9494 §4.2: a neighbor's Restart Time is over, and its routes stay.
fn long_lived(peer: IpAddr, family: AddressFamily, routes: usize, time: Duration) {
    bgpfc_log::info!(
        "rib: stale routes kept beyond the restart time",
        peer = peer,
        family = family,
        routes = routes,
        seconds = time.as_secs()
    );
}

/// The kernel thread's request that the FIB check the routes it
/// installed, passed on in its place after the RIB's changes
/// (`FibMsg::Verify`).
fn verify_fib(fib: &FibQueue) {
    if fib.post(FibMsg::Verify).is_err() {
        bgpfc_log::error!("fib thread gone");
    }
}

/// RFC 4271 §9.1.2: the kernel's table, or a change of it, from the
/// kernel thread. The next hops it may move are resolved again; one line
/// counts what that did (`Output::NextHops`).
fn kernel(
    rib: &mut Rib,
    table: KernelTable,
    update: KernelUpdate,
    now: Instant,
    out: &mut impl Sink,
) {
    if bgpfc_log::enabled(Level::Debug) {
        log_line(Level::Debug, KERNEL_UPDATE, &kernel_update(&update));
    }
    rib.kernel_table(table, update, now, out);
}

/// The message of the line, at debug, for each input from the kernel
/// thread.
const KERNEL_UPDATE: &str = "rib: kernel routes";

/// The fields of that line: a whole table, with its routes and
/// interfaces, or the routes added or replaced and removed, and the
/// interfaces named and gone.
fn kernel_update(update: &KernelUpdate) -> Vec<(&'static str, String)> {
    match update {
        KernelUpdate::Table { routes, links, .. } => vec![
            ("table", routes.len().to_string()),
            ("links", links.len().to_string()),
        ],
        KernelUpdate::Changes(changes) => {
            let count = |f: fn(&KernelChange) -> bool| changes.iter().filter(|c| f(c)).count();
            vec![
                (
                    "routes",
                    count(|c| matches!(c, KernelChange::Route(_))).to_string(),
                ),
                (
                    "gone",
                    count(|c| matches!(c, KernelChange::Gone { .. })).to_string(),
                ),
                (
                    "links",
                    count(|c| matches!(c, KernelChange::Link { .. })).to_string(),
                ),
                (
                    "links_gone",
                    count(|c| matches!(c, KernelChange::LinkGone(_))).to_string(),
                ),
            ]
        }
    }
}

/// A reload's policies: export again to the peers in `reexport`, first,
/// so that they have what the new export policy makes of the Loc-RIB
/// before importing again changes it; then import again from the
/// Adj-RIBs-In the routes of those in `reimport` (RFC 4271 §3), with no
/// ROUTE-REFRESH but for the families of what the RIB did not keep (RFC
/// 2918), each of which the peer then sends again whole.
fn set_policies(
    (rib, speaks): (&mut Rib, bool),
    policies: NewPolicies,
    (reimport, reexport): (&[IpAddr], &[IpAddr]),
    now: Instant,
    out: &mut impl Sink,
) {
    for peer in reexport.iter().filter(|_| speaks) {
        bgpfc_log::info!("rib: re-export", peer = peer);
    }
    // One for this part of the table.
    if let Some(policies) = policies.0.into_iter().next() {
        rib.set_policies(policies, reexport, now, out);
    }
    rib.judge_together(policies.1);
    rib.reimport(reimport, now, out);
}

/// The session of `peer` left Established: its routes go, or, where the FSM
/// names them, stay as stale ones until the peer is back or a timer runs out
/// (RFC 4724 §4.2, RFC 8538 §4).
fn peer_down(
    rib: &mut Rib,
    peer: IpAddr,
    retain: Option<&bgpfc_fsm::Retain>,
    now: Instant,
    out: &mut impl Sink,
) -> Said {
    let stats = rib.peer_stats(peer).unwrap_or_default();
    let routes = stats.received.iter().map(|(_, n)| n).sum::<usize>();
    let kept = if let Some(retain) = retain {
        let kept = rib.peer_retain(peer, &restart::retention(retain), now, out);
        Some((kept, retain.restart_time.secs()))
    } else {
        rib.peer_down(peer, now, out);
        None
    };
    Said::Down {
        peer,
        deleted: routes.saturating_sub(kept.map_or(0, |(n, _)| n)),
        kept,
    }
}

/// Do and log what all parts of the table have said of something together ([`crate::cores`]);
/// `here` as [`RibSettings::here`].
pub(crate) fn say(said: Said, peers: &PeerTable, here: &Reach) {
    match said {
        Said::Down {
            peer,
            deleted,
            kept: Some((kept, time)),
        } => bgpfc_log::info!(
            "rib: peer down, routes kept as stale",
            peer = peer,
            routes_kept = kept,
            routes_deleted = deleted,
            restart_time = time
        ),
        Said::Down { peer, deleted, .. } => {
            bgpfc_log::info!("rib: peer down", peer = peer, routes_deleted = deleted);
        }
        Said::RefreshBegins {
            peer,
            family,
            stale,
        } => bgpfc_log::info!(
            "rib: route refresh begins",
            peer = peer,
            family = family,
            stale_routes = stale
        ),
        Said::Multipath(multipath, changed) => bgpfc_log::info!(
            "rib: multipath",
            external = multipath.external,
            internal = multipath.internal,
            relax = multipath.relax,
            destinations = changed
        ),
        Said::Report(output) => report(output, peers, here),
    }
}

/// Routes in one `FibMsg::Reconcile`.
const RECONCILE_BATCH: usize = 4096;

/// Switch the FIB's mode. Going to install, the FIB reconciles what is
/// installed against every route the RIB has (README, "FIB dry-run"),
/// which go to it in batches through the bounded queue rather than as one
/// table-sized list. A family whose route selection is still deferred
/// (RFC 4724 §4.1) is left out: its routes are not all learned yet, and
/// the FIB is brought in line with them when the deferral ends.
fn fib_mode(rib: &Rib, fib: &FibQueue, mode: bgpfc_fib::Mode, reply: SyncSender<usize>) {
    let (send, part) = (|msg| fib.send(msg).is_ok(), rib.shard());
    // The hub has said so for several.
    let mut ok = part.of > 1 || send(FibMsg::SetMode(mode));
    if rib.gives_labels() {
        let ways = rib.label_routes().map(|(label, hop)| (label, way_of(hop)));
        ok &= send(FibMsg::Arrival(ArrivalMsg::Only(ways.collect())));
    }
    if mode == bgpfc_fib::Mode::Install {
        let deferred = rib.deferred();
        if deferred.is_empty() {
            ok &= send(FibMsg::ReconcileFamily(part, None));
            ok &= send_routes((fib, part), rib.fib_routes());
        } else {
            for family in [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST] {
                if deferred.iter().all(|(f, ..)| *f != family) {
                    ok &= send(FibMsg::ReconcileFamily(part, Some(family.afi)));
                    ok &= send_routes((fib, part), rib.fib_routes_of(family));
                }
            }
        }
    }
    ok &= send(FibMsg::ReconcileEnd(part, reply));
    if !ok {
        bgpfc_log::error!("fib thread gone");
    }
}

/// `routes`, those of `part`, to the FIB thread, in batches.
fn send_routes(
    (fib, part): (&FibQueue, Shard),
    routes: impl Iterator<Item = (Prefix, bgpfc_rib::Hops)>,
) -> bool {
    let mut ok = true;
    let mut batch = Vec::with_capacity(RECONCILE_BATCH);
    for (prefix, hops) in routes {
        batch.push((prefix, crate::fib::fib_hops(&hops)));
        if batch.len() == RECONCILE_BATCH {
            ok &= fib
                .send(FibMsg::Reconcile(part, std::mem::take(&mut batch)))
                .is_ok();
            batch.reserve(RECONCILE_BATCH);
        }
    }
    ok & fib.send(FibMsg::Reconcile(part, batch)).is_ok()
}

/// RFC 4724 §4.1: route selection for the families in `out.selected` has
/// just stopped being deferred. "The forwarding state of the speaker MUST
/// be updated and any previously marked stale information MUST be
/// removed": the FIB reconciles each family against the RIB's routes, which
/// replaces the kernel routes that differ and removes the ones kept across
/// the restart that were not learned again (AGENTS.md §3, "FIB"). When no
/// family is deferred any more the restart is over, and the OPENs no longer
/// say so.
fn selection_done(rib: &Rib, out: &mut Deliver<'_>, restart: &RestartState) {
    if out.selected.is_empty() {
        return;
    }
    let part = rib.shard();
    for family in std::mem::take(&mut out.selected) {
        if part.index == 0 {
            bgpfc_log::info!("rib: route selection no longer deferred", family = family);
        }
        if !family.is_unicast() {
            continue;
        }
        let (done, _) = sync_channel(1);
        let ok = out
            .fib
            .send(FibMsg::ReconcileFamily(part, Some(family.afi)))
            .is_ok()
            && send_routes((out.fib, part), rib.fib_routes_of(family))
            && out.fib.send(FibMsg::ReconcileEnd(part, done)).is_ok();
        if !ok {
            bgpfc_log::error!("fib thread gone");
        }
    }
    let here = !rib.deferred().is_empty();
    let some = out.part.as_ref().map_or(here, |p| p.defers(here));
    if !some && restart.finish() {
        bgpfc_log::info!("graceful restart finished: route selection is no longer deferred");
    }
}

/// `all`, or how many changed VRP prefixes name the affected routes, for
/// a log line.
fn describe_affected(affected: &AffectedPrefixes) -> String {
    match affected {
        AffectedPrefixes::All => "all".to_owned(),
        AffectedPrefixes::CoveredBy(prefixes) => prefixes.len().to_string(),
    }
}

/// After a reload: running sessions take their new advertisement
/// interval (RFC 4271 §9.2.1.1) without a reset.
fn follow_intervals(rib: &mut Rib, settings: &RibSettings, now: Instant, out: &mut impl Sink) {
    let up: Vec<(IpAddr, PeerKind, Duration)> = rib
        .peers()
        .map(|p| (p.addr, p.kind, p.advertisement_interval))
        .collect();
    for (peer, kind, old) in up {
        let interval = advertisement_interval(configured(&settings.intervals, peer), kind);
        if interval != old {
            if settings.speaks() {
                bgpfc_log::info!(
                    "rib: advertisement interval",
                    peer = peer,
                    seconds = interval.as_secs()
                );
            }
            rib.set_advertisement_interval(peer, interval, now, out);
        }
    }
}

/// After a reload: running sessions take their new prefix limits
/// (RFC 4271 §6.7) without a reset; one already over a new limit ends as
/// if it had just crossed it.
fn follow_prefix_limits(rib: &mut Rib, settings: &RibSettings, now: Instant, out: &mut impl Sink) {
    let up: Vec<(IpAddr, Vec<_>)> = rib
        .peers()
        .map(|p| (p.addr, p.prefix_limits.clone()))
        .collect();
    for (peer, old) in up {
        let limits = prefix_limits(settings, peer);
        if limits != old {
            if settings.speaks() {
                bgpfc_log::info!(
                    "rib: prefix limits",
                    peer = peer,
                    limits = describe_limits(&limits)
                );
            }
            rib.set_prefix_limits(peer, limits, now, out);
        }
    }
}

/// After a reload: running sessions send the number of paths the new file
/// says (RFC 7911 §5) without a reset. The families a session sends paths
/// for were negotiated in its OPEN, and a change to them reset it, so only
/// the number can differ here.
fn follow_add_path_limits(
    rib: &mut Rib,
    settings: &RibSettings,
    now: Instant,
    out: &mut impl Sink,
) {
    let up: Vec<(IpAddr, Vec<_>)> = rib
        .peers()
        .filter(|p| !p.add_path_send.is_empty())
        .map(|p| (p.addr, p.add_path_send.clone()))
        .collect();
    for (peer, old) in up {
        let families: Vec<_> = old.iter().map(|(f, _)| *f).collect();
        let limits = add_path_send(settings, peer, &families);
        if limits != old {
            if settings.speaks() {
                bgpfc_log::info!(
                    "rib: add-path send",
                    peer = peer,
                    limits = describe_path_limits(&limits)
                );
            }
            rib.set_add_path_limits(peer, &limits, now, out);
        }
    }
}

/// How many paths `peer` is sent for each of `negotiated`, the families
/// both sides agreed to exchange Path Identifiers for in the OPEN (RFC 7911
/// §5). A family the file no longer configures, which only a reload racing
/// the reset of the session can leave, still has to be encoded with
/// identifiers, so it sends its best path alone.
fn add_path_send(
    settings: &RibSettings,
    peer: IpAddr,
    negotiated: &[AddressFamily],
) -> Vec<(AddressFamily, PathLimit)> {
    let configured = settings.add_path_send.get(&peer);
    negotiated
        .iter()
        .map(|family| {
            let limit = configured
                .and_then(|l| l.iter().find(|(f, _)| f == family))
                .map_or(PathLimit::Best(1), |(_, l)| *l);
            (*family, limit)
        })
        .collect()
}

/// `ipv4-unicast,ipv6-unicast` for a log line; `none` if empty.
fn families(families: &[AddressFamily]) -> String {
    if families.is_empty() {
        return "none".to_owned();
    }
    families
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// `ipv4-unicast=all,ipv6-unicast=2` for a log line; `none` if empty.
fn describe_path_limits(limits: &[(AddressFamily, PathLimit)]) -> String {
    if limits.is_empty() {
        return "none".to_owned();
    }
    limits
        .iter()
        .map(|(f, l)| match l {
            PathLimit::All => format!("{f}=all"),
            PathLimit::Best(n) => format!("{f}={n}"),
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// The `maximum-prefix` limits configured for `peer` (RFC 4271 §6.7).
fn prefix_limits(settings: &RibSettings, peer: IpAddr) -> Vec<PrefixLimit> {
    settings
        .prefix_limits
        .get(&peer)
        .cloned()
        .unwrap_or_default()
}

/// `ipv4-unicast=1000,received ipv6-unicast=200` for a log line; `none` if
/// empty.
fn describe_limits(limits: &[PrefixLimit]) -> String {
    if limits.is_empty() {
        return "none".to_owned();
    }
    let describe = |l: &PrefixLimit| {
        let counted = match l.counted {
            Counted::Accepted => "",
            Counted::Received => "received ",
            Counted::Kept => "kept ",
            Counted::Sent => "sent ",
        };
        format!("{counted}{}={}", l.family, l.max)
    };
    limits.iter().map(describe).collect::<Vec<_>>().join(",")
}

/// Log that a session reached a prefix limit, or its warning level, that does
/// not end it (RFC 7454 §8).
fn log_limit(r: &LimitReport) {
    let (family, max) = (r.limit.family, r.limit.max);
    if !r.over {
        bgpfc_log::warn!(
            "rib: close to the prefix limit",
            peer = r.peer,
            family = family,
            routes = r.count,
            limit = max
        );
        return;
    }
    let message = match (r.limit.counted, r.limit.over) {
        (Counted::Sent, Over::Keep) => "rib: limit on routes sent exceeded",
        (Counted::Sent, _) => "rib: limit on routes sent reached, sending no more",
        (_, Over::Discard) => "rib: prefix limit reached, discarding further routes",
        _ => "rib: prefix limit exceeded",
    };
    bgpfc_log::error!(
        message,
        peer = r.peer,
        family = family,
        routes = r.count,
        limit = max
    );
}

/// Filters of what `peer` wants (RFC 5291 §6).
fn filter(
    (rib, speaks): (&mut Rib, bool),
    peer: IpAddr,
    message: &FilterMessage,
    now: Instant,
    out: &mut impl Sink,
) {
    let done = rib.filter(peer, message, now, out);
    if !speaks {
        return;
    }
    let Some(done) = done else {
        bgpfc_log::debug!("rib: filters ignored", peer = peer, family = message.family);
        return;
    };
    match done.cleared {
        None => bgpfc_log::info!(
            "rib: filters changed",
            peer = peer,
            family = message.family,
            entries = done.entries
        ),
        Some(Cleared::Unreadable) => bgpfc_log::warn!(
            "rib: filters removed, as one could not be read",
            peer = peer,
            family = message.family
        ),
        Some(Cleared::TooMany) => bgpfc_log::warn!(
            "rib: filters removed, as they were more than `orf-prefix receive` allows",
            peer = peer,
            family = message.family
        ),
    }
}

/// The `advertisement-interval` configured for `peer`, if any.
fn configured(intervals: &Intervals, peer: IpAddr) -> Option<Duration> {
    intervals.get(&peer).copied().flatten()
}

/// The interval a session runs with: the configured one, else the
/// RFC 4271 §10 default for its type (30 s external, 5 s internal).
fn advertisement_interval(configured: Option<Duration>, kind: PeerKind) -> Duration {
    configured.unwrap_or_else(|| bgpfc_rib::pacing::default_interval(kind))
}

pub(crate) fn peer_info(
    peer: IpAddr,
    local_addr: IpAddr,
    s: &Session,
    interval: Duration,
) -> PeerInfo {
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: peer,
        local_addr,
        remote_as: s.peer_as,
        router_id: s.peer_router_id,
        kind: s.peer,
        families: s.families.clone(),
        receive_families: s.receive_families.clone(),
        four_octet_as: s.four_octet_as,
        extended_messages: s.extended_messages,
        route_refresh: s.route_refresh.peer_advertised(),
        // RFC 8950 §4: what the RIB needs is what may be sent; what may
        // be received is the decoder's business.
        extended_next_hop: s.extended_next_hop_send.clone(),
        advertisement_interval: interval,
        prefix_limits: Vec::new(),
        // RFC 7911 §5: the families the peer sends several paths for. What
        // we send it is configured (`add_path_send`).
        add_path_receive: s.add_path_receive.clone(),
        add_path_send: Vec::new(),
        role: s.role,
        restart: None,
        enhanced_refresh: None,
        reflector: None,
        options: bgpfc_rib::SessionOptions::default(),
    }
}

/// FIB changes sent in one message at most: one per channel operation
/// costs the RIB thread more than the change itself.
pub(crate) const FIB_BATCH: usize = 256;

/// UPDATEs for one peer handed to its thread at once at the most, likewise.
const PEER_BATCH: usize = 64;

/// Octets of UPDATEs for several peers put together at the most, about.
const SHARED_BATCH: usize = 1 << 18;

/// How long outputs may wait for those of the next UPDATE, if that is there, at least.
const HOLD: Duration = Duration::from_millis(1);

/// And at the most.
const HOLD_MOST: Duration = Duration::from_millis(50);

/// How many times as long as handing them on took the last time: with hundreds of
/// neighbors, the waking of their threads would otherwise take most of the time.
const HOLD_TIMES: u32 = 8;

/// Hands RIB outputs to the FIB and peer threads in batches, sent when full and
/// after each input, or after several UPDATEs that were there together: waking a
/// thread for each costs the RIB thread more than the UPDATE. The last batch of
/// FIB changes is marked as such for the FIB thread's log.
struct Deliver<'a> {
    peers: &'a PeerTable,
    /// What of each neighbor concerns the thread.
    here: Reach,
    fib: &'a FibQueue,
    changes: Vec<FibChange>,
    /// UPDATEs for one peer each.
    updates: HashMap<IpAddr, Vec<Vec<u8>>>,
    /// UPDATEs for several peers each, which they are sent after those in
    /// `updates`. A peer may be among those of several, of a family each.
    shared: Vec<(Arc<[IpAddr]>, Shared)>,
    /// How many of those each peer is among, if any.
    sharing: HashMap<IpAddr, usize>,
    /// When the oldest input was handled that has outputs here.
    since: Option<Instant>,
    /// How long they may wait: from [`HOLD`] to [`HOLD_MOST`].
    patience: Duration,
    /// Whether a batch of this input's changes went out with more to
    /// follow, so that its end must be sent even with no change left.
    open: bool,
    /// Families whose route selection stopped being deferred while the
    /// input was handled (RFC 4724 §4.1): [`selection_done`] takes them
    /// once the changes before them have gone to the FIB.
    selected: Vec<AddressFamily>,
    /// The protocols of `bgpfc-igpd`.
    igps: Igps,
    /// The ways to other tables.
    roads: Crossroads,
    /// Which part of the table it is of, if there are several.
    part: Option<Part>,
    /// What the thread has in common with others of each session that is up.
    joints: HashMap<IpAddr, Arc<Joint>>,
    /// The UPDATEs that were handled, for the peer threads to free.
    done: Done,
    /// What there is to say of the input, for all parts together.
    said: Vec<Said>,
    /// Neighbors that are behind by what they were sent since the RIB asked.
    behind: Vec<IpAddr>,
    /// How many peers the thread still writes to itself for this input ([`AT_ONCE`]).
    at_once: usize,
}

/// Where what comes with a label goes that leads to `hop`: to a link, as that is into a VRF,
/// where the kernel looks for the neighbor by itself.
fn way_of(hop: bgpfc_rib::nexthop::Hop) -> Way {
    match hop.oif.filter(|_| hop.is_link()) {
        // Its table is of interest for SIDs alone.
        Some(oif) => Way::Vrf { oif, table: 0 },
        None => Way::Hop(crate::fib::fib_hop(hop)),
    }
}

/// The message of the line for [`Output::OutOfLabels`].
const NO_LABEL: &str =
    "rib: no label left, some routes do not go to neighbors that have them with labels";

impl<'a> Deliver<'a> {
    fn new(peers: &'a PeerTable, fib: &'a FibQueue, settings: &RibSettings) -> Deliver<'a> {
        Deliver {
            peers,
            here: settings.here.clone(),
            part: settings.part.clone(),
            joints: HashMap::new(),
            done: Done::default(),
            said: Vec::new(),
            behind: Vec::new(),
            at_once: 0,
            fib,
            changes: Vec::new(),
            updates: HashMap::new(),
            shared: Vec::new(),
            sharing: HashMap::new(),
            since: None,
            patience: HOLD,
            open: false,
            selected: Vec::new(),
            igps: Igps::default(),
            roads: settings.roads.clone(),
        }
    }

    /// `msg` is about to be handled: the sessions there are, and what is to go back to them.
    fn follow(&mut self, msg: &RibMsg) {
        self.done.before(msg, &self.joints);
        match msg {
            RibMsg::PeerUp { peer, joint, .. } => {
                self.joints.insert(*peer, Arc::clone(joint));
            }
            // Nothing is sent to it from now on.
            RibMsg::PeerDown { peer, .. } => drop(self.joints.remove(peer)),
            _ => {}
        }
    }

    /// Have `said` said, at once or together with what the other parts say.
    fn say(&mut self, said: Option<Said>) {
        match &self.part {
            Some(_) => self.said.extend(said),
            None => said
                .into_iter()
                .for_each(|s| say(s, self.peers, &self.here)),
        }
    }

    /// The input with `number`, if it has one, is handled, or there was none. The RIB `goes_on`
    /// to judge routes again, or does not ([`Rib::is_importing`]).
    fn said(&mut self, number: Option<u64>, goes_on: bool) {
        if let Some(part) = &self.part {
            part.say(number, std::mem::take(&mut self.said), goes_on);
        }
    }

    /// Have `messages`, which mark a point in what `peer` is sent, go there once all parts of
    /// the table have come to it, or the first, after what there is for it.
    fn mark(&mut self, part: &Part, peer: IpAddr, messages: &[Vec<u8>]) {
        self.send_shared(|peers| peers.contains(&peer));
        if let Some(own) = self.updates.get_mut(&peer).filter(|m| !m.is_empty()) {
            let own = Sending::Own(std::mem::take(own));
            send_updates(
                (
                    self.peers,
                    &self.joints,
                    &mut self.behind,
                    &mut self.at_once,
                ),
                peer,
                own,
            );
        }
        let Some(joint) = self.joints.get(&peer) else {
            return;
        };
        part.mark(joint, messages, || {
            send_updates(
                (
                    self.peers,
                    &self.joints,
                    &mut self.behind,
                    &mut self.at_once,
                ),
                peer,
                Sending::Own(messages.to_vec()),
            );
        });
    }

    /// Whether what there is may wait for the next input, `now` being the time of
    /// this one.
    fn may_hold(&mut self, now: Instant) -> bool {
        self.selected.is_empty() && now < *self.since.get_or_insert(now) + self.patience
    }

    /// `messages` are for `peer`, with those that are there already.
    fn hold(&mut self, peer: IpAddr, messages: Vec<Vec<u8>>) {
        if let Some(part) = self.part.clone().filter(|_| Part::is_mark(&messages)) {
            return self.mark(&part, peer, &messages);
        }
        match self.sharing.get(&peer) {
            None => {}
            Some(1) => {
                let its = |(peers, _): &&mut (Arc<[IpAddr]>, _)| peers.contains(&peer);
                if let Some((_, shared)) = self.shared.iter_mut().find(its) {
                    return shared.add_for(peer, &messages);
                }
            }
            Some(_) => self.send_shared(|peers| peers.contains(&peer)),
        }
        let held = self.updates.entry(peer).or_default();
        held.extend(messages);
        if held.len() >= PEER_BATCH {
            send_updates(
                (
                    self.peers,
                    &self.joints,
                    &mut self.behind,
                    &mut self.at_once,
                ),
                peer,
                Sending::Own(std::mem::take(held)),
            );
        }
    }

    /// Have what comes with `label` go to `hop`, after the changes of the inputs
    /// before.
    fn lead(&mut self, label: Label, hop: Option<bgpfc_rib::nexthop::Hop>) {
        self.send(true);
        let way = hop.map(way_of);
        let message = FibMsg::Arrival(ArrivalMsg::Lead(Arrival::Label(label), way));
        if self.fib.post(message).is_err() {
            bgpfc_log::error!("fib thread gone");
        }
    }

    /// At the end of an input: the rest of its outputs, its changes as the last
    /// batch.
    fn flush(&mut self) {
        let start = Instant::now();
        self.since = None;
        self.send(false);
        // One that had nothing since the last time may have gone.
        self.updates.retain(|peer, messages| {
            let some = !messages.is_empty();
            if some {
                let next = Vec::with_capacity(messages.len());
                let messages = std::mem::replace(messages, next);
                send_updates(
                    (
                        self.peers,
                        &self.joints,
                        &mut self.behind,
                        &mut self.at_once,
                    ),
                    *peer,
                    Sending::Own(messages),
                );
            }
            some
        });
        self.send_shared(|_| true);
        self.patience = (start.elapsed() * HOLD_TIMES).clamp(HOLD, HOLD_MOST);
        self.done.hand_back(&self.joints);
    }

    /// The same, writing to `at_once` peers at the most on this thread.
    fn flush_with(&mut self, at_once: usize) {
        self.at_once = at_once;
        self.flush();
        self.at_once = 0;
    }

    /// Send what there is for the lists of peers that `which` picks.
    fn send_shared(&mut self, which: impl Fn(&[IpAddr]) -> bool) {
        for (peers, shared) in self.shared.extract_if(.., |(peers, _)| which(peers)) {
            let shared = Arc::new(shared);
            for peer in peers.iter() {
                if let Entry::Occupied(mut n) = self.sharing.entry(*peer) {
                    *n.get_mut() -= 1;
                    if *n.get() == 0 {
                        n.remove();
                    }
                }
                // What was for it alone before.
                if let Some(own) = self.updates.get_mut(peer).filter(|m| !m.is_empty()) {
                    send_updates(
                        (
                            self.peers,
                            &self.joints,
                            &mut self.behind,
                            &mut self.at_once,
                        ),
                        *peer,
                        Sending::Own(std::mem::take(own)),
                    );
                }
                send_updates(
                    (
                        self.peers,
                        &self.joints,
                        &mut self.behind,
                        &mut self.at_once,
                    ),
                    *peer,
                    Sending::Shared(Arc::clone(&shared)),
                );
            }
        }
    }

    /// `messages` are for all of `peers` but `but`.
    fn share(&mut self, peers: &Arc<[IpAddr]>, but: Option<IpAddr>, messages: &[Vec<u8>]) {
        let at = (self.shared.iter()).position(|(p, _)| Arc::ptr_eq(p, peers));
        let at = at.unwrap_or_else(|| {
            // Those of another list that has some of these peers go before.
            self.send_shared(|p| p.iter().any(|a| peers.contains(a)));
            self.shared.push((Arc::clone(peers), Shared::default()));
            for peer in peers.iter() {
                *self.sharing.entry(*peer).or_default() += 1;
            }
            self.shared.len() - 1
        });
        let shared = &mut self.shared[at].1;
        shared.add(messages, but);
        if shared.len() >= SHARED_BATCH {
            self.send_shared(|p| std::ptr::eq(p, &raw const **peers));
        }
    }

    /// Send the changes held, `more` if the input has more to come.
    fn send(&mut self, more: bool) {
        if self.changes.is_empty() && (more || !self.open) {
            return;
        }
        // The next input likely changes about as many destinations.
        let next = Vec::with_capacity(self.changes.len());
        let changes = std::mem::replace(&mut self.changes, next);
        self.open = more;
        // A slow kernel does not hold up the RIB, and what waits for it is
        // bounded (AGENTS.md §3 backpressure).
        if self.fib.changes(changes, more).is_err() {
            bgpfc_log::error!("fib thread gone");
        }
    }

    fn handle(&self, peer: IpAddr) -> Option<crate::peer::PeerHandle> {
        handle_of(self.peers, peer)
    }

    /// A peer is over its prefix limit (RFC 4271 §6.7): log it and tell the
    /// peer thread to end the session.
    fn prefix_limit_exceeded(&self, peer: IpAddr, hit: PrefixLimitHit) {
        let (family, limit) = (hit.family, hit.max);
        if hit.counted == bgpfc_rib::Counted::Sent {
            bgpfc_log::error!(
                "rib: prefix limit exceeded, no more routes sent",
                peer = peer,
                family = family,
                limit = limit
            );
        } else {
            bgpfc_log::error!(
                "rib: prefix limit exceeded, routes dropped",
                peer = peer,
                family = family,
                limit = limit
            );
        }
        let Some(handle) = self.handle(peer) else {
            return;
        };
        // RFC 4271 §6.7: the session must end. A full queue means the peer
        // thread is busy and checks the slot after its current input; the
        // RIB never blocks on a peer (AGENTS.md §3).
        match handle.tx.try_send(PeerInput::PrefixLimit(hit)) {
            Ok(()) | Err(TrySendError::Disconnected(_)) => {}
            Err(TrySendError::Full(_)) => {
                if let Ok(mut slot) = handle.prefix_limit.lock() {
                    *slot = Some(hit);
                }
            }
        }
    }
}

/// RFC 4271 §6.3: a semantically incorrect next hop "SHOULD be logged"; no
/// NOTIFICATION, and the session stays up. For a), our own address; or one that leads nowhere.
fn log_own_next_hop(peer: IpAddr, family: AddressFamily, next_hop: &NextHop, prefixes: &[Prefix]) {
    let what = if next_hop.is_valid() {
        "our own address"
    } else {
        "link-local, on no link of ours"
    };
    bgpfc_log::warn!(
        "rib: routes ignored for their next hop",
        why = what,
        peer = peer,
        family = family,
        next_hop = next_hop,
        routes = prefixes.len(),
        prefixes = sample(prefixes)
    );
}

/// Routes treated as withdrawn for what they say of tunnels. RFC 9830 §5: "An
/// implementation SHOULD log any errors found".
fn bad_tunnels(peer: IpAddr, family: AddressFamily, routes: usize) {
    bgpfc_log::warn!(
        "rib: malformed tunnels, routes treated as withdrawn",
        peer = peer,
        family = family,
        routes = routes
    );
}

/// RFC 9234 §5: a route leak "MUST be considered ineligible"; nothing is sent
/// to the peer, and the session stays up. One line per UPDATE part.
fn route_leak(
    (peer, family): (IpAddr, AddressFamily),
    otc: bgpfc_wire::types::Asn,
    routes: usize,
    first: Prefix,
) {
    bgpfc_log::warn!(
        "rib: route leak, routes ignored",
        peer = peer,
        family = family,
        otc = otc.0,
        routes = routes,
        first = first
    );
}

/// RFC 4271 §6.3: "an error SHOULD be logged locally, and the prefix SHOULD be ignored". One
/// line per UPDATE part.
fn bogus_prefixes(peer: IpAddr, family: AddressFamily, routes: usize, first: Prefix) {
    bgpfc_log::warn!(
        "rib: bogus prefixes, routes ignored",
        peer = peer,
        family = family,
        routes = routes,
        first = first
    );
}

/// The same for b), once for a session.
fn log_off_link(peer: IpAddr, family: AddressFamily, prefix: Prefix, next_hop: IpAddr) {
    bgpfc_log::warn!(
        "rib: route held, its next hop is not on a network of ours",
        peer = peer,
        family = family,
        next_hop = next_hop,
        prefix = prefix
    );
}

fn handle_of(peers: &PeerTable, peer: IpAddr) -> Option<crate::peer::PeerHandle> {
    peers.read().ok().and_then(|t| t.get(&peer).cloned())
}

/// What it takes to send something: the peers, their sessions, those that are behind, and how
/// many may be written to at once.
type Ways<'a> = (
    &'a PeerTable,
    &'a HashMap<IpAddr, Arc<Joint>>,
    &'a mut Vec<IpAddr>,
    &'a mut usize,
);

/// Send `peer` `sending` in the session of `joints`, or queue it for its thread to.
fn send_updates((peers, joints, behind, at_once): Ways<'_>, peer: IpAddr, sending: Sending) {
    let Some(handle) = handle_of(peers, peer) else {
        return;
    };
    let session = joints.get(&peer).map_or(0, |j| j.session);
    bgpfc_log::debug!("rib: send", peer = peer, octets = sending.octets());
    match handle.send_updates(session, sending, at_once) {
        Ok(false) => {}
        Ok(true) => behind.push(peer),
        Err(SendError::Overrun) => {
            // AGENTS.md §3: never drop updates silently; the
            // peer thread resets the session.
            bgpfc_log::warn!("rib: peer outbox full", peer = peer);
        }
        Err(SendError::Gone) => {
            bgpfc_log::warn!("rib: peer thread gone", peer = peer);
        }
    }
}

/// What is done with the outputs of the RIB that are of a whole table: they are logged, and
/// neighbors asked for routes.
fn report(output: Output, peers: &PeerTable, here: &Reach) {
    match output {
        Output::StaleRemoved {
            peer,
            family,
            routes,
            why,
        } => stale_removed(peer, family, routes, why),
        Output::LongLived {
            peer,
            family,
            routes,
            time,
        } => long_lived(peer, family, routes, time),
        Output::Revalidated(r) => {
            // RFC 6811 §4: the routes a change of the validation source
            // moved, counted in one line however many routes it moved:
            // turning validation on or off, or the expiry of the VRPs,
            // moves every route of the table, and a line per route
            // would hold the RIB thread and flood the log. Then a line
            // per route it moved among valid, invalid and not-found
            // (issue #59), as many as `LOGGED` at info.
            let debug = bgpfc_log::enabled(Level::Debug);
            for line in revalidation_lines(&r, debug) {
                log_line(line.level, line.msg, &line.fields);
            }
        }
        Output::Enforcement(r) => {
            // RFC 6811 §5: every route judged again under the
            // operator's new enforcement mode, counted in one line.
            log_line(Level::Info, ENFORCEMENT_CHANGED, &rejudged(&r));
        }
        Output::Aspa(r) => {
            // draft-ietf-sidrops-aspa-verification-29 §5.7: likewise
            // for the paths, under the new `aspa`.
            log_line(Level::Info, ASPA_CHANGED, &aspa_rejudged(&r));
        }
        Output::Startup(r) => {
            // RFC 6811 §2: the routes not validated yet held or used
            // under the operator's new startup setting, in one line.
            log_line(Level::Info, STARTUP_CHANGED, &startup_changed(&r));
        }
        Output::Reimported(r) => log_reimported(&r, here),
        Output::RequestRoutes { peer, families } => request_routes((peers, here), peer, families),
        Output::NextHops(r) => {
            // RFC 4271 §9.1.2: a change of the kernel's routing table
            // moved what next hops resolve to. One line however many
            // routes it moved; the routes show in the FIB's folded
            // `fib: changes` lines, and a line per next hop at debug.
            let debug = bgpfc_log::enabled(Level::Debug);
            for line in next_hop_lines(&r, debug) {
                log_line(line.level, line.msg, &line.fields);
            }
        }
        // `Deliver` has dealt with the others.
        _ => {}
    }
}

impl Sink for Deliver<'_> {
    fn behind(&mut self) -> Vec<IpAddr> {
        std::mem::take(&mut self.behind)
    }

    fn put(&mut self, output: Output) {
        match output {
            Output::Fib(c) => {
                self.changes.push(c);
                if self.changes.len() >= FIB_BATCH {
                    self.send(true);
                }
            }
            Output::Igp { igp, prefix, told } => self.igps.tell(igp, prefix, told),
            Output::Label { label, hop } => self.lead(label, hop),
            Output::Crossed(route) => self.roads.put(&route),
            Output::OutOfLabels => bgpfc_log::error!(NO_LABEL),
            Output::Send { peer, messages } => self.hold(peer, messages),
            Output::SendAll {
                peers,
                but,
                messages,
            } => self.share(&peers, but, &messages),
            Output::NotSent { peer, unsent } => bgpfc_log::error!(
                "rib: routes withdrawn, as no update has room for them",
                peer = peer,
                routes = unsent.routes,
                first = unsent.first,
                error = unsent.error
            ),
            Output::EncodeFailed { peer, error } => {
                bgpfc_log::error!("rib: cannot encode update", peer = peer, error = error);
            }
            Output::PrefixLimitExceeded { peer, limit } => {
                self.prefix_limit_exceeded(peer, limit);
            }
            Output::PrefixLimit(report) => log_limit(&report),
            Output::OwnRouteInvalid { source, prefix } => {
                bgpfc_log::error!(
                    "rib: a route of our own is RPKI invalid, and others will drop it",
                    source = source.as_str(),
                    prefix = prefix
                );
            }
            Output::OffLinkNextHop {
                peer,
                family,
                prefix,
                next_hop,
            } => {
                let joint = self.joints.get(&peer);
                if joint.is_none_or(|j| j.first_off_link(family)) {
                    log_off_link(peer, family, prefix, next_hop);
                }
            }
            Output::BadTunnels {
                peer,
                family,
                routes,
            } => bad_tunnels(peer, family, routes),
            Output::InvalidNextHop {
                peer,
                family,
                next_hop,
                prefixes,
            } => log_own_next_hop(peer, family, &next_hop, &prefixes),
            Output::RouteLeak {
                peer,
                family,
                otc,
                routes,
                first,
            } => route_leak((peer, family), otc, routes, first),
            Output::BogusPrefixes {
                peer,
                family,
                routes,
                first,
            } => bogus_prefixes(peer, family, routes, first),
            Output::RefreshIgnored { peer, family, why } => {
                // All parts pass it by.
                if self.part.as_ref().is_none_or(|p| p.shard.index == 0) {
                    refresh_ignored(peer, family, why);
                }
            }
            Output::SelectionDone { family } => self.selected.push(family),
            other => self.say(Some(Said::Report(other))),
        }
    }
}

impl Deliver<'_> {
    /// The peers that are being sent a table and have room for more of it.
    fn with_room(&self, rib: &Rib) -> Vec<IpAddr> {
        let room = |peer: &IpAddr| self.handle(*peer).is_some_and(|h| h.has_room());
        rib.unfinished().filter(room).collect()
    }

    /// The peers that were behind and have read what waited for them.
    fn caught_up(&self, rib: &Rib) -> Vec<IpAddr> {
        let room = |peer: &IpAddr| self.handle(*peer).is_some_and(|h| h.has_room());
        rib.behind().filter(room).collect()
    }

    /// The peers that are to be told of changed policies, and have room for it.
    fn with_change(&self, rib: &Rib) -> impl Iterator<Item = IpAddr> {
        rib.changing()
            .filter(|p| self.handle(*p).is_some_and(|h| h.has_room()))
    }

    /// Whether there is one.
    fn next_page(&self, rib: &Rib) -> bool {
        (rib.unfinished().chain(rib.behind())).any(|p| self.handle(p).is_some_and(|h| h.has_room()))
    }
}

/// RFC 4271 §3 (a): a peer's routes put through its new import policy again, counted in one line
/// however many; then what only the peer can send again and cannot be asked for, a line each.
fn log_reimported(r: &Reimport, here: &Reach) {
    log_line(Level::Info, REIMPORTED, &reimported(r));
    let own = |(peer, family): &&(IpAddr, AddressFamily)| planes::sends(here, *peer, *family);
    for (peer, family) in r.missing.iter().filter(own) {
        bgpfc_log::warn!(MISSING, peer = peer, family = family);
    }
}

/// RFC 4271 §3 (b), RFC 2918 §4: have `peer`'s thread send a
/// ROUTE-REFRESH for each of `families`. A full queue means it is busy
/// and reads the slot after its current input; the RIB never blocks on
/// a peer (AGENTS.md §3).
fn request_routes(
    (peers, here): (&PeerTable, &Reach),
    peer: IpAddr,
    mut families: Vec<AddressFamily>,
) {
    // Those that come here through a pipe come again from the table before it.
    families.retain(|f| planes::sends(here, peer, *f));
    if families.is_empty() {
        return;
    }
    let Some(handle) = handle_of(peers, peer) else {
        return;
    };
    match handle.tx.try_send(PeerInput::RequestRoutes(families)) {
        Ok(()) | Err(TrySendError::Disconnected(_)) => {}
        Err(TrySendError::Full(input)) => {
            if let (PeerInput::RequestRoutes(families), Ok(mut slot)) =
                (input, handle.refresh.lock())
            {
                for f in families {
                    if !slot.contains(&f) {
                        slot.push(f);
                    }
                }
            }
        }
    }
}

/// Log a line whose field values are already text.
pub(crate) fn log_line(level: Level, msg: &str, values: &[(&'static str, String)]) {
    let fields: Vec<bgpfc_log::Field<'_>> = values
        .iter()
        .map(|(k, v)| (*k, v as &dyn std::fmt::Display))
        .collect();
    bgpfc_log::log(level, msg, &fields);
}

/// Log a message of a route refresh the RIB ignored. RFC 7313 §4: a `BoRR`
/// taken before the End-of-RIB of a Graceful Restart neighbor "SHOULD" be
/// logged as an error; an `EoRR` without a `BoRR` "MAY" be.
fn refresh_ignored(peer: IpAddr, family: AddressFamily, why: RefreshIgnored) {
    match why {
        RefreshIgnored::BeforeEndOfRib => bgpfc_log::error!(
            "rib: route refresh message ignored",
            peer = peer,
            family = family,
            why = why
        ),
        RefreshIgnored::NoBegin | RefreshIgnored::TooOften => bgpfc_log::warn!(
            "rib: route refresh message ignored",
            peer = peer,
            family = family,
            why = why
        ),
    }
}

/// The message of the line logged for what a change of the validation
/// source did to the routes' RFC 6811 states.
const REVALIDATED: &str = "rib: validation states changed";

/// The fields of that line: the routes validated again, how many of them
/// changed state, those per change of state (`disabled->valid:1000,...`),
/// the destinations they are for with the first few of them, the
/// destinations whose best route changed, the routes the change took out
/// of use (`held`) and put back into use (`released`) under the
/// `enforcement` and import policy (RFC 6811 §2, §5), and of the routes
/// it moved among valid, invalid and not-found, those with a line of
/// their own at info (`logged`) and those without (`unlogged`). The first
/// six are m11's, in m11's order, which scripts may read. If the change
/// moved ASPA verdicts, `aspa` gives those too, as `changes` does.
fn revalidated(r: &Revalidation) -> Vec<(&'static str, String)> {
    let logged = r.transitions.len().min(LOGGED);
    let unlogged = r.transitions.len() - logged + r.unlisted;
    let mut fields = vec![
        ("routes", r.routes.to_string()),
        ("changed", r.changed().to_string()),
        ("changes", moves(&r.changes)),
        ("destinations", r.destinations.to_string()),
        ("prefixes", listed(&r.sample, r.destinations)),
        ("best_changed", r.best_changed.to_string()),
        ("held", r.held.to_string()),
        ("released", r.released.to_string()),
        ("logged", logged.to_string()),
        ("unlogged", unlogged.to_string()),
    ];
    if !r.aspa.is_empty() {
        fields.push(("aspa", moves(&r.aspa)));
    }
    fields
}

/// Routes per change of state, `disabled->valid:1000,...`.
fn moves<S: std::fmt::Display>(changes: &[(S, S, usize)]) -> String {
    changes
        .iter()
        .map(|(from, to, n)| format!("{from}->{to}:{n}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Routes a change of the validation source moved among valid, invalid
/// and not-found that get a line of their own at info: the first this
/// many the RIB lists, in prefix order. Ordinary RTR deltas move few
/// routes, as most VRP churn re-issues ROAs that are already Valid, so a
/// hundred logs a typical delta whole, line by line. The changes that move
/// many routes (VRPs that expire, failover to a cache with other data, a
/// bulk ROA operation) then cost about 15 KB of log, not a line per route
/// of a table of a million or more. The rest the RIB lists, at most
/// [`Revalidation::LISTED`] in all, go out at debug; every move is
/// counted on the summary line. Not configurable: no value of it is more
/// correct than another, and `show routes` gives every route's state.
pub(crate) const LOGGED: usize = 100;

/// The message of the line per route a change of the validation source
/// moved (issue #59).
const TRANSITION: &str = "rib: route validation state changed";

/// The message of the line logged when a change of the kernel's routing
/// table changed what next hops resolve to.
const NEXT_HOPS_CHANGED: &str = "rib: next hops changed";

/// The message of the line, at debug, for each next hop it changed.
const NEXT_HOP_CHANGED: &str = "rib: next hop changed";

/// The next hops the line names; `...` marks the rest.
const NEXT_HOPS_SHOWN: usize = 8;

/// What a change of the kernel's routing table is logged with: a line at
/// info with the next hops that now resolve, no longer resolve, or
/// resolve through another hop, the routes that change took out of use
/// (`held`) and put back (`released`), the destinations whose best route
/// changed, and the first [`NEXT_HOPS_SHOWN`] next hops as they are now
/// (`10.0.0.9 via 10.99.7.1 dev v12b`, `198.51.100.9 unresolved`); and
/// with `debug` a line for each next hop. Never a line per route: a next
/// hop that covers a full table moves a million routes.
fn next_hop_lines(r: &NextHopsChanged, debug: bool) -> Vec<Line> {
    let mut shown: Vec<String> = r
        .next_hops
        .iter()
        .take(NEXT_HOPS_SHOWN)
        .map(ToString::to_string)
        .collect();
    if r.next_hops.len() > NEXT_HOPS_SHOWN {
        shown.push("...".to_owned());
    }
    let mut lines = vec![Line {
        level: Level::Info,
        msg: NEXT_HOPS_CHANGED,
        fields: vec![
            ("resolved", r.resolved.to_string()),
            ("unresolved", r.unresolved.to_string()),
            ("moved", r.moved.to_string()),
            ("held", r.held.to_string()),
            ("released", r.released.to_string()),
            ("best_changed", r.best_changed.to_string()),
            ("next_hops", shown.join(",")),
        ],
    }];
    if r.recosted > 0 {
        // Only with `igp-cost`.
        lines[0]
            .fields
            .insert(3, ("recosted", r.recosted.to_string()));
    }
    if !debug {
        return lines;
    }
    for n in &r.next_hops {
        let mut fields = vec![("next_hop", n.to.to_string())];
        match n.resolution {
            Resolution::Ours => fields.push(("state", "ours".to_owned())),
            // Never moves.
            Resolution::Kernel => {}
            Resolution::Unresolved => fields.push(("state", "unresolved".to_owned())),
            Resolution::Resolved { hop, through, cost } => {
                fields.push(("state", "resolved".to_owned()));
                fields.push(("gateway", hop.gateway.to_string()));
                if let Some(oif) = hop.oif {
                    fields.push(("oif", oif.to_string()));
                }
                if let Some(name) = &n.interface {
                    fields.push(("interface", name.clone()));
                }
                if let Some(through) = through {
                    fields.push(("through", through.to_string()));
                }
                // One that nobody says is no news.
                if cost > 0 && cost != bgpfc_rib::nexthop::UNKNOWN_COST {
                    fields.push(("cost", cost.to_string()));
                }
            }
        }
        fields.push(("routes", n.routes.to_string()));
        lines.push(Line {
            level: Level::Debug,
            msg: NEXT_HOP_CHANGED,
            fields,
        });
    }
    lines
}

/// One line to log, its field values already text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Line {
    /// The level it is logged at.
    pub(crate) level: Level,
    /// The message.
    pub(crate) msg: &'static str,
    /// The fields, in order.
    pub(crate) fields: Vec<(&'static str, String)>,
}

/// What a change of the validation source is logged with: the summary
/// line first, then a line per route it moved among valid, invalid and
/// not-found that the RIB lists: the first [`LOGGED`] at info, and with
/// `debug` the others at debug, which are not built otherwise.
fn revalidation_lines(r: &Revalidation, debug: bool) -> Vec<Line> {
    let shown = if debug {
        r.transitions.len()
    } else {
        r.transitions.len().min(LOGGED)
    };
    let mut lines = Vec::with_capacity(1 + shown);
    lines.push(Line {
        level: Level::Info,
        msg: REVALIDATED,
        fields: revalidated(r),
    });
    for (i, t) in r.transitions[..shown].iter().enumerate() {
        lines.push(Line {
            level: if i < LOGGED {
                Level::Info
            } else {
                Level::Debug
            },
            msg: TRANSITION,
            fields: transition(t),
        });
    }
    lines
}

/// The fields of the line for one route a change moved: its destination,
/// the peer it came from, its Route Origin ASN (RFC 6811 §2), the states
/// the lookup gave it before and after, and what it is now: `best`,
/// `candidate`, or `held` with `by` the reason (`enforcement` or
/// `policy`).
fn transition(t: &Transition) -> Vec<(&'static str, String)> {
    let mut fields = vec![
        ("prefix", t.prefix.to_string()),
        ("peer", t.peer.to_string()),
        ("origin", t.origin.to_string()),
        ("from", t.from.to_string()),
        ("to", t.to.to_string()),
        ("route", status_name(t.route).to_owned()),
    ];
    if let RouteStatus::Held(by) = t.route {
        fields.push(("by", by.to_string()));
    }
    fields
}

/// What a route is after the decision process, as logs and the control
/// plane name it: `best`, `candidate` or `held`.
pub(crate) const fn status_name(s: RouteStatus) -> &'static str {
    match s {
        RouteStatus::Best => "best",
        RouteStatus::Candidate => "candidate",
        RouteStatus::Held(_) => "held",
    }
}

/// Changes of state kept for `show rpki transitions`: the most recent of
/// those the RIB lists, as many as one change of the validation source
/// lists at most ([`Revalidation::LISTED`]), so that the last large one
/// shows whole. About 90 KB: 88 bytes an entry on a 64-bit target, the
/// [`Transition`] and its two times. Not configurable, as [`LOGGED`] is
/// not.
pub(crate) const KEPT: usize = 1024;

/// The RIB thread's memory of the routes changes of the validation source
/// moved among valid, invalid and not-found: the latest [`KEPT`], each
/// with when it happened, and a count of those it was never given.
#[derive(Debug, Default)]
pub(crate) struct Transitions {
    kept: VecDeque<Recorded>,
    unrecorded: u64,
}

impl Transitions {
    /// Keep what `r` lists, which happened at `at` (`when` on the
    /// monotonic clock), dropping the oldest beyond [`KEPT`], and count
    /// what it does not list.
    pub(crate) fn record(&mut self, r: &Revalidation, at: SystemTime, when: Instant) {
        let listed = &r.transitions[r.transitions.len().saturating_sub(KEPT)..];
        let room = KEPT - listed.len();
        if self.kept.len() > room {
            self.kept.drain(..self.kept.len() - room);
        }
        self.kept.extend(listed.iter().map(|t| Recorded {
            at,
            when,
            transition: t.clone(),
        }));
        self.unrecorded = self
            .unrecorded
            .saturating_add(u64::try_from(r.unlisted).unwrap_or(u64::MAX));
    }

    /// What is kept, oldest first, for the control plane.
    pub(crate) fn report(&self) -> TransitionsReport {
        TransitionsReport {
            capacity: KEPT,
            unrecorded: self.unrecorded,
            entries: self.kept.iter().cloned().collect(),
        }
    }
}

/// Passes outputs on to `out`, keeping in `transitions` first what the
/// report of a change of the validation source lists.
struct Recording<'a, S> {
    /// `None` in a part of a table: where the reports of all are put together they are kept.
    transitions: Option<&'a mut Transitions>,
    out: &'a mut S,
    /// When the change was taken from the channel.
    when: Instant,
}

impl<S: Sink> Sink for Recording<'_, S> {
    fn put(&mut self, output: Output) {
        if let (Output::Revalidated(r), Some(kept)) = (&output, &mut self.transitions) {
            kept.record(r, SystemTime::now(), self.when);
        }
        self.out.put(output);
    }

    fn behind(&mut self) -> Vec<IpAddr> {
        self.out.behind()
    }
}

/// The message of the line logged when the `enforcement` changes.
const ENFORCEMENT_CHANGED: &str = "rib: rpki enforcement changed";

/// The fields of that line: the mode before and after, the routes judged
/// again (every route the Adj-RIBs-In hold), those the new mode took out
/// of use and put back into use, and the destinations whose best route
/// changed.
fn rejudged(r: &Rejudged) -> [(&'static str, String); 6] {
    [
        ("from", r.from.to_string()),
        ("to", r.to.to_string()),
        ("routes", r.routes.to_string()),
        ("held", r.held.to_string()),
        ("released", r.released.to_string()),
        ("best_changed", r.best_changed.to_string()),
    ]
}

/// The message of the line logged when the `aspa` setting changes.
const ASPA_CHANGED: &str = "rib: rpki aspa changed";

/// The fields of that line: as [`rejudged`], with the routes per change of
/// verdict (`disabled->unknown:1000,...`), empty if none changed.
fn aspa_rejudged(r: &AspaRejudged) -> [(&'static str, String); 7] {
    [
        ("from", r.from.to_string()),
        ("to", r.to.to_string()),
        ("routes", r.routes.to_string()),
        ("changes", moves(&r.changes)),
        ("held", r.held.to_string()),
        ("released", r.released.to_string()),
        ("best_changed", r.best_changed.to_string()),
    ]
}

/// The message of the line logged when the `startup` setting the RIB
/// applies changes.
const STARTUP_CHANGED: &str = "rib: rpki startup changed";

/// The fields of that line: the setting before and after, the routes
/// judged again (those not validated yet, `disabled`), those the new
/// setting took out of use and put back into use, and the destinations
/// whose best route changed.
fn startup_changed(r: &StartupChange) -> [(&'static str, String); 6] {
    [
        ("from", r.from.to_string()),
        ("to", r.to.to_string()),
        ("routes", r.routes.to_string()),
        ("held", r.held.to_string()),
        ("released", r.released.to_string()),
        ("best_changed", r.best_changed.to_string()),
    ]
}

/// The message of the line logged for what importing routes again after
/// a change of import policy did.
const REIMPORTED: &str = "rib: re-import";

/// The message of the line logged for a family whose routes import policy
/// dropped earlier, which the peer cannot be asked for again (RFC 2918
/// §4): they come back when the peer sends them again, or with a hard
/// `clear neighbor`.
const MISSING: &str = "rib: re-import cannot ask the peer for the routes import policy dropped";

/// The fields of that line: the peers whose routes were imported again,
/// the routes put through import policy again, those it now makes
/// something else of, those it took out of use (`held`), put back into
/// use (`released`) and no longer keeps (`dropped`), the destinations
/// whose best route changed, and the families each peer is asked for
/// again with ROUTE-REFRESH (`refresh`, as `FAMILY@PEER`), or `none`.
fn reimported(r: &Reimport) -> [(&'static str, String); 8] {
    let refresh = if r.refresh.is_empty() {
        "none".to_owned()
    } else {
        r.refresh
            .iter()
            .map(|(peer, family)| format!("{family}@{peer}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    [
        (
            "peers",
            r.peers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
        ),
        ("routes", r.routes.to_string()),
        ("changed", r.changed.to_string()),
        ("held", r.held.to_string()),
        ("released", r.released.to_string()),
        ("dropped", r.dropped.to_string()),
        ("best_changed", r.best_changed.to_string()),
        ("refresh", refresh),
    ]
}

/// The first few of `prefixes` for a log line, `...` marking the rest.
fn sample(prefixes: &[Prefix]) -> String {
    const SHOWN: usize = 8;
    listed(&prefixes[..prefixes.len().min(SHOWN)], prefixes.len())
}

/// `shown`, the first of `total` prefixes, for a log line, `...` marking
/// the rest.
pub(crate) fn listed(shown: &[Prefix], total: usize) -> String {
    let mut s = shown
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    if total > shown.len() {
        s.push_str(",...");
    }
    s
}

fn log_update(shard: Shard, peer: IpAddr, update: &bgpfc_wire::update::DecodedUpdate) {
    // Counting the prefixes costs more than the test.
    if !bgpfc_log::enabled(bgpfc_log::Level::Debug) {
        return;
    }
    let mine = |(_, prefix): &(AddressFamily, Prefix)| shard.has(*prefix);
    let announced = update.announcements().filter(mine).count();
    let withdrawn = update.withdrawals().filter(mine).count();
    bgpfc_log::debug!(
        "rib: update",
        peer = peer,
        announced = announced,
        withdrawn = withdrawn
    );
    if bgpfc_log::enabled(bgpfc_log::Level::Trace) {
        for (family, prefix) in update.announcements().filter(mine) {
            bgpfc_log::trace!(
                "rib: announce",
                peer = peer,
                family = family,
                prefix = prefix
            );
        }
        for (family, prefix) in update.withdrawals().filter(mine) {
            bgpfc_log::trace!(
                "rib: withdraw",
                peer = peer,
                family = family,
                prefix = prefix
            );
        }
    }
}

/// `r`, a route to `prefix`, for the control plane.
fn route_report(
    rib: &Rib,
    (family, prefix): (AddressFamily, Prefix),
    r: &bgpfc_rib::RouteRef<'_>,
    best: bool,
) -> RouteReport {
    RouteReport {
        prefix,
        name: rib.names().name(prefix),
        peer: r.peer,
        attrs: std::sync::Arc::clone(r.attrs),
        used: std::sync::Arc::clone(r.attrs),
        path_id: r.path_id,
        best,
        multipath: r.shared,
        rov: r.rov,
        rov_set: r.rov_set,
        aspa: r.aspa,
        held: r.held,
        stale: r.stale,
        kernel: (r.attrs.forward() == bgpfc_rib::Forward::Kernel)
            .then(|| rib.kernel_way(prefix))
            .flatten(),
        changed: rib.changed_at(family, prefix, (r.peer, r.path_id)),
    }
}

/// Every route to `prefix`. RFC 6811 §2: the Adj-RIBs-In keep a route held for its state; it
/// comes after the candidates, of which the first is the best.
fn routes_to(rib: &Rib, family: AddressFamily, prefix: Prefix) -> Vec<RouteReport> {
    let routes = rib.routes(family, prefix);
    let routes = routes.iter().enumerate();
    routes
        .map(|(i, r)| route_report(rib, (family, prefix), r, i == 0 && r.held.is_none()))
        .collect()
}

/// Answers [`RibQuery::Find`].
///
/// Time: O(1), and O(b) for the longest, b the bits of an address.
fn find(rib: &Rib, family: AddressFamily, key: &[u8], longest: bool) -> Option<Prefix> {
    let has = |p: &Prefix| !rib.routes(family, *p).is_empty();
    let there = |key: &[u8]| rib.names().find(family, key).filter(has);
    if !longest {
        return there(key);
    }
    let (rd, prefix) = labeled_parts(key, family.afi, true)?;
    let mut shorter = (0..=prefix.prefix_len()).rev();
    shorter.find_map(|len| there(&labeled_key(rd, Prefix::new(prefix.addr(), len)?)))
}

/// Answers [`RibQuery::Routes`].
fn routes(
    rib: &Rib,
    family: AddressFamily,
    (prefix, after): (Option<Prefix>, Option<Prefix>),
    which: Which,
) -> Vec<RouteReport> {
    if let Some(prefix) = prefix {
        return match which {
            Which::Longest => (rib.longest_match(family, prefix))
                .map_or_else(Vec::new, |p| routes_to(rib, family, p)),
            _ => (routes_to(rib, family, prefix).into_iter())
                .filter(|r| which != Which::Held || r.held.is_some())
                .collect(),
        };
    }
    match which {
        Which::Used => (rib.loc_rib_after(family, after).take(PAGE))
            .map(|(prefix, b)| route_report(rib, (family, prefix), &b, true))
            .collect(),
        Which::Held => {
            let mut page: Vec<RouteReport> = Vec::new();
            for (prefix, r) in rib.held_after(family, after) {
                // A page ends between two destinations, so that the next,
                // after the last prefix, misses none of their routes.
                if page.len() >= PAGE && page.last().is_some_and(|l| l.prefix != prefix) {
                    break;
                }
                page.push(route_report(rib, (family, prefix), &r, false));
            }
            page
        }
        Which::Every | Which::Longest => {
            let mut page: Vec<RouteReport> = Vec::new();
            for (prefix, routes) in rib.adj_ribs_in_after(family, after) {
                if page.len() >= PAGE {
                    break;
                }
                page.extend(routes.enumerate().map(|(i, r)| {
                    let best = i == 0 && r.held.is_none();
                    route_report(rib, (family, prefix), &r, best)
                }));
            }
            page
        }
        Which::Refused(addr) => (rib.refused_after(addr, family, after).take(PAGE))
            .map(|(prefix, r, leaves)| {
                let mut report = route_report(rib, (family, prefix), &r, true);
                report.rov_set = Some(leaves).filter(|s| *s != report.rov);
                report
            })
            .collect(),
        Which::Installed | Which::NotInstalled => (rib.loc_rib_after(family, after))
            .filter(|(prefix, _)| {
                rib.goes_to_kernel(family, *prefix) == (which == Which::Installed)
            })
            .take(PAGE)
            .map(|(prefix, b)| route_report(rib, (family, prefix), &b, true))
            .collect(),
        Which::Told(igp) => (rib.loc_rib_after(family, after))
            .filter(|(prefix, _)| rib.tells(igp, *prefix))
            .take(PAGE)
            .map(|(prefix, b)| route_report(rib, (family, prefix), &b, true))
            .collect(),
        Which::NotTold(igp, own, may_tell) => (rib.loc_rib_after(family, after))
            .filter(|(prefix, b)| {
                let is_own = b.attrs.extra().and_then(|e| e.source) == Some(own);
                let is_out = is_own && (!may_tell || b.attrs.forward() == Forward::Discard);
                !rib.tells(igp, *prefix) && !is_out
            })
            .take(PAGE)
            .map(|(prefix, b)| route_report(rib, (family, prefix), &b, true))
            .collect(),
        Which::Offered(addr) => (rib.offered_after(addr, family, after).take(PAGE))
            .map(|o| route_report(rib, (family, o.prefix), &o.route, true))
            .collect(),
        Which::Exported(addr) => (rib.offered_after(addr, family, after))
            .filter_map(|o| {
                let mut report = route_report(rib, (family, o.prefix), &o.route, true);
                report.attrs = o.accepted?;
                Some(report)
            })
            .take(PAGE)
            .collect(),
    }
}

fn answer(rib: &Rib, transitions: &Transitions, q: &RibQuery) -> RibReply {
    match q {
        // The loop answers it.
        RibQuery::Convergence => RibReply::Convergence(None),
        RibQuery::Damped(peer) => {
            let all = rib.damped(*peer, Instant::now()).into_iter();
            RibReply::Damped(all.map(|d| (rib.names().show(d.prefix), d)).collect())
        }
        RibQuery::Memory => RibReply::Memory(rib.memory()),
        RibQuery::FlowRules => RibReply::FlowRules(crate::flowspec::rules(rib)),
        RibQuery::Transitions => RibReply::Transitions(transitions.report()),
        RibQuery::Page {
            family,
            peers,
            after,
        } => RibReply::Page(planes::page(rib, *family, peers, *after)),
        RibQuery::NextHops => RibReply::NextHops(NextHopsReport {
            next_hops: rib.next_hops(),
            kernel_routes: rib.kernel_routes(),
        }),
        RibQuery::Peers(only) => {
            let of = |p: &PeerInfo| (p.clone(), rib.peer_stats(p.addr).unwrap_or_default());
            RibReply::Peers(match only {
                Some(addr) => rib.peer(*addr).map(of).into_iter().collect(),
                None => rib.peers().map(of).collect(),
            })
        }
        RibQuery::Totals(family) => RibReply::Totals(rib.totals(*family)),
        RibQuery::Find(family, key, longest) => RibReply::Found(find(rib, *family, key, *longest)),
        RibQuery::Crossed => RibReply::Crossed(rib.crossed(), rib.label_routes().count()),
        RibQuery::LabelsGiven(ranges) => {
            RibReply::LabelsGiven(ranges.iter().map(|r| rib.labels_given(*r)).collect())
        }
        RibQuery::Told(igps) => RibReply::Told(rib.told(*igps)),
        RibQuery::Own => {
            let own = rib.own_routes();
            RibReply::Own(
                own.map(|(p, r, best)| route_report(rib, (p.family(), p), &r, best))
                    .collect(),
            )
        }
        RibQuery::OwnCounts => RibReply::OwnCounts(own_counts(rib)),
        RibQuery::Routes {
            family,
            prefix,
            after,
            which,
        } => RibReply::Routes(routes(rib, *family, (*prefix, *after), *which)),
        RibQuery::Sources => RibReply::Sources(rib.sources().cloned().collect()),
        RibQuery::AdjRibsIn { family, after } => {
            let mut received = bgpfc_rib::ReceivedSets::default();
            RibReply::AdjRibsIn(
                rib.adj_ribs_in_after(*family, *after)
                    .take(PAGE)
                    .map(|(prefix, routes)| {
                        let routes = routes.map(|r| AdjRibsInRoute {
                            peer: r.peer,
                            path_id: r.path_id,
                            received: received.get(r.received),
                        });
                        (prefix, routes.collect())
                    })
                    .collect(),
            )
        }
        RibQuery::FibRoutes { after } => RibReply::FibRoutes(
            rib.fib_routes_after(*after)
                .take(PAGE)
                .map(|(prefix, hops)| (prefix, crate::fib::fib_hops(&hops)))
                .collect(),
        ),
        RibQuery::Restart(only) => RibReply::Restart(restart_report(rib, *only, Instant::now())),
    }
}

/// Graceful Restart as the RIB has it at `now` (RFC 4724 §4.1, §4.2), of all
/// peers or `only` of one.
fn restart_report(rib: &Rib, only: Option<IpAddr>, now: Instant) -> RestartReport {
    let (stale, refreshing) = match only {
        Some(addr) => (
            rib.stale_peer(addr, now).into_iter().collect(),
            rib.refreshes_of(addr, now),
        ),
        None => (rib.stale_peers(now), rib.refreshes(now)),
    };
    RestartReport {
        deferred: rib
            .deferred()
            .into_iter()
            .map(|(family, peers, until)| (family, peers, until.saturating_duration_since(now)))
            .collect(),
        stale: stale
            .into_iter()
            .map(|peer| StaleReport {
                routes: rib.stale_routes(peer.addr),
                peer,
            })
            .collect(),
        // RFC 7313 §4: the routes of a refresh still stale, by family.
        refreshing: refreshing
            .into_iter()
            .map(|refresh| RefreshingReport {
                routes: rib
                    .stale_routes(refresh.addr)
                    .into_iter()
                    .find_map(|(f, n)| (f == refresh.family).then_some(n))
                    .unwrap_or(0),
                refresh,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::sync::mpsc::sync_channel;

    use bgpfc_rib::RovState;
    use bgpfc_rpki::ValidationChange;

    use crate::messages::AddPathLimits;

    use bgpfc_wire::types::{Asn, HoldTime, RouterId};

    const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

    /// [`super::handle`], with what it put out.
    fn handle(rib: &mut Rib, settings: &mut RibSettings, msg: RibMsg, now: Instant) -> Vec<Output> {
        handle_with(rib, settings, &mut Transitions::default(), msg, now)
    }

    /// [`handle`], keeping the transitions in `transitions`.
    fn handle_with(
        rib: &mut Rib,
        settings: &mut RibSettings,
        transitions: &mut Transitions,
        msg: RibMsg,
        now: Instant,
    ) -> Vec<Output> {
        let (fib, _) = sync_channel(1);
        let fib = FibQueue::new(fib);
        let mut out = Vec::new();
        super::handle((rib, None), settings, transitions, msg, now, &fib, &mut out);
        out
    }

    /// `outputs` through a [`Deliver`], as the thread hands them on.
    fn deliver(outputs: Vec<Output>, peers: &PeerTable, fib: &FibQueue) {
        let mut out = Deliver::new(peers, fib, &RibSettings::default());
        for o in outputs {
            out.put(o);
        }
        out.flush();
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn session(peer_as: u32, kind: PeerKind) -> Session {
        Session {
            signed_send: bgpfc_wire::bgpsec::SignedFamilies::NONE,
            signed_receive: bgpfc_wire::bgpsec::SignedFamilies::NONE,
            filters_send: Vec::new(),
            filters_receive: Vec::new(),
            peer_as: Asn(peer_as),
            peer_router_id: RouterId::new(1).unwrap(),
            peer: kind,
            hold_time: HoldTime::new(90).unwrap(),
            keepalive_time: Duration::from_secs(30),
            four_octet_as: true,
            extended_messages: false,
            route_refresh: bgpfc_fsm::RouteRefresh::Supported,
            families: vec![AddressFamily::IPV4_UNICAST],
            receive_families: vec![AddressFamily::IPV4_UNICAST],
            extended_next_hop_receive: Vec::new(),
            extended_next_hop_send: Vec::new(),
            add_path_receive: Vec::new(),
            add_path_send: Vec::new(),
            role: None,
            restart: None,
            peer_capabilities: Vec::new(),
        }
    }

    fn up(peer: &str, peer_as: u32, kind: PeerKind) -> RibMsg {
        RibMsg::PeerUp {
            peer: ip(peer),
            local_addr: ip("192.0.2.254"),
            session: Box::new(session(peer_as, kind)),
            settings: Box::default(),
            transport: Box::new(crate::bmp::transport()),
            joint: Arc::default(),
        }
    }

    /// RFC 4724 §2: a neighbor that promises to mark the end does so for the families that it
    /// has too, and not for all that we would take.
    #[test]
    fn a_start_waits_for_the_families_of_both_sides_alone() {
        use crate::convergence::{Convergence, Stage, Tracker};
        let (peer, now) = (ip("192.0.2.1"), Instant::now());
        let mut msg = up("192.0.2.1", 65_001, PeerKind::External);
        let RibMsg::PeerUp { session, .. } = &mut msg else {
            unreachable!();
        };
        session.receive_families = vec![V4, AddressFamily::IPV6_UNICAST];
        session.restart = Some(Box::new(bgpfc_fsm::Restart {
            peer: Some(bgpfc_fsm::PeerRestart {
                restart_time: bgpfc_wire::types::RestartTime::new(120).unwrap(),
                restarting: false,
                notification: false,
                families: Vec::new(),
                takes_long_lived: false,
                long_lived: Vec::new(),
            }),
        }));
        let (tx, rx) = sync_channel(1);
        let state = Convergence::new([peer], Duration::from_secs(180), now);
        let mut tracker = Tracker::new(state, tx);
        tracker.before(&msg, now);
        tracker.go_on(true, true, now, Vec::new);
        assert_eq!(tracker.report(now).stage, Stage::Learning);
        tracker.before(&RibMsg::EndOfRib { peer, family: V4 }, now);
        tracker.go_on(true, true, now, Vec::new);
        assert_eq!(tracker.report(now).stage, Stage::Converged(Duration::ZERO));
        assert_matches!(rx.try_recv(), Ok(crate::CoordMsg::Converged(_)));
    }

    /// While there is more to take the room stays, and none is asked for again and again;
    /// what a table took goes once there is nothing.
    #[test]
    fn the_inbox_gives_its_room_back() {
        let (tx, rx) = sync_channel(16);
        let (mut inbox, rib) = (Inbox::default(), Rib::new(Asn(65_000)));
        let update = || routes("10.0.0.1", 65_001, &["192.0.2.0/24"]);
        let many = || RibMsg::Updates((0..10 * ROOM).map(|_| update()).collect());
        tx.send(many()).unwrap();
        assert!(inbox.take(&rib, &rx).is_some());
        let room = inbox.taken.capacity();
        assert!(room >= 10 * ROOM - 1);
        while !inbox.taken.is_empty() {
            assert!(inbox.next(&rib).is_some());
        }
        tx.send(many()).unwrap();
        assert!(inbox.take(&rib, &rx).is_some());
        assert_eq!(inbox.taken.capacity(), room);
        while inbox.take(&rib, &rx).is_some() {}
        assert!(inbox.taken.capacity() <= ROOM);
        // One at a time does with what there is.
        let room = inbox.taken.capacity();
        for _ in 0..3 {
            tx.send(update()).unwrap();
            assert!(inbox.take(&rib, &rx).is_some());
            assert!(inbox.take(&rib, &rx).is_none());
            assert_eq!(inbox.taken.capacity(), room);
        }
    }

    /// UPDATEs that are there together share a batch; whatever comes between
    /// them does not overtake those before it, and one that comes alone waits for
    /// nothing.
    #[test]
    fn updates_share_a_batch_and_nothing_else_overtakes_them() {
        let (tx, rx) = sync_channel(16);
        let (mut inbox, rib) = (Inbox::default(), Rib::new(Asn(65_000)));
        let update = |n: &str| routes("10.0.0.1", 65_001, &[n]);
        let (reply, _answer) = sync_channel(1);
        tx.send(update("192.0.2.0/24")).unwrap();
        tx.send(update("198.51.100.0/24")).unwrap();
        tx.send(RibMsg::Query(Box::new(RibQuery::Convergence), reply))
            .unwrap();
        tx.send(update("203.0.113.0/24")).unwrap();
        let is_update = |m: Option<RibMsg>| matches!(m, Some(RibMsg::Update { .. }));
        assert!(is_update(inbox.take(&rib, &rx)));
        assert!(inbox.update_waits(&rx));
        assert!(is_update(inbox.take(&rib, &rx)));
        assert!(!inbox.update_waits(&rx), "a query is next");
        assert_matches!(inbox.take(&rib, &rx), Some(RibMsg::Query(..)));
        assert!(is_update(inbox.take(&rib, &rx)));
        assert!(!inbox.update_waits(&rx), "nothing is next");
        assert!(inbox.take(&rib, &rx).is_none());

        let (fib_tx, _fib_rx) = sync_channel(1);
        let fib_tx = FibQueue::new(fib_tx);
        let peers = PeerTable::default();
        let mut out = Deliver::new(&peers, &fib_tx, &RibSettings::default());
        let start = Instant::now();
        assert!(out.may_hold(start));
        assert!(out.may_hold(start + HOLD / 2));
        assert!(!out.may_hold(start + HOLD), "no longer than that");
        out.flush();
        assert!(out.may_hold(start + HOLD));
        // As long as handing on is worth, and never long.
        assert!((HOLD..=HOLD_MOST).contains(&out.patience));
        out.flush();
        out.patience = HOLD_MOST;
        assert!(out.may_hold(start));
        assert!(out.may_hold(start + HOLD));
        assert!(!out.may_hold(start + HOLD_MOST));
        out.flush();
        out.selected.push(V4);
        assert!(!out.may_hold(start + HOLD));
    }

    #[test]
    fn intervals_default_by_session_type() {
        // RFC 4271 §10: 30 s on EBGP, 5 s on IBGP, unless configured.
        let ext = advertisement_interval(None, PeerKind::External);
        assert_eq!(ext, Duration::from_secs(30));
        let int = advertisement_interval(None, PeerKind::Internal);
        assert_eq!(int, Duration::from_secs(5));
        let off = advertisement_interval(Some(Duration::ZERO), PeerKind::External);
        assert_eq!(off, Duration::ZERO);
        let mut i = Intervals::new();
        assert_eq!(configured(&i, ip("192.0.2.1")), None);
        i.insert(ip("192.0.2.1"), Some(Duration::from_secs(9)));
        assert_eq!(
            configured(&i, ip("192.0.2.1")),
            Some(Duration::from_secs(9))
        );
    }

    #[test]
    fn sessions_start_and_follow_the_configured_intervals() {
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        settings
            .intervals
            .insert(ip("192.0.2.3"), Some(Duration::from_secs(2)));
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.1", 65_001, PeerKind::External),
            now,
        );
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.2", 65_000, PeerKind::Internal),
            now,
        );
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.3", 65_003, PeerKind::External),
            now,
        );
        let interval = |rib: &Rib, a: &str| rib.peer(ip(a)).unwrap().advertisement_interval;
        assert_eq!(interval(&rib, "192.0.2.1"), Duration::from_secs(30));
        assert_eq!(interval(&rib, "192.0.2.2"), Duration::from_secs(5));
        assert_eq!(interval(&rib, "192.0.2.3"), Duration::from_secs(2));
        // A reload: running sessions follow, no reset.
        let mut new = Intervals::new();
        new.insert(ip("192.0.2.1"), Some(Duration::ZERO));
        handle(&mut rib, &mut settings, RibMsg::SetIntervals(new), now);
        assert_eq!(interval(&rib, "192.0.2.1"), Duration::ZERO);
        assert_eq!(interval(&rib, "192.0.2.2"), Duration::from_secs(5));
        assert_eq!(interval(&rib, "192.0.2.3"), Duration::from_secs(30));
        assert_eq!(rib.peers().count(), 3);
    }

    /// An UPDATE from `peer` announcing `prefixes` with a path from its AS.
    fn routes(peer: &str, peer_as: u32, prefixes: &[&str]) -> RibMsg {
        use bgpfc_wire::as_path::AsPath;
        use bgpfc_wire::attribute::{Origin, PathAttribute};
        let message = bgpfc_wire::update::UpdateMessage {
            nlri: prefixes.iter().map(|p| p.parse().unwrap()).collect(),
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::sequence(&[Asn(peer_as)])),
                PathAttribute::NextHop(peer.parse().unwrap()),
            ],
            ..Default::default()
        };
        RibMsg::Update {
            peer: ip(peer),
            common: None,
            update: Arc::new(bgpfc_wire::update::DecodedUpdate {
                message,
                ..Default::default()
            }),
            #[cfg(feature = "profiling")]
            started: None,
            #[cfg(feature = "profiling")]
            counts: true,
        }
    }

    #[test]
    fn routes_via_our_own_session_address_are_ignored_and_logged() {
        // RFC 4271 §6.3 a): the PeerUp's local address is our address on
        // the session; a route back through it is ignored, the session
        // stays, and the routes are logged.
        use bgpfc_wire::attribute::PathAttribute;
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        let peer = ip("192.0.2.1");
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.1", 65_001, PeerKind::External),
            now,
        );
        let mut msg = routes("192.0.2.1", 65_001, &["198.51.100.0/24"]);
        if let RibMsg::Update { update, .. } = &mut msg {
            Arc::make_mut(update).message.attributes[2] =
                PathAttribute::NextHop("192.0.2.254".parse().unwrap());
        }
        let out = handle(&mut rib, &mut settings, msg, now);
        assert_matches!(&out[..], [Output::InvalidNextHop { peer: p, family: V4, .. }] if *p == peer);
        assert!(rib.peer(peer).is_some());
        assert_eq!(rib.loc_rib(V4).count(), 0);
        let (fib_tx, fib_rx) = sync_channel(4);
        let fib_tx = FibQueue::new(fib_tx);
        let table: PeerTable = std::sync::Arc::default();
        deliver(out, &table, &fib_tx);
        assert!(fib_rx.try_recv().is_err());
        // Nor is anything done about a prefix that is no network but to say so.
        let out = handle(
            &mut rib,
            &mut settings,
            routes("192.0.2.1", 65_001, &["127.0.0.0/8"]),
            now,
        );
        assert_matches!(&out[..], [Output::BogusPrefixes { routes: 1, .. }]);
        deliver(out, &table, &fib_tx);
        assert!(fib_rx.try_recv().is_err());
        let prefixes: Vec<_> = (0..9)
            .map(|i| format!("10.{i}.0.0/16").parse().unwrap())
            .collect();
        assert_eq!(sample(&prefixes[..2]), "10.0.0.0/16,10.1.0.0/16");
        assert!(sample(&prefixes).ends_with(",10.7.0.0/16,..."));
    }

    fn ends_at(family: AddressFamily, max: u32) -> PrefixLimit {
        PrefixLimit {
            family,
            counted: Counted::Accepted,
            max,
            warn_at: None,
            over: Over::End { restart: None },
        }
    }

    fn limit_hits(out: &[Output]) -> Vec<(IpAddr, AddressFamily, u32)> {
        out.iter()
            .filter_map(|o| match o {
                Output::PrefixLimitExceeded { peer, limit } => {
                    Some((*peer, limit.family, limit.max))
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn sessions_start_with_and_follow_the_configured_prefix_limits() {
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        settings
            .prefix_limits
            .insert(ip("192.0.2.1"), vec![ends_at(V4, 1)]);
        for (peer, peer_as) in [("192.0.2.1", 65_001), ("192.0.2.2", 65_002)] {
            handle(
                &mut rib,
                &mut settings,
                up(peer, peer_as, PeerKind::External),
                now,
            );
        }
        assert_eq!(rib.peer(ip("192.0.2.1")).unwrap().prefix_limit(V4), Some(1));
        assert_eq!(rib.peer(ip("192.0.2.2")).unwrap().prefix_limit(V4), None);
        // RFC 4271 §6.7: two routes against a limit of one.
        let msg = routes("192.0.2.1", 65_001, &["198.51.100.0/24", "203.0.113.0/24"]);
        let out = handle(&mut rib, &mut settings, msg, now);
        assert_eq!(limit_hits(&out), vec![(ip("192.0.2.1"), V4, 1)]);
        assert!(rib.peer(ip("192.0.2.1")).is_none());
        // A reload lowers the other peer's limit below what it holds: its
        // session ends too; an unchanged limit does nothing.
        let msg = routes("192.0.2.2", 65_002, &["198.51.100.0/24", "203.0.113.0/24"]);
        assert_eq!(
            limit_hits(&handle(&mut rib, &mut settings, msg, now)),
            vec![]
        );
        let mut new = settings.prefix_limits.clone();
        new.insert(ip("192.0.2.2"), vec![ends_at(V4, 5)]);
        let out = handle(
            &mut rib,
            &mut settings,
            RibMsg::SetPrefixLimits(new.clone()),
            now,
        );
        assert_eq!(out, vec![]);
        assert_eq!(rib.peer(ip("192.0.2.2")).unwrap().prefix_limit(V4), Some(5));
        new.insert(ip("192.0.2.2"), vec![ends_at(V4, 1)]);
        let out = handle(&mut rib, &mut settings, RibMsg::SetPrefixLimits(new), now);
        assert_eq!(limit_hits(&out), vec![(ip("192.0.2.2"), V4, 1)]);
        assert_eq!(rib.peers().count(), 0);
        assert_eq!(
            describe_limits(&[ends_at(V4, 1), ends_at(AddressFamily::IPV6_UNICAST, 2)]),
            "ipv4-unicast=1,ipv6-unicast=2"
        );
        assert_eq!(describe_limits(&[]), "none");
    }

    /// An UPDATE from `peer` (AS `peer_as`) with a path for each of
    /// `prefix`'s Path Identifiers (RFC 7911 §3), one NLRI entry each.
    fn paths(peer: &str, peer_as: u32, prefix: &str, ids: &[u32]) -> Vec<RibMsg> {
        use bgpfc_wire::types::PathId;
        use bgpfc_wire::update::PathIds;
        ids.iter()
            .map(|id| {
                let mut msg = routes(peer, peer_as, &[prefix]);
                if let RibMsg::Update { update, .. } = &mut msg {
                    let update = Arc::make_mut(update);
                    // A longer path for the higher identifiers, so that
                    // the decision process has something to choose by.
                    let hops: Vec<Asn> = std::iter::repeat_n(Asn(peer_as), *id as usize).collect();
                    update.message.attributes[1] = bgpfc_wire::attribute::PathAttribute::AsPath(
                        bgpfc_wire::as_path::AsPath::sequence(&hops),
                    );
                    update.message.path_ids = Some(Box::new(PathIds {
                        nlri: vec![PathId(*id)],
                        ..PathIds::default()
                    }));
                }
                msg
            })
            .collect()
    }

    /// A RIB with peer 1 (sends several paths, we receive them), peer 2
    /// (is sent all of them, with no MRAI so that each change goes out at
    /// once, RFC 4271 §9.2.1.1) and plain peer 3 up, as RFC 7911 §5 has
    /// the three negotiate.
    fn add_path_rib(now: Instant) -> (Rib, RibSettings) {
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        settings
            .add_path_send
            .insert(ip("192.0.2.2"), vec![(V4, PathLimit::All)]);
        settings
            .intervals
            .insert(ip("192.0.2.2"), Some(Duration::ZERO));
        let mut receiving = session(65_001, PeerKind::External);
        receiving.add_path_receive = vec![V4];
        let mut sending = session(65_002, PeerKind::External);
        sending.add_path_send = vec![V4];
        for (peer, s) in [("192.0.2.1", receiving), ("192.0.2.2", sending)] {
            let msg = RibMsg::PeerUp {
                peer: ip(peer),
                local_addr: ip("192.0.2.254"),
                session: Box::new(s),
                settings: Box::default(),
                transport: Box::new(crate::bmp::transport()),
                joint: Arc::default(),
            };
            handle(&mut rib, &mut settings, msg, now);
        }
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.3", 65_003, PeerKind::External),
            now,
        );
        (rib, settings)
    }

    #[test]
    fn add_path_sessions_start_with_and_follow_the_configured_limits() {
        // RFC 7911 §5: paths in from peer 1 (it sends, we receive) and
        // from plain peer 3, paths out to peer 2 (we send, it receives).
        use bgpfc_wire::types::PathId;
        let now = Instant::now();
        let (mut rib, mut settings) = add_path_rib(now);
        let info = |rib: &Rib, a: &str| {
            let p = rib.peer(ip(a)).unwrap();
            (p.add_path_receive.clone(), p.add_path_send.clone())
        };
        assert_eq!(info(&rib, "192.0.2.1"), (vec![V4], vec![]));
        assert_eq!(
            info(&rib, "192.0.2.2"),
            (vec![], vec![(V4, PathLimit::All)])
        );
        assert_eq!(info(&rib, "192.0.2.3"), (vec![], vec![]));
        for msg in paths("192.0.2.1", 65_001, "198.51.100.0/24", &[7, 9]) {
            handle(&mut rib, &mut settings, msg, now);
        }
        let out = handle(
            &mut rib,
            &mut settings,
            routes("192.0.2.3", 65_003, &["198.51.100.0/24"]),
            now,
        );
        // Peer 2 gets every path, under identifiers of ours.
        let ids = |rib: &Rib| {
            rib.sent_paths(ip("192.0.2.2"), V4)
                .into_iter()
                .map(|(_, id, _)| id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(&rib), vec![PathId(1), PathId(2), PathId(3)]);
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Send { peer, .. } if *peer == ip("192.0.2.2")))
        );
        // The control plane sees them all, the best flagged once, with
        // the identifiers the peers sent where they sent any.
        let prefix = "198.51.100.0/24".parse().unwrap();
        let RibReply::Routes(reports) = answer(
            &rib,
            &Transitions::default(),
            &RibQuery::Routes {
                family: V4,
                prefix: Some(prefix),
                after: None,
                which: Which::Used,
            },
        ) else {
            panic!("routes expected");
        };
        let mut seen: Vec<_> = reports
            .iter()
            .map(|r| (r.peer, r.path_id.map(|p| p.0), r.best))
            .collect();
        seen.sort();
        assert_eq!(seen.iter().filter(|r| r.2).count(), 1, "{seen:?}");
        assert_eq!(
            seen.iter().map(|r| (r.0, r.1)).collect::<Vec<_>>(),
            vec![
                (ip("192.0.2.1"), Some(7)),
                (ip("192.0.2.1"), Some(9)),
                (ip("192.0.2.3"), None)
            ]
        );
        // A reload that sends the best path alone: the others are
        // withdrawn from peer 2 without a reset.
        let mut new = AddPathLimits::new();
        new.insert(ip("192.0.2.2"), vec![(V4, PathLimit::Best(1))]);
        let out = handle(&mut rib, &mut settings, RibMsg::SetAddPathLimits(new), now);
        assert_eq!(
            rib.peer(ip("192.0.2.2")).unwrap().add_path_send,
            vec![(V4, PathLimit::Best(1))]
        );
        assert_eq!(ids(&rib).len(), 1);
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Send { peer, .. } if *peer == ip("192.0.2.2")))
        );
        // The same again changes nothing; a session that sends no paths is
        // left alone whatever the file says.
        let mut same = AddPathLimits::new();
        same.insert(ip("192.0.2.2"), vec![(V4, PathLimit::Best(1))]);
        same.insert(ip("192.0.2.3"), vec![(V4, PathLimit::All)]);
        let out = handle(&mut rib, &mut settings, RibMsg::SetAddPathLimits(same), now);
        assert_eq!(out, vec![]);
        assert_eq!(info(&rib, "192.0.2.3"), (vec![], vec![]));
    }

    #[test]
    fn a_negotiated_family_the_file_no_longer_configures_sends_its_best_path() {
        // Only a reload racing the reset of the session can leave it: the
        // encoding still has identifiers (RFC 7911 §5), one path goes.
        let settings = RibSettings::default();
        assert_eq!(
            add_path_send(&settings, ip("192.0.2.2"), &[V4]),
            vec![(V4, PathLimit::Best(1))]
        );
        assert_eq!(add_path_send(&settings, ip("192.0.2.2"), &[]), vec![]);
        assert_eq!(
            describe_path_limits(&[
                (V4, PathLimit::All),
                (AddressFamily::IPV6_UNICAST, PathLimit::Best(2))
            ]),
            "ipv4-unicast=all,ipv6-unicast=2"
        );
        assert_eq!(describe_path_limits(&[]), "none");
        assert_eq!(
            families(&[V4, AddressFamily::IPV6_UNICAST]),
            "ipv4-unicast,ipv6-unicast"
        );
        assert_eq!(families(&[]), "none");
    }

    /// A peer handle on a queue of one, for watching what the RIB thread
    /// tells a peer.
    fn handle_on_queue(addr: IpAddr) -> (crate::peer::PeerHandle, Receiver<PeerInput>) {
        let (tx, rx) = sync_channel(1);
        (crate::peer::PeerHandle::on(addr, tx), rx)
    }

    #[test]
    fn a_prefix_limit_reaches_the_peer_even_through_a_full_queue() {
        let addr = ip("192.0.2.1");
        let (h, rx) = handle_on_queue(addr);
        let table: PeerTable = std::sync::Arc::new(std::sync::RwLock::new(
            std::collections::HashMap::from([(addr, h.clone())]),
        ));
        let (fib_tx, _fib_rx) = sync_channel(4);
        let fib_tx = FibQueue::new(fib_tx);
        let seven = ends_at(V4, 7);
        let hit = || {
            vec![Output::PrefixLimitExceeded {
                peer: addr,
                limit: seven,
            }]
        };
        deliver(hit(), &table, &fib_tx);
        assert_matches!(rx.try_recv(), Ok(PeerInput::PrefixLimit(l)) if l == seven);
        // The queue full: the slot the peer thread checks after each input.
        h.tx.try_send(PeerInput::SoftReset).unwrap();
        deliver(hit(), &table, &fib_tx);
        assert_eq!(*h.prefix_limit.lock().unwrap(), Some(seven));
        assert_matches!(rx.try_recv(), Ok(PeerInput::SoftReset));
        assert!(rx.try_recv().is_err());
        // An unknown peer: nothing to tell.
        let other = vec![Output::PrefixLimitExceeded {
            peer: ip("192.0.2.9"),
            limit: seven,
        }];
        deliver(other, &table, &fib_tx);
    }

    /// Read one framed message: its type and the whole frame.
    fn read_message(conn: &mut std::net::TcpStream) -> (u8, Vec<u8>) {
        use std::io::Read as _;
        let mut frame = vec![0u8; 19];
        conn.read_exact(&mut frame).unwrap();
        let len = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
        frame.resize(len, 0);
        conn.read_exact(&mut frame[19..]).unwrap();
        (frame[18], frame)
    }

    /// Act as the neighbor on the next connection bgpfcd makes: answer its
    /// OPEN with ours and a KEEPALIVE, and wait for the session to be up.
    fn establish(
        listener: &std::net::TcpListener,
        rib_rx: &Receiver<RibMsg>,
    ) -> std::net::TcpStream {
        use bgpfc_wire::capability::Capability;
        establish_with(listener, rib_rx, vec![Capability::Multiprotocol(V4)])
    }

    /// [`establish`], with the neighbor advertising `capabilities`.
    fn establish_with(
        listener: &std::net::TcpListener,
        rib_rx: &Receiver<RibMsg>,
        capabilities: Vec<bgpfc_wire::capability::Capability>,
    ) -> std::net::TcpStream {
        use bgpfc_wire::header::{MessageType, frame};
        use std::io::Write as _;
        let (mut conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert_eq!(read_message(&mut conn).0, MessageType::Open as u8);
        let open = bgpfc_wire::open::OpenMessage::new(
            Asn(65_001),
            HoldTime::new(90).unwrap(),
            RouterId::new(2).unwrap(),
            capabilities,
        );
        conn.write_all(&frame(MessageType::Open, &open.encode().unwrap()).unwrap())
            .unwrap();
        conn.write_all(&bgpfc_wire::keepalive::KEEPALIVE).unwrap();
        match rib_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(RibMsg::PeerUp { .. }) => {}
            other => panic!("expected PeerUp, got {other:?}"),
        }
        conn
    }

    /// The frames on `conn` up to its NOTIFICATION, which is returned.
    fn notification(conn: &mut std::net::TcpStream) -> Vec<u8> {
        loop {
            let (kind, frame) = read_message(conn);
            if kind == bgpfc_wire::header::MessageType::Notification as u8 {
                return frame;
            }
        }
    }

    #[test]
    fn a_prefix_limit_ends_the_session_with_the_rfc4486_cease() {
        // The whole path through a real peer thread on loopback: the RIB's
        // output, the peer input (and the slot), the FSM's AutomaticStop
        // and the bytes on the wire.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ip("127.0.0.1");
        let mut fsm = bgpfc_fsm::Config::new(Asn(65_000), RouterId::new(1).unwrap(), Asn(65_001));
        fsm.capabilities = vec![bgpfc_wire::capability::Capability::Multiprotocol(V4)];
        let cfg = crate::peer::PeerConfig {
            watch: crate::link::Watch::Nothing,
            disable_after: None,
            filters: Vec::new(),
            addr,
            port: listener.local_addr().unwrap().port(),
            fsm,
            allow_as_set: false,
            ttl: None,
            min_ttl: None,
            local: None,
            device: None,
            free_bind: false,
            auth: None,
            single_hop: false,
            settings: NeighborSettings::default(),
        };
        let (rib_tx, rib_rx) = sync_channel(64);
        let (h, peer) = crate::peer::prepare(cfg, rib_tx, Arc::default());
        let table: PeerTable = std::sync::Arc::new(std::sync::RwLock::new(
            std::collections::HashMap::from([(addr, h.clone())]),
        ));
        let (fib_tx, _fib_rx) = sync_channel(4);
        let fib_tx = FibQueue::new(fib_tx);
        peer.start();
        // RFC 4486 §4 Figure 1: Cease (6) / Maximum Number of Prefixes
        // Reached (1), AFI 1, SAFI 1, upper bound 1000.
        let mut expected = vec![0xff; 16];
        expected.extend([0, 28, 3, 6, 1, 0, 1, 1, 0, 0, 0x03, 0xe8]);
        let mut conn = establish(&listener, &rib_rx);
        let hit = vec![Output::PrefixLimitExceeded {
            peer: addr,
            limit: ends_at(V4, 1000),
        }];
        deliver(hit, &table, &fib_tx);
        assert_eq!(notification(&mut conn), expected);
        // RFC 4271 §8.2.2: the FSM deletes the session's routes.
        assert_matches!(
            rib_rx.recv_timeout(Duration::from_secs(10)),
            Ok(RibMsg::PeerDown { .. })
        );
        // The same through the slot a full queue falls back to: a clear
        // starts the peer again, and the next input it handles finds it.
        h.tx.send(PeerInput::Reset {
            message: None,
            hard: false,
        })
        .unwrap();
        let mut conn = establish(&listener, &rib_rx);
        *h.prefix_limit.lock().unwrap() = Some(ends_at(V4, 1000));
        let (report, _) = sync_channel(1);
        h.tx.send(PeerInput::Report(report)).unwrap();
        assert_eq!(notification(&mut conn), expected);
        assert_matches!(
            rib_rx.recv_timeout(Duration::from_secs(10)),
            Ok(RibMsg::PeerDown { .. })
        );
        // Out of Established a stale request is ignored.
        h.tx.send(PeerInput::PrefixLimit(ends_at(V4, 1000)))
            .unwrap();
        h.tx.send(PeerInput::Stop(
            bgpfc_wire::error::CeaseSubcode::AdministrativeShutdown,
        ))
        .unwrap();
    }

    #[test]
    fn a_request_for_routes_reaches_the_wire_for_the_negotiated_families() {
        // RFC 2918 §4 through a real peer thread on loopback: the RIB asks
        // for IPv4 and IPv6, the session negotiated IPv4 alone, so one
        // ROUTE-REFRESH goes out, for <1, 0, 1>; then the same through the
        // slot a full queue falls back to.
        use bgpfc_wire::capability::Capability;
        use bgpfc_wire::header::MessageType;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ip("127.0.0.1");
        let mut fsm = bgpfc_fsm::Config::new(Asn(65_000), RouterId::new(1).unwrap(), Asn(65_001));
        fsm.capabilities = vec![Capability::Multiprotocol(V4), Capability::RouteRefresh];
        let cfg = crate::peer::PeerConfig {
            watch: crate::link::Watch::Nothing,
            disable_after: None,
            filters: Vec::new(),
            addr,
            port: listener.local_addr().unwrap().port(),
            fsm,
            allow_as_set: false,
            ttl: None,
            min_ttl: None,
            local: None,
            device: None,
            free_bind: false,
            auth: None,
            single_hop: false,
            settings: NeighborSettings::default(),
        };
        let (rib_tx, rib_rx) = sync_channel(64);
        let (h, peer) = crate::peer::prepare(cfg, rib_tx, Arc::default());
        let table: PeerTable = std::sync::Arc::new(std::sync::RwLock::new(
            std::collections::HashMap::from([(addr, h.clone())]),
        ));
        let (fib_tx, _fib_rx) = sync_channel(4);
        let fib_tx = FibQueue::new(fib_tx);
        peer.start();
        let mut conn = establish_with(
            &listener,
            &rib_rx,
            vec![Capability::Multiprotocol(V4), Capability::RouteRefresh],
        );
        let mut expected = vec![0xff; 16];
        expected.extend([0, 23, MessageType::RouteRefresh as u8, 0, 1, 0, 1]);
        let asked = vec![Output::RequestRoutes {
            peer: addr,
            families: vec![V4, AddressFamily::IPV6_UNICAST],
        }];
        deliver(asked, &table, &fib_tx);
        let next = |conn: &mut std::net::TcpStream| loop {
            let (kind, frame) = read_message(conn);
            if kind != MessageType::Keepalive as u8 {
                return frame;
            }
        };
        assert_eq!(next(&mut conn), expected);
        // Through the slot: the next input the peer thread handles finds
        // it. Had IPv6 gone out above, it would be read here instead.
        h.refresh.lock().unwrap().push(V4);
        let (report, _) = sync_channel(1);
        h.tx.send(PeerInput::Report(report)).unwrap();
        assert_eq!(next(&mut conn), expected);
        assert!(h.refresh.lock().unwrap().is_empty());
        h.tx.send(PeerInput::Stop(
            bgpfc_wire::error::CeaseSubcode::AdministrativeShutdown,
        ))
        .unwrap();
    }

    #[test]
    fn a_request_for_routes_waits_in_the_slot_when_the_queue_is_full() {
        let addr = ip("192.0.2.1");
        let (h, rx) = handle_on_queue(addr);
        let table: PeerTable = std::sync::Arc::new(std::sync::RwLock::new(
            std::collections::HashMap::from([(addr, h.clone())]),
        ));
        let (fib_tx, _fib_rx) = sync_channel(4);
        let fib_tx = FibQueue::new(fib_tx);
        let ask = |families: Vec<AddressFamily>| {
            vec![Output::RequestRoutes {
                peer: addr,
                families,
            }]
        };
        deliver(ask(vec![V4]), &table, &fib_tx);
        assert_matches!(rx.try_recv(), Ok(PeerInput::RequestRoutes(f)) if f == [V4]);
        // The queue full: the families wait in the slot, each once.
        h.tx.try_send(PeerInput::SoftReset).unwrap();
        let v6 = AddressFamily::IPV6_UNICAST;
        deliver(ask(vec![V4]), &table, &fib_tx);
        deliver(ask(vec![V4, v6]), &table, &fib_tx);
        assert_eq!(*h.refresh.lock().unwrap(), vec![V4, v6]);
        assert_matches!(rx.try_recv(), Ok(PeerInput::SoftReset));
        assert!(rx.try_recv().is_err());
        // An unknown peer: nothing to ask.
        let other = vec![Output::RequestRoutes {
            peer: ip("192.0.2.9"),
            families: vec![V4],
        }];
        deliver(other, &table, &fib_tx);
    }

    /// A configuration with neighbor 192.0.2.1 under import policy `IN`
    /// and export policy `OUT`, as `policies` defines them, and the
    /// internal 192.0.2.2 under `OUT` and an import policy that takes all.
    fn policy_config(policies: &str) -> bgpfc_config::Config {
        bgpfc_config::parse_str(
            "t",
            &format!(
                "router-id 192.0.2.254; local-as 65000; {policies}
                 policy ALL {{ term all {{ action accept; }} }}
                 neighbor 192.0.2.1 {{ remote-as 65001; import IN; export OUT; }}
                 neighbor 192.0.2.2 {{ remote-as 65000; import ALL; export OUT; }}"
            ),
        )
        .unwrap()
    }

    /// What a reload from `old` to `new` tells the RIB thread about the
    /// policies, as the coordinator builds it.
    fn set_policies(old: &bgpfc_config::Config, new: &bgpfc_config::Config) -> RibMsg {
        let diff = bgpfc_config::diff::ConfigDiff::between(old, new);
        RibMsg::SetPolicies {
            policies: Box::new(crate::messages::NewPolicies(
                vec![Box::new(bgpfc_policy::Engine::new(new).unwrap())],
                None,
            )),
            reimport: diff.import_changed,
            reexport: diff.export_changed,
        }
    }

    #[test]
    fn a_policy_reload_imports_again_with_no_route_refresh() {
        // RFC 4271 §3 (a): a new import policy for 192.0.2.1 applies to
        // its routes at once, from the Adj-RIB-In; an export change alone
        // imports nothing; only the route import policy dropped needs the
        // peer again, and is asked for (§3 (b), RFC 2918 §4).
        let accept = "policy IN { term all { action accept; } }
                      policy OUT { term all { action accept; } }";
        let strict = "policy IN {
                          term drop { match prefix 198.51.100.0/24; action reject; }
                          term all { set local-pref 200; action accept; }
                      }
                      policy OUT { term all { action accept; } }";
        let tagged = "policy IN { term all { action accept; } }
                      policy OUT { term all { set med 7; action accept; } }";
        let (a, b, c) = (
            policy_config(accept),
            policy_config(strict),
            policy_config(tagged),
        );
        let now = Instant::now();
        let mut rib = Rib::with_policies(
            Asn(65_000),
            Box::new(bgpfc_policy::Engine::new(&a).unwrap()),
        );
        let mut settings = RibSettings::default();
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.1", 65_001, PeerKind::External),
            now,
        );
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.2", 65_000, PeerKind::Internal),
            now,
        );
        let msg = routes("192.0.2.1", 65_001, &["198.51.100.0/24", "203.0.113.0/24"]);
        handle(&mut rib, &mut settings, msg, now);
        let asked = |out: &[Output]| -> Vec<(IpAddr, Vec<AddressFamily>)> {
            out.iter()
                .filter_map(|o| match o {
                    Output::RequestRoutes { peer, families } => Some((*peer, families.clone())),
                    _ => None,
                })
                .collect()
        };

        let out = handle(&mut rib, &mut settings, set_policies(&a, &b), now);
        let Some(Output::Reimported(r)) = out.first() else {
            panic!("{out:?}");
        };
        assert_eq!(r.peers, vec![ip("192.0.2.1")]);
        assert_eq!((r.routes, r.changed, r.dropped), (2, 2, 1));
        assert_eq!(asked(&out), vec![]);
        assert_eq!(rib.loc_rib(V4).count(), 1);
        let (_, best) = rib.loc_rib(V4).next().unwrap();
        assert_eq!(best.attrs.local_pref(), Some(200));

        // Back: the dropped route only the peer can send again.
        let out = handle(&mut rib, &mut settings, set_policies(&b, &a), now);
        let Some(Output::Reimported(r)) = out.first() else {
            panic!("{out:?}");
        };
        assert_eq!(r.refresh, vec![(ip("192.0.2.1"), V4)]);
        assert_eq!(asked(&out), vec![(ip("192.0.2.1"), vec![V4])]);
        let (_, best) = rib.loc_rib(V4).next().unwrap();
        assert_eq!(best.attrs.local_pref(), None);

        // An export change alone: sent again to both, imported again from
        // neither, no ROUTE-REFRESH.
        let out = handle(&mut rib, &mut settings, set_policies(&a, &c), now);
        assert!(
            !out.iter()
                .any(|o| matches!(o, Output::Reimported(_) | Output::RequestRoutes { .. })),
            "{out:?}"
        );
        assert_eq!(rib.loc_rib(V4).count(), 1);
    }

    #[test]
    fn a_reimport_is_one_info_line() {
        // RFC 4271 §3: a peer's routes imported again under its new import
        // policy, counted in one line, with the families asked for again.
        let r = bgpfc_rib::Reimport {
            peers: vec![ip("192.0.2.1"), ip("2001:db8::2")],
            routes: 1000,
            changed: 10,
            held: 1,
            released: 2,
            dropped: 3,
            best_changed: 12,
            refresh: vec![
                (ip("192.0.2.1"), V4),
                (ip("2001:db8::2"), AddressFamily::IPV6_UNICAST),
            ],
            missing: vec![],
        };
        assert_eq!(
            formatted(bgpfc_log::Level::Info, REIMPORTED, &reimported(&r)),
            "1970-01-01T00:00:00.000Z INFO  msg=\"rib: re-import\" \
             peers=192.0.2.1,2001:db8::2 routes=1000 changed=10 held=1 released=2 \
             dropped=3 best_changed=12 \
             refresh=ipv4-unicast@192.0.2.1,ipv6-unicast@2001:db8::2\n"
        );
        let none = bgpfc_rib::Reimport {
            peers: vec![ip("192.0.2.1")],
            ..bgpfc_rib::Reimport::default()
        };
        assert_eq!(reimported(&none)[7], ("refresh", "none".to_owned()));
    }

    #[test]
    fn an_incorrect_mp_attribute_disables_its_family_and_keeps_the_session() {
        // RFC 4760 §7 through a real peer thread on loopback: an UPDATE
        // with an IPv4 route in its NLRI field and an MP_REACH_NLRI whose
        // next hop length is wrong for IPv6 (RFC 7606 §7.11). The RIB gets
        // the IPv4 route with IPv6 disabled, and no NOTIFICATION is sent.
        use bgpfc_wire::as_path::AsPath;
        use bgpfc_wire::attribute::{Origin, PathAttribute};
        use bgpfc_wire::header::{MessageType, frame};
        use bgpfc_wire::update::{EncodeContext, UpdateMessage};
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ip("127.0.0.1");
        let mut fsm = bgpfc_fsm::Config::new(Asn(65_000), RouterId::new(1).unwrap(), Asn(65_001));
        fsm.capabilities = vec![bgpfc_wire::capability::Capability::Multiprotocol(V4)];
        let cfg = crate::peer::PeerConfig {
            watch: crate::link::Watch::Nothing,
            disable_after: None,
            filters: Vec::new(),
            addr,
            port: listener.local_addr().unwrap().port(),
            fsm,
            allow_as_set: false,
            ttl: None,
            min_ttl: None,
            local: None,
            device: None,
            free_bind: false,
            auth: None,
            single_hop: false,
            settings: NeighborSettings::default(),
        };
        let (rib_tx, rib_rx) = sync_channel(64);
        let (h, peer) = crate::peer::prepare(cfg, rib_tx, Arc::default());
        peer.start();
        let mut conn = establish(&listener, &rib_rx);
        let route: bgpfc_wire::prefix::Prefix = "198.51.100.0/24".parse().unwrap();
        let m = UpdateMessage {
            nlri: vec![route],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::sequence(&[Asn(65_001)])),
                PathAttribute::NextHop("192.0.2.7".parse().unwrap()),
            ],
            ..UpdateMessage::default()
        };
        let enc = EncodeContext {
            four_octet_as: true,
            extended_next_hop: false,
            add_path: bgpfc_wire::update::AddPathFamilies::NONE,
        };
        let mut body = m.encode(&enc).unwrap();
        let bad_reach = [0x80, 14, 9, 0, 2, 1, 4, 1, 2, 3, 4, 0];
        body[3] += 12;
        body.splice(4..4, bad_reach);
        conn.write_all(&frame(MessageType::Update, &body).unwrap())
            .unwrap();
        match rib_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(RibMsg::Update { peer, update, .. }) => {
                assert_eq!(peer, addr);
                assert_eq!(update.disabled.len(), 1);
                assert!(update.disables(AddressFamily::IPV6_UNICAST));
                assert_eq!(update.treated_as_withdraw, None, "{update:?}");
                assert_eq!(update.announcements().collect::<Vec<_>>(), [(V4, route)]);
            }
            other => panic!("expected the UPDATE, got {other:?}"),
        }
        // What bgpfcd sends from here on (the KEEPALIVE that completed
        // the session among it) holds no NOTIFICATION, and the session
        // does not end.
        conn.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        loop {
            let mut header = [0u8; 19];
            match conn.read_exact(&mut header) {
                Ok(()) => {
                    assert_ne!(header[18], MessageType::Notification as u8);
                    let len = usize::from(u16::from_be_bytes([header[16], header[17]]));
                    let mut body = vec![0u8; len - 19];
                    conn.read_exact(&mut body).unwrap();
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(e) => panic!("the session ended: {e:?}"),
            }
        }
        assert!(rib_rx.try_recv().is_err());
        h.tx.send(PeerInput::Stop(
            bgpfc_wire::error::CeaseSubcode::AdministrativeShutdown,
        ))
        .unwrap();
    }

    #[test]
    fn waits_for_a_message_or_the_deadline() {
        let (tx, rx) = sync_channel(4);
        let down = || RibMsg::PeerDown {
            peer: ip("192.0.2.1"),
            retain: None,
            why: bgpfc_bmp::Down::RemoteClosed,
        };
        tx.send(down()).unwrap();
        assert_matches!(next(&rx, None), Ok(Some(RibMsg::PeerDown { .. })));
        // A deadline already passed: no wait.
        assert_matches!(next(&rx, Some(Instant::now())), Ok(None));
        // A deadline ahead: the thread sleeps until it.
        let start = Instant::now();
        let deadline = start + Duration::from_millis(50);
        assert_matches!(next(&rx, Some(deadline)), Ok(None));
        assert!(Instant::now() >= deadline);
        // A message wakes it before a later deadline.
        tx.send(down()).unwrap();
        let later = Some(Instant::now() + Duration::from_secs(60));
        assert_matches!(next(&rx, later), Ok(Some(_)));
        drop(tx);
        assert_matches!(next(&rx, None), Err(Closed));
        assert_matches!(next(&rx, later), Err(Closed));
    }

    fn vrp(prefix: &str, max_len: u8, asn: u32) -> bgpfc_rpki::Vrp {
        bgpfc_rpki::Vrp::new(prefix.parse().unwrap(), max_len, Asn(asn)).unwrap()
    }

    /// Validation on, from `vrps`: every route affected.
    fn all(vrps: &[bgpfc_rpki::Vrp]) -> ValidationChange {
        let set: bgpfc_rpki::VrpSet = vrps.iter().copied().collect();
        ValidationChange {
            keys: false,
            source: std::sync::Arc::new(set),
            affected: AffectedPrefixes::All,
            aspa: false,
        }
    }

    /// The IPv4 Loc-RIB, as the control plane is told it: each route with
    /// its validation state.
    fn states(rib: &Rib) -> Vec<(String, RovState)> {
        let q = RibQuery::Routes {
            family: V4,
            prefix: None,
            after: None,
            which: Which::Used,
        };
        match answer(rib, &Transitions::default(), &q) {
            RibReply::Routes(routes) => routes
                .iter()
                .map(|r| (r.prefix.to_string(), r.rov))
                .collect(),
            other => panic!("asked for routes, got {other:?}"),
        }
    }

    /// A session with Graceful Restart on whose peer listed IPv4 unicast
    /// with the Forwarding State bit.
    fn gr_up(peer: &str, peer_as: u32, restarting: bool) -> RibMsg {
        let mut s = session(peer_as, PeerKind::External);
        s.restart = Some(Box::new(bgpfc_fsm::Restart {
            peer: Some(bgpfc_fsm::PeerRestart {
                long_lived: Vec::new(),
                takes_long_lived: false,
                restart_time: bgpfc_wire::types::RestartTime::new(120).unwrap(),
                restarting,
                notification: false,
                families: vec![(V4, true)],
            }),
        }));
        RibMsg::PeerUp {
            peer: ip(peer),
            local_addr: ip("192.0.2.254"),
            session: Box::new(s),
            settings: Box::new(NeighborSettings {
                stale_time: Some(Duration::from_secs(200)),
                ..NeighborSettings::default()
            }),
            transport: Box::new(crate::bmp::transport()),
            joint: Arc::default(),
        }
    }

    fn retain() -> bgpfc_fsm::Retain {
        bgpfc_fsm::Retain {
            long_lived: Vec::new(),
            families: vec![V4],
            restart_time: bgpfc_wire::types::RestartTime::new(120).unwrap(),
            notification: false,
        }
    }

    /// A session with Enhanced Route Refresh negotiated, and the peer's
    /// Graceful Restart capability as given.
    fn err_up(peer: &str, peer_as: u32, peer_graceful_restart: bool) -> RibMsg {
        let mut s = session(peer_as, PeerKind::External);
        s.route_refresh = bgpfc_fsm::RouteRefresh::Enhanced;
        if peer_graceful_restart {
            s.peer_capabilities = vec![Capability::GracefulRestart(
                bgpfc_wire::capability::GracefulRestart {
                    restarting: false,
                    notification: false,
                    restart_time: bgpfc_wire::types::RestartTime::new(120).unwrap(),
                    families: Vec::new(),
                },
            )];
        }
        RibMsg::PeerUp {
            peer: ip(peer),
            local_addr: ip("192.0.2.254"),
            session: Box::new(s),
            settings: Box::new(NeighborSettings {
                refresh_stale_time: Some(Duration::from_secs(90)),
                ..NeighborSettings::default()
            }),
            transport: Box::new(crate::bmp::transport()),
            joint: Arc::default(),
        }
    }

    #[test]
    fn a_route_refresh_from_the_peer_removes_the_routes_it_does_not_send_again() {
        // RFC 7313 §4 through the RIB thread's messages: the capability and
        // the stale time reach the RIB, a BoRR marks the routes, those sent
        // again replace theirs, and the EoRR removes the rest.
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        let peer = ip("192.0.2.1");
        handle(
            &mut rib,
            &mut settings,
            err_up("192.0.2.1", 65_001, false),
            now,
        );
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.2", 65_002, PeerKind::External),
            now,
        );
        let enhanced = rib.peer(peer).unwrap().enhanced_refresh.clone().unwrap();
        assert_eq!(enhanced.stale_time, Duration::from_secs(90));
        assert!(!enhanced.peer_graceful_restart);
        handle(
            &mut rib,
            &mut settings,
            routes("192.0.2.1", 65_001, &["198.51.100.0/24", "203.0.113.0/24"]),
            now,
        );
        let out = handle(
            &mut rib,
            &mut settings,
            RibMsg::RefreshBegin { peer, family: V4 },
            now,
        );
        assert_eq!(out, vec![]);
        let q = RibQuery::Routes {
            family: V4,
            prefix: None,
            after: None,
            which: Which::Used,
        };
        match answer(&rib, &Transitions::default(), &q) {
            RibReply::Routes(r) => assert!(r.iter().all(|r| r.stale) && r.len() == 2),
            other => panic!("{other:?}"),
        }
        let report = match answer(&rib, &Transitions::default(), &RibQuery::Restart(None)) {
            RibReply::Restart(r) => r,
            other => panic!("{other:?}"),
        };
        assert_eq!(report.refreshing.len(), 1);
        assert_eq!(report.refreshing[0].routes, 2);
        assert_eq!(report.refreshing[0].refresh.family, V4);
        assert_eq!(report.stale.len(), 0);
        handle(
            &mut rib,
            &mut settings,
            routes("192.0.2.1", 65_001, &["198.51.100.0/24"]),
            now,
        );
        let out = handle(
            &mut rib,
            &mut settings,
            RibMsg::RefreshEnd { peer, family: V4 },
            now,
        );
        let removed: Vec<_> = out
            .iter()
            .filter_map(|o| match o {
                Output::StaleRemoved { routes, why, .. } => Some((*routes, *why)),
                _ => None,
            })
            .collect();
        assert_eq!(removed, vec![(1, bgpfc_rib::StaleEnd::EndOfRefresh)]);
        assert_eq!(rib.loc_rib(V4).count(), 1);
        match answer(&rib, &Transitions::default(), &q) {
            RibReply::Routes(r) => assert!(r.iter().all(|r| !r.stale)),
            other => panic!("{other:?}"),
        }
        match answer(&rib, &Transitions::default(), &RibQuery::Restart(None)) {
            RibReply::Restart(r) => assert_eq!(r.refreshing.len(), 0),
            other => panic!("{other:?}"),
        }
        // The stale time is the neighbor's: 90 seconds from the BoRR.
        handle(
            &mut rib,
            &mut settings,
            RibMsg::RefreshBegin { peer, family: V4 },
            now,
        );
        assert_eq!(
            rib.refreshes(now)[0].stale_in,
            Some(Duration::from_secs(90))
        );
    }

    #[test]
    fn a_peer_that_advertised_graceful_restart_is_waited_for_before_its_borr_counts() {
        // RFC 7313 §4: the capability the peer sent decides, and the session
        // carries it whether or not ours was on.
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        let peer = ip("192.0.2.1");
        handle(
            &mut rib,
            &mut settings,
            err_up("192.0.2.1", 65_001, true),
            now,
        );
        assert!(
            rib.peer(peer)
                .unwrap()
                .enhanced_refresh
                .as_ref()
                .unwrap()
                .peer_graceful_restart
        );
        handle(
            &mut rib,
            &mut settings,
            routes("192.0.2.1", 65_001, &["198.51.100.0/24"]),
            now,
        );
        let out = handle(
            &mut rib,
            &mut settings,
            RibMsg::RefreshBegin { peer, family: V4 },
            now,
        );
        assert_matches!(
            out[..],
            [Output::RefreshIgnored {
                why: bgpfc_rib::RefreshIgnored::BeforeEndOfRib,
                ..
            }]
        );
        handle(
            &mut rib,
            &mut settings,
            RibMsg::EndOfRib { peer, family: V4 },
            now,
        );
        let out = handle(
            &mut rib,
            &mut settings,
            RibMsg::RefreshBegin { peer, family: V4 },
            now,
        );
        assert_eq!(out, vec![]);
    }

    #[test]
    fn a_session_without_both_capabilities_has_no_enhanced_refresh_in_the_rib() {
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.1", 65_001, PeerKind::External),
            now,
        );
        assert!(
            rib.peer(ip("192.0.2.1"))
                .unwrap()
                .enhanced_refresh
                .is_none()
        );
    }

    #[test]
    fn a_session_that_ends_gracefully_leaves_stale_routes_until_end_of_rib() {
        // RFC 4724 §4.2 through the RIB thread's messages: the FSM's
        // retention reaches the RIB, which keeps the routes, tells nobody,
        // and shows them as stale; the returning session replaces them and
        // the End-of-RIB message removes the rest.
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        let peer = ip("192.0.2.1");
        handle(
            &mut rib,
            &mut settings,
            gr_up("192.0.2.1", 65_001, false),
            now,
        );
        let out = handle(
            &mut rib,
            &mut settings,
            up("192.0.2.2", 65_002, PeerKind::External),
            now,
        );
        assert_eq!(out, vec![]);
        // The capability reaches the RIB, with the stale timer of the
        // neighbor.
        let info = rib.peer(peer).unwrap();
        let restart = info.restart.as_ref().unwrap();
        assert_eq!(restart.stale_time, Duration::from_secs(200));
        assert!(restart.peer.as_ref().is_some_and(|p| !p.restarting));
        handle(
            &mut rib,
            &mut settings,
            routes("192.0.2.1", 65_001, &["198.51.100.0/24", "203.0.113.0/24"]),
            now,
        );
        let out = handle(
            &mut rib,
            &mut settings,
            RibMsg::PeerDown {
                peer,
                retain: Some(Box::new(retain())),
                why: bgpfc_bmp::Down::RemoteClosed,
            },
            now,
        );
        // Kept: nothing goes to the FIB or to the other peer.
        assert_eq!(out, vec![]);
        assert_eq!(rib.loc_rib(V4).count(), 2);
        let report = match answer(&rib, &Transitions::default(), &RibQuery::Restart(None)) {
            RibReply::Restart(r) => r,
            other => panic!("{other:?}"),
        };
        assert_eq!(report.deferred, vec![]);
        assert_eq!(report.stale.len(), 1);
        assert!(report.stale[0].peer.down);
        assert_eq!(report.stale[0].routes, vec![(V4, 2)]);
        let q = RibQuery::Routes {
            family: V4,
            prefix: None,
            after: None,
            which: Which::Used,
        };
        match answer(&rib, &Transitions::default(), &q) {
            RibReply::Routes(r) => assert!(r.iter().all(|r| r.stale) && r.len() == 2),
            other => panic!("{other:?}"),
        }
        // The peer is back and sends one route again, then its End-of-RIB.
        let t1 = now + Duration::from_secs(5);
        handle(
            &mut rib,
            &mut settings,
            gr_up("192.0.2.1", 65_001, false),
            t1,
        );
        handle(
            &mut rib,
            &mut settings,
            routes("192.0.2.1", 65_001, &["198.51.100.0/24"]),
            t1,
        );
        let out = handle(
            &mut rib,
            &mut settings,
            RibMsg::EndOfRib { peer, family: V4 },
            t1,
        );
        let removed: Vec<_> = out
            .iter()
            .filter_map(|o| match o {
                Output::StaleRemoved { routes, why, .. } => Some((*routes, *why)),
                _ => None,
            })
            .collect();
        assert_eq!(removed, vec![(1, bgpfc_rib::StaleEnd::EndOfRib)]);
        assert_eq!(rib.loc_rib(V4).count(), 1);
        match answer(&rib, &Transitions::default(), &q) {
            RibReply::Routes(r) => assert!(r.iter().all(|r| !r.stale)),
            other => panic!("{other:?}"),
        }
        // A session without a retention deletes at once, as RFC 4271 has it.
        handle(
            &mut rib,
            &mut settings,
            RibMsg::PeerDown {
                peer,
                retain: None,
                why: bgpfc_bmp::Down::RemoteClosed,
            },
            t1,
        );
        assert_eq!(rib.loc_rib(V4).count(), 0);
    }

    #[test]
    fn deferred_route_selection_ends_with_the_fib_reconciled_by_family() {
        // RFC 4724 §4.1 and AGENTS.md §3, "FIB": while selection is
        // deferred the FIB hears nothing; at the End-of-RIB of the peer
        // waited for it is brought in line with the RIB's routes of the
        // family, which removes the kernel routes not learned again, and
        // the restart is over.
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        let peer = ip("192.0.2.1");
        rib.defer_selection(&bgpfc_rib::Deferral {
            waiting: vec![(peer, vec![V4])],
            until: now + Duration::from_secs(120),
        });
        let restart = RestartState::default();
        restart.set_restarting(true);
        handle(
            &mut rib,
            &mut settings,
            gr_up("192.0.2.1", 65_001, false),
            now,
        );
        let out = handle(
            &mut rib,
            &mut settings,
            routes("192.0.2.1", 65_001, &["198.51.100.0/24"]),
            now,
        );
        assert_eq!(out, vec![]);
        assert_eq!(rib.deferred().len(), 1);
        let (fib_tx, fib_rx) = sync_channel(16);
        let fib_tx = FibQueue::new(fib_tx);
        let peers = PeerTable::default();
        let mut out = Deliver::new(&peers, &fib_tx, &RibSettings::default());
        let outputs = handle(
            &mut rib,
            &mut settings,
            RibMsg::EndOfRib { peer, family: V4 },
            now,
        );
        for o in outputs {
            out.put(o);
        }
        out.flush();
        // Nothing is reconciled until the thread has handed the changes on.
        assert!(restart.restarting());
        selection_done(&rib, &mut out, &restart);
        assert!(!restart.restarting());
        let sent: Vec<FibMsg> = fib_rx.try_iter().collect();
        assert_matches!(&sent[..], [
                    FibMsg::ReconcileFamily(_, Some(bgpfc_wire::types::Afi::Ipv4)),
                    FibMsg::Reconcile(_, routes),
                    FibMsg::ReconcileEnd(_, _),
                ] if routes.len() == 1);
        assert_eq!(rib.deferred(), vec![]);
    }

    #[test]
    fn a_switch_to_install_leaves_out_a_family_still_deferred() {
        // RFC 4724 §4.1: its routes are not all learned yet; the FIB is
        // reconciled when the deferral ends. The other family goes as
        // usual, and a switch with nothing deferred is one reconcile of
        // everything.
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let (fib_tx, fib_rx) = sync_channel(16);
        let fib_tx = FibQueue::new(fib_tx);
        let switch = |rib: &Rib| {
            let (reply, _) = sync_channel(1);
            fib_mode(rib, &fib_tx, bgpfc_fib::Mode::Install, reply);
            fib_rx.try_iter().collect::<Vec<_>>()
        };
        let sent = switch(&rib);
        assert_matches!(
            &sent[..],
            [
                FibMsg::SetMode(bgpfc_fib::Mode::Install),
                FibMsg::ReconcileFamily(_, None),
                FibMsg::Reconcile(_, _),
                FibMsg::ReconcileEnd(_, _),
            ]
        );
        rib.defer_selection(&bgpfc_rib::Deferral {
            waiting: vec![(ip("192.0.2.1"), vec![V4])],
            until: now + Duration::from_secs(120),
        });
        let sent = switch(&rib);
        assert_matches!(
            &sent[..],
            [
                FibMsg::SetMode(_),
                FibMsg::ReconcileFamily(_, Some(bgpfc_wire::types::Afi::Ipv6)),
                FibMsg::Reconcile(_, _),
                FibMsg::ReconcileEnd(_, _),
            ]
        );
    }

    /// The changes of state reported among `out`.
    fn rov_changes(out: &[Output]) -> Vec<(RovState, RovState, usize)> {
        out.iter()
            .find_map(|o| match o {
                Output::Revalidated(r) => Some(r.changes.clone()),
                _ => None,
            })
            .unwrap_or_default()
    }

    #[test]
    fn validation_changes_on_the_channel_validate_the_routes_again() {
        // RFC 6811 §4 through the RIB thread's channel: a change sent on
        // it is a message `handle` applies, and the states of the affected
        // routes follow it in place. The invalid route stays in the
        // Loc-RIB (RFC 6811 §2).
        use RovState::{Disabled, Invalid, NotFound, Valid};
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.1", 65_001, PeerKind::External),
            now,
        );
        let msg = routes("192.0.2.1", 65_001, &["198.51.100.0/24", "203.0.113.0/24"]);
        handle(&mut rib, &mut settings, msg, now);
        let s = |p: &str, rov| (p.to_owned(), rov);
        assert_eq!(
            states(&rib),
            [
                s("198.51.100.0/24", Disabled),
                s("203.0.113.0/24", Disabled)
            ]
        );
        let (tx, rx) = sync_channel(4);
        let mut apply = |rib: &mut Rib, change| {
            tx.send(RibMsg::Validation(Box::new(change))).unwrap();
            handle(rib, &mut settings, rx.try_recv().unwrap(), now)
        };
        // Validation on: AS 65001 may originate the first prefix, and only
        // AS 64496 the second.
        let gone = vrp("203.0.113.0/24", 24, 64_496);
        let out = apply(&mut rib, all(&[vrp("198.51.100.0/24", 24, 65_001), gone]));
        assert_eq!(
            rov_changes(&out),
            [(Disabled, Valid, 1), (Disabled, Invalid, 1)]
        );
        assert_eq!(
            states(&rib),
            [s("198.51.100.0/24", Valid), s("203.0.113.0/24", Invalid)]
        );
        // A delta: the VRP that made the second route invalid goes, and
        // only that route is validated again.
        let out = apply(
            &mut rib,
            ValidationChange {
                keys: false,
                source: std::sync::Arc::new(
                    [vrp("198.51.100.0/24", 24, 65_001)]
                        .into_iter()
                        .collect::<bgpfc_rpki::VrpSet>(),
                ),
                affected: AffectedPrefixes::from_vrps([gone]),
                aspa: false,
            },
        );
        assert_eq!(rov_changes(&out), [(Invalid, NotFound, 1)]);
        assert_eq!(
            states(&rib),
            [s("198.51.100.0/24", Valid), s("203.0.113.0/24", NotFound)]
        );
        // Off again.
        let out = apply(&mut rib, ValidationChange::disabled());
        assert_eq!(
            rov_changes(&out),
            [(Valid, Disabled, 1), (NotFound, Disabled, 1)]
        );
        assert_eq!(
            states(&rib),
            [
                s("198.51.100.0/24", Disabled),
                s("203.0.113.0/24", Disabled)
            ]
        );
        // The best routes stayed the same, so the FIB hears nothing; the
        // changes are only logged.
        let (fib_tx, fib_rx) = sync_channel(4);
        let fib_tx = FibQueue::new(fib_tx);
        deliver(out, &PeerTable::default(), &fib_tx);
        assert!(fib_rx.try_recv().is_err());
        assert_eq!(describe_affected(&AffectedPrefixes::All), "all");
        assert_eq!(describe_affected(&AffectedPrefixes::from_vrps([gone])), "1");
    }

    #[test]
    fn a_change_of_state_that_takes_several_pages_is_kept_too() {
        let (tx, rx) = sync_channel(16);
        let (fib_tx, _fib_rx) = sync_channel(16);
        let mut rib = Rib::new(Asn(65_000));
        rib.set_page(1);
        spawn(
            rib,
            RibSettings::default(),
            rx,
            PeerTable::default(),
            fib_tx,
            Arc::default(),
            Feed::new(Asn(65_000), RouterId::new(1).unwrap()),
        );
        let nets = ["198.51.100.0/24", "203.0.113.0/24"];
        // Each is valid, and then neither is.
        let of = |asn| RibMsg::Validation(Box::new(all(&nets.map(|n| vrp(n, 24, asn)))));
        tx.send(up("192.0.2.1", 65_001, PeerKind::External))
            .unwrap();
        tx.send(of(65_001)).unwrap();
        tx.send(routes("192.0.2.1", 65_001, &nets)).unwrap();
        tx.send(of(64_496)).unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            let (reply, answer) = sync_channel(1);
            tx.send(RibMsg::Query(Box::new(RibQuery::Transitions), reply))
                .unwrap();
            let Ok(RibReply::Transitions(kept)) = answer.recv() else {
                panic!("no list");
            };
            let moved = |e: &crate::messages::Recorded| {
                let t = &e.transition;
                (t.prefix.to_string(), t.from, t.to)
            };
            let kept: Vec<_> = kept.entries.iter().map(moved).collect();
            if kept == nets.map(|n| (n.to_owned(), RovState::Valid, RovState::Invalid)) {
                return;
            }
            assert!(Instant::now() < until, "{kept:?}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn the_rib_thread_applies_validation_changes_in_order_with_updates() {
        // The thread itself: changes interleave with UPDATEs and queries
        // on one channel and take effect in the order they were sent.
        use RovState::{Disabled, Invalid, Valid};
        let (tx, rx) = sync_channel(16);
        let (fib_tx, fib_rx) = sync_channel(16);
        spawn(
            Rib::new(Asn(65_000)),
            RibSettings::default(),
            rx,
            PeerTable::default(),
            fib_tx,
            Arc::default(),
            Feed::new(Asn(65_000), RouterId::new(1).unwrap()),
        );
        let query = |tx: &SyncSender<RibMsg>| {
            let (reply, answer) = sync_channel(1);
            let q = RibQuery::Routes {
                family: V4,
                prefix: None,
                after: None,
                which: Which::Used,
            };
            tx.send(RibMsg::Query(Box::new(q), reply)).unwrap();
            match answer.recv_timeout(Duration::from_secs(10)) {
                Ok(RibReply::Routes(routes)) => routes
                    .iter()
                    .map(|r| (r.prefix.to_string(), r.rov))
                    .collect::<Vec<_>>(),
                other => panic!("expected routes, got {other:?}"),
            }
        };
        tx.send(up("192.0.2.1", 65_001, PeerKind::External))
            .unwrap();
        // Validation is on before the routes arrive: they get their state
        // as they arrive.
        tx.send(RibMsg::Validation(Box::new(all(&[
            vrp("198.51.100.0/24", 24, 65_001),
            vrp("203.0.113.0/24", 24, 64_496),
        ]))))
        .unwrap();
        tx.send(routes(
            "192.0.2.1",
            65_001,
            &["198.51.100.0/24", "203.0.113.0/24"],
        ))
        .unwrap();
        let s = |p: &str, rov| (p.to_owned(), rov);
        assert_eq!(
            query(&tx),
            [s("198.51.100.0/24", Valid), s("203.0.113.0/24", Invalid)]
        );
        tx.send(RibMsg::Validation(Box::new(ValidationChange::disabled())))
            .unwrap();
        assert_eq!(
            query(&tx),
            [
                s("198.51.100.0/24", Disabled),
                s("203.0.113.0/24", Disabled)
            ]
        );
        // Both routes reached the FIB, the invalid one too: a RIB acts on
        // no state until it is given an enforcement mode, which `wiring`
        // does from the `rpki` block. Turning validation off changed no
        // best route.
        let installed: Vec<_> = fib_rx
            .try_iter()
            .flat_map(|m| match m {
                FibMsg::Changes { changes, .. } => {
                    changes.into_iter().map(|c| c.prefix.to_string())
                }
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(installed, ["198.51.100.0/24", "203.0.113.0/24"]);
    }

    /// The line [`log_line`] writes, at the epoch.
    fn formatted(level: bgpfc_log::Level, msg: &str, values: &[(&'static str, String)]) -> String {
        let fields: Vec<bgpfc_log::Field<'_>> = values
            .iter()
            .map(|(k, v)| (*k, v as &dyn std::fmt::Display))
            .collect();
        bgpfc_log::format_line(std::time::UNIX_EPOCH, level, msg, &fields)
    }

    /// A change of the kernel's table is one line at info, however many
    /// next hops it moved, the first eight named as they are now; and at
    /// debug a line per next hop.
    #[test]
    fn next_hop_changes_are_one_line() {
        use bgpfc_rib::nexthop::{Hop, NextHopReport};
        let unresolved = |i: u8| NextHopReport {
            to: IpAddr::from([198, 51, 100, i]).into(),
            resolution: Resolution::Unresolved,
            interface: None,
            routes: 3,
            label: None,
        };
        let moved = NextHopReport {
            to: ip("10.255.7.30").into(),
            resolution: Resolution::Resolved {
                cost: 0,
                hop: Hop {
                    gateway: ip("10.99.7.1"),
                    oif: Some(4),
                    onlink: false,
                    encap: bgpfc_wire::encap::Encap::None,
                    source: None,
                    metric: None,
                },
                through: Some("10.255.7.30/32".parse().unwrap()),
            },
            interface: Some("v12b".to_owned()),
            routes: 1,
            label: None,
        };
        let mut r = NextHopsChanged {
            recosted: 0,
            resolved: 0,
            unresolved: 9,
            moved: 1,
            next_hops: vec![moved],
            shifts: Vec::new(),
            held: 27,
            released: 0,
            best_changed: 27,
        };
        r.next_hops.extend((1..10).map(unresolved));
        let written = |lines: &[Line]| -> Vec<String> {
            lines
                .iter()
                .map(|l| formatted(l.level, l.msg, &l.fields))
                .collect()
        };
        let lines = next_hop_lines(&r, false);
        assert_eq!(
            written(&lines),
            [
                "1970-01-01T00:00:00.000Z INFO  msg=\"rib: next hops changed\" resolved=0 \
              unresolved=9 moved=1 held=27 released=0 best_changed=27 \
              next_hops=\"10.255.7.30 via 10.99.7.1 dev v12b,198.51.100.1 unresolved,\
              198.51.100.2 unresolved,198.51.100.3 unresolved,198.51.100.4 unresolved,\
              198.51.100.5 unresolved,198.51.100.6 unresolved,198.51.100.7 unresolved,...\"\n"
            ]
        );
        r.recosted = 2;
        let line = &written(&next_hop_lines(&r, false))[0];
        assert!(
            line.contains("unresolved=9 moved=1 recosted=2 held=27"),
            "{line}"
        );
        r.recosted = 0;
        let lines = next_hop_lines(&r, true);
        assert_eq!(lines.len(), 11);
        assert_eq!(
            written(&lines[1..3]),
            [
                "1970-01-01T00:00:00.000Z DEBUG msg=\"rib: next hop changed\" \
                 next_hop=10.255.7.30 state=resolved gateway=10.99.7.1 oif=4 interface=v12b \
                 through=10.255.7.30/32 routes=1\n",
                "1970-01-01T00:00:00.000Z DEBUG msg=\"rib: next hop changed\" \
                 next_hop=198.51.100.1 state=unresolved routes=3\n",
            ]
        );
    }

    /// The kernel thread's request that the FIB check its routes reaches
    /// the FIB thread as it is, in its place among the RIB's changes.
    #[test]
    fn a_check_of_the_fib_goes_to_the_fib() {
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        let (fib, fib_rx) = sync_channel(4);
        let fib = FibQueue::new(fib);
        let mut out = Vec::new();
        super::handle(
            (&mut rib, None),
            &mut settings,
            &mut Transitions::default(),
            RibMsg::VerifyFib,
            Instant::now(),
            &fib,
            &mut out,
        );
        assert!(out.is_empty(), "{out:?}");
        let msgs: Vec<FibMsg> = fib_rx.try_iter().collect();
        assert_matches!(&msgs[..], [FibMsg::Verify]);
    }

    /// 192.0.2.0/24 connected on interface 2.
    fn connected_on_eth0() -> bgpfc_rib::nexthop::KernelRoute {
        use bgpfc_rib::nexthop::{KernelRoute, Via};
        KernelRoute {
            is_shared: false,
            protocol: 4,
            prefix: "192.0.2.0/24".parse().unwrap(),
            metric: 0,
            via: Via::Unicast {
                gateway: None,
                oif: 2,
                onlink: false,
                labels: bgpfc_wire::encap::Stack::default(),
            },
        }
    }

    /// A next hop on that network, as it resolves: itself on interface 2.
    /// What the kernel thread sends of the table of the RIB's routes.
    fn own(update: KernelUpdate) -> RibMsg {
        RibMsg::Kernel(KernelTable::Own, Box::new(update))
    }

    fn connected_hop(next_hop: &str) -> bgpfc_rib::nexthop::Hop {
        bgpfc_rib::nexthop::Hop {
            gateway: ip(next_hop),
            oif: Some(2),
            onlink: false,
            encap: bgpfc_wire::encap::Encap::None,
            source: None,
            metric: None,
        }
    }

    /// The kernel thread's table and changes go to the RIB as they come
    /// (RFC 4271 §9.1.2): a route whose next hop the table resolves goes
    /// to the FIB through the interface it is reached on; when the
    /// connected network goes, it is held, after one line that counts it,
    /// and leaves the FIB; when it comes back, so does the route.
    #[test]
    fn the_kernels_table_resolves_and_holds_routes() {
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        let connected = connected_on_eth0();
        let table = KernelUpdate::Table {
            faults: Vec::new(),
            networks: Vec::new(),
            link_locals: Vec::new(),
            addresses: Vec::new(),
            routes: vec![connected],
            links: vec![(2, "eth0".to_owned())],
        };
        assert_eq!(
            kernel_update(&table),
            [("table", "1".to_owned()), ("links", "1".to_owned())]
        );
        let out = handle(&mut rib, &mut settings, own(table), now);
        assert!(out.is_empty(), "{out:?}");
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.1", 65_001, PeerKind::External),
            now,
        );
        let out = handle(
            &mut rib,
            &mut settings,
            routes("192.0.2.1", 65_001, &["198.51.100.0/24"]),
            now,
        );
        let hop = bgpfc_rib::Hops::One(connected_hop("192.0.2.1"));
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::Fib(c) if c.next_hop.as_ref() == Some(&hop))),
            "{out:?}"
        );
        let gone = KernelUpdate::Changes(vec![KernelChange::Gone {
            prefix: connected.prefix,
            metric: 0,
        }]);
        assert_eq!(
            kernel_update(&gone),
            [
                ("routes", "0".to_owned()),
                ("gone", "1".to_owned()),
                ("links", "0".to_owned()),
                ("links_gone", "0".to_owned()),
            ]
        );
        let out = handle(&mut rib, &mut settings, own(gone), now);
        assert_matches!(&out[0], Output::NextHops(r) if r.unresolved == 1 && r.held == 1, "{out:?}");
        assert!(
            out.iter().any(|o| matches!(
                o,
                Output::Fib(c) if c.next_hop.is_none() && c.previous.as_ref() == Some(&hop)
            )),
            "{out:?}"
        );
        assert_eq!(rib.peer_stats(ip("192.0.2.1")).unwrap().held, [(V4, 1)]);
        let back = KernelUpdate::Changes(vec![KernelChange::Route(connected)]);
        let out = handle(&mut rib, &mut settings, own(back), now);
        assert_matches!(&out[0], Output::NextHops(r) if r.resolved == 1 && r.released == 1, "{out:?}");
        assert!(
            out.iter().any(|o| matches!(
                o,
                Output::Fib(c) if c.next_hop.as_ref() == Some(&hop) && c.previous.is_none()
            )),
            "{out:?}"
        );
        // `show nexthops` asks the RIB thread: the next hop, what it
        // resolves through, and the routes of the kernel's table.
        let RibReply::NextHops(report) = answer(&rib, &Transitions::default(), &RibQuery::NextHops)
        else {
            panic!("expected next hops");
        };
        assert_eq!(report.kernel_routes, Some(1));
        assert_eq!(
            report.next_hops,
            [bgpfc_rib::nexthop::NextHopReport {
                to: ip("192.0.2.1").into(),
                resolution: Resolution::Resolved {
                    cost: 0,
                    hop: connected_hop("192.0.2.1"),
                    through: Some(connected.prefix),
                },
                interface: Some("eth0".to_owned()),
                routes: 1,
                label: None,
            }]
        );
    }

    /// A switch to install mode reconciles the FIB against the RIB's
    /// routes through the hops they resolve to, interface included, as
    /// `show fib` lists what the RIB wants.
    #[test]
    fn the_reconcile_and_show_fib_carry_the_interface() {
        use bgpfc_rib::nexthop::{KernelRoute, Via};
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        let table = KernelUpdate::Table {
            faults: Vec::new(),
            networks: Vec::new(),
            link_locals: Vec::new(),
            addresses: Vec::new(),
            routes: vec![KernelRoute {
                is_shared: false,
                protocol: 4,
                prefix: "192.0.2.0/24".parse().unwrap(),
                metric: 0,
                via: Via::Unicast {
                    gateway: None,
                    oif: 7,
                    onlink: false,
                    labels: bgpfc_wire::encap::Stack::default(),
                },
            }],
            links: vec![(7, "v7".to_owned())],
        };
        handle(&mut rib, &mut settings, own(table), now);
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.1", 65_001, PeerKind::External),
            now,
        );
        handle(
            &mut rib,
            &mut settings,
            routes("192.0.2.1", 65_001, &["198.51.100.0/24"]),
            now,
        );
        let want = vec![(
            "198.51.100.0/24".parse().unwrap(),
            bgpfc_fib::Hops::One(bgpfc_fib::Hop {
                gateway: ip("192.0.2.1"),
                oif: Some(7),
                onlink: false,
                encap: bgpfc_wire::encap::Encap::None,
                source: None,
                metric: None,
            }),
        )];
        let (fib, fib_rx) = sync_channel(8);
        let fib = FibQueue::new(fib);
        let (reply, _) = sync_channel(1);
        fib_mode(&rib, &fib, bgpfc_fib::Mode::Install, reply);
        let msgs: Vec<FibMsg> = fib_rx.try_iter().collect();
        assert_matches!(&msgs[..], [
                FibMsg::SetMode(bgpfc_fib::Mode::Install),
                FibMsg::ReconcileFamily(_, None),
                FibMsg::Reconcile(_, routes),
                FibMsg::ReconcileEnd(_, _),
            ] if *routes == want);
        let answer = answer(
            &rib,
            &Transitions::default(),
            &RibQuery::FibRoutes { after: None },
        );
        assert_matches!(&answer, RibReply::FibRoutes(routes) if *routes == want);
    }

    /// The FIB thread logs a line per input (`crate::fib`, "Logging"):
    /// an input's changes go in batches of [`FIB_BATCH`] at most, all but
    /// the last marked `more`, and one that filled its last batch exactly
    /// ends with an empty one.
    #[test]
    fn the_last_fib_batch_of_an_input_is_marked() {
        let change = |i: usize| {
            Output::Fib(FibChange {
                family: V4,
                prefix: format!("10.{}.{}.0/24", i / 256, i % 256).parse().unwrap(),
                next_hop: Some(bgpfc_rib::Hops::One(bgpfc_rib::nexthop::Hop {
                    gateway: ip("192.0.2.1"),
                    oif: None,
                    onlink: false,
                    encap: bgpfc_wire::encap::Encap::None,
                    source: None,
                    metric: None,
                })),
                previous: None,
            })
        };
        for (n, want) in [
            (0, vec![]),
            (1, vec![(1, false)]),
            (FIB_BATCH - 1, vec![(FIB_BATCH - 1, false)]),
            (FIB_BATCH, vec![(FIB_BATCH, true), (0, false)]),
            (
                2 * FIB_BATCH + 3,
                vec![(FIB_BATCH, true), (FIB_BATCH, true), (3, false)],
            ),
        ] {
            let (fib_tx, fib_rx) = sync_channel(8);
            let fib_tx = FibQueue::new(fib_tx);
            deliver((0..n).map(change).collect(), &PeerTable::default(), &fib_tx);
            let batches: Vec<(usize, bool)> = fib_rx
                .try_iter()
                .map(|m| match m {
                    FibMsg::Changes { changes, more } => (changes.len(), more),
                    other => panic!("unexpected {other:?}"),
                })
                .collect();
            assert_eq!(batches, want, "{n} changes");
        }
        // The next input starts afresh.
        let (fib_tx, fib_rx) = sync_channel(8);
        let fib_tx = FibQueue::new(fib_tx);
        let peers = PeerTable::default();
        let mut out = Deliver::new(&peers, &fib_tx, &RibSettings::default());
        for i in 0..FIB_BATCH {
            out.put(change(i));
        }
        out.flush();
        out.flush();
        out.put(change(0));
        out.flush();
        let batches: Vec<(usize, bool)> = fib_rx
            .try_iter()
            .map(|m| match m {
                FibMsg::Changes { changes, more } => (changes.len(), more),
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(batches, [(FIB_BATCH, true), (0, false), (1, false)]);
    }

    #[test]
    fn a_validation_change_is_one_info_line_however_many_routes_it_moved() {
        let line =
            |r: &Revalidation| formatted(bgpfc_log::Level::Info, REVALIDATED, &revalidated(r));
        let p = |s: &str| -> Prefix { s.parse().unwrap() };
        // A full table turned on: counts, and the first destinations.
        let sample: Vec<Prefix> = (0..8).map(|i| p(&format!("1.0.{i}.0/24"))).collect();
        let on = Revalidation {
            routes: 1_250_000,
            changes: vec![
                (RovState::Disabled, RovState::Valid, 600_000),
                (RovState::Disabled, RovState::Invalid, 50_000),
                (RovState::Disabled, RovState::NotFound, 600_000),
            ],
            destinations: 1_000_000,
            sample,
            best_changed: 2,
            ..Default::default()
        };
        assert_eq!(
            line(&on),
            "1970-01-01T00:00:00.000Z INFO  msg=\"rib: validation states changed\" \
             routes=1250000 changed=1250000 \
             changes=disabled->valid:600000,disabled->invalid:50000,disabled->not-found:600000 \
             destinations=1000000 \
             prefixes=1.0.0.0/24,1.0.1.0/24,1.0.2.0/24,1.0.3.0/24,1.0.4.0/24,1.0.5.0/24,\
             1.0.6.0/24,1.0.7.0/24,... best_changed=2 held=0 released=0 \
             logged=0 unlogged=0\n"
        );
        // A small delta: every destination named.
        let delta = Revalidation {
            routes: 3,
            changes: vec![(RovState::NotFound, RovState::Invalid, 2)],
            destinations: 1,
            sample: vec![p("2001:db8::/32")],
            best_changed: 0,
            ..Default::default()
        };
        assert_eq!(
            line(&delta),
            "1970-01-01T00:00:00.000Z INFO  msg=\"rib: validation states changed\" \
             routes=3 changed=2 changes=not-found->invalid:2 destinations=1 \
             prefixes=2001:db8::/32 best_changed=0 held=0 released=0 logged=0 unlogged=0\n"
        );
        // Under drop-invalid the two invalid routes were taken out of use
        // and a third put back (RFC 6811 §5): the same line, counted.
        let enforced = Revalidation {
            changes: vec![
                (RovState::NotFound, RovState::Invalid, 2),
                (RovState::Invalid, RovState::Valid, 1),
            ],
            held: 2,
            released: 1,
            best_changed: 1,
            ..delta
        };
        assert_eq!(
            line(&enforced),
            "1970-01-01T00:00:00.000Z INFO  msg=\"rib: validation states changed\" \
             routes=3 changed=3 changes=not-found->invalid:2,invalid->valid:1 destinations=1 \
             prefixes=2001:db8::/32 best_changed=1 held=2 released=1 logged=0 unlogged=0\n"
        );
        assert_eq!(listed(&[], 0), "");
    }

    #[test]
    fn set_enforcement_message_rejudges_and_logs_one_line() {
        // A reload's new mode through the channel (RFC 6811 §5): every
        // route judged again, one report first, then what changed.
        use bgpfc_rib::Enforcement;
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.1", 65_001, PeerKind::External),
            now,
        );
        let msg = routes("192.0.2.1", 65_001, &["198.51.100.0/24", "203.0.113.0/24"]);
        handle(&mut rib, &mut settings, msg, now);
        let on = all(&[vrp("203.0.113.0/24", 24, 64_496)]);
        handle(
            &mut rib,
            &mut settings,
            RibMsg::Validation(Box::new(on)),
            now,
        );
        let (tx, rx) = sync_channel(4);
        let mut send = |rib: &mut Rib, mode| {
            tx.send(RibMsg::SetEnforcement(mode)).unwrap();
            handle(rib, &mut settings, rx.try_recv().unwrap(), now)
        };
        let out = send(&mut rib, Enforcement::DropInvalid);
        let reports: Vec<&bgpfc_rib::Rejudged> = out
            .iter()
            .filter_map(|o| match o {
                Output::Enforcement(r) => Some(r),
                _ => None,
            })
            .collect();
        assert_eq!(reports.len(), 1, "{out:?}");
        assert_matches!(out[0], Output::Enforcement(_), "{out:?}");
        assert_eq!(
            formatted(
                bgpfc_log::Level::Info,
                ENFORCEMENT_CHANGED,
                &rejudged(reports[0])
            ),
            "1970-01-01T00:00:00.000Z INFO  msg=\"rib: rpki enforcement changed\" \
             from=off to=drop-invalid routes=2 held=1 released=0 best_changed=1\n"
        );
        assert_matches!(&out[1..], [Output::Fib(c)] if c.prefix.to_string() == "203.0.113.0/24", "{out:?}");
        assert_eq!(rib.enforcement(), Enforcement::DropInvalid);
        // The same mode again: nothing to do, nothing logged.
        assert_eq!(send(&mut rib, Enforcement::DropInvalid), vec![]);
        // prefer-valid uses the invalid route again, last in rank.
        let out = send(&mut rib, Enforcement::PreferValid);
        assert_matches!(&out[..], [Output::Enforcement(r), Output::Fib(_)] if r.released == 1);
    }

    #[test]
    fn aspa_changes_are_logged_with_the_moves_of_verdicts() {
        use bgpfc_rib::{AspaMode, AspaState};
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        // A reload's new mode through the channel reaches the RIB, and the
        // same one again does nothing.
        let mode = || RibMsg::SetAspa(AspaMode::Monitor);
        let out = handle(&mut rib, &mut settings, mode(), now);
        assert_matches!(out[..], [Output::Aspa(_)]);
        assert_eq!(rib.aspa(), AspaMode::Monitor);
        assert_eq!(handle(&mut rib, &mut settings, mode(), now), vec![]);
        let report = AspaRejudged {
            from: AspaMode::Monitor,
            to: AspaMode::DropInvalid,
            routes: 9,
            changes: Vec::new(),
            held: 3,
            released: 0,
            best_changed: 2,
        };
        assert_eq!(
            formatted(Level::Info, ASPA_CHANGED, &aspa_rejudged(&report)),
            "1970-01-01T00:00:00.000Z INFO  msg=\"rib: rpki aspa changed\" from=monitor \
             to=drop-invalid routes=9 changes=\"\" held=3 released=0 best_changed=2\n"
        );
        // New records move verdicts and no RFC 6811 state: the same line
        // as for VRPs, with the moves at its end.
        let r = Revalidation {
            routes: 5,
            changes: Vec::new(),
            aspa: vec![
                (AspaState::Unknown, AspaState::Valid, 2),
                (AspaState::Unknown, AspaState::Invalid, 1),
            ],
            destinations: 3,
            sample: Vec::new(),
            best_changed: 0,
            held: 0,
            released: 0,
            transitions: Vec::new(),
            unlisted: 0,
        };
        let line = formatted(Level::Info, REVALIDATED, &revalidated(&r));
        assert!(
            line.ends_with(" unlogged=0 aspa=unknown->valid:2,unknown->invalid:1\n"),
            "{line}"
        );
    }

    #[test]
    fn an_enforcement_change_is_one_info_line() {
        // RFC 6811 §5: the operator's mode applied to routes the RIB
        // holds. Validation on, then the mode: the invalid route of two is
        // held under drop-invalid, the destination losing its only route.
        use bgpfc_rib::Enforcement;
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.1", 65_001, PeerKind::External),
            now,
        );
        let msg = routes("192.0.2.1", 65_001, &["198.51.100.0/24", "203.0.113.0/24"]);
        handle(&mut rib, &mut settings, msg, now);
        let on = all(&[
            vrp("198.51.100.0/24", 24, 65_001),
            vrp("203.0.113.0/24", 24, 64_496),
        ]);
        handle(
            &mut rib,
            &mut settings,
            RibMsg::Validation(Box::new(on)),
            now,
        );
        let mut out = Vec::new();
        rib.set_enforcement(Enforcement::DropInvalid, now, &mut out);
        let Some(Output::Enforcement(r)) = out.first() else {
            panic!("{out:?}");
        };
        assert_eq!(
            formatted(bgpfc_log::Level::Info, ENFORCEMENT_CHANGED, &rejudged(r)),
            "1970-01-01T00:00:00.000Z INFO  msg=\"rib: rpki enforcement changed\" \
             from=off to=drop-invalid routes=2 held=1 released=0 best_changed=1\n"
        );
        // The withdrawn destination reaches the FIB after the line.
        let (fib_tx, fib_rx) = sync_channel(4);
        let fib_tx = FibQueue::new(fib_tx);
        deliver(out, &PeerTable::default(), &fib_tx);
        match fib_rx.try_recv() {
            Ok(FibMsg::Changes { changes: c, more }) => {
                assert!(!more);
                assert_eq!(c.len(), 1);
                assert_eq!(c[0].prefix.to_string(), "203.0.113.0/24");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            states(&rib),
            [("198.51.100.0/24".to_owned(), RovState::Valid)]
        );
        // And back: released, the route used again with no UPDATE.
        let mut out = Vec::new();
        rib.set_enforcement(Enforcement::Off, now, &mut out);
        let Some(Output::Enforcement(r)) = out.first() else {
            panic!("{out:?}");
        };
        assert_eq!(
            rejudged(r).map(|(_, v)| v),
            ["drop-invalid", "off", "2", "0", "1", "1"].map(str::to_owned)
        );
        assert_eq!(states(&rib).len(), 2);
    }

    #[test]
    fn a_startup_message_is_one_info_line() {
        // RFC 6811 §2: with no validation data yet, every route is
        // `disabled`; `startup hold` through the channel holds both, and
        // `accept` uses them again, each change in one line.
        use bgpfc_rib::Startup;
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.1", 65_001, PeerKind::External),
            now,
        );
        let msg = routes("192.0.2.1", 65_001, &["198.51.100.0/24", "203.0.113.0/24"]);
        handle(&mut rib, &mut settings, msg, now);
        let out = handle(
            &mut rib,
            &mut settings,
            RibMsg::SetStartup(Startup::Hold),
            now,
        );
        let Some(Output::Startup(r)) = out.first() else {
            panic!("{out:?}");
        };
        assert_eq!(
            formatted(bgpfc_log::Level::Info, STARTUP_CHANGED, &startup_changed(r)),
            "1970-01-01T00:00:00.000Z INFO  msg=\"rib: rpki startup changed\" \
             from=accept to=hold routes=2 held=2 released=0 best_changed=2\n"
        );
        // Both destinations lose their only route, after the line.
        let (fib_tx, fib_rx) = sync_channel(4);
        let fib_tx = FibQueue::new(fib_tx);
        deliver(out, &PeerTable::default(), &fib_tx);
        match fib_rx.try_recv() {
            Ok(FibMsg::Changes { changes: c, more }) => {
                assert!(!more);
                assert_eq!(c.len(), 2);
                assert!(c.iter().all(|c| c.next_hop.is_none()), "{c:?}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(states(&rib), []);
        // The same setting again: nothing to do, nothing logged.
        let again = RibMsg::SetStartup(Startup::Hold);
        assert_eq!(handle(&mut rib, &mut settings, again, now), vec![]);
        let out = handle(
            &mut rib,
            &mut settings,
            RibMsg::SetStartup(Startup::Accept),
            now,
        );
        let Some(Output::Startup(r)) = out.first() else {
            panic!("{out:?}");
        };
        assert_eq!(
            startup_changed(r).map(|(_, v)| v),
            ["hold", "accept", "2", "0", "2", "2"].map(str::to_owned)
        );
        assert_eq!(states(&rib).len(), 2);
    }

    /// The lines of `lines` as the log writes them, at the epoch.
    fn written(lines: &[Line]) -> Vec<String> {
        lines
            .iter()
            .map(|l| formatted(l.level, l.msg, &l.fields))
            .collect()
    }

    #[test]
    fn a_small_change_logs_a_line_per_route_after_the_summary() {
        // Issue #59: each route a VRP change moved among valid, invalid
        // and not-found, with its time, after the summary of the change.
        // Under drop-invalid one route becomes Invalid and is held, the
        // other leaves Invalid and is used again.
        use bgpfc_rib::Enforcement;
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        rib.set_enforcement(Enforcement::DropInvalid, now, &mut Vec::new());
        let mut settings = RibSettings::default();
        let mut kept = Transitions::default();
        handle(
            &mut rib,
            &mut settings,
            up("192.0.2.1", 65_001, PeerKind::External),
            now,
        );
        let msg = routes("192.0.2.1", 65_001, &["198.51.100.0/24", "203.0.113.0/24"]);
        handle(&mut rib, &mut settings, msg, now);
        let mut apply = |rib: &mut Rib, change| {
            handle_with(
                rib,
                &mut settings,
                &mut kept,
                RibMsg::Validation(Box::new(change)),
                now,
            )
        };
        // Validation switched on: disabled->X, counted and not listed.
        let theirs = vrp("203.0.113.0/24", 24, 64_496);
        let ours = vrp("198.51.100.0/24", 24, 65_001);
        let out = apply(&mut rib, all(&[ours, theirs]));
        let Some(Output::Revalidated(r)) = out.first() else {
            panic!("{out:?}");
        };
        assert_eq!(written(&revalidation_lines(r, true)).len(), 1);
        // The VRPs trade places.
        let change = ValidationChange {
            keys: false,
            source: std::sync::Arc::new(
                [
                    vrp("198.51.100.0/24", 24, 64_496),
                    vrp("203.0.113.0/24", 24, 65_001),
                ]
                .into_iter()
                .collect::<bgpfc_rpki::VrpSet>(),
            ),
            affected: AffectedPrefixes::from_vrps([ours, theirs]),
            aspa: false,
        };
        let out = apply(&mut rib, change);
        let Some(Output::Revalidated(r)) = out.first() else {
            panic!("{out:?}");
        };
        assert_eq!(
            written(&revalidation_lines(r, false)),
            [
                "1970-01-01T00:00:00.000Z INFO  msg=\"rib: validation states changed\" \
                 routes=2 changed=2 changes=valid->invalid:1,invalid->valid:1 \
                 destinations=2 prefixes=198.51.100.0/24,203.0.113.0/24 best_changed=2 \
                 held=1 released=1 logged=2 unlogged=0\n",
                "1970-01-01T00:00:00.000Z INFO  msg=\"rib: route validation state changed\" \
                 prefix=198.51.100.0/24 peer=192.0.2.1 origin=AS65001 from=valid to=invalid \
                 route=held by=enforcement\n",
                "1970-01-01T00:00:00.000Z INFO  msg=\"rib: route validation state changed\" \
                 prefix=203.0.113.0/24 peer=192.0.2.1 origin=AS65001 from=invalid to=valid \
                 route=best\n",
            ]
        );
        // Nothing more at debug: every listed move has its info line.
        assert_eq!(revalidation_lines(r, true), revalidation_lines(r, false));
        // Both kept, with the moment the change was applied.
        let report = kept.report();
        assert_eq!((report.capacity, report.unrecorded), (KEPT, 0));
        let moved: Vec<_> = report
            .entries
            .iter()
            .map(|e| {
                assert_eq!(e.when, now);
                (
                    e.transition.prefix.to_string(),
                    e.transition.from,
                    e.transition.to,
                    e.transition.route,
                )
            })
            .collect();
        assert_eq!(
            moved,
            [
                (
                    "198.51.100.0/24".to_owned(),
                    RovState::Valid,
                    RovState::Invalid,
                    RouteStatus::Held(bgpfc_rib::Held::Enforcement)
                ),
                (
                    "203.0.113.0/24".to_owned(),
                    RovState::Invalid,
                    RovState::Valid,
                    RouteStatus::Best
                ),
            ]
        );
    }

    /// `n` routes of AS 65001 from 192.0.2.1 moved from valid to invalid,
    /// the i-th to 10.x.y.0/24 for i = 256 x + y, starting at `first`.
    fn moved(first: usize, n: usize) -> Vec<Transition> {
        (first..first + n)
            .map(|i| {
                let [_, _, x, y] = u32::try_from(i).unwrap().to_be_bytes();
                Transition {
                    family: V4,
                    prefix: format!("10.{x}.{y}.0/24").parse().unwrap(),
                    peer: ip("192.0.2.1"),
                    origin: bgpfc_rpki::RouteOrigin::As(Asn(65_001)),
                    from: RovState::Valid,
                    to: RovState::Invalid,
                    route: RouteStatus::Candidate,
                }
            })
            .collect()
    }

    #[test]
    fn a_large_change_logs_a_hundred_lines_and_counts_the_rest() {
        // A change that moves more routes than the RIB lists: the first
        // LOGGED at info, the rest listed at debug, the others counted.
        let r = Revalidation {
            routes: 2000,
            changes: vec![(RovState::Valid, RovState::Invalid, 2000)],
            destinations: 2000,
            transitions: moved(0, Revalidation::LISTED),
            unlisted: 2000 - Revalidation::LISTED,
            ..Default::default()
        };
        let info = revalidation_lines(&r, false);
        assert_eq!(info.len(), 1 + LOGGED);
        assert!(info.iter().all(|l| l.level == Level::Info));
        let summary = &written(&info)[0];
        assert!(
            summary.ends_with(" logged=100 unlogged=1900\n"),
            "{summary}"
        );
        assert!(
            written(&info)[LOGGED].contains(" prefix=10.0.99.0/24 "),
            "{:?}",
            info[LOGGED]
        );
        // At debug, the rest of those listed, after them.
        let all = revalidation_lines(&r, true);
        assert_eq!(all.len(), 1 + Revalidation::LISTED);
        assert_eq!(all[..=LOGGED], info[..]);
        assert!(all[LOGGED + 1..].iter().all(|l| l.level == Level::Debug));
        assert_eq!(
            written(&all).last().map(String::as_str),
            Some(
                "1970-01-01T00:00:00.000Z DEBUG msg=\"rib: route validation state changed\" \
                 prefix=10.3.255.0/24 peer=192.0.2.1 origin=AS65001 from=valid to=invalid \
                 route=candidate\n"
            )
        );
        // A route dropped by the change, which import policy rejects in
        // every state, is not listed but counted.
        let dropped = Revalidation {
            transitions: moved(0, 3),
            unlisted: 1,
            ..Default::default()
        };
        assert!(
            written(&revalidation_lines(&dropped, true))[0].ends_with(" logged=3 unlogged=1\n")
        );
        // A route without an origin, as RFC 6811 §2 has NONE.
        let mut none = moved(0, 1);
        none[0].origin = bgpfc_rpki::RouteOrigin::None;
        none[0].route = RouteStatus::Held(bgpfc_rib::Held::Policy);
        let fields = transition(&none[0]);
        assert_eq!(fields[2], ("origin", "none".to_owned()));
        assert_eq!(
            fields[5..],
            [("route", "held".to_owned()), ("by", "policy".to_owned())]
        );
    }

    /// A route as `answer` lists it: prefix, peer, best, the looked-up
    /// state, the one set, and why it is held.
    type Listed = (
        String,
        String,
        bool,
        RovState,
        Option<RovState>,
        Option<bgpfc_rib::Held>,
    );

    /// What `answer` says to a routes query.
    fn listed_routes(rib: &Rib, q: &RibQuery) -> Vec<Listed> {
        match answer(rib, &Transitions::default(), q) {
            RibReply::Routes(routes) => routes
                .iter()
                .map(|r| {
                    (
                        r.prefix.to_string(),
                        r.peer.to_string(),
                        r.best,
                        r.rov,
                        r.rov_set,
                        r.held,
                    )
                })
                .collect(),
            other => panic!("asked for routes, got {other:?}"),
        }
    }

    /// A RIB under drop-invalid with VRPs for AS 64496 alone, and routes:
    /// 192.0.2.1 (AS 65001) to two prefixes, both Invalid and held;
    /// 192.0.2.2 (AS 64496) to 203.0.113.0/24, Valid; 192.0.2.3 (AS
    /// 65003) to 198.51.100.0/24, Invalid, which import policy sets valid
    /// (RFC 6811 §3).
    fn held_routes() -> Rib {
        use bgpfc_rib::Enforcement;
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.254; local-as 65000;
             policy IN {
                 term pin { match neighbor 192.0.2.3; set rpki valid; action accept; }
                 term all { action accept; }
             }
             policy OUT { term all { action accept; } }
             neighbor 192.0.2.1 { remote-as 65001; import IN; export OUT; }
             neighbor 192.0.2.2 { remote-as 64496; import IN; export OUT; }
             neighbor 192.0.2.3 { remote-as 65003; import IN; export OUT; }",
        )
        .unwrap();
        let engine = bgpfc_policy::Engine::new(&cfg).unwrap();
        let now = Instant::now();
        let mut rib = Rib::with_policies(Asn(65_000), Box::new(engine));
        rib.set_enforcement(Enforcement::DropInvalid, now, &mut Vec::new());
        let mut settings = RibSettings::default();
        let on = all(&[
            vrp("203.0.113.0/24", 24, 64_496),
            vrp("198.51.100.0/24", 24, 64_496),
        ]);
        handle(
            &mut rib,
            &mut settings,
            RibMsg::Validation(Box::new(on)),
            now,
        );
        let both: &[&str] = &["198.51.100.0/24", "203.0.113.0/24"];
        for (peer, peer_as, prefixes) in [
            ("192.0.2.1", 65_001, both),
            ("192.0.2.2", 64_496, &both[1..]),
            ("192.0.2.3", 65_003, &both[..1]),
        ] {
            let msg = up(peer, peer_as, PeerKind::External);
            handle(&mut rib, &mut settings, msg, now);
            handle(
                &mut rib,
                &mut settings,
                routes(peer, peer_as, prefixes),
                now,
            );
        }
        rib
    }

    /// RFC 8893 §3: `match rpki` in an export policy is about the route as
    /// the terms before it have made it.
    #[test]
    fn export_policy_validates_what_leaves() {
        use bgpfc_rpki::{AffectedPrefixes, ValidationChange, Vrp, VrpSet};
        const CHECK: &str = "term check { match rpki invalid; action reject; }";
        const STRIP: &str = "term strip { set as-path remove-private all; action next; }";
        let net = "192.0.2.0/24".parse().unwrap();
        for (terms, sent) in [([CHECK, STRIP], true), ([STRIP, CHECK], false)] {
            let cfg = bgpfc_config::parse_str(
                "t",
                &format!(
                    "router-id 192.0.2.1; local-as 65000;
                     policy OWN {{ term a {{ set as-path prepend 64512; action accept; }} }}
                     policy OUT {{ {} {} term all {{ action accept; }} }}
                     originate {{ policy OWN; 192.0.2.0/24; }}
                     neighbor 10.0.0.2 {{ remote-as 1001; import OWN; export OUT; }}",
                    terms[0], terms[1]
                ),
            )
            .unwrap();
            let engine = bgpfc_policy::Engine::new(&cfg).unwrap();
            let mut rib = crate::wiring::rib(&cfg, Box::new(engine));
            let none = &mut Vec::new();
            let mut set = VrpSet::new();
            set.insert(Vrp::new(net, 24, Asn(64_512)).unwrap());
            let change = ValidationChange {
                keys: false,
                source: std::sync::Arc::new(set),
                affected: AffectedPrefixes::All,
                aspa: false,
            };
            rib.validation_changed(change, Instant::now(), none);
            rib.set_origination(crate::wiring::origination(&cfg), Instant::now(), none);
            // Judged as it came, before policy put 64512 in its path.
            assert_eq!(rib.routes(V4, net)[0].rov, RovState::Invalid);
            let to = ip("10.0.0.2");
            let session = session(1001, PeerKind::External);
            let info = peer_info(to, ip("10.0.0.254"), &session, Duration::ZERO);
            rib.peer_up(info, Instant::now(), none);
            assert_eq!(
                rib.refused_after(to, V4, None).count() == 0,
                sent,
                "{terms:?}"
            );
        }
    }

    #[test]
    fn routes_query_lists_held_routes() {
        // RFC 6811 §2: under drop-invalid the Adj-RIB-In keeps the Invalid
        // route, which `show routes PREFIX` lists after the candidates and
        // `show routes held` alone; an import policy that sets the state
        // (RFC 6811 §3) shows it beside the one looked up.
        use RovState::{Invalid, Valid};
        let rib = held_routes();
        let query = |prefix: Option<&str>, held: bool| RibQuery::Routes {
            family: V4,
            prefix: prefix.map(|p| p.parse().unwrap()),
            after: None,
            which: if held { Which::Held } else { Which::Used },
        };
        let r = |p: &str, peer: &str, best, rov, set, held| {
            (p.to_owned(), peer.to_owned(), best, rov, set, held)
        };
        let by = Some(bgpfc_rib::Held::Enforcement);
        // Every route to a destination: the best, then the held one.
        assert_eq!(
            listed_routes(&rib, &query(Some("203.0.113.0/24"), false)),
            [
                r("203.0.113.0/24", "192.0.2.2", true, Valid, None, None),
                r("203.0.113.0/24", "192.0.2.1", false, Invalid, None, by),
            ]
        );
        // Import policy set valid on the route from 192.0.2.3, which is
        // used, and best; 192.0.2.1's own is held.
        assert_eq!(
            listed_routes(&rib, &query(Some("198.51.100.0/24"), false)),
            [
                r(
                    "198.51.100.0/24",
                    "192.0.2.3",
                    true,
                    Invalid,
                    Some(Valid),
                    None
                ),
                r("198.51.100.0/24", "192.0.2.1", false, Invalid, None, by),
            ]
        );
        // Only the held: of the destination, and of the family.
        assert_eq!(
            listed_routes(&rib, &query(Some("203.0.113.0/24"), true)),
            [r("203.0.113.0/24", "192.0.2.1", false, Invalid, None, by)]
        );
        let held = [
            r("198.51.100.0/24", "192.0.2.1", false, Invalid, None, by),
            r("203.0.113.0/24", "192.0.2.1", false, Invalid, None, by),
        ];
        assert_eq!(listed_routes(&rib, &query(None, true)), held);
        // The next page starts after a destination.
        let after = RibQuery::Routes {
            family: V4,
            prefix: None,
            after: Some("198.51.100.0/24".parse().unwrap()),
            which: Which::Held,
        };
        assert_eq!(listed_routes(&rib, &after), held[1..]);
        // The Loc-RIB has the best routes only.
        assert_eq!(
            listed_routes(&rib, &query(None, false)),
            [
                r(
                    "198.51.100.0/24",
                    "192.0.2.3",
                    true,
                    Invalid,
                    Some(Valid),
                    None
                ),
                r("203.0.113.0/24", "192.0.2.2", true, Valid, None, None),
            ]
        );
        assert_eq!(listed_routes(&rib, &query(Some("192.0.2.0/24"), false)), []);
    }

    #[test]
    fn a_page_of_held_routes_ends_between_destinations() {
        // `show routes held` takes the routes a page at a time, each page
        // after the last prefix of the one before: one that ended inside
        // a destination would lose the rest of its routes.
        use bgpfc_rib::Enforcement;
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        rib.set_enforcement(Enforcement::DropInvalid, now, &mut Vec::new());
        let mut settings = RibSettings::default();
        let on = all(&[vrp("10.0.0.0/8", 24, 64_496)]);
        handle(
            &mut rib,
            &mut settings,
            RibMsg::Validation(Box::new(on)),
            now,
        );
        // One route to the first destination, two to each of the others:
        // the page reaches PAGE inside a destination.
        let prefixes: Vec<String> = (0..=PAGE / 2 + 1)
            .map(|i| {
                let [_, _, x, y] = u32::try_from(i).unwrap().to_be_bytes();
                format!("10.{x}.{y}.0/24")
            })
            .collect();
        let all_of: Vec<&str> = prefixes.iter().map(String::as_str).collect();
        for (peer, peer_as, sent) in [
            ("192.0.2.1", 65_001, &all_of[..]),
            ("192.0.2.2", 65_002, &all_of[1..]),
        ] {
            handle(
                &mut rib,
                &mut settings,
                up(peer, peer_as, PeerKind::External),
                now,
            );
            handle(&mut rib, &mut settings, routes(peer, peer_as, sent), now);
        }
        let page = |after: Option<&str>| {
            let q = RibQuery::Routes {
                family: V4,
                prefix: None,
                after: after.map(|p| p.parse().unwrap()),
                which: Which::Held,
            };
            listed_routes(&rib, &q)
        };
        let first = page(None);
        // 1 + 2 * 2047 routes, then both of the next destination's.
        assert_eq!(first.len(), PAGE + 1);
        let last = &prefixes[PAGE / 2];
        assert_eq!(first[PAGE - 1].0, *last);
        assert_eq!(first[PAGE].0, *last);
        let second = page(Some(last));
        assert_eq!(
            second
                .iter()
                .map(|r| (r.0.as_str(), r.1.as_str()))
                .collect::<Vec<_>>(),
            [
                (prefixes[PAGE / 2 + 1].as_str(), "192.0.2.1"),
                (prefixes[PAGE / 2 + 1].as_str(), "192.0.2.2")
            ]
        );
    }

    #[test]
    fn the_transition_ring_keeps_the_latest_1024() {
        let now = Instant::now();
        let at = std::time::UNIX_EPOCH + Duration::from_secs(1_791_030_896);
        let mut kept = Transitions::default();
        let report = |transitions, unlisted| Revalidation {
            transitions,
            unlisted,
            ..Default::default()
        };
        kept.record(&report(moved(0, 600), 0), at, now);
        assert_eq!(kept.report().entries.len(), 600);
        // Past the capacity, the oldest go first.
        kept.record(&report(moved(600, 600), 5), at, now);
        let r = kept.report();
        assert_eq!((r.capacity, r.unrecorded), (1024, 5));
        assert_eq!(r.entries.len(), KEPT);
        assert_eq!(r.entries[0].transition, moved(176, 1)[0]);
        assert_eq!(r.entries[KEPT - 1].transition, moved(1199, 1)[0]);
        // A change that lists the most the RIB lists replaces them all.
        kept.record(&report(moved(2000, Revalidation::LISTED), 7), at, now);
        let r = kept.report();
        assert_eq!(r.unrecorded, 12);
        assert_eq!(r.entries[0].transition, moved(2000, 1)[0]);
        assert!(r.entries.iter().all(|e| e.at == at && e.when == now));
        // The same through the channel's query.
        let mut rib = Rib::new(Asn(65_000));
        let mut settings = RibSettings::default();
        let (tx, rx) = sync_channel(1);
        handle_with(
            &mut rib,
            &mut settings,
            &mut kept,
            RibMsg::Query(Box::new(RibQuery::Transitions), tx),
            now,
        );
        match rx.try_recv() {
            Ok(RibReply::Transitions(answer)) => assert_eq!(answer, r),
            other => panic!("{other:?}"),
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn the_transition_ring_holds_about_90_kb() {
        // docs/control.md and `KEPT`: the ring is "about 90 KB", and a
        // `show rpki transitions` clones as much into its reply. Entries
        // have a fixed size, so the bound is the capacity times it.
        let entry = std::mem::size_of::<Recorded>();
        assert_eq!(entry, 88);
        let bytes = KEPT * entry;
        assert!((85_000..=95_000).contains(&bytes), "{bytes}");
    }
}
