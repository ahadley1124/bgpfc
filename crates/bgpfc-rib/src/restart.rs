//! Graceful Restart in the RIB: the stale routes of a Receiving Speaker,
//! the deferral of route selection of a Restarting Speaker, and the
//! End-of-RIB marker that ends each family's initial update.
//!
//! Implements: RFC 4724 §2 and §4 (the End-of-RIB marker follows the
//! initial update of every family of a session whose capability we
//! advertised), §4.1 (a Restarting Speaker defers route selection for a
//! family until it has the End-of-RIB marker of every peer it waits for,
//! or a timer ends the wait, and only then updates the forwarding state and
//! advertises), §4.2 (a Receiving Speaker keeps the routes of a session
//! that ended as stale routing information, replaces them by what the peer
//! sends, removes them when the session does not come back in the Restart
//! Time, when the new session lacks the Forwarding State bit for their
//! family, and at the peer's End-of-RIB, and bounds the wait for it with a
//! timer); RFC 8538 §4.1 (routes still stale from an earlier session are
//! deleted only when the Graceful Notification bit was not exchanged, and
//! the stale timer is mandatory); RFC 9494 §4.2 (routes that outlive the
//! Restart Time as long-lived ones, with the `LLGR_STALE` community, for the
//! Long-Lived Stale Time of their family).
//!
//! A stale route is an ordinary route with a flag: the decision process,
//! the FIB and the other peers treat it like any other, as RFC 4724 §4.2
//! asks ("MUST NOT differentiate between stale and other routing
//! information during forwarding"). The peer keeps its slot, and so its
//! routes keep a valid owner, while its session is down.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bgpfc_wire::community::Community;
use bgpfc_wire::types::AddressFamily;

use crate::attr_set::AttrSet;
use crate::multipath::Discard;
use crate::nexthop::NextHops;
use crate::pool::{AttrPool, Packed};
use crate::store::{Dest, DestMut, PeerId, Table};
use crate::walk::Walk;
use crate::{Decide, Output, PeerState, Rib, Scratch, Sink, drop_routes, merge_all};

/// The routes of a session that ended and are kept as stale (RFC 4724
/// §4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retention {
    /// The families whose routes are kept: those the peer's Graceful
    /// Restart capability lists. The peer's routes of any other family go.
    pub families: Vec<AddressFamily>,
    /// The Restart Time the peer advertised: the time its session has to
    /// come back in, else the stale routes are deleted.
    pub restart_time: Duration,
    /// The families whose routes may be kept beyond it, and for how long
    /// (RFC 9494 §4.2).
    pub long_lived: Vec<(AddressFamily, Duration)>,
    /// The Graceful Notification bit was exchanged: routes still stale from
    /// an earlier session stay so (RFC 8538 §4.1); otherwise they are
    /// deleted, "to deal with possible consecutive restarts" (RFC 4724
    /// §4.2).
    pub notification: bool,
}

/// Graceful Restart on a session for which we advertised the capability
/// (RFC 4724 §3): the End-of-RIB marker follows the initial update of each
/// family (§4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restart {
    /// What the peer's capability said, if it advertised one.
    pub peer: Option<PeerRestart>,
    /// The longest stale routes are kept once the session is back, waiting
    /// for the peer's End-of-RIB (RFC 4724 §4.2, RFC 8538 §4.1).
    pub stale_time: Duration,
}

/// The peer's Graceful Restart capability, as far as the RIB acts on it
/// (RFC 4724 §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRestart {
    /// The Restart State bit: the peer has restarted, so we do not wait for
    /// its End-of-RIB before selecting routes (RFC 4724 §4.1).
    pub restarting: bool,
    /// The families it lists, each with its Forwarding State bit.
    pub families: Vec<(AddressFamily, bool)>,
    /// The families of its Long-Lived Graceful Restart capability that ours
    /// has too, each with its F bit (RFC 9494 §3.1).
    pub long_lived: Vec<(AddressFamily, bool)>,
}

impl PeerRestart {
    /// Whether the peer listed `family` with the Forwarding State bit.
    fn forwarding(&self, family: AddressFamily) -> bool {
        self.families.iter().any(|(f, fwd)| *f == family && *fwd)
    }
}

/// Why stale routes were removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaleEnd {
    /// The peer sent its End-of-RIB for the family: what it did not send
    /// again is gone (RFC 4724 §4.2).
    EndOfRib,
    /// The session did not come back in the Restart Time (RFC 4724 §4.2).
    RestartTimer,
    /// The stale timer ran out before the End-of-RIB (RFC 4724 §4.2,
    /// RFC 8538 §4.1).
    StaleTimer,
    /// The new session does not have the Forwarding State bit for the
    /// family, or lists neither it nor the capability (RFC 4724 §4.2).
    NoForwardingState,
    /// The session ended again before the End-of-RIB, and the Graceful
    /// Notification bit was not exchanged (RFC 4724 §4.2, RFC 8538 §4.1); or
    /// before the `EoRR` of a route refresh, whose routes still stale are not
    /// the up-to-date ones a restart should keep (RFC 7313 §4).
    Superseded,
    /// The peer ended a route refresh with its `EoRR`: the routes it did not
    /// send again in it go (RFC 7313 §4).
    EndOfRefresh,
    /// A family's Long-Lived Stale Time ran out (RFC 9494 §4.2).
    LongLivedTimer,
    /// The route has the `NO_LLGR` community, and the Restart Time ran out
    /// (RFC 9494 §4.2).
    NotLongLived,
    /// The time allowed for the `EoRR` of a route refresh ran out (RFC 7313
    /// §4: "MAY remove any routes from the peer that are still marked as
    /// stale for that `<AFI, SAFI>` without waiting for an `EoRR` message").
    RefreshTimer,
}

impl std::fmt::Display for StaleEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            StaleEnd::EndOfRib => "end-of-rib",
            StaleEnd::RestartTimer => "restart timer",
            StaleEnd::StaleTimer => "stale timer",
            StaleEnd::NoForwardingState => "no forwarding state",
            StaleEnd::Superseded => "session ended again",
            StaleEnd::LongLivedTimer => "long-lived stale timer",
            StaleEnd::NotLongLived => "no-llgr community",
            StaleEnd::EndOfRefresh => "end-of-refresh",
            StaleEnd::RefreshTimer => "refresh timer",
        })
    }
}

/// What a Restarting Speaker waits for before it selects routes (RFC 4724
/// §4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deferral {
    /// The peers whose End-of-RIB is waited for, with the families each is
    /// configured for. A family none of them speaks is not deferred.
    pub waiting: Vec<(IpAddr, Vec<AddressFamily>)>,
    /// When the wait ends whatever came: the `Selection_Deferral_Timer`.
    pub until: Instant,
}

/// A peer whose routes are kept as stale, for the control plane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StalePeer {
    /// The peer.
    pub addr: IpAddr,
    /// Its session is down; otherwise it is up again and sending.
    pub down: bool,
    /// The families whose End-of-RIB is awaited.
    pub pending: Vec<AddressFamily>,
    /// Time left for the session to come back (RFC 4724 §4.2).
    pub restart_in: Option<Duration>,
    /// Time left before the stale routes go (RFC 8538 §4.1).
    pub stale_in: Option<Duration>,
    /// The families whose routes are long-lived stale ones, with the time left
    /// before they go (RFC 9494 §4.2).
    pub long_lived: Vec<(AddressFamily, Duration)>,
}

/// A peer's stale routes and what ends them (kept in its `PeerState`).
#[derive(Debug)]
pub(crate) struct Stale {
    /// The families with stale routes whose End-of-RIB is awaited.
    pending: Vec<AddressFamily>,
    /// While the session is down, when it has to be back by.
    back_by: Option<Instant>,
    /// When the stale routes go whatever happens, once set: a session that
    /// ends and comes back does not start it again (RFC 8538 §9: repeated
    /// resets must not keep stale routes for ever).
    expires: Option<Instant>,
    /// The families whose routes may be kept beyond `back_by`.
    long: Vec<Long>,
}

/// How a family's routes outlive the Restart Time (RFC 9494 §4.2).
#[derive(Clone, Copy, Debug)]
struct Long {
    family: AddressFamily,
    /// The Long-Lived Stale Time.
    time: Duration,
    /// When it is over, once it has begun: neither stopped nor changed until
    /// the End-of-RIB of the family.
    until: Option<Instant>,
}

impl Stale {
    /// When the long-lived routes of `family` go, if it has begun to have any.
    fn long_until(&self, family: AddressFamily) -> Option<Instant> {
        self.long.iter().find(|l| l.family == family)?.until
    }

    /// Whether the End-of-RIB of `family` is still awaited for its stale
    /// routes.
    pub(crate) fn awaits(&self, family: AddressFamily) -> bool {
        self.pending.contains(&family)
    }
}

/// The peers a deferred family waits for (kept in `Sessions`).
#[derive(Debug)]
pub(crate) struct Waiting {
    peers: Vec<IpAddr>,
    until: Instant,
}

/// The wake-ups for Graceful Restart, one at most for each thing to be done.
#[derive(Debug, Default)]
pub(crate) struct Timers {
    all: BTreeMap<What, Instant>,
    /// The same, earliest first.
    due: BTreeSet<(Instant, What)>,
}

impl Timers {
    /// When the first is due.
    pub(crate) fn next(&self) -> Option<Instant> {
        self.due.first().map(|(at, _)| *at)
    }

    /// Wake up at `at` to do `what`, and no longer at another time.
    ///
    /// Time: O(log n), n all of them.
    fn set(&mut self, what: What, at: Instant) {
        self.cancel(what);
        self.all.insert(what, at);
        self.due.insert((at, what));
    }

    fn cancel(&mut self, what: What) {
        if let Some(at) = self.all.remove(&what) {
            self.due.remove(&(at, what));
        }
    }

    /// No longer do for any family of the peer `id` what `of` makes of these.
    ///
    /// Time: O(k log n), k those, n all there are.
    fn cancel_of_families(&mut self, of: fn(PeerId, AddressFamily) -> What, id: PeerId) {
        // The first family there is, and so the first of them: they are next to each other.
        let first = of(id, AddressFamily::IPV4_UNICAST);
        let is_its = |w: &What| w.family().is_some_and(|f| *w == of(id, f));
        let its = self.all.range(first..).map(|(w, _)| *w).take_while(is_its);
        for what in its.collect::<Vec<_>>() {
            self.cancel(what);
        }
    }

    /// What is due by `now`, the first of it.
    fn pop(&mut self, now: Instant) -> Option<(Instant, What)> {
        let first = *self.due.first().filter(|(at, _)| *at <= now)?;
        self.cancel(first.1);
        Some(first)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum What {
    /// The session of the peer has to be back.
    Restart(PeerId),
    /// The stale routes of the peer go.
    Stale(PeerId),
    /// The long-lived stale routes of the peer's family go.
    LongLived(PeerId, AddressFamily),
    /// Route selection for the family stops being deferred.
    Deferral(AddressFamily),
    /// The stale routes a peer's route refresh of the family left go
    /// (RFC 7313 §4).
    Refresh(PeerId, AddressFamily),
}

impl What {
    fn family(self) -> Option<AddressFamily> {
        match self {
            What::Restart(_) | What::Stale(_) => None,
            What::LongLived(_, f) | What::Deferral(f) | What::Refresh(_, f) => Some(f),
        }
    }
}

impl crate::peer::PeerInfo {
    /// Whether the stale routes of `family` stay once this session is up:
    /// the peer lists the family with the Forwarding State bit, and we take
    /// its routes of it (RFC 4724 §4.2).
    fn keeps_stale(&self, family: AddressFamily) -> bool {
        self.restart
            .as_ref()
            .and_then(|r| r.peer.as_ref())
            .is_some_and(|p| p.forwarding(family))
            && self.receives(family)
    }

    /// As [`keeps_stale`](Self::keeps_stale) for the routes of a family that
    /// are long-lived ones by now: the F bit of that capability counts (RFC
    /// 9494 §4.2).
    fn keeps_long_lived(&self, family: AddressFamily) -> bool {
        (self.restart.as_ref().and_then(|r| r.peer.as_ref()))
            .is_some_and(|p| p.long_lived.contains(&(family, true)))
            && self.receives(family)
    }
}

impl crate::Sessions {
    /// Whether route selection for `family` is deferred (RFC 4724 §4.1).
    pub(crate) fn deferred(&self, family: AddressFamily) -> bool {
        self.deferral.get(family).is_some()
    }

    /// Drop the time peer `id`'s session has to come back in.
    pub(crate) fn cancel_restart_timer(&mut self, id: PeerId) {
        self.restart_timers.cancel(What::Restart(id));
    }

    /// Drop the stale timer of peer `id`.
    fn cancel_stale_timer(&mut self, id: PeerId) {
        self.restart_timers.cancel(What::Stale(id));
    }

    /// Drop every wake-up for peer `id`, whose slot is free.
    pub(crate) fn cancel_peer_timers(&mut self, id: PeerId) {
        self.cancel_restart_timer(id);
        self.cancel_stale_timer(id);
        self.restart_timers.cancel_of_families(What::LongLived, id);
        self.restart_timers.cancel_of_families(What::Refresh, id);
    }

    /// Wake up at `at` to remove the routes still stale from `id`'s route
    /// refresh of `family` (RFC 7313 §4).
    pub(crate) fn queue_refresh_timer(&mut self, at: Instant, id: PeerId, family: AddressFamily) {
        self.restart_timers.set(What::Refresh(id, family), at);
    }

    /// Drop the wake-up for `id`'s route refresh of `family`, if there is
    /// one, or all of its refreshes' for `None`.
    pub(crate) fn cancel_refresh_timers(&mut self, id: PeerId, family: Option<AddressFamily>) {
        match family {
            Some(family) => self.restart_timers.cancel(What::Refresh(id, family)),
            None => self.restart_timers.cancel_of_families(What::Refresh, id),
        }
    }

    /// The state of `addr`, a peer that is down with its routes kept, taken
    /// out for a new session of the peer to take over (RFC 4724 §4.2). Its
    /// slot stays.
    pub(crate) fn take_retained(&mut self, addr: IpAddr) -> Option<PeerState> {
        let id = self.id(addr)?;
        let retained = self.peers[id.index()]
            .as_ref()
            .is_some_and(|p| p.leaving && p.stale.is_some());
        if retained {
            self.peers[id.index()].take()
        } else {
            None
        }
    }
}

impl Rib {
    /// The session of `addr` ended and its routes are kept as stale routing
    /// information, if it had any (RFC 4724 §4.2, RFC 8538 §4.1): those of
    /// the families in `retention`, which stay in the tables, and in the
    /// FIB, until the peer sends them again, sends its End-of-RIB, or a
    /// timer runs out. Its routes of other families go as in `peer_down`.
    /// How many routes are kept.
    ///
    /// The peer is down but for its routes; [`Rib::peer_up`] with a new
    /// session of it takes them over. Without the Graceful Notification bit
    /// in `retention`, routes still stale from an earlier session are
    /// deleted first.
    pub fn peer_retain(
        &mut self,
        addr: IpAddr,
        retention: &Retention,
        now: Instant,
        out: &mut impl Sink,
    ) -> usize {
        let Some(id) = self.s.up_id(addr) else {
            return 0;
        };
        self.s.tick(now);
        // Before anything is removed, so that nothing is sent to it.
        self.s.peer_mut(id).leaving = true;
        self.s.regroup();
        // RFC 7313 §4: a route refresh under way ends with the session. The
        // routes it left stale are among those kept below, where forwarding
        // goes on over them until the peer sends them again or its
        // End-of-RIB comes; none of them is a route "from an earlier
        // session" that RFC 4724 §4.2 deletes.
        if !self.s.peer(id).refreshing.is_empty() {
            self.s.peer_mut(id).refreshing.clear();
            self.s.cancel_refresh_timers(id, None);
        }
        let earlier = self.s.peer_mut(id).stale.take();
        if let Some(stale) = &earlier
            && !retention.notification
        {
            // RFC 4724 §4.2: "a route (from the peer) previously marked as
            // stale MUST be deleted." With the Graceful Notification bit
            // exchanged, RFC 8538 §4.1 keeps them: the marking below
            // leaves them stale.
            for family in stale.pending.clone() {
                // RFC 9494 §4.2: "in the case of consecutive restarts, the
                // previously marked stale routes MUST NOT be deleted before
                // the timer for the Long-Lived Stale Time expires."
                if stale.long_until(family).is_some() {
                    continue;
                }
                self.drop_stale_family(id, family, StaleEnd::Superseded, now, out);
            }
        }
        let mut scratch = self.scratch.take().unwrap_or_default();
        let mut kept = 0;
        let mut pending = Vec::new();
        let long: Vec<Long> = (retention.long_lived.iter())
            .map(|&(family, time)| Long {
                family,
                time,
                until: earlier.as_ref().and_then(|s| s.long_until(family)),
            })
            .chain((earlier.iter().flat_map(|s| &s.long)).copied().filter(|l| {
                l.until.is_some() && !retention.long_lived.iter().any(|(f, _)| *f == l.family)
            }))
            .collect();
        let families: Vec<AddressFamily> = self.tables.iter().map(|(f, _)| f).collect();
        for family in families {
            if retention.families.contains(&family) || long.iter().any(|l| l.family == family) {
                let routes = self.for_routes_of(id, family, |dest| dest.set_stale(id, true));
                self.s.peer_mut(id).adj_in_stale.insert(family, routes);
                if routes > 0 {
                    pending.push(family);
                }
                kept += routes;
            } else if self.s.peer(id).received(family) > 0
                && let Some(table) = self.tables.get_mut(family)
            {
                // Not a family the peer lists: nothing in RFC 4724 §4.2
                // keeps its routes.
                let (decide, nexthops) = self.s.split();
                drop_routes(decide, nexthops, table, family, id, &mut scratch);
            }
        }
        scratch.count_into(self.s.peer_mut(id));
        merge_all(&mut scratch.dirty, &mut scratch.order);
        self.finish(&mut scratch, now, out);
        self.scratch = Some(scratch);
        if kept == 0 {
            // Nothing to keep: the peer is gone as if its session had been
            // torn down.
            self.s.remove(addr);
            self.forget_waiting(addr, now, out);
            return 0;
        }
        // Whatever the session held for the peer goes, and the slot stays.
        let Some(mut state) = self.s.peers[id.index()].take() else {
            return kept;
        };
        self.s.release_session(&mut state, id);
        let back_by = now + retention.restart_time;
        state.stale = Some(Stale {
            pending,
            back_by: Some(back_by),
            expires: earlier.and_then(|s| s.expires),
            long,
        });
        self.s.peers[id.index()] = Some(state);
        self.s.restart_timers.set(What::Restart(id), back_by);
        // RFC 9494 §4.2: "the GR Restart Time shall be deemed zero for those
        // AFIs/SAFIs that are not listed".
        self.outlive(
            id,
            |f| retention.restart_time.is_zero() || !retention.families.contains(&f),
            now,
            out,
        );
        kept
    }

    /// The Restart Time of the families of `id`, which is down, that `over`
    /// names has ended: their stale routes become long-lived ones, where they
    /// may (RFC 9494 §4.2).
    fn outlive(
        &mut self,
        id: PeerId,
        over: impl Fn(AddressFamily) -> bool,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let Some(stale) = &self.s.peer(id).stale else {
            return;
        };
        let begins: Vec<Long> = (stale.long.iter().copied())
            .filter(|l| stale.pending.contains(&l.family) && over(l.family))
            .collect();
        for l in begins {
            self.begin_long_lived(id, l, now, out);
        }
    }

    /// RFC 9494 §4.2, once the period begins: the routes with the `NO_LLGR`
    /// community go, the others get `LLGR_STALE`, which makes them the least
    /// preferred, and the timer runs, unless it does already.
    fn begin_long_lived(&mut self, id: PeerId, l: Long, now: Instant, out: &mut impl Sink) {
        let family = l.family;
        self.drop_stale_where(id, family, StaleEnd::NotLongLived, unwilling, now, out);
        let mut scratch = self.scratch.take().unwrap_or_default();
        let routes = self.mark_long_lived(id, family, &mut scratch);
        merge_all(&mut scratch.dirty, &mut scratch.order);
        out.put(Output::LongLived {
            peer: self.s.peer(id).info.addr,
            family,
            routes,
            time: l
                .until
                .map_or(l.time, |at| at.saturating_duration_since(now)),
        });
        self.finish(&mut scratch, now, out);
        self.scratch = Some(scratch);
        if l.until.is_none() {
            let until = now + l.time;
            if let Some(stale) = &mut self.s.peer_mut(id).stale {
                for known in stale.long.iter_mut().filter(|k| k.family == family) {
                    known.until = Some(until);
                }
            }
            self.s
                .restart_timers
                .set(What::LongLived(id, family), until);
        }
    }

    /// Give the stale routes of `id` in `family` the `LLGR_STALE` community,
    /// as they came and as they are used, and run route selection for their
    /// destinations. How many there are.
    fn mark_long_lived(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        scratch: &mut Scratch,
    ) -> usize {
        let Some(table) = self.tables.get_mut(family) else {
            return 0;
        };
        // Each set of attributes once, however many routes have it.
        let mut marked: HashMap<*const AttrSet, Arc<AttrSet>> = HashMap::new();
        for (_, dest) in table.after(None) {
            for (r, _) in dest.iter().filter(|(r, _)| r.is_stale() && r.peer() == id) {
                let pool = &self.s.nexthops.pool;
                let a = pool.attrs(r);
                if let Some(new) = with_llgr_stale(a) {
                    marked.entry(Arc::as_ptr(a)).or_insert(new);
                }
            }
        }
        for a in marked.values_mut() {
            *a = self.s.nexthops.pool.intern(Arc::clone(a));
        }
        let (decide, nexthops) = self.s.split();
        let mut routes = 0;
        table.retain(|prefix, dest| {
            if dest.position_stale(id).is_none() {
                return true;
            }
            let old = nexthops.best(dest.view());
            for i in 0..dest.len() {
                let packed = dest.route_mut(i);
                if !packed.is_stale() || packed.peer() != id {
                    continue;
                }
                routes += 1;
                let mut r = nexthops.pool.open(packed);
                if let Some(new) = marked.get(&Arc::as_ptr(&r.attrs)) {
                    r.attrs = Arc::clone(new);
                }
                r.received = r.received.map(|a| with_llgr_stale(&a).unwrap_or(a));
                let marked = nexthops.pack(&r, decide.neighbor(id));
                let was = (nexthops.pool).unpack(std::mem::replace(packed, marked));
                scratch.released.push(was.attrs);
                scratch.released.extend(was.received);
            }
            decide.run(nexthops, dest);
            scratch.dirty.push(crate::Dirty {
                family,
                prefix,
                old,
                new: nexthops.best(dest.view()),
                merged: false,
            });
            true
        });
        scratch.released.extend(marked.into_values());
        routes
    }

    /// The peer sent its End-of-RIB marker for `family` (RFC 4724 §2): the
    /// routes of it that are still stale go (§4.2), and a Restarting Speaker
    /// no longer waits for it (§4.1).
    pub fn end_of_rib(
        &mut self,
        addr: IpAddr,
        family: AddressFamily,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let Some(id) = self.s.up_id(addr) else {
            return;
        };
        let family = self.s.peer(id).info.options.edge.inner(family);
        if family == AddressFamily::ROUTE_TARGET {
            self.members_heard(id, now, out);
        }
        // RFC 7313 §4: from now on a BoRR for the family is taken.
        self.s
            .peer_mut(id)
            .awaiting_end_of_rib
            .retain(|f| *f != family);
        let pending = self.s.peer_mut(id).stale.as_mut().is_some_and(|stale| {
            let before = stale.pending.len();
            stale.pending.retain(|f| *f != family);
            stale.long.retain(|l| l.family != family);
            stale.pending.len() != before
        });
        if pending {
            // RFC 4724 §4.2: "MUST immediately remove any routes from the
            // peer that are still marked as stale for that address family."
            self.drop_stale_family(id, family, StaleEnd::EndOfRib, now, out);
            self.s.restart_timers.cancel(What::LongLived(id, family));
            let state = self.s.peer_mut(id);
            if state.stale.as_ref().is_some_and(|s| s.pending.is_empty()) {
                // Nothing stale is left to wait for or to time out.
                state.stale = None;
                self.s.cancel_stale_timer(id);
            }
        }
        let waiting = self
            .s
            .deferral
            .get_mut(family)
            .is_some_and(|w| w.peers.contains(&addr));
        if waiting {
            self.stop_waiting(addr, family, now, out);
        }
    }

    /// Start deferring route selection (RFC 4724 §4.1), as a Restarting
    /// Speaker does until the peers in `deferral` have sent their End-of-RIB
    /// or its timer ends the wait. For each family a waiting peer speaks:
    /// routes are kept in the tables, but the FIB and the peers are told
    /// nothing, and no peer is sent a table. Then [`Output::SelectionDone`]
    /// comes, and the tables go out, each followed by the End-of-RIB marker.
    pub fn defer_selection(&mut self, deferral: &Deferral) {
        let mut families: Vec<AddressFamily> = deferral
            .waiting
            .iter()
            .flat_map(|(_, f)| f.iter().copied())
            .collect();
        families.sort();
        families.dedup();
        for family in families {
            let peers: Vec<IpAddr> = deferral
                .waiting
                .iter()
                .filter(|(_, f)| f.contains(&family))
                .map(|(addr, _)| *addr)
                .collect();
            self.s.deferral.insert(
                family,
                Waiting {
                    peers,
                    until: deferral.until,
                },
            );
            self.s
                .restart_timers
                .set(What::Deferral(family), deferral.until);
        }
    }

    /// The families whose route selection is deferred, how many peers are
    /// still waited for, and when the wait ends whatever comes, for the
    /// control plane.
    #[must_use]
    pub fn deferred(&self) -> Vec<(AddressFamily, usize, Instant)> {
        let mut v: Vec<_> = self
            .s
            .deferral
            .iter()
            .map(|(f, w)| (f, w.peers.len(), w.until))
            .collect();
        v.sort();
        v
    }

    /// The peers whose routes are kept as stale, at `now`.
    #[must_use]
    pub fn stale_peers(&self, now: Instant) -> Vec<StalePeer> {
        let peers = self.s.peers.iter().flatten();
        peers.filter_map(|p| stale_peer(p, now)).collect()
    }

    /// Whether `addr` is one of them, and what of it.
    #[must_use]
    pub fn stale_peer(&self, addr: IpAddr, now: Instant) -> Option<StalePeer> {
        stale_peer(self.s.peer(self.s.id(addr)?), now)
    }

    /// How many routes of each family `addr` has that are stale. They are
    /// counted as they come and go: no table is looked at.
    #[must_use]
    pub fn stale_routes(&self, addr: IpAddr) -> Vec<(AddressFamily, usize)> {
        let Some(id) = self.s.id(addr) else {
            return Vec::new();
        };
        let stale = self.s.peer(id).adj_in_stale.iter();
        let mut counts: Vec<_> = stale
            .map(|(family, n)| (family, *n))
            .filter(|(_, n)| *n > 0)
            .collect();
        counts.sort();
        counts
    }

    /// A session came up for a peer that has stale routes from an earlier
    /// one: keep them, with a stale timer, in the families where the peer
    /// says it preserved forwarding state, and delete the rest at once
    /// (RFC 4724 §4.2).
    pub(crate) fn resume_stale(&mut self, addr: IpAddr, now: Instant, out: &mut impl Sink) {
        let Some(id) = self.s.up_id(addr) else {
            return;
        };
        let Some(stale) = self.s.peer_mut(id).stale.take() else {
            return;
        };
        // The session is back in time.
        self.s.cancel_restart_timer(id);
        let info = &self.s.peer(id).info;
        let stale_time = info.restart.as_ref().map(|r| r.stale_time);
        let (keep, gone): (Vec<_>, Vec<_>) =
            stale
                .pending
                .iter()
                .copied()
                .partition(|f| match stale.long_until(*f) {
                    None => info.keeps_stale(*f),
                    Some(_) => info.keeps_long_lived(*f),
                });
        for family in gone {
            // RFC 4724 §4.2: "if the "Forwarding State" bit for a specific
            // address family is not set in the newly received Graceful
            // Restart Capability, or if a specific address family is not
            // included in the newly received Graceful Restart Capability,
            // or if the Graceful Restart Capability is not received in the
            // re-established session at all, then the Receiving Speaker
            // MUST immediately remove all the stale routes from the peer
            // that it is retaining for that address family."
            self.drop_stale_family(id, family, StaleEnd::NoForwardingState, now, out);
            self.s.restart_timers.cancel(What::LongLived(id, family));
        }
        let Some(stale_time) = stale_time.filter(|_| !keep.is_empty()) else {
            self.s.cancel_stale_timer(id);
            return;
        };
        // The timers of the long-lived ones go on; those that were not may be
        // so after the new session, with what that one says.
        let long: Vec<Long> = (stale.long.iter().copied())
            .filter(|l| l.until.is_some() && keep.contains(&l.family))
            .collect();
        if long.len() == keep.len() {
            self.s.cancel_stale_timer(id);
            self.s.peer_mut(id).stale = Some(Stale {
                pending: keep,
                back_by: None,
                expires: None,
                long,
            });
            return;
        }
        // RFC 8538 §4.1: a timer bounds the wait for the End-of-RIB. Set
        // once for as long as routes stay stale (RFC 8538 §9).
        let started = stale.expires.is_none();
        let expires = stale.expires.unwrap_or(now + stale_time);
        self.s.peer_mut(id).stale = Some(Stale {
            pending: keep,
            back_by: None,
            expires: Some(expires),
            long,
        });
        if started {
            self.s.restart_timers.set(What::Stale(id), expires);
        }
    }

    /// Send `addr` the initial update of `family` and, if we advertised
    /// Graceful Restart to it, the End-of-RIB marker that ends it (RFC 4724
    /// §4: "once it completes the initial routing update (including the
    /// case when there is no update to send) for an address family after the
    /// BGP session is established").
    pub(crate) fn start_family(
        &mut self,
        addr: IpAddr,
        family: AddressFamily,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let Some(id) = self.s.up_id(addr) else {
            return;
        };
        // The initial update is no route refresh, and RFC 7313 §4 has no
        // `BoRR` before it.
        if self.can_advertise(id, family) {
            self.send_table(id, Walk::first(family), now, out);
        }
    }

    /// A session came up: a Restarting Speaker stops waiting for a peer
    /// that will not send an End-of-RIB (RFC 4724 §4.1): "excluding the ones
    /// with the "Restart State" bit set in the received capability and
    /// excluding the ones that do not advertise the graceful restart
    /// capability", and one that does not list the family.
    pub(crate) fn note_peer_up(&mut self, addr: IpAddr, now: Instant, out: &mut impl Sink) {
        if self.s.deferral.is_empty() {
            return;
        }
        let Some(id) = self.s.up_id(addr) else {
            return;
        };
        let info = &self.s.peers[id.index()]
            .as_ref()
            // invariant: `up_id` found the slot occupied.
            .unwrap()
            .info;
        let mut excluded = Vec::new();
        for (family, waiting) in self.s.deferral.iter() {
            if waiting.peers.contains(&addr) {
                // A peer that advertised the capability sends the marker of
                // every family it exchanges, whether or not its tuples
                // list the family (§4: it is "to indicate its intention of
                // generating the End-of-RIB marker").
                let waits = info.speaks(family)
                    && info
                        .restart
                        .as_ref()
                        .and_then(|r| r.peer.as_ref())
                        .is_some_and(|p| !p.restarting);
                if !waits {
                    excluded.push(family);
                }
            }
        }
        for family in excluded {
            self.stop_waiting(addr, family, now, out);
        }
    }

    /// `addr` is gone for good: nothing waits for it any more.
    pub(crate) fn forget_waiting(&mut self, addr: IpAddr, now: Instant, out: &mut impl Sink) {
        if self.s.deferral.is_empty() {
            return;
        }
        let families: Vec<AddressFamily> = self
            .s
            .deferral
            .iter()
            .filter(|(_, w)| w.peers.contains(&addr))
            .map(|(f, _)| f)
            .collect();
        for family in families {
            self.stop_waiting(addr, family, now, out);
        }
    }

    /// `addr` is no longer waited for in `family`; with nobody left to wait
    /// for, route selection goes ahead.
    fn stop_waiting(
        &mut self,
        addr: IpAddr,
        family: AddressFamily,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let Some(waiting) = self.s.deferral.get_mut(family) else {
            return;
        };
        waiting.peers.retain(|p| *p != addr);
        if waiting.peers.is_empty() {
            self.end_deferral(family, now, out);
        }
    }

    /// Route selection for `family` stops being deferred (RFC 4724 §4.1):
    /// tell the caller to bring the forwarding state up to date, then send
    /// every peer its table, each ended by the End-of-RIB marker.
    fn end_deferral(&mut self, family: AddressFamily, now: Instant, out: &mut impl Sink) {
        // The aggregates have not followed the tables; nobody hears of them
        // yet, as of anything else.
        self.recount_all(now, out);
        self.s.deferral.remove(family);
        self.s.restart_timers.cancel(What::Deferral(family));
        if self.s.may_share() {
            // The caller asks for the hops ([`Rib::fib_routes_of`]): only
            // note them.
            self.share_again(family, &mut Discard);
        }
        out.put(Output::SelectionDone { family });
        self.cross_all(family, out);
        let up: Vec<IpAddr> = self
            .s
            .peers
            .iter()
            .flatten()
            .filter(|p| !p.leaving && p.info.speaks(family))
            .map(|p| p.info.addr)
            .collect();
        for addr in up {
            self.start_family(addr, family, now, out);
        }
    }

    /// Act on the wake-ups that are due: a session that did not come back
    /// in its Restart Time, stale routes kept long enough, a deferral that
    /// has gone on long enough.
    pub(crate) fn expire_restart(&mut self, now: Instant, out: &mut impl Sink) {
        while let Some((at, what)) = self.s.restart_timers.pop(now) {
            match what {
                What::Restart(id) => {
                    self.restart_expired(id, at, StaleEnd::RestartTimer, now, out);
                }
                What::Stale(id) => self.stale_expired(id, at, now, out),
                What::LongLived(id, family) => {
                    self.long_lived_expired(id, family, at, now, out);
                }
                What::Refresh(id, family) => self.refresh_expired(id, family, at, now, out),
                What::Deferral(family) => {
                    if self.s.deferral.get(family).is_some_and(|w| w.until == at) {
                        self.end_deferral(family, now, out);
                    }
                }
            }
        }
    }

    /// The session of a peer did not come back in time, or the stale routes
    /// of a peer whose session is down were kept long enough: all the
    /// peer's routes go (RFC 4724 §4.2).
    fn restart_expired(
        &mut self,
        id: PeerId,
        at: Instant,
        why: StaleEnd,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let Some(Some(peer)) = self.s.peers.get(id.index()) else {
            return;
        };
        let due = peer.leaving
            && peer
                .stale
                .as_ref()
                .is_some_and(|s| s.back_by == Some(at) || s.expires == Some(at));
        if !due {
            return;
        }
        let addr = peer.info.addr;
        // invariant: `due` found it.
        let stale = peer.stale.as_ref().unwrap();
        if !stale.long.is_empty() {
            let pending = stale.pending.clone();
            let ends: Vec<AddressFamily> = (pending.into_iter())
                .filter(|f| !stale.long.iter().any(|l| l.family == *f))
                .collect();
            if let Some(stale) = &mut self.s.peer_mut(id).stale {
                stale.back_by = None;
                stale.expires = None;
                stale.pending.retain(|f| !ends.contains(f));
            }
            for family in ends {
                self.drop_stale_family(id, family, why, now, out);
            }
            self.outlive(id, |_| true, now, out);
            self.gone_if_empty(id, now, out);
            return;
        }
        let routes = peer.adj_in_count.values().sum();
        self.peer_down(addr, now, out);
        out.put(Output::StaleRemoved {
            peer: addr,
            family: None,
            routes,
            why,
        });
    }

    /// The stale timer of a peer ran out (RFC 8538 §4.1).
    fn stale_expired(&mut self, id: PeerId, at: Instant, now: Instant, out: &mut impl Sink) {
        let Some(Some(peer)) = self.s.peers.get(id.index()) else {
            return;
        };
        let Some(kept) = peer.stale.as_ref().filter(|s| s.expires == Some(at)) else {
            return;
        };
        if peer.leaving {
            // The session went down again with the timer running: the
            // peer's routes go with the rest.
            self.restart_expired(id, at, StaleEnd::StaleTimer, now, out);
            return;
        }
        let (stay, pending): (Vec<_>, Vec<_>) =
            (kept.pending.iter().copied()).partition(|f| kept.long_until(*f).is_some());
        // invariant: `kept` is that of this peer.
        let stale = self.s.peer_mut(id).stale.as_mut().unwrap();
        stale.expires = None;
        stale.pending.clone_from(&stay);
        if stay.is_empty() {
            self.s.peer_mut(id).stale = None;
        }
        for family in pending {
            self.drop_stale_family(id, family, StaleEnd::StaleTimer, now, out);
        }
    }

    /// The Long-Lived Stale Time of `id`'s routes of `family` is over (RFC
    /// 9494 §4.2): those still stale go, whether or not the session is back.
    fn long_lived_expired(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        at: Instant,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let Some(Some(peer)) = self.s.peers.get_mut(id.index()) else {
            return;
        };
        let Some(stale) = (peer.stale.as_mut()).filter(|s| s.long_until(family) == Some(at)) else {
            return;
        };
        stale.long.retain(|l| l.family != family);
        stale.pending.retain(|f| *f != family);
        self.drop_stale_family(id, family, StaleEnd::LongLivedTimer, now, out);
        self.gone_if_empty(id, now, out);
    }

    /// Forget what was kept of `id` once no stale route is left: the peer
    /// itself, if its session is down.
    fn gone_if_empty(&mut self, id: PeerId, now: Instant, out: &mut impl Sink) {
        let state = self.s.peer(id);
        if state.leaving {
            if state.adj_in_count.values().all(|n| *n == 0) {
                let addr = state.info.addr;
                self.peer_down(addr, now, out);
            }
        } else if state.stale.as_ref().is_some_and(|s| s.pending.is_empty()) {
            self.s.peer_mut(id).stale = None;
            self.s.cancel_stale_timer(id);
        }
    }

    /// Remove the stale routes `id` has in `family` (RFC 4724 §4.2, RFC 7313
    /// §4), with the FIB changes and UPDATEs that follow. How many.
    pub(crate) fn drop_stale_family(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        why: StaleEnd,
        now: Instant,
        out: &mut impl Sink,
    ) -> usize {
        self.drop_stale_where(id, family, why, |_, _| true, now, out)
    }

    /// Those of them that `which` holds for.
    fn drop_stale_where(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        why: StaleEnd,
        which: fn(&AttrPool, &Packed) -> bool,
        now: Instant,
        out: &mut impl Sink,
    ) -> usize {
        let mut scratch = self.scratch.take().unwrap_or_default();
        // Mostly the peer has sent all of them again.
        let stale = self.s.peer(id).adj_in_stale.get(family).copied();
        let table = self.tables.get_mut(family);
        if let Some(table) = table.filter(|_| stale.unwrap_or(0) > 0) {
            let (decide, nexthops) = self.s.split();
            drop_stale(decide, nexthops, table, family, (id, which), &mut scratch);
        }
        let routes = scratch
            .counts
            .all
            .get(family)
            .map_or(0, |d| d.unsigned_abs());
        scratch.count_into(self.s.peer_mut(id));
        merge_all(&mut scratch.dirty, &mut scratch.order);
        let peer = self.s.peer(id).info.addr;
        if routes > 0 || why != StaleEnd::NotLongLived {
            out.put(Output::StaleRemoved {
                peer,
                family: Some(family),
                routes,
                why,
            });
        }
        self.finish(&mut scratch, now, out);
        self.scratch = Some(scratch);
        routes
    }
}

/// What there is to say at `now` of the stale routes of `p`, if it has some.
fn stale_peer(p: &PeerState, now: Instant) -> Option<StalePeer> {
    let left = |t: Option<Instant>| t.map(|t| t.saturating_duration_since(now));
    let s = p.stale.as_ref()?;
    // In the order of the families, whatever order the tables were made in.
    let mut pending = s.pending.clone();
    pending.sort();
    Some(StalePeer {
        addr: p.info.addr,
        down: p.leaving,
        pending,
        restart_in: left(s.back_by),
        stale_in: left(s.expires),
        long_lived: (s.long.iter())
            .filter(|l| s.pending.contains(&l.family))
            .filter_map(|l| Some((l.family, left(l.until)?)))
            .collect(),
    })
}

/// Remove every stale route `id` sent from `table`, a table of `family`,
/// noting each destination's best route before and after.
fn drop_stale(
    decide: Decide<'_>,
    nexthops: &mut NextHops,
    table: &mut Table,
    family: AddressFamily,
    (id, which): (PeerId, fn(&AttrPool, &Packed) -> bool),
    scratch: &mut Scratch,
) {
    let find = |pool: &AttrPool, dest: Dest<'_>| {
        (0..dest.len()).find(|i| {
            let r = dest.route(*i);
            r.is_stale() && r.peer() == id && which(pool, r)
        })
    };
    table.retain(|prefix, dest: &mut DestMut<'_>| {
        if let Some(mut i) = find(&nexthops.pool, dest.view()) {
            let old = nexthops.best(dest.view());
            // A peer sent with ADD-PATH has a stale route for each path.
            loop {
                scratch.note_touched((id, dest.id(i)), (family, prefix), true);
                let removed = nexthops.take(prefix, dest, i);
                scratch.note_removed(family, &removed);
                scratch.released.push(removed.attrs);
                scratch.released.extend(removed.received);
                if dest.is_empty() {
                    break;
                }
                match find(&nexthops.pool, dest.view()) {
                    Some(next) => i = next,
                    None => break,
                }
            }
            decide.run(nexthops, dest);
            scratch.dirty.push(crate::Dirty {
                family,
                prefix,
                old,
                new: nexthops.best(dest.view()),
                merged: false,
            });
        }
        !dest.is_empty()
    });
}

/// `a` with the `LLGR_STALE` community, if it is without.
fn with_llgr_stale(a: &AttrSet) -> Option<Arc<AttrSet>> {
    (!a.has_community(Community::LLGR_STALE)).then(|| {
        let mut marked = a.unpack();
        marked.add_community(Community::LLGR_STALE);
        // The neighbor is who originated the route, or passed it on.
        marked.mark_partial(a, false);
        marked.into()
    })
}

/// Whether a route is not to be kept as a long-lived one, by the word of its
/// peer or of policy (RFC 9494 §4.2).
fn unwilling(pool: &AttrPool, r: &Packed) -> bool {
    pool.attrs(r).has_community(Community::NO_LLGR)
        || pool.received(r).has_community(Community::NO_LLGR)
}
