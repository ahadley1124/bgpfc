//! Validation states that follow the validation source (issue #56).
//!
//! Every route in an Adj-RIB-In carries the validation state the current
//! [`ValidationSource`] gives it. When the source changes, the routes it
//! may judge differently are validated again in place, and those whose
//! state changed go through import policy and the decision process again,
//! the way an UPDATE takes them.
//!
//! The same walk judges every route again when the operator's
//! enforcement mode changes ([`Rib::set_enforcement`]) or the ASPA mode
//! does ([`Rib::set_aspa`]), every route not
//! validated yet when the startup setting changes ([`Rib::set_startup`]),
//! and every route of the peers whose import policy changed
//! ([`Rib::reimport`]); and visits the destinations of the next hops whose
//! resolution a change of the kernel's table moved
//! ([`Rib::kernel`](crate::Rib::kernel)), moving their routes between the
//! candidates and the routes held for their next hop.
//!
//! Implements: RFC 6811 §2 ("The validation state of the Route MUST be
//! set to reflect the result of the lookup"), §4 ("When a mapping is added
//! or deleted, the implementation MUST re-validate any affected prefixes
//! and run the BGP decision process if needed"), for the routes that
//! [`AffectedPrefixes`] names; §5 (a change of what acts on the state
//! runs the decision process again for every route); §2 (routes not
//! validated yet are held only as configured, and judged again when that
//! changes); draft-ietf-sidrops-aspa-verification-29 §5.7 (a route whose
//! path an ASPA record made Invalid is evaluated again when the records
//! change).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Instant;

use bgpfc_rpki::{
    AffectedPrefixes, AspaMode, AspaState, Enforcement, PathDirection, PrefixSet, RouteOrigin,
    RovState, Startup, ValidationChange, ValidationSource,
};
use bgpfc_wire::prefix::{Ipv4Key, Prefix};
use bgpfc_wire::types::{AddressFamily, Asn};

use crate::attr_set::AttrSet;
use crate::export::Batch;
use crate::flows::Flows;
use crate::names::Names;
use crate::nexthop::{NextHops, Shift, Target};
use crate::pool::Packed;
use crate::reimport::PAGE;
use crate::store::{Dest, DestMut, PeerId, Route, Table, Verdicts};
use crate::walk::Before;
use crate::{
    Acting, Checks, Decide, Dirty, Held, Judged, LocalSource, Output, PeerInfo, PeerState,
    Policies, Rib, Scratch, Sink, To, bgpsec, from_neighbor, judge, unused, verdict_on_hops,
};

/// What became of a route a change of validation state moved, once the
/// decision process ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteStatus {
    /// The best route to its destination.
    Best,
    /// A candidate, not the best.
    Candidate,
    /// Held in the Adj-RIB-In and no candidate, for this reason.
    Held(Held),
}

/// One route whose RFC 6811 validation state a change of the validation
/// source moved (issue #59: "An operator needs to see that a prefix went
/// Valid → Invalid at a specific time"; the caller adds the time).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transition {
    /// The route's family.
    pub family: AddressFamily,
    /// Its destination.
    pub prefix: Prefix,
    /// The peer it came from.
    pub peer: IpAddr,
    /// Its Route Origin ASN (RFC 6811 §2).
    pub origin: RouteOrigin,
    /// The state the lookup gave it before the change: valid, invalid or
    /// not-found.
    pub from: RovState,
    /// The state the lookup gives it now: valid, invalid or not-found.
    pub to: RovState,
    /// What it is after the decision process.
    pub route: RouteStatus,
}

/// What validating routes again after a change of the validation source
/// did (RFC 6811 §4), for the caller to log: counts and a short sample,
/// and the routes that moved among valid, invalid and not-found, at most
/// [`Revalidation::LISTED`] of them, so that a change that moves every
/// route of a full table, as turning validation on or off or the expiry
/// of the VRPs does, costs one bounded report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Revalidation {
    /// Routes held in the Adj-RIBs-In that the change affected, each
    /// validated again.
    pub routes: usize,
    /// How many of them moved from one RFC 6811 state to another:
    /// `(from, to, routes)` for each pair that occurred, in the order of
    /// [`RovState::ALL`] by `from`, then by `to`.
    pub changes: Vec<(RovState, RovState, usize)>,
    /// How many of them moved from one ASPA verdict to another, likewise.
    pub aspa: Vec<(AspaState, AspaState, usize)>,
    /// Destinations with a route whose state or verdict changed.
    pub destinations: usize,
    /// The first of those destinations, at most [`Revalidation::SAMPLE`]
    /// of them, IPv4 before IPv6 and each in prefix order.
    pub sample: Vec<Prefix>,
    /// Destinations where the decision process then chose another route,
    /// or none: the FIB changes the report comes with.
    pub best_changed: usize,
    /// Routes the change took out of use: candidates before it, held
    /// after it ([`Held`]).
    pub held: usize,
    /// Routes the change put back into use: held before it, candidates
    /// after it.
    pub released: usize,
    /// The routes whose state moved from one RFC 6811 state to another,
    /// at most [`Revalidation::LISTED`], IPv4 before IPv6 and each in
    /// prefix order, with what became of each. A move to or from
    /// `disabled` is validation being switched on or off: counted in
    /// `changes`, never listed. A route that no state lets import policy
    /// accept any more leaves the Adj-RIB-In and is not listed either.
    pub transitions: Vec<Transition>,
    /// The moves among valid, invalid and not-found that `transitions`
    /// does not list.
    pub unlisted: usize,
}

/// What judging every route again under a new enforcement mode did (see
/// [`Rib::set_enforcement`]), for the caller to log: counts, as for a
/// [`Revalidation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejudged {
    /// The mode before.
    pub from: Enforcement,
    /// The mode now.
    pub to: Enforcement,
    /// Routes held in the Adj-RIBs-In, each judged again.
    pub routes: usize,
    /// Routes the new mode took out of use: candidates before, held after.
    pub held: usize,
    /// Routes the new mode put back into use: held before, candidates
    /// after.
    pub released: usize,
    /// Destinations where the decision process then chose another route,
    /// or none.
    pub best_changed: usize,
}

/// What judging every route not validated yet again under a new startup
/// setting did (see [`Rib::set_startup`]), for the caller to log: counts,
/// as for a [`Rejudged`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupChange {
    /// The setting before.
    pub from: Startup,
    /// The setting now.
    pub to: Startup,
    /// Routes used with state `disabled`, each judged again; the others
    /// are not the setting's business.
    pub routes: usize,
    /// Routes the new setting took out of use: candidates before, held
    /// after.
    pub held: usize,
    /// Routes the new setting put back into use: held before, candidates
    /// after.
    pub released: usize,
    /// Destinations where the decision process then chose another route,
    /// or none.
    pub best_changed: usize,
}

/// What verifying the path of every route again under a new ASPA mode did
/// (see [`Rib::set_aspa`]), for the caller to log: counts, as for a
/// [`Rejudged`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AspaRejudged {
    /// The mode before.
    pub from: AspaMode,
    /// The mode now.
    pub to: AspaMode,
    /// Routes held in the Adj-RIBs-In, each judged again.
    pub routes: usize,
    /// How many moved from one verdict to another: `(from, to, routes)`
    /// for each pair that occurred, as for [`Revalidation::changes`].
    pub changes: Vec<(AspaState, AspaState, usize)>,
    /// Routes the new mode took out of use: candidates before, held after.
    pub held: usize,
    /// Routes the new mode put back into use: held before, candidates
    /// after.
    pub released: usize,
    /// Destinations where the decision process then chose another route,
    /// or none.
    pub best_changed: usize,
}

impl Revalidation {
    /// The most destinations [`Revalidation::sample`] names.
    pub const SAMPLE: usize = 8;

    /// The most routes [`Revalidation::transitions`] lists: enough for an
    /// ordinary delta, which moves few routes, and a bound on the report
    /// (about 55 KB, 52 bytes a route on a 64-bit target) when a change
    /// moves a whole table.
    pub const LISTED: usize = 1024;

    /// Routes whose state changed.
    #[must_use]
    pub fn changed(&self) -> usize {
        self.changes.iter().map(|c| c.2).sum()
    }
}

/// The counts of a [`Revalidation`], a [`Rejudged`] or a
/// [`Reimport`](crate::Reimport) as the pass gathers them.
#[derive(Default)]
pub(crate) struct Tally {
    pub(crate) routes: usize,
    /// Routes per (from, to), indexed by [`slot`].
    moved: [[usize; 4]; 4],
    /// Routes per ASPA verdict (from, to), indexed by [`aspa_slot`].
    aspa: [[usize; 4]; 4],
    destinations: usize,
    sample: Vec<Prefix>,
    pub(crate) held: usize,
    pub(crate) released: usize,
    /// Routes judged again that import policy and what acts on the state
    /// now make something else of: other attributes, another state set,
    /// held where used or the reverse, or held for another reason, or not
    /// kept.
    pub(crate) changed: usize,
    /// Routes judged again that import policy now rejects whatever their
    /// state, and that are no longer kept.
    pub(crate) dropped: usize,
    transitions: Vec<Transition>,
    unlisted: usize,
}

impl Tally {
    /// With `more`, of the destinations that come after.
    fn join(&mut self, more: Tally) {
        for (all, more) in [
            (&mut self.routes, more.routes),
            (&mut self.destinations, more.destinations),
            (&mut self.held, more.held),
            (&mut self.released, more.released),
            (&mut self.changed, more.changed),
            (&mut self.dropped, more.dropped),
            (&mut self.unlisted, more.unlisted),
        ] {
            *all += more;
        }
        for (all, more) in [(&mut self.moved, more.moved), (&mut self.aspa, more.aspa)] {
            for (all, more) in all.iter_mut().flatten().zip(more.into_iter().flatten()) {
                *all += more;
            }
        }
        let room = Revalidation::SAMPLE - self.sample.len();
        self.sample.extend(more.sample.into_iter().take(room));
        let room = Revalidation::LISTED - self.transitions.len();
        self.unlisted += more.transitions.len().saturating_sub(room);
        self.transitions
            .extend(more.transitions.into_iter().take(room));
    }

    /// The report, with `best_changed` from the decision process that
    /// followed; `None` when no route changed state or verdict.
    fn finish(self, best_changed: usize) -> Option<Revalidation> {
        let mut changes = Vec::new();
        for from in RovState::ALL {
            for to in RovState::ALL {
                let n = self.moved[slot(from)][slot(to)];
                if n > 0 {
                    changes.push((from, to, n));
                }
            }
        }
        let aspa = self.aspa_changes();
        if changes.is_empty() && aspa.is_empty() {
            return None;
        }
        Some(Revalidation {
            routes: self.routes,
            changes,
            aspa,
            destinations: self.destinations,
            sample: self.sample,
            best_changed,
            held: self.held,
            released: self.released,
            transitions: self.transitions,
            unlisted: self.unlisted,
        })
    }

    /// The moves from one ASPA verdict to another.
    fn aspa_changes(&self) -> Vec<(AspaState, AspaState, usize)> {
        AspaState::ALL
            .into_iter()
            .flat_map(|from| AspaState::ALL.map(|to| (from, to)))
            .map(|(from, to)| (from, to, self.aspa[aspa_slot(from)][aspa_slot(to)]))
            .filter(|(_, _, n)| *n > 0)
            .collect()
    }
}

/// The index of `state` in [`RovState::ALL`].
fn slot(state: RovState) -> usize {
    match state {
        RovState::Valid => 0,
        RovState::Invalid => 1,
        RovState::NotFound => 2,
        RovState::Disabled => 3,
    }
}

/// The index of `state` in [`AspaState::ALL`].
fn aspa_slot(state: AspaState) -> usize {
    match state {
        AspaState::Valid => 0,
        AspaState::Invalid => 1,
        AspaState::Unknown => 2,
        AspaState::Disabled => 3,
    }
}

/// Routes that are being validated again, some destinations at a time.
pub(crate) struct Restating {
    rov: bool,
    aspa: bool,
    /// The last destination that is done, if any is.
    done: Option<(AddressFamily, Prefix)>,
    /// So far.
    tally: Tally,
    best_changed: usize,
    /// What [`Rib::set_startup`] was told meanwhile: it is about the routes that have no state,
    /// and which those are is known in the end.
    startup: Option<Startup>,
}

/// So many changed prefixes, and more, are looked at as if all had changed: that is done in
/// pages, with other inputs between them.
const MANY: usize = 4096;

/// ASPA verdicts of one walk over the tables, by the attribute set of the
/// path and the direction it must run in (issue #80): the interner shares a
/// set among the routes that have it, so a full table's paths are verified
/// once for each of its sets, not once for each route. Dropped with the
/// walk, so it never outlives the records it was made from, nor holds more
/// than one entry for each set in the tables. Each entry holds its set, so
/// that the address that is its key names no other while it is there.
type PathMemo = HashMap<(usize, PathDirection), (Arc<AttrSet>, AspaState)>;

/// `f` of each destination of `table`, or of those in `ranges`.
fn each_in(
    table: &Table,
    ranges: Option<&[RangeInclusive<Prefix>]>,
    f: &mut dyn FnMut(Prefix, Dest<'_>),
) {
    let Some(ranges) = ranges else {
        return table.iter().for_each(|(p, d)| f(p, d));
    };
    for range in ranges {
        let first = *range.start();
        let own = table.get(first).map(|d| (first, d));
        let rest = table.after(Some(first));
        own.into_iter()
            .chain(rest.take_while(|(p, _)| range.contains(p)))
            .for_each(|(p, d)| f(p, d));
    }
}

impl Rib {
    /// The validation source changed (issue #56): use `change.source` from
    /// now on, and validate again every route held in an Adj-RIB-In that
    /// `change.affected` covers (RFC 6811 §4), in place. Each route whose
    /// state changed goes through import policy again, which sees the new
    /// state, and its destination through the decision process; the
    /// Adj-RIB-In keeps it whatever policy now says of it, as it did
    /// before, since policy accepts it with some state (see `judge`). What
    /// follows comes out as it does for an UPDATE, after one
    /// [`Output::Revalidated`] that counts the changes, if any route's
    /// state changed: FIB changes, and UPDATEs sent or held back by the
    /// RFC 4271 §9.2.1.1 pacing. Routes import policy rejected for their
    /// state are validated again too, since the new state may make policy
    /// accept them.
    ///
    /// Changes must be given in the order the producer made them; a run
    /// of them may be given as one, with the last source and every
    /// affected set merged (see [`ValidationChange`]).
    ///
    /// Finding the affected routes: a table is in prefix order, and the
    /// prefixes one changed prefix covers (RFC 6811 §2) are one range of
    /// that order, so the changed prefixes become ranges, sorted, those
    /// inside another dropped. A delta then costs finding the first prefix of
    /// each range and a lookup for each destination in one, and never visits
    /// a destination outside. [`AffectedPrefixes::All`] is every destination
    /// of every table. Either way the cost of the routes whose state changes,
    /// through import policy and the decision process, soon outweighs that of
    /// finding them.
    ///
    /// Where `change.aspa` says that ASPA verdicts may differ, and the
    /// ASPA mode has paths verified, every table is walked and every path
    /// verified again, once for each set of attributes; no index leads
    /// from an AS to the paths through it. Likewise where policy has paths
    /// verified itself ([`Policies::import_checks`]).
    ///
    /// Where [`Rib::set_page`] has set a page, a change that may concern every route is not done
    /// at once but by [`Rib::import_more`], and for the peers whose export policy reads the state
    /// by [`Rib::more`]. A route is used with the state it had until its turn comes, one that
    /// arrives with the new one.
    pub fn validation_changed(
        &mut self,
        change: ValidationChange,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let ValidationChange {
            source,
            affected,
            aspa,
            keys: _,
        } = change;
        let paths = aspa;
        let aspa = aspa && (self.aspa().verifies() || self.imports_check_paths());
        let many = paths
            || match &affected {
                AffectedPrefixes::All => true,
                AffectedPrefixes::CoveredBy(changed) => changed.len() >= MANY,
            };
        if many && self.s.page != usize::MAX {
            let old = std::mem::replace(&mut self.s.cx.validation, source);
            self.restate(old, (!affected.is_empty(), aspa, paths), now, out);
            return;
        }
        self.s.validated_by = Some(std::mem::replace(&mut self.s.cx.validation, source));
        self.s.cx.policies.checks_with(&self.s.cx.validation);
        let rejudge = Rejudge::Restated {
            rov: !affected.is_empty(),
            aspa,
        };
        let ranges = match &affected {
            _ if aspa => None,
            AffectedPrefixes::All => None,
            AffectedPrefixes::CoveredBy(changed) => Some(covered_ranges(changed)),
        };
        // First, with the routes that the kernel has: what goes and comes after that is asked of
        // the new data, as it was and as it is.
        if let Some(old) = self.s.validated_by.clone() {
            self.resend_validated(&old, (!affected.is_empty(), paths), ranges.as_deref(), out);
        }
        let mut scratch = self.scratch.take().unwrap_or_default();
        let tally = self.walk(ranges.as_deref(), rejudge, &mut scratch);
        if let Some(report) = tally.finish(best_changed(&scratch.dirty)) {
            out.put(Output::Revalidated(report));
        }
        // Those the walk found another best route or state for are exported
        // again as they are.
        let done: HashSet<Prefix> = (scratch.dirty.iter())
            .filter(|_| self.exports_ask(paths))
            .filter(|d| match (&d.old, &d.new) {
                (Some(a), Some(b)) => !a.same(b) || !a.same_state(b),
                _ => true,
            })
            .map(|d| d.prefix)
            .collect();
        self.finish(&mut scratch, now, out);
        self.scratch = Some(scratch);
        let policies = Arc::clone(&self.s.cx.policies);
        let checks = |p: &PeerInfo| paths && policies.export_checks_paths(p);
        let reads = |p: &PeerInfo| !checks(p) && policies.export_reads_rov(p);
        self.reexport_validated(&reads, ranges.as_deref(), &done, now, out);
        self.reexport_validated(&checks, None, &done, now, out);
        self.s.validated_by = None;
    }

    /// Give the kernel, other tables and the IGPs what their filters leave of the routes now
    /// that the validation data is another than `old`, where the filters ask for it: of the
    /// origins if `rov`, of those in `ranges`, and of the paths if `paths`.
    ///
    /// Time: O(n), n the destinations concerned, and O(1) without such a filter.
    fn resend_validated(
        &mut self,
        old: &Arc<dyn ValidationSource>,
        (rov, paths): (bool, bool),
        ranges: Option<&[RangeInclusive<Prefix>]>,
        out: &mut impl Sink,
    ) {
        let policies = Arc::clone(&self.s.cx.policies);
        let asked = policies.kernel_checks();
        let paths = paths && asked.paths;
        if !(paths || rov && asked.origins) {
            return;
        }
        let new = Arc::clone(&self.s.cx.validation);
        for family in [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST] {
            let Some(table) = self.tables.get(family) else {
                continue;
            };
            if self.s.deferred(family) {
                continue;
            }
            each_in(table, ranges.filter(|_| !paths), &mut |prefix, dest| {
                let Some(best) = self.s.best(dest) else {
                    return;
                };
                // The filters answered with the data from before.
                policies.checks_with(old);
                let previous = self.s.given(prefix, &best);
                policies.checks_with(&new);
                self.s.resend((family, prefix), dest, &best, previous, out);
            });
        }
    }

    /// [`Rib::validation_changed`] in pages, `old` being the source before: of the origins if
    /// `rov`, of the paths where routes come in if `aspa`, and where they go out if `paths`.
    fn restate(
        &mut self,
        old: Arc<dyn ValidationSource>,
        (rov, aspa, paths): (bool, bool, bool),
        now: Instant,
        out: &mut impl Sink,
    ) {
        let policies = Arc::clone(&self.s.cx.policies);
        policies.checks_with(&self.s.cx.validation);
        let asks = |p: &PeerInfo| {
            rov && policies.export_reads_rov(p) || paths && policies.export_checks_paths(p)
        };
        let peers: Vec<IpAddr> = (self.peers()).filter(|p| asks(p)).map(|p| p.addr).collect();
        self.resend_validated(&old, (rov, paths), None, out);
        let past = Before {
            policies: Arc::clone(&policies),
            validation: old,
        };
        self.export_again(&past, &peers, now, out);
        if !rov && !aspa {
            return;
        }
        // One that is on the way begins again, for what it was about too.
        let before = self.restating.take();
        let (was_rov, was_aspa) = before.as_ref().map_or((false, false), |b| (b.rov, b.aspa));
        let (startup, tally, best_changed) =
            before.map_or_else(Default::default, |b| (b.startup, b.tally, b.best_changed));
        self.s.cx.has_old_states = true;
        self.restating = Some(Restating {
            rov: rov || was_rov,
            aspa: aspa || was_aspa,
            done: None,
            tally,
            best_changed,
            startup,
        });
    }

    /// The next page of what [`restate`](Self::restate) began.
    ///
    /// Time: O(r), r the routes to the destinations of a page.
    pub(crate) fn restate_more(&mut self, now: Instant, out: &mut impl Sink) {
        let Some(mut all) = self.restating.take() else {
            return;
        };
        let mut scratch = self.scratch.take().unwrap_or_default();
        let rejudge = Rejudge::Restated {
            rov: all.rov,
            aspa: all.aspa,
        };
        let page = self.s.page.min(PAGE);
        let (tally, done) = self.walk_page(all.done, page, rejudge, &mut scratch);
        all.tally.join(tally);
        all.best_changed += best_changed(&scratch.dirty);
        all.done = done;
        self.finish(&mut scratch, now, out);
        self.scratch = Some(scratch);
        if done.is_some() {
            self.restating = Some(all);
            return;
        }
        self.s.cx.has_old_states = false;
        if let Some(report) = all.tally.finish(all.best_changed) {
            out.put(Output::Revalidated(report));
        }
        if let Some(startup) = all.startup {
            self.set_startup(startup, now, out);
        }
    }

    /// Whether import policy for some routes that there are has paths verified. Our own have none
    /// but for what policy gives them, and verifies then.
    fn imports_check_paths(&self) -> bool {
        self.sources()
            .any(|p| self.s.cx.policies.import_checks(p).paths)
    }

    /// Whether export policy to some peer reads the validation state, or has paths verified
    /// if `paths`.
    fn exports_ask(&self, paths: bool) -> bool {
        let policies = &self.s.cx.policies;
        self.peers()
            .any(|p| policies.export_reads_rov(p) || paths && policies.export_checks_paths(p))
    }

    /// Export the routes in `ranges`, or all, again, but for `done`, to the peers
    /// that `asks` is true for, whose export policy reads the state: that of
    /// a route as it leaves may
    /// have changed though that of the route as it came has not (RFC 8893
    /// §3).
    fn reexport_validated(
        &mut self,
        asks: &dyn Fn(&PeerInfo) -> bool,
        ranges: Option<&[RangeInclusive<Prefix>]>,
        done: &HashSet<Prefix>,
        now: Instant,
        out: &mut impl Sink,
    ) {
        let peers: Vec<IpAddr> = (self.peers()).filter(|p| asks(p)).map(|p| p.addr).collect();
        if peers.is_empty() {
            return;
        }
        self.s.tick(now);
        for addr in peers {
            let Some(id) = self.s.up_id(addr) else {
                continue;
            };
            for family in self.s.peer(id).info.families.clone() {
                if self.s.deferred(family) {
                    continue;
                }
                let Some(table) = self.tables.get(family) else {
                    continue;
                };
                let paths = self.s.peer(id).info.path_limit(family).is_some();
                let mut batch = Batch::default();
                let mut again = |prefix: Prefix, dest: Dest<'_>| {
                    if paths {
                        let sync = crate::addpath::Sync::Change;
                        (self.s).sync_paths(id, family, prefix, Some(dest), sync, &mut batch);
                        return;
                    }
                    if done.contains(&prefix) {
                        return;
                    }
                    let now = self.s.exporting();
                    let before = crate::Exporting {
                        validation: (self.s.validated_by.as_deref()).unwrap_or(now.validation),
                        ..now
                    };
                    let best = self.s.best(dest);
                    let before = self.s.exported(before, family, prefix, best.as_ref(), id);
                    let after = (self.s).exported(now, family, prefix, best.as_ref(), id);
                    (self.s).offer(
                        id,
                        (family, prefix),
                        (before, after),
                        Some(dest),
                        &mut batch,
                    );
                };
                each_in(table, ranges, &mut again);
                self.s.send(id, family, batch, out);
            }
        }
    }

    /// What routes are validated by.
    #[must_use]
    pub fn validation_source(&self) -> Arc<dyn ValidationSource> {
        Arc::clone(&self.s.cx.validation)
    }

    /// Use `enforcement` from now on (RFC 6811 §5: "rejecting all
    /// "invalid" routes", or preferring by state, as the operator
    /// configured): judge every route held in an Adj-RIB-In again under
    /// it, with the validation state it has, and run the decision process
    /// for every destination, since the ranking may have changed too. A
    /// route the new mode rules out is held, and one it admits again is
    /// used again, with no UPDATE and no ROUTE-REFRESH. What follows comes
    /// out after one [`Output::Enforcement`] that counts it: FIB changes,
    /// and UPDATEs sent or held back by the RFC 4271 §9.2.1.1 pacing, as
    /// for an UPDATE. Nothing happens when the mode is the current one.
    ///
    /// It is the walk [`Rib::validation_changed`] makes for
    /// [`AffectedPrefixes::All`], made on a reload that changes the mode.
    pub fn set_enforcement(&mut self, enforcement: Enforcement, now: Instant, out: &mut impl Sink) {
        let from = self.s.cx.acting.ranking.enforcement;
        if from == enforcement {
            return;
        }
        self.s.cx.acting.ranking.enforcement = enforcement;
        let mut scratch = self.scratch.take().unwrap_or_default();
        let tally = self.walk(None, Rejudge::All, &mut scratch);
        out.put(Output::Enforcement(Rejudged {
            from,
            to: enforcement,
            routes: tally.routes,
            held: tally.held,
            released: tally.released,
            best_changed: best_changed(&scratch.dirty),
        }));
        self.finish(&mut scratch, now, out);
        self.scratch = Some(scratch);
    }

    /// Use the ASPA mode `mode` from now on: verify the path of every route
    /// held in an Adj-RIB-In again, which gives verdicts when ASPA is
    /// turned on and takes them back when it is turned off, and judge every
    /// route again under it. What follows comes out after one
    /// [`Output::Aspa`] that counts it, as for [`Rib::set_enforcement`].
    /// Nothing happens when the mode is the current one.
    pub fn set_aspa(&mut self, mode: AspaMode, now: Instant, out: &mut impl Sink) {
        let from = self.s.cx.acting.ranking.aspa;
        if from == mode {
            return;
        }
        self.s.cx.acting.ranking.aspa = mode;
        let mut scratch = self.scratch.take().unwrap_or_default();
        let tally = self.walk(None, Rejudge::Aspa, &mut scratch);
        out.put(Output::Aspa(AspaRejudged {
            from,
            to: mode,
            routes: tally.routes,
            changes: tally.aspa_changes(),
            held: tally.held,
            released: tally.released,
            best_changed: best_changed(&scratch.dirty),
        }));
        self.finish(&mut scratch, now, out);
        self.scratch = Some(scratch);
    }

    /// Use `startup` from now on for the routes not validated yet, those
    /// used with state `disabled` (RFC 6811 §2: none leaves the decision
    /// process for its state "unless explicitly configured to do so"):
    /// under [`Startup::Hold`] they are held ([`crate::Held::Startup`]),
    /// under [`Startup::Accept`] used. Every such route is judged again,
    /// and its destination decided again; the others, validated or given
    /// a state by import policy, are left as they are. What follows comes
    /// out after one [`Output::Startup`] that counts it, as for
    /// [`Rib::set_enforcement`]. Nothing happens when the setting is the
    /// current one.
    ///
    /// The owner holds routes only while it waits for the first data of
    /// a validation source it expects: a route the [`NullSource`] of
    /// validation turned off judges is `disabled` too, so the owner turns
    /// the hold off before it turns validation off.
    ///
    /// [`NullSource`]: bgpfc_rpki::NullSource
    pub fn set_startup(&mut self, startup: Startup, now: Instant, out: &mut impl Sink) {
        if let Some(all) = &mut self.restating {
            // Those that have no state yet are about to have one: none is released before.
            all.startup = Some(startup);
            return;
        }
        let from = self.s.cx.acting.startup;
        if from == startup {
            return;
        }
        self.s.cx.acting.startup = startup;
        let mut scratch = self.scratch.take().unwrap_or_default();
        let tally = self.walk(None, Rejudge::Unvalidated, &mut scratch);
        out.put(Output::Startup(StartupChange {
            from,
            to: startup,
            routes: tally.routes,
            held: tally.held,
            released: tally.released,
            best_changed: best_changed(&scratch.dirty),
        }));
        self.finish(&mut scratch, now, out);
        self.scratch = Some(scratch);
    }

    /// [`walk`](Self::walk) `most` destinations after `done`, or fewer at the end of a
    /// table. What it returns with the tally is `done` for the next time, `None` when
    /// there is no more.
    pub(crate) fn walk_page(
        &mut self,
        done: Option<(AddressFamily, Prefix)>,
        most: usize,
        rejudge: Rejudge<'_>,
        scratch: &mut Scratch,
    ) -> (Tally, Option<(AddressFamily, Prefix)>) {
        if done.is_none() && most == usize::MAX {
            return (self.walk(None, rejudge, scratch), None);
        }
        let mut families: Vec<AddressFamily> = self.tables.iter().map(|(f, _)| f).collect();
        families.sort_unstable();
        families.retain(|f| done.is_none_or(|(family, _)| *f >= family));
        for family in families {
            let from = done.filter(|(f, _)| *f == family).map(|(_, prefix)| prefix);
            // invariant: a family of the tables.
            let table = self.tables.get(family).unwrap();
            let mut page = table.after(from).take(most).map(|(prefix, _)| prefix);
            let Some(first) = page.next() else {
                continue;
            };
            let last = page.last().unwrap_or(first);
            let tally = self.walk_in(Some(family), Some(&[first..=last]), rejudge, scratch);
            return (tally, Some((family, last)));
        }
        (Tally::default(), None)
    }

    /// Visit the destinations of every table that `ranges` (from
    /// [`covered_ranges`]) cover, or all of them for `None`, with a
    /// [`Pass`] that judges again the routes `rejudge` names. The scratch
    /// gets the destinations to run Phase 3 for.
    pub(crate) fn walk(
        &mut self,
        ranges: Option<&[RangeInclusive<Prefix>]>,
        rejudge: Rejudge<'_>,
        scratch: &mut Scratch,
    ) -> Tally {
        self.walk_in(None, ranges, rejudge, scratch)
    }

    /// [`walk`](Self::walk) in the table of one family alone, if `only` names one.
    fn walk_in(
        &mut self,
        only: Option<AddressFamily>,
        ranges: Option<&[RangeInclusive<Prefix>]>,
        rejudge: Rejudge<'_>,
        scratch: &mut Scratch,
    ) -> Tally {
        let mut tally = Tally::default();
        scratch.made.expect_all();
        // Empty destinations to remove once a table's walk is done.
        let mut empty: Vec<Prefix> = Vec::new();
        let mut moves: Vec<Move> = Vec::new();
        let mut keys: Vec<Target> = Vec::new();
        let mut verdicts = PathMemo::new();
        // IPv4 before IPv6, whichever table came first, for the order of
        // the sample and the transitions.
        let mut tables: Vec<(AddressFamily, &mut Table)> = self.tables.iter_mut().collect();
        tables.sort_by_key(|(family, _)| *family);
        tables.retain(|(family, _)| only.is_none_or(|f| f == *family));
        for (family, table) in tables {
            let paths = self.s.path_senders > 0 || self.s.may_share();
            let cx = &mut self.s.cx;
            let mut pass = Pass {
                family,
                local_as: cx.us.outside,
                source: &*cx.validation,
                peers: &mut self.s.peers,
                policies: &*cx.policies,
                acting: cx.acting,
                rejudge,
                flows: &cx.flows,
                names: &cx.names,
                nexthops: &mut self.s.nexthops,
                tally: &mut tally,
                scratch: &mut *scratch,
                empty: &mut empty,
                moves: &mut moves,
                keys: &mut keys,
                verdicts: &mut verdicts,
                found: None,
                relinked: false,
                paths,
                thirds: self.s.backups.are_kept(),
            };
            match ranges {
                None => {
                    table.v4().visit(|k, d| pass.destination(k.prefix(), d));
                    table.v6().visit(|p, d| pass.destination(p, d));
                }
                Some(ranges) => {
                    for range in of_family(ranges, family) {
                        let ends = (Ipv4Key::new(*range.start()), Ipv4Key::new(*range.end()));
                        if let (Some(first), Some(last)) = ends {
                            (table.v4()).visit_range(&(first..=last), |k, d| {
                                pass.destination(k.prefix(), d);
                            });
                        } else {
                            (table.v6()).visit_range(range, |p, d| pass.destination(p, d));
                        }
                    }
                }
            }
            for prefix in empty.drain(..) {
                table.remove(prefix);
            }
        }
        tally
    }

    /// Visit the destinations `v4` and `v6` (sorted, each once) of every
    /// table with a [`Pass`] that judges again what `rejudge` names. The scratch gets the
    /// destinations to run Phase 3 for.
    pub(crate) fn walk_points(
        &mut self,
        v4: &[Ipv4Key],
        v6: &[Prefix],
        rejudge: Rejudge<'_>,
        scratch: &mut Scratch,
    ) -> Tally {
        let mut tally = Tally::default();
        let (mut empty, mut moves, mut keys) = (Vec::new(), Vec::new(), Vec::new());
        let mut verdicts = PathMemo::new();
        let mut tables: Vec<(AddressFamily, &mut Table)> = self.tables.iter_mut().collect();
        tables.sort_by_key(|(family, _)| *family);
        for (family, table) in tables {
            let paths = self.s.path_senders > 0 || self.s.may_share();
            let cx = &mut self.s.cx;
            let mut pass = Pass {
                family,
                local_as: cx.us.outside,
                source: &*cx.validation,
                peers: &mut self.s.peers,
                policies: &*cx.policies,
                acting: cx.acting,
                rejudge,
                flows: &cx.flows,
                names: &cx.names,
                nexthops: &mut self.s.nexthops,
                tally: &mut tally,
                scratch: &mut *scratch,
                empty: &mut empty,
                moves: &mut moves,
                keys: &mut keys,
                verdicts: &mut verdicts,
                found: None,
                relinked: false,
                paths,
                thirds: self.s.backups.are_kept(),
            };
            for k in v4 {
                if let Some(mut d) = table.v4().get_mut(*k) {
                    pass.destination(k.prefix(), &mut d);
                }
            }
            for p in v6 {
                if let Some(mut d) = table.v6().get_mut(*p) {
                    pass.destination(*p, &mut d);
                }
            }
        }
        tally
    }
}

/// Destinations among `dirty` where the decision process chose another
/// route, or none.
pub(crate) fn best_changed(dirty: &[Dirty]) -> usize {
    dirty
        .iter()
        .filter(|d| !same_best(d.old.as_ref(), d.new.as_ref()))
        .count()
}

/// Whether `a` and `b` are the same best route, or both none.
fn same_best(a: Option<&Route>, b: Option<&Route>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.same(b),
        _ => false,
    }
}

/// Which routes a [`Pass`] judges again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rejudge<'a> {
    /// Those whose verdicts the validation source now gives differ: every
    /// route visited is first validated again (RFC 6811 §4) if `rov`, and
    /// its path verified again if `aspa`.
    Restated { rov: bool, aspa: bool },
    /// Every route, with its path verified again: the ASPA mode changed.
    Aspa,
    /// Every route, with the state it has: the enforcement mode changed.
    All,
    /// Every route used with state `disabled`, with that state: the
    /// startup setting changed, which acts on no other.
    Unvalidated,
    /// Every route of the peers whose slot is `true` here, with the state
    /// it has: their import policy changed.
    Import(&'a [bool]),
    /// Every route, with the state it has: the unicast routes that flow
    /// specifications are checked against changed.
    Flows,
    /// The routes whose signed path these say another verdict of.
    Signed(&'a bgpsec::Verdicts),
    /// No route is judged again: the routes whose next hop these say now
    /// resolves, or no longer does, move between the candidates and the
    /// routes held for their next hop, and a destination whose best route
    /// goes through a next hop that moved is noted for the FIB. Sorted by
    /// next hop.
    NextHop(&'a [(Target, Shift)]),
}

/// What validating routes again needs of the RIB, borrowed apart from
/// the table being walked.
struct Pass<'a> {
    family: AddressFamily,
    local_as: Asn,
    source: &'a dyn ValidationSource,
    peers: &'a mut Vec<Option<PeerState>>,
    policies: &'a dyn Policies,
    /// What acts on the verdicts beyond policy.
    acting: Acting,
    /// Which routes to judge again: those whose state changed, or with
    /// the state they have, every route, those not validated yet or those
    /// of some peers.
    rejudge: Rejudge<'a>,
    /// The flow specifications, for whether they are to be used.
    flows: &'a Flows,
    names: &'a Names,
    /// The next-hop index, kept up to date as routes change next hop.
    nexthops: &'a mut NextHops,
    tally: &'a mut Tally,
    scratch: &'a mut Scratch,
    /// Destinations left with no route, for the caller to remove.
    empty: &'a mut Vec<Prefix>,
    /// The routes of the destination being validated again whose state
    /// moved among valid, invalid and not-found.
    moves: &'a mut Vec<Move>,
    /// The next hops the destination's routes had before they were
    /// judged again, for the next-hop index.
    keys: &'a mut Vec<Target>,
    /// The ASPA verdicts the walk has made.
    verdicts: &'a mut PathMemo,
    /// The origin of a route of the destination, and the state it gives.
    found: Option<(RouteOrigin, RovState)>,
    /// Whether a route of the destination changed next hop, or went.
    relinked: bool,
    /// Whether some peer is sent several paths of a prefix (RFC 7911 §5):
    /// a change of any candidate, not only of the best, is news to it.
    paths: bool,
    /// As [`Decide::thirds`].
    thirds: bool,
}

/// A route whose state moved among valid, invalid and not-found, until
/// its destination has been decided and its [`Transition`] can say what
/// became of it.
struct Move {
    peer: PeerId,
    /// The Path Identifier it came with (RFC 7911 §3), zero for none.
    path: u32,
    addr: IpAddr,
    origin: RouteOrigin,
    from: RovState,
    to: RovState,
}

/// What a route validated again is found to be.
struct Verdict {
    /// Its Route Origin ASN, if its origin was looked up.
    origin: Option<RouteOrigin>,
    /// Its RFC 6811 state.
    rov: RovState,
    /// Its ASPA verdict.
    aspa: AspaState,
    /// Whether the RFC 6811 state is another than before.
    moved: bool,
}

/// What validating one route again did, for its destination.
#[derive(Clone, Copy, Default)]
struct Redone {
    /// Its RFC 6811 state or its ASPA verdict changed.
    restated: bool,
    /// It is a candidate with a new state or new attributes, or one that
    /// came or went: the decision process must run.
    changed: bool,
    /// How it came out.
    outcome: Outcome,
}

/// How a route judged again came out; the order is by how much that is to
/// its destination, whose outcome is the greatest of its routes'.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    /// As it was.
    #[default]
    Same,
    /// Different, by its state or its attributes.
    Altered,
    /// Different, and moved between the candidates and the held routes.
    Moved,
}

impl Pass<'_> {
    /// Validate again the routes held for `prefix`, in place, and run
    /// import policy and enforcement again on those whose state changed,
    /// or on those `rejudge` names; the scratch gets the destination with
    /// its best route before and after if its candidates, or its best
    /// route, changed.
    fn destination(&mut self, prefix: Prefix, dest: &mut DestMut<'_>) {
        let old = self.nexthops.best(dest.view());
        self.relinked = false;
        self.found = None;
        let mut done = Redone::default();
        let first = self.restate_all(prefix, dest, &mut done);
        self.keys.clear();
        let pool = &self.nexthops.pool;
        if first < dest.len() {
            self.keys.extend(dest.iter().map(|(r, _)| pool.next_hop(r)));
        }
        // The routes no state admits any more.
        let mut dropped: Vec<(PeerId, u32)> = Vec::new();
        for i in first..dest.len() {
            let id = dest.id(i);
            let from = (dest.route(i).peer(), id);
            let watched = self.scratch.touched.is_some() || self.scratch.timed.is_some();
            let look = |pass: &Self, r: &Packed| crate::monitor::look(&pass.nexthops.pool, r);
            let was = watched.then(|| look(self, dest.route(i)));
            let r = self.packed(prefix, dest.route_mut(i), id, &mut dropped);
            // One no state admits any more is held until it goes, below.
            if was.is_some_and(|was| was != look(self, dest.route(i))) {
                let to = (self.family, prefix);
                self.scratch.note_touched(from, to, false);
                self.scratch.note_timed(from, to);
            }
            done.restated |= r.restated;
            done.changed |= r.changed;
            done.outcome = done.outcome.max(r.outcome);
        }
        if done.outcome == Outcome::Moved {
            // Candidates first; a stable sort keeps their order.
            dest.sort_candidates_first();
        }
        self.drop_all(dest, dropped);
        // After the loop and the drops: which next hops the destination
        // has a route through now.
        if self.relinked {
            self.nexthops.remark(prefix, self.keys, dest.view());
        }
        if done.restated {
            self.tally.destinations += 1;
            if self.tally.sample.len() < Revalidation::SAMPLE {
                self.tally.sample.push(prefix);
            }
        }
        // Another state alone changes nothing about the order, unless the routes are
        // ranked by it.
        let ranked_by_it = self.acting.ranking.enforcement == Enforcement::PreferValid;
        if done.changed && (first < dest.len() || ranked_by_it) {
            Decide {
                peers: self.peers,
                ranking: self.acting.ranking,
                thirds: self.thirds,
                best_alone: false,
            }
            .run(self.nexthops, dest);
        }
        self.scratch.lacks_order |= dest.view().lacks_order();
        let new = self.nexthops.best(dest.view());
        // A pass that is not a change of the validation source judges
        // routes again whose state did not change, and most come out as
        // they were: only a destination whose best route is another, or
        // is used otherwise, or goes through a next hop that moved, is
        // noted, so that a pass over a full table does not note every
        // destination. Where a peer is sent several paths (RFC 7911 §5),
        // one that any route came out different of is noted too: that peer
        // may have been sent the route without its being the best.
        let same = match (&old, &new) {
            (None, None) => true,
            (Some(a), Some(b)) => a.same(b) && a.same_state(b),
            _ => false,
        };
        let moved = match self.rejudge {
            Rejudge::NextHop(shifts) => {
                new.as_ref().is_some_and(|r| match shift(shifts, r.next_hop()) {
                    // Resolved or not is news of the best route if it is that all the same
                    // (`Forward::Loose`).
                    Some(Shift::Moved | Shift::Resolved | Shift::Unresolved) => true,
                    // Its metric is sent with the cost (RFC 7311 §3.4.3).
                    Some(Shift::Recosted) => r.attrs.aigp().is_some(),
                    _ => false,
                })
                    // One of several in use may be another candidate.
                    || self.paths
                        && dest
                            .iter()
                            .take(dest.candidates())
                            .any(|(r, _)| {
                                let next_hop = self.nexthops.pool.next_hop(r);
                                shift(shifts, next_hop) == Some(Shift::Moved)
                            })
            }
            _ => false,
        };
        let noted = matches!(self.rejudge, Rejudge::Restated { .. })
            || !same
            || (self.paths && done.outcome != Outcome::Same);
        if (done.changed && noted) || moved {
            self.scratch.dirty.push(Dirty {
                family: self.family,
                prefix,
                old,
                new,
                merged: false,
            });
        }
        self.list(prefix, dest.view());
        if dest.is_empty() {
            self.empty.push(prefix);
        }
    }

    /// Take the routes to `dest` out that are `dropped`.
    ///
    /// Time: O(k) for each of them, k the routes to the destination.
    fn drop_all(&mut self, dest: &mut DestMut<'_>, dropped: Vec<(PeerId, u32)>) {
        for (peer, id) in dropped {
            if let Some(i) = dest.position(peer, id) {
                let r = self.nexthops.pool.unpack(dest.remove(i));
                let state = self.peers[peer.index()].as_mut().filter(|_| r.stale);
                if let Some(state) = state {
                    let n = state.adj_in_stale.or_default(self.family);
                    *n = n.saturating_sub(1);
                }
                self.scratch.released.push(r.attrs);
                self.scratch.released.extend(r.received);
            }
        }
    }

    /// [`restate`](Self::restate) the routes of `dest`, one after the other, until one
    /// takes more. How many are done.
    fn restate_all(&mut self, prefix: Prefix, dest: &mut DestMut<'_>, done: &mut Redone) -> usize {
        if !matches!(self.rejudge, Rejudge::Restated { aspa: false, .. }) {
            return 0;
        }
        for i in 0..dest.len() {
            let path = dest.id(i);
            let Some(r) = self.restate(prefix, dest.route_mut(i), path) else {
                return i;
            };
            done.restated |= r.restated;
            done.changed |= r.changed;
            done.outcome = done.outcome.max(r.outcome);
        }
        dest.len()
    }

    /// Validate the route in `packed` to `prefix`, sent with Path Identifier `path`,
    /// again, and give it the state it has now, where nothing else can change: it is
    /// used and stays so, and import policy does not look at the state. `None`, with
    /// nothing done, if that is not so.
    fn restate(&mut self, prefix: Prefix, packed: &mut Packed, path: u32) -> Option<Redone> {
        if !self.family.is_unicast() || packed.held().is_some() {
            return None;
        }
        // Its own state is not all that counts.
        if self.checks(packed.peer()).origins {
            return None;
        }
        let origin = self.nexthops.pool.origin(packed, self.local_as);
        let rov = match self.found {
            Some((of, rov)) if of == origin => rov,
            _ => self.source.rov(prefix, origin),
        };
        self.found = Some((origin, rov));
        let was = packed.verdicts();
        if rov == was.rov() {
            self.tally.routes += 1;
            return Some(Redone::default());
        }
        let info = &self.peers.get(packed.peer().index())?.as_ref()?.info;
        let now = Verdicts::new(rov, was.aspa()).with_set(was.rov_set());
        let ours = LocalSource::of(info.addr).is_some();
        if !ours && self.acting.holds(now.used(), now.aspa()).is_some()
            || self.policies.import_tells_apart(info, was.rov(), rov)
            // To a filter of BIRD's one without a path is of AS 0, whatever its state here.
            || origin == RouteOrigin::As(self.local_as) && self.policies.as_in_bird()
        {
            return None;
        }
        packed.set_verdicts(now);
        self.tally.routes += 1;
        self.tally.moved[slot(was.rov())][slot(rov)] += 1;
        // As `route` has it.
        if was.rov() != RovState::Disabled && rov != RovState::Disabled {
            self.moves.push(Move {
                peer: packed.peer(),
                path,
                addr: info.addr,
                origin,
                from: was.rov(),
                to: rov,
            });
        }
        Some(Redone {
            restated: true,
            changed: true,
            outcome: Outcome::Altered,
        })
    }

    /// List the moves among valid, invalid and not-found of `dest`'s
    /// routes (issue #59), with what each route is now that the
    /// destination is decided, up to [`Revalidation::LISTED`] in all, and
    /// count the rest.
    fn list(&mut self, prefix: Prefix, dest: Dest<'_>) {
        for m in self.moves.drain(..) {
            // Not found: no state admits it any more, and it is gone.
            let Some(i) = dest.position(m.peer, m.path) else {
                self.tally.unlisted += 1;
                continue;
            };
            let route = match dest.route(i).held() {
                Some(by) => RouteStatus::Held(by),
                // The candidates come first, the best first of all.
                None if i == 0 => RouteStatus::Best,
                None => RouteStatus::Candidate,
            };
            if self.tally.transitions.len() < Revalidation::LISTED {
                self.tally.transitions.push(Transition {
                    family: self.family,
                    prefix,
                    peer: m.addr,
                    origin: m.origin,
                    from: m.from,
                    to: m.to,
                    route,
                });
            } else {
                self.tally.unlisted += 1;
            }
        }
    }

    /// The attributes `route` came with, and with the new verdict on its signed path where the
    /// pass is about those; `None` if it has none for it.
    fn received(&mut self, prefix: Prefix, route: &Route, path: u32) -> Option<Arc<AttrSet>> {
        let received = Arc::clone(route.received());
        let Rejudge::Signed(found) = self.rejudge else {
            return Some(received);
        };
        let (checked, verdict) = found.get(&(route.peer, prefix, path))?;
        (received.signed()).filter(|s| s.verdict != *verdict && s.path == *checked)?;
        let mut attrs = received.unpack();
        if let Some(signed) = &mut attrs.signed {
            signed.verdict = *verdict;
        }
        self.scratch.released.push(received);
        Some(self.nexthops.pool.intern(attrs))
    }

    /// [`Pass::route`] for a route as the table holds it.
    fn packed(
        &mut self,
        prefix: Prefix,
        packed: &mut Packed,
        path: u32,
        dropped: &mut Vec<(PeerId, u32)>,
    ) -> Redone {
        if let Rejudge::NextHop(shifts) = self.rejudge {
            return self.follow(prefix, packed, shifts);
        }
        // The startup setting acts on no route that has a state.
        let state = packed.verdicts().used();
        if self.rejudge == Rejudge::Unvalidated && state != RovState::Disabled {
            return Redone::default();
        }
        // A new import policy acts on the routes of its peers only.
        if let Rejudge::Import(selected) = self.rejudge
            && !selected
                .get(packed.peer().index())
                .copied()
                .unwrap_or(false)
        {
            return Redone::default();
        }
        // It may be used as it was received: as the instance others have.
        let mut route = self.nexthops.pool.open_again(packed);
        let received = route.received.clone();
        let done = self.route(prefix, &mut route, path, dropped);
        // invariant: `route` left it as it was, whose slot is occupied.
        let from = self.peers[route.peer.index()].as_ref().unwrap().neighbor;
        let now = self.nexthops.pack(&route, &from);
        let was = (self.nexthops.pool).unpack(std::mem::replace(packed, now));
        self.scratch.released.push(was.attrs);
        self.scratch.released.extend(received);
        done
    }

    /// Validate `route` to `prefix` again and, if its state changed or
    /// the pass judges it again whatever its state, judge it again;
    /// `dropped` gets its peer and its Path Identifier `path` if no state
    /// admits it any more.
    fn route(
        &mut self,
        prefix: Prefix,
        route: &mut Route,
        path: u32,
        dropped: &mut Vec<(PeerId, u32)>,
    ) -> Redone {
        let Some(received) = self.received(prefix, route, path) else {
            return Redone::default();
        };
        self.tally.routes += 1;
        let Some(Verdict {
            origin,
            rov,
            aspa,
            moved,
        }) = self.revalidate(prefix, route, &received)
        else {
            return Redone::default();
        };
        let from = route.verdicts.rov();
        let restated = moved || aspa != route.verdicts.aspa();
        let set = route.verdicts.rov_set();
        route.verdicts = Verdicts::new(rov, aspa).with_set(set);
        // Always found: the Adj-RIBs-In hold routes only of peers with a
        // slot, as a peer's routes go with it. A peer whose session ended
        // with its routes kept as stale keeps its slot and the session's
        // settings (RFC 4724 §4.2), so its stale routes are judged again
        // like any other (RFC 6811 §4).
        let Some(peer) = self.peers[route.peer.index()].as_mut() else {
            return Redone {
                restated,
                ..Redone::default()
            };
        };
        // Issue #59: a move among the RFC 6811 states is listed. One to or
        // from `disabled` is validation being switched on or off, which
        // moves every route: counted, not listed.
        if let Some(origin) = origin
            && moved
            && from != RovState::Disabled
            && rov != RovState::Disabled
        {
            self.moves.push(Move {
                peer: route.peer,
                path,
                addr: peer.info.addr,
                origin,
                from,
                to: rov,
            });
        }
        let was_held = route.held.is_some();
        let was = (set, route.held);
        let damped =
            (peer.damper.as_ref()).is_some_and(|d| d.suppresses(self.family, prefix, path));
        let unused = unused(self.flows, prefix, &peer.info, &received, damped);
        let judged = judge(
            (self.policies, self.scratch.made.of(peer.info.addr)),
            self.acting,
            &mut *self.nexthops,
            &peer.info,
            &To {
                family: self.family,
                subject: self.names.subject(prefix),
                key: self.names.key(prefix).map(|(_, key)| key),
                prefix,
                path,
            },
            &received,
            (rov, aspa, unused),
        );
        let (attrs, rov_set, held, gone) = match judged {
            Judged::Accepted { attrs, rov_set } => (attrs, rov_set, None, false),
            Judged::Held { by, rov_set } => (Arc::clone(&received), rov_set, Some(by), false),
            Judged::Unresolved { attrs, rov_set, by } => (attrs, rov_set, Some(by), false),
            // Policy accepted the route with some state when it was last
            // judged, so only a change of policy since can leave none: the
            // route is dropped, as one policy rejects on arrival is (see
            // `judge`), and the family noted, so that a later policy that
            // may take it asks the peer for it (RFC 2918). Kept behind the
            // candidates until the destination removes it, and no longer
            // counted.
            Judged::Dropped => {
                forget(peer, self.family, was_held);
                self.tally.dropped += 1;
                dropped.push((route.peer, path));
                (Arc::clone(&received), None, Some(Held::Policy), true)
            }
        };
        let is_held = held.is_some();
        if !gone && was_held != is_held {
            recount_held(peer, self.family, is_held, self.tally);
        }
        let refused = [was.1, held.filter(|_| !gone)].map(|h| h == Some(Held::Policy));
        if refused[0] != refused[1] {
            let n = peer.adj_in_refused.or_default(self.family);
            *n = n.saturating_add_signed(if refused[1] { 1 } else { -1 });
        }
        let replaced = std::mem::replace(&mut route.attrs, attrs);
        let unchanged = Arc::ptr_eq(&replaced, &route.attrs);
        self.relink(replaced.target(), route.next_hop(), gone);
        let altered = gone || !unchanged || was != (rov_set, held);
        if altered {
            self.tally.changed += 1;
        }
        self.scratch.released.push(replaced);
        route.received = (!Arc::ptr_eq(&route.attrs, &received)).then(|| Arc::clone(&received));
        route.verdicts = route.verdicts.with_set(rov_set);
        route.held = held;
        Redone {
            restated,
            changed: !(was_held && is_held && unchanged),
            outcome: if was_held != is_held {
                Outcome::Moved
            } else if altered || restated {
                Outcome::Altered
            } else {
                Outcome::Same
            },
        }
    }
}

impl Pass<'_> {
    /// The verdicts on `route` to `prefix`, sent as `received`: looked up
    /// again where the pass says so, on the route as received as on its
    /// arrival (RFC 6811 §2), and counted where they changed. A pass that
    /// judges again whatever the state keeps the states: the source is the
    /// same. `None` when the pass is after changed verdicts only and these
    /// did not.
    fn revalidate(
        &mut self,
        prefix: Prefix,
        route: &Route,
        received: &Arc<AttrSet>,
    ) -> Option<Verdict> {
        let origin = matches!(self.rejudge, Rejudge::Restated { rov: true, .. })
            .then(|| RouteOrigin::from_as_path(&received.as_path(), self.local_as));
        let rov = origin.map_or(route.verdicts.rov(), |origin| {
            self.source.rov(prefix, origin)
        });
        let aspa = match self.rejudge {
            Rejudge::Aspa | Rejudge::Restated { aspa: true, .. } => {
                self.verify(route.peer, received)
            }
            _ => route.verdicts.aspa(),
        };
        let moved = rov != route.verdicts.rov();
        if moved {
            self.tally.moved[slot(route.verdicts.rov())][slot(rov)] += 1;
        }
        let reverified = aspa != route.verdicts.aspa();
        if reverified {
            self.tally.aspa[aspa_slot(route.verdicts.aspa())][aspa_slot(aspa)] += 1;
        }
        let checks = self.checks(route.peer);
        let asked = match self.rejudge {
            Rejudge::Restated { rov, aspa } => rov && checks.origins || aspa && checks.paths,
            _ => false,
        };
        let same = !moved && !reverified && !asked;
        (!same || !matches!(self.rejudge, Rejudge::Restated { .. })).then_some(Verdict {
            origin,
            rov,
            aspa,
            moved,
        })
    }

    /// What import policy for `peer` asks of the validation data itself.
    fn checks(&self, peer: PeerId) -> Checks {
        let peer = self.peers[peer.index()].as_ref();
        peer.map_or_else(Checks::default, |p| self.policies.import_checks(&p.info))
    }

    /// The ASPA verdict for a route `peer` sent with `received`: the one
    /// this walk has made for the same attributes and direction, if it has.
    fn verify(&mut self, peer: PeerId, received: &Arc<AttrSet>) -> AspaState {
        let mode = self.acting.ranking.aspa;
        let info: Option<&PeerInfo> = self.peers[peer.index()].as_ref().map(|p| &p.info);
        let direction = info
            .and_then(|i| i.role)
            .and_then(PathDirection::for_local_role);
        let (Some(info), Some(direction), true) = (info, direction, mode.verifies()) else {
            return AspaState::Disabled;
        };
        let verdict = (self.verdicts)
            .entry((Arc::as_ptr(received).addr(), direction))
            .or_insert_with(|| {
                let verdict = verdict_on_hops(self.source, mode, info, received);
                (Arc::clone(received), verdict)
            })
            .1;
        from_neighbor(verdict, info, received)
    }

    /// Count a route judged again whose next hop went from `was` to
    /// `now`, or that is `gone`, in the next-hop index; which next hops the
    /// destination has a route through is worked out once all its routes
    /// are judged ([`NextHops::remark`]).
    fn relink(&mut self, was: Target, now: Target, gone: bool) {
        if gone || was != now {
            self.nexthops.count(was, false);
            if !gone {
                self.nexthops.count(now, true);
            }
            self.relinked = true;
        }
    }

    /// A change of the kernel's table moved `route`'s next hop, if it is one
    /// of `shifts`: a candidate whose next hop will not do any more is held
    /// for it, a route held for its next hop that will do again is a
    /// candidate, and nothing else changes. Neither policy nor the
    /// validation rules run: they admitted the route before its next hop
    /// was looked at (`judge`), and their own changes judge it again.
    fn follow(&mut self, prefix: Prefix, route: &mut Packed, shifts: &[(Target, Shift)]) -> Redone {
        let next_hop = self.nexthops.pool.next_hop(route);
        let for_its_next_hop = matches!(route.held(), None | Some(Held::NextHop | Held::OffLink));
        let Some(how) = shift(shifts, next_hop).filter(|_| for_its_next_hop) else {
            return Redone::default();
        };
        // Always found: the Adj-RIBs-In hold routes only of peers that
        // are up.
        let Some(peer) = self.peers[route.peer().index()].as_mut() else {
            return Redone::default();
        };
        let attrs = Arc::clone(self.nexthops.pool.attrs(route));
        let held = self.nexthops.holds_route(&attrs, prefix, &peer.info);
        let was = route.held();
        route.set_held(held);
        if was.is_some() == held.is_some() {
            // Its cost may be another (RFC 4271 §9.1.2.2 e)), which is only
            // of interest in a candidate.
            let recosted = held.is_none()
                && match how {
                    Shift::Moved => self.nexthops.has_costs(),
                    // Resolved or not, of one that is a candidate either way.
                    Shift::Recosted | Shift::Resolved | Shift::Unresolved => true,
                    Shift::Rerouted => false,
                };
            return Redone {
                restated: false,
                changed: recosted,
                outcome: if recosted {
                    Outcome::Altered
                } else {
                    Outcome::Same
                },
            };
        }
        self.tally.routes += 1;
        recount_held(peer, self.family, held.is_some(), self.tally);
        Redone {
            restated: false,
            changed: true,
            outcome: Outcome::Moved,
        }
    }
}

/// How `shifts` (sorted by next hop) say `next_hop` moved, if they name it.
fn shift(shifts: &[(Target, Shift)], next_hop: Target) -> Option<Shift> {
    shifts
        .binary_search_by_key(&next_hop, |(a, _)| *a)
        .ok()
        .map(|i| shifts[i].1)
}

/// Count a route of `peer`'s in `family` that moved: held now, or released.
fn recount_held(peer: &mut PeerState, family: AddressFamily, held: bool, tally: &mut Tally) {
    let n = peer.adj_in_held.or_default(family);
    if held {
        *n += 1;
        tally.held += 1;
    } else {
        *n = n.saturating_sub(1);
        tally.released += 1;
    }
}

/// A route of `peer`'s in `family`, `held` or not, that import policy
/// now rejects whatever its state: no longer counted, and the family
/// noted, so that a later policy that may take it asks the peer for it
/// again (RFC 2918, [`Rib::reimport`]).
fn forget(peer: &mut PeerState, family: AddressFamily, held: bool) {
    let n = peer.adj_in_count.or_default(family);
    *n = n.saturating_sub(1);
    if held {
        let n = peer.adj_in_held.or_default(family);
        *n = n.saturating_sub(1);
    }
    if !peer.filtered.contains(&family) {
        peer.filtered.push(family);
    }
}

/// The ranges of the prefix order that hold the prefixes some prefix of
/// `changed` covers, in order and disjoint.
///
/// Address blocks nest or are disjoint, and in prefix order a block comes
/// before every block inside it, so a prefix whose range starts inside
/// the range last kept lies wholly within it and adds nothing.
fn covered_ranges(changed: &PrefixSet) -> Vec<RangeInclusive<Prefix>> {
    let mut prefixes: Vec<Prefix> = changed.iter().collect();
    prefixes.sort_unstable();
    let mut ranges: Vec<RangeInclusive<Prefix>> = Vec::new();
    for prefix in prefixes {
        if ranges.last().is_some_and(|last| prefix <= *last.end()) {
            continue;
        }
        ranges.push(covered(prefix));
    }
    ranges
}

/// Every prefix `p` covers (RFC 6811 §2: as long as `p` or longer, and
/// equal to it on its first `p.prefix_len()` bits), as a range of the
/// prefix order, which sorts by family, then address, then length: from
/// `p` itself to the longest prefix at the last address of its block.
/// Nothing else lies between: a prefix at an address inside the block
/// and shorter than `p` would have to be `p`'s own address with a shorter
/// length, which sorts before `p`.
pub(crate) fn covered(p: Prefix) -> RangeInclusive<Prefix> {
    let last = match p {
        Prefix::V4 { addr, len } => Prefix::V4 {
            // A shift by the whole width leaves no host bits (length 32).
            addr: Ipv4Addr::from(
                u32::from(addr) | u32::MAX.checked_shr(u32::from(len)).unwrap_or(0),
            ),
            len: 32,
        },
        Prefix::V6 { addr, len } => Prefix::V6 {
            addr: Ipv6Addr::from(
                u128::from(addr) | u128::MAX.checked_shr(u32::from(len)).unwrap_or(0),
            ),
            len: 128,
        },
        Prefix::Object(_) => p,
    };
    p..=last
}

/// The ranges, from [`covered_ranges`], of destinations that `family` may have.
/// IPv4 prefixes sort before IPv6 ones, and both before what is no prefix.
fn of_family(
    ranges: &[RangeInclusive<Prefix>],
    family: AddressFamily,
) -> &[RangeInclusive<Prefix>] {
    let (prefixes, objects) = ranges.split_at(ranges.partition_point(|r| !r.start().is_object()));
    if !family.is_unicast() {
        return objects;
    }
    let split = prefixes.partition_point(|r| matches!(r.start(), Prefix::V4 { .. }));
    if family == AddressFamily::IPV4_UNICAST {
        &prefixes[..split]
    } else {
        &prefixes[split..]
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use proptest::prelude::*;

    use super::*;
    use crate::prefix_map::PrefixMap;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn a_prefix_covers_one_range_of_the_prefix_order() {
        assert_eq!(
            covered(p("10.0.0.0/8")),
            p("10.0.0.0/8")..=p("10.255.255.255/32")
        );
        assert_eq!(
            covered(p("0.0.0.0/0")),
            p("0.0.0.0/0")..=p("255.255.255.255/32")
        );
        assert_eq!(
            covered(p("192.0.2.1/32")),
            p("192.0.2.1/32")..=p("192.0.2.1/32")
        );
        assert_eq!(
            covered(p("2001:db8::/32")),
            p("2001:db8::/32")..=p("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128")
        );
        assert_eq!(
            covered(p("::/0")),
            p("::/0")..=p("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")
        );
        assert_eq!(
            covered(p("2001:db8::1/128")),
            p("2001:db8::1/128")..=p("2001:db8::1/128")
        );
        let r = covered(p("10.0.0.0/8"));
        for inside in [
            "10.0.0.0/8",
            "10.0.0.0/9",
            "10.128.0.0/9",
            "10.255.255.255/32",
        ] {
            assert!(r.contains(&p(inside)), "{inside}");
        }
        for outside in [
            "10.0.0.0/7",
            "8.0.0.0/6",
            "11.0.0.0/8",
            "9.255.255.255/32",
            "::/0",
        ] {
            assert!(!r.contains(&p(outside)), "{outside}");
        }
    }

    #[test]
    fn nested_prefixes_give_one_range() {
        let changed: PrefixSet = [
            "10.1.0.0/16",
            "10.0.0.0/8",
            "10.2.3.0/24",
            "192.0.2.0/24",
            "2001:db8::/32",
            "2001:db8:1::/48",
        ]
        .into_iter()
        .map(p)
        .collect();
        let ranges = covered_ranges(&changed);
        assert_eq!(
            ranges,
            vec![
                covered(p("10.0.0.0/8")),
                covered(p("192.0.2.0/24")),
                covered(p("2001:db8::/32")),
            ]
        );
        assert_eq!(
            of_family(&ranges, AddressFamily::IPV4_UNICAST),
            &ranges[..2]
        );
        assert_eq!(
            of_family(&ranges, AddressFamily::IPV6_UNICAST),
            &ranges[2..]
        );
        assert_eq!(of_family(&ranges, AddressFamily::LINK_STATE).len(), 0);
        assert_eq!(covered_ranges(&PrefixSet::new()), vec![]);
    }

    /// A prefix of either family from a few bits, so that random ones
    /// nest and collide often.
    fn prefix() -> impl Strategy<Value = Prefix> {
        (any::<bool>(), any::<u8>(), 0u8..=10).prop_map(|(v6, bits, len)| {
            let addr = if v6 {
                IpAddr::V6(Ipv6Addr::from(u128::from(bits) << 120))
            } else {
                IpAddr::V4(Ipv4Addr::from(u32::from(bits) << 24))
            };
            Prefix::new(addr, len).unwrap()
        })
    }

    proptest! {
        /// The walk visits exactly the destinations some changed prefix
        /// covers, each once and in order.
        #[test]
        fn visits_exactly_the_covered_destinations(
            table in proptest::collection::btree_set(prefix(), 0..40),
            changed in proptest::collection::vec(prefix(), 0..12),
        ) {
            let changed: PrefixSet = changed.into_iter().collect();
            let expected: Vec<Prefix> =
                table.iter().copied().filter(|t| changed.covers(*t)).collect();
            let mut tables: PrefixMap<()> = PrefixMap::default();
            for t in table {
                tables.insert(t, ());
            }
            let mut seen = Vec::new();
            for range in covered_ranges(&changed) {
                if let (Some(a), Some(b)) = (Ipv4Key::new(*range.start()), Ipv4Key::new(*range.end())) {
                    tables.v4.visit_range(&(a..=b), |k, ()| seen.push(k.prefix()));
                } else {
                    tables.v6.visit_range(&range, |p, ()| seen.push(p));
                }
            }
            prop_assert_eq!(&seen, &expected);
        }
    }
}
