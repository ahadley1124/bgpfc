//! Prefix limits: how many routes a neighbor may send and how many it is
//! sent, and what happens past that.
//!
//! Implements: RFC 4271 §6.7 (an upper bound on the prefixes accepted from
//! a neighbor; past it the speaker "(a) discards new address prefixes from
//! the neighbor (while maintaining the BGP connection with the neighbor),
//! or (b) terminates the BGP connection with the neighbor"); RFC 7454 §8 (a
//! lower threshold that "will only trigger a log"). The limit on what a
//! neighbor is sent is ours alone: it keeps a mistake in an export policy
//! from reaching the neighbor's own limit.

use std::collections::HashSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;

use crate::export::Batch;
use crate::pacing::ByPrefix;
use crate::peer::PeerInfo;
use crate::shard::Common;
use crate::store::{FamilyMap, PeerId};
use crate::walk::Walk;
use crate::{Counts, Output, Rib, Sessions, Sink};

/// Which routes a limit counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Counted {
    /// Those the Adj-RIB-In keeps, after import policy: the ones "the
    /// speaker is willing to accept" (RFC 4271 §6.7).
    Accepted,
    /// Those and the ones import policy rejected.
    Received,
    /// All that the Adj-RIB-In keeps: of the rejected ones those that are held to be looked at
    /// ([`Rejected::Held`](crate::Rejected::Held)).
    Kept,
    /// Those the neighbor is sent.
    Sent,
}

/// What happens to the route that goes past a limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over {
    /// The session ends (RFC 4271 §6.7 (b)), to start again after
    /// `restart`, or as after any other failure. For those sent it is the caller that
    /// ends it, and no more are sent until then.
    End {
        /// How long the session stays down.
        restart: Option<Duration>,
    },
    /// It is not kept, or not sent; the session goes on (RFC 4271 §6.7 (a)).
    Discard,
    /// Nothing but a report.
    Keep,
}

/// A limit on the routes of one family, to or from one neighbor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefixLimit {
    /// The family.
    pub family: AddressFamily,
    /// Which routes count.
    pub counted: Counted,
    /// How many there may be.
    pub max: u32,
    /// How many there are when a first report is due.
    pub warn_at: Option<u32>,
    /// What happens past `max`.
    pub over: Over,
}

impl PrefixLimit {
    /// How long a session that it ends is to stay down, if that is configured.
    #[must_use]
    pub const fn restart(&self) -> Option<Duration> {
        match self.over {
            Over::End { restart } => restart,
            Over::Discard | Over::Keep => None,
        }
    }

    /// How far `level` has to be left behind before reaching it again is
    /// news: a tenth of it, so that a count that wavers around it is
    /// reported once, and a neighbor is not asked for its routes over and
    /// over.
    fn left_behind(count: usize, level: u32) -> bool {
        count <= (level - level.div_ceil(10)) as usize
    }
}

/// What the limit on the routes accepted makes of the one just taken.
pub(crate) enum Past {
    /// Nothing.
    Nothing,
    /// It goes again. The count went up, so it is a new one: "discards new
    /// address prefixes from the neighbor" (RFC 4271 §6.7 (a)).
    Discard,
    /// The session ends.
    End,
}

/// See [`Past`]: there are now `count` routes.
///
/// RFC 4271 §6.7: "the number of address prefixes received from the neighbor
/// exceeds the locally-configured, upper bound". Counted are the routes the
/// Adj-RIB-In holds after the loop checks and import policy, the ones "the
/// speaker is willing to accept" (§6.7): a route import policy rejects is not
/// kept, so it takes none of the memory the limit is there to bound. One held
/// for its validation state, by policy or by enforcement, is kept (RFC 6811
/// §2, see `judge`) and counted; whether a route is kept does not depend on
/// its state or on the enforcement mode, so a change of either never moves
/// the count. [`Counted::Received`] is for what a neighbor sends whatever
/// policy makes of it.
///
/// NOTE(interop): FRR's `maximum-prefix` without `force` and BIRD's `import
/// limit` count accepted routes too, and BIRD's `receive limit` is
/// [`Counted::Kept`]: the rejected ones only if it keeps them.
pub(crate) fn past(limit: PrefixLimit, count: usize) -> Past {
    match limit.over {
        _ if count <= limit.max as usize => Past::Nothing,
        Over::End { .. } => Past::End,
        Over::Discard => Past::Discard,
        Over::Keep => Past::Nothing,
    }
}

/// A limit was reached, or its warning level: for the caller to log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitReport {
    /// The neighbor.
    pub peer: IpAddr,
    /// The limit.
    pub limit: PrefixLimit,
    /// How many routes there are.
    pub count: usize,
    /// Whether the limit itself is reached and not only the warning level.
    pub over: bool,
}

/// What has been reported of one limit.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Mark {
    warned: bool,
    over: bool,
}

/// Routes by prefix and Path Identifier. Most have no identifier (zero), and those take
/// five octets and a few for the table where they are IPv4 ones.
#[derive(Debug, Default)]
pub(crate) struct RouteSet {
    plain: ByPrefix<()>,
    /// Those with an identifier that is not zero (RFC 7911 §3).
    with_ids: HashSet<(Prefix, u32)>,
}

impl RouteSet {
    /// Put in `route`: whether it is new.
    ///
    /// Time: O(1).
    pub(crate) fn insert(&mut self, (prefix, id): (Prefix, u32)) -> bool {
        if id == 0 {
            self.plain.insert(prefix, ())
        } else {
            self.with_ids.insert((prefix, id))
        }
    }

    /// Take out `route`: whether it was there.
    ///
    /// Time: O(1).
    pub(crate) fn remove(&mut self, route: &(Prefix, u32)) -> bool {
        match *route {
            (prefix, 0) => self.plain.remove(prefix).is_some(),
            _ => self.with_ids.remove(route),
        }
    }

    /// Whether `route` is there.
    ///
    /// Time: O(1).
    pub(crate) fn contains(&self, route: &(Prefix, u32)) -> bool {
        match *route {
            (prefix, 0) => self.plain.get(prefix).is_some(),
            _ => self.with_ids.contains(route),
        }
    }

    /// How many routes there are.
    ///
    /// Time: O(1).
    pub(crate) fn len(&self) -> usize {
        self.plain.len() + self.with_ids.len()
    }

    /// The prefix of each route, once for each of its identifiers.
    pub(crate) fn prefixes(&self) -> impl Iterator<Item = Prefix> {
        let plain = self.plain.iter().map(|(prefix, ())| prefix);
        plain.chain(self.with_ids.iter().map(|(prefix, _)| *prefix))
    }
}

/// The state of the limits of one session.
#[derive(Debug, Default)]
pub(crate) struct Limits {
    marks: Vec<((Counted, AddressFamily), Mark)>,
    /// What the other parts of the table have, if it is over several RIBs.
    pub(crate) shared: Option<Common>,
    /// The routes import policy rejected, by prefix and Path Identifier,
    /// only for a family with a limit on those received. The limit bounds it.
    pub(crate) rejected: FamilyMap<RouteSet>,
    /// The routes the neighbor has been sent, only for a family with a limit
    /// on them, which bounds it.
    sent: FamilyMap<RouteSet>,
    /// Families whose limit is new, so that the neighbor may have more than
    /// it allows: what is sent next is everything, and the rest withdrawn.
    renewed: Vec<AddressFamily>,
}

impl Limits {
    /// Do something with what has been said of `limit`.
    fn mark<T>(&mut self, limit: &PrefixLimit, f: impl FnOnce(&mut Mark) -> T) -> T {
        let key = (limit.counted, limit.family);
        let of = |marks: &mut Vec<((Counted, AddressFamily), Mark)>| {
            let known = marks.iter().position(|(k, _)| *k == key);
            let at = known.unwrap_or_else(|| {
                marks.push((key, Mark::default()));
                marks.len() - 1
            });
            f(&mut marks[at].1)
        };
        match &self.shared {
            Some(s) if Common::counts(limit) => s.marks(of),
            _ => of(&mut self.marks),
        }
    }

    /// The limits that are reached.
    pub(crate) fn over(&self) -> Vec<(AddressFamily, Counted)> {
        let of = |marks: &mut Vec<((Counted, AddressFamily), Mark)>| -> Vec<_> {
            (marks.iter())
                .filter(|(_, mark)| mark.over)
                .map(|((counted, family), _)| (*family, *counted))
                .collect()
        };
        let mut all = of(&mut self.marks.clone());
        all.extend(self.shared.iter().flat_map(|s| s.marks(of)));
        all
    }

    /// How many routes of `family` the neighbor has been sent, if that is
    /// known here.
    pub(crate) fn sent(&self, info: &PeerInfo, family: AddressFamily) -> Option<usize> {
        info.limit(Counted::Sent, family)?;
        Some(self.sent.get(family).map_or(0, RouteSet::len))
    }
}

impl Sessions {
    /// Tell the other parts of the table how many routes of `id` there are here, if it is over
    /// several RIBs: the limit that ends the session, if all of them are past one that they were
    /// not past before.
    pub(crate) fn say_counts(&mut self, id: PeerId) -> Option<PrefixLimit> {
        let state = self.peer_mut(id);
        let mut shared = state.limits.shared.take()?;
        let mut past = None;
        for limit in &state.info.prefix_limits {
            let count = state.counted_here(limit, &Counts::default());
            let Some((before, now)) = shared.say(limit, count) else {
                continue;
            };
            let ends = matches!(limit.over, Over::End { .. });
            if ends && now > limit.max as usize && now > before {
                past = past.or(Some(*limit));
            }
        }
        state.limits.shared = Some(shared);
        past
    }

    /// See to the limits on the routes accepted from `id` once an input is
    /// applied: report those reached, and ask for the routes of a family
    /// again that has room for the ones discarded before.
    /// `discarded` are those past which a route was just discarded.
    pub(crate) fn check_limits(
        &mut self,
        id: PeerId,
        discarded: &[PrefixLimit],
        out: &mut impl Sink,
    ) {
        if self.peer(id).info.prefix_limits.is_empty() {
            return;
        }
        let limits = self.peer(id).info.prefix_limits.clone();
        let mut room = Vec::new();
        let on_kept = |l: &&PrefixLimit| matches!(l.counted, Counted::Accepted | Counted::Kept);
        for limit in limits.iter().filter(on_kept) {
            let count = self.peer(id).counted(limit);
            let is_past = count > limit.max as usize;
            let over = match limit.over {
                Over::Discard => discarded.contains(limit),
                // Another part of the table has found that, ends the session and says so.
                Over::End { .. } if is_past => continue,
                Over::End { .. } => false,
                Over::Keep => is_past,
            };
            if self.report(id, limit, count, over, out) && limit.over == Over::Discard {
                room.push(limit.family);
            }
        }
        self.ask_again(id, &room, out);
    }

    /// Report that `limit` or its warning level is reached, unless that has
    /// been said. Whether there is room again after the limit was reached.
    fn report(
        &mut self,
        id: PeerId,
        limit: &PrefixLimit,
        count: usize,
        over: bool,
        out: &mut impl Sink,
    ) -> bool {
        let state = self.peer_mut(id);
        let peer = state.info.addr;
        let mut say = |over| {
            out.put(Output::PrefixLimit(LimitReport {
                peer,
                limit: *limit,
                count,
                over,
            }));
        };
        state.limits.mark(limit, |mark| {
            if over && !mark.over {
                // The warning is of no use any more.
                *mark = Mark {
                    warned: true,
                    over: true,
                };
                say(true);
                return false;
            }
            let room = mark.over && !over && PrefixLimit::left_behind(count, limit.max);
            mark.over &= !room;
            if let Some(level) = limit.warn_at {
                if count >= level as usize && !mark.warned {
                    mark.warned = true;
                    say(false);
                } else if mark.warned && !mark.over && PrefixLimit::left_behind(count, level) {
                    mark.warned = false;
                }
            }
            room
        })
    }

    /// Ask for the routes of `families` again, of which some were not kept.
    fn ask_again(&mut self, id: PeerId, families: &[AddressFamily], out: &mut impl Sink) {
        let state = self.peer_mut(id);
        let families: Vec<_> = (families.iter().copied())
            .filter(|f| state.info.route_refresh && state.info.speaks(*f))
            .collect();
        if !families.is_empty() {
            state.filtered.retain(|f| !families.contains(f));
            out.put(Output::RequestRoutes {
                peer: state.info.addr,
                families,
            });
        }
    }

    /// The limits of `id` are others than `old`: see to those that differ.
    pub(crate) fn renew_limits(&mut self, id: PeerId, old: &[PrefixLimit], out: &mut impl Sink) {
        let state = self.peer_mut(id);
        let new = state.info.prefix_limits.clone();
        let changed = |of: &[PrefixLimit], than: &[PrefixLimit]| -> Vec<PrefixLimit> {
            of.iter().filter(|l| !than.contains(l)).copied().collect()
        };
        let mut ask = Vec::new();
        let mut resend = Vec::new();
        for gone in changed(old, &new) {
            // Said again under the new limit, if it is over that too.
            let was = state.limits.mark(&gone, std::mem::take);
            let family = gone.family;
            match gone.counted {
                Counted::Accepted | Counted::Kept => {
                    if was.over && gone.over == Over::Discard && !ask.contains(&family) {
                        ask.push(family);
                    }
                }
                Counted::Received => {
                    if state.info.limit(Counted::Received, family).is_none() {
                        state.limits.rejected.remove(family);
                    }
                }
                Counted::Sent => {
                    if state.info.limit(Counted::Sent, family).is_none() {
                        state.limits.sent.remove(family);
                        if was.over {
                            resend.push(family);
                        }
                    }
                }
            }
        }
        // What the neighbor has may be more than a new limit allows, and
        // without one before it is not known here.
        for limit in changed(&new, old) {
            if limit.counted == Counted::Sent && state.info.speaks(limit.family) {
                state.limits.renewed.push(limit.family);
                *state.limits.sent.or_default(limit.family) = RouteSet::default();
                resend.push(limit.family);
            }
        }
        self.room.extend(resend.into_iter().map(|f| (id, f)));
        self.ask_again(id, &ask, out);
        self.check_limits(id, &[], out);
    }

    /// Take out of `batch`, which is about to be sent to `id`, what is past
    /// the limit on the routes it is sent. A route it has is always replaced
    /// and withdrawn.
    pub(crate) fn hold_to_limit(
        &mut self,
        id: PeerId,
        family: AddressFamily,
        batch: &mut Batch,
        out: &mut impl Sink,
    ) {
        let state = self.peer_mut(id);
        let Some(limit) = state.info.limit(Counted::Sent, family) else {
            return;
        };
        let renewed = state.limits.renewed.contains(&family);
        state.limits.renewed.retain(|f| *f != family);
        let sent = state.limits.sent.or_default(family);
        let most = match limit.over {
            Over::Keep => usize::MAX,
            Over::Discard | Over::End { .. } => limit.max as usize,
        };
        let held_back = batch.hold_to(sent, most, renewed);
        let count = sent.len();
        match limit.over {
            Over::Keep => {
                self.report(id, &limit, count, count > limit.max as usize, out);
            }
            Over::Discard => {
                if self.report(id, &limit, count, held_back, out) {
                    self.room.push((id, family));
                }
            }
            // The caller ends the session, and until it has, what the neighbor sent stands: this
            // was no fault of its. It is told once.
            Over::End { .. } => {
                let state = self.peer_mut(id);
                let was = |mark: &mut Mark| std::mem::replace(&mut mark.over, true);
                if held_back && !state.limits.mark(&limit, was) {
                    let peer = state.info.addr;
                    let family = state.info.options.edge.outer(family);
                    let limit = PrefixLimit { family, ..limit };
                    out.put(Output::PrefixLimitExceeded { peer, limit });
                }
            }
        }
    }
}

impl Rib {
    /// Send the families that have room again for routes held back by the
    /// limit on what a neighbor is sent.
    pub(crate) fn send_held_back(&mut self, now: Instant, out: &mut impl Sink) {
        for (id, family) in std::mem::take(&mut self.s.room) {
            let up = self.s.peers.get(id.index()).and_then(Option::as_ref);
            if up.is_some_and(|p| !p.leaving) && !self.s.deferred(family) {
                self.send_table(id, Walk::again(family, false), now, out);
            }
        }
    }
}
