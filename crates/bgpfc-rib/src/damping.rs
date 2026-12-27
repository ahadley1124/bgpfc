//! Route flap damping: a route that comes and goes is not used until it has
//! been at rest for a while.
//!
//! Implements: RFC 2439 §4.2 to §4.8 (a figure of merit for each route that
//! flaps, which halves in a set time; the cutoff and reuse thresholds) with the
//! parameters of RFC 7196 §6.
//!
//! Memory is taken for a route when it first flaps, and given back once its
//! penalty has decayed (RFC 2439 §4.4.2: a stable route costs nothing). A
//! neighbor can have at most [`MOST`] such routes: one past that is used as if
//! there were no damping. What a neighbor's routes did goes with its session
//! (§4.8.5 leaves open what to do then): a session that flaps is held back by
//! the FSM.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::time::Instant;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;

use crate::store::PeerId;
use crate::validation::Rejudge;
use crate::{Rib, Scratch, Sink};

/// The internal maximum of a penalty. RFC 7196 §6: "MUST be raised to at least
/// 50,000".
const CEILING: u32 = 50_000;

/// The penalty of a route withdrawn, and of one that came with other attributes
/// (RFC 2439 §4.8.2, §4.8.4). One that comes back costs nothing more.
const WITHDRAWN: u32 = 1000;
const CHANGED: u32 = 500;

/// How many flapping routes of a neighbor are remembered.
const MOST: usize = 1 << 16;

/// Seconds between two looks at which routes may be used again, "delta-reuse"
/// (RFC 2439 §4.4.1 has 15).
const TICK: u32 = 10;

/// Penalties are kept in this fraction, so that decay loses nothing to rounding.
const SCALE: u32 = 1 << 12;

/// Steps of a half-life in [`FRACTIONS`].
const STEPS: u32 = 64;

/// 2^(-i/64), in 2^-32: what is left of a penalty after `i` steps.
const FRACTIONS: [u64; STEPS as usize + 1] = {
    // 2^(-1/64).
    const STEP: u64 = 4_248_701_964;
    let mut all = [0; STEPS as usize + 1];
    let mut at = 1 << 32;
    let mut i = 0;
    while i < all.len() {
        all[i] = at;
        at = (at * STEP) >> 32;
        i += 1;
    }
    all
};

/// The parameters of a neighbor (RFC 2439 §4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Damping {
    /// The penalty from which on a route is not used.
    pub suppress: u32,
    /// The penalty below which it is used again.
    pub reuse: u32,
    /// Seconds in which a penalty halves.
    pub half_life: u32,
    /// Seconds a route is kept unused at the most, once it is at rest.
    pub max_suppress: u32,
}

impl Damping {
    /// The penalty no route goes past: the one that has decayed to `reuse`
    /// after `max_suppress` (RFC 2439 §4.2), and no more than `CEILING`.
    #[must_use]
    pub fn ceiling(&self) -> u32 {
        // The inverse of the decay, by halving the interval it is in.
        let (mut low, mut high) = (self.reuse, CEILING.max(self.reuse));
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            if decay(mid * SCALE, self.max_suppress, self.half_life) > self.reuse * SCALE {
                high = mid - 1;
            } else {
                low = mid;
            }
        }
        low
    }
}

/// What is left of `penalty` after `seconds`.
///
/// Time: O(1).
fn decay(penalty: u32, seconds: u32, half_life: u32) -> u32 {
    let half_life = half_life.max(1);
    let halved = penalty.checked_shr(seconds / half_life).unwrap_or(0);
    let (step, rest) = {
        let steps = u64::from(seconds % half_life) * u64::from(STEPS);
        (steps / u64::from(half_life), steps % u64::from(half_life))
    };
    // In a straight line between two steps, or seconds that are fewer than one
    // would count for nothing, and a route that flaps faster never decay.
    // invariant: `step` is below `STEPS`, and the product at most `halved`.
    let i = usize::try_from(step).unwrap();
    let (from, to) = (FRACTIONS[i], FRACTIONS[i + 1]);
    let fraction = from - (from - to) * rest / u64::from(half_life);
    u32::try_from((u64::from(halved) * fraction) >> 32).unwrap()
}

/// A route by its destination and Path Identifier.
type Key = (AddressFamily, Prefix, u32);

/// A route that flapped lately.
#[derive(Clone, Copy, Debug)]
struct Flap {
    /// Its penalty when it last changed, in 1/[`SCALE`].
    penalty: u32,
    /// When that was, in seconds.
    at: u32,
    suppressed: bool,
}

/// What a neighbor's routes did.
#[derive(Debug)]
pub(crate) struct Damper {
    by: Damping,
    ceiling: u32,
    flaps: HashMap<Key, Flap>,
    /// The suppressed routes by the tick at which to look at each again.
    due: BTreeMap<u32, Vec<Key>>,
    /// When to forget those that have decayed.
    sweep: Option<u32>,
}

/// What became of a route for which damping matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Withdrawn,
    Changed,
}

/// A flapping route, for the control plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Damped {
    /// The neighbor it is from.
    pub peer: IpAddr,
    /// The destination.
    pub prefix: Prefix,
    /// The Path Identifier the neighbor gave it, 0 for none.
    pub path_id: u32,
    /// Its penalty now.
    pub penalty: u32,
    /// Seconds until it is used again if it stays at rest, for one that is not
    /// used.
    pub reuse_in: Option<u32>,
}

impl Damper {
    /// The destinations of the routes that flapped lately.
    pub(crate) fn minded(&self) -> impl Iterator<Item = Prefix> {
        self.flaps.keys().map(|(_, p, _)| *p)
    }

    pub(crate) fn new(by: Damping) -> Damper {
        Damper {
            by,
            ceiling: by.ceiling(),
            flaps: HashMap::new(),
            due: BTreeMap::new(),
            sweep: None,
        }
    }

    /// Whether the route is not to be used. O(1).
    pub(crate) fn suppresses(&self, family: AddressFamily, prefix: Prefix, path: u32) -> bool {
        !self.flaps.is_empty()
            && (self.flaps.get(&(family, prefix, path))).is_some_and(|f| f.suppressed)
    }

    fn penalty(&self, f: &Flap, now: u32) -> u32 {
        decay(f.penalty, now.saturating_sub(f.at), self.by.half_life)
    }

    /// Penalise the route `key` for `event` at `now`. Whether it is suppressed
    /// from now on, and was not before. O(1) amortized.
    fn note(&mut self, key: Key, event: Event, now: u32) -> bool {
        if self.flaps.len() >= MOST && !self.flaps.contains_key(&key) {
            return false;
        }
        let old = self.flaps.get(&key).copied();
        let before = old.map_or(0, |f| self.penalty(&f, now));
        let more = match event {
            Event::Withdrawn => WITHDRAWN,
            Event::Changed => CHANGED,
        };
        let penalty = (before + more * SCALE).min(self.ceiling * SCALE);
        let was = old.is_some_and(|f| f.suppressed);
        let suppressed = was || penalty >= self.by.suppress * SCALE;
        let flap = Flap {
            penalty,
            at: now,
            suppressed,
        };
        self.flaps.insert(key, flap);
        if suppressed && !was {
            self.look_again(key, &flap, now);
        }
        self.sweep.get_or_insert(now + self.by.half_life.max(TICK));
        suppressed && !was
    }

    /// Seconds from `now` until `f` is below the reuse threshold, at rest.
    fn reuse_in(&self, f: &Flap, now: u32) -> u32 {
        let reached = |s: u32| {
            let after = decay(f.penalty, now.saturating_sub(f.at) + s, self.by.half_life);
            after < self.by.reuse * SCALE
        };
        let (mut low, mut high) = (0, self.by.max_suppress);
        while low < high {
            let mid = low + (high - low) / 2;
            if reached(mid) {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        low
    }

    fn look_again(&mut self, key: Key, f: &Flap, now: u32) {
        let at = now + self.reuse_in(f, now);
        let tick = at.div_ceil(TICK).max(now / TICK + 1);
        self.due.entry(tick).or_default().push(key);
    }

    /// When there is something to do next, in seconds.
    fn next(&self) -> Option<u32> {
        let due = self.due.keys().next().map(|tick| tick * TICK);
        due.into_iter().chain(self.sweep).min()
    }

    /// The routes that may be used again from `now` on.
    fn release(&mut self, now: u32) -> Vec<Key> {
        let mut free = Vec::new();
        while let Some(entry) = self.due.first_entry()
            && *entry.key() * TICK <= now
        {
            for key in entry.remove() {
                let Some(f) = self.flaps.get(&key).copied() else {
                    continue;
                };
                // It may have flapped on meanwhile.
                if self.penalty(&f, now) >= self.by.reuse * SCALE {
                    self.look_again(key, &f, now);
                    continue;
                }
                if let Some(f) = self.flaps.get_mut(&key) {
                    f.suppressed = false;
                }
                free.push(key);
            }
        }
        if self.sweep.is_some_and(|at| at <= now) {
            let (half_life, reuse) = (self.by.half_life, self.by.reuse);
            // RFC 2439 §4.4.2: until "less than half the reuse threshold".
            self.flaps.retain(|_, f| {
                let left = decay(f.penalty, now.saturating_sub(f.at), half_life);
                f.suppressed || left >= reuse * SCALE / 2
            });
            self.flaps.shrink_to(2 * self.flaps.len());
            self.sweep = (!self.flaps.is_empty()).then(|| now + half_life.max(TICK));
        }
        free
    }
}

impl Rib {
    /// Take the flaps of peer `id`'s UPDATE, which `scratch` has noted, into
    /// account at `now`: the routes that are suppressed from now on are held.
    /// Whether there are any.
    pub(crate) fn note_flaps(&mut self, id: PeerId, now: Instant, scratch: &mut Scratch) -> bool {
        let now = self.s.tick(now).floor.0;
        let flaps = std::mem::take(&mut scratch.flaps);
        let Some(damper) = &mut self.s.peer_mut(id).damper else {
            return false;
        };
        let held: Vec<Key> = (flaps.into_iter())
            .filter(|(key, event)| damper.note(*key, *event, now))
            .map(|(key, _)| key)
            .collect();
        let any = !held.is_empty();
        self.judge_damped(id, held, scratch);
        any
    }

    /// Judge the routes of peer `id` to the destinations of `keys` again.
    fn judge_damped(&mut self, id: PeerId, keys: Vec<Key>, scratch: &mut Scratch) {
        if keys.is_empty() {
            return;
        }
        let mut prefixes: Vec<Prefix> = keys.into_iter().map(|(_, p, _)| p).collect();
        prefixes.sort_unstable();
        prefixes.dedup();
        let ranges: Vec<RangeInclusive<Prefix>> = prefixes.into_iter().map(|p| p..=p).collect();
        let mut selected = vec![false; self.s.peers.len()];
        selected[id.index()] = true;
        let _ = self.walk(Some(&ranges), Rejudge::Import(&selected), scratch);
    }

    /// When a damped route may be used again next.
    ///
    /// Time: O(1) if no peer's routes are damped, and O(p), p the peers.
    pub(crate) fn damping_deadline(&self) -> Option<Instant> {
        if !self.s.damps {
            return None;
        }
        let clock = self.s.clock?;
        let next = (self.s.peers.iter().flatten())
            .filter_map(|p| p.damper.as_ref()?.next())
            .min()?;
        clock.instant(crate::pacing::Tick(next))
    }

    /// Use the damped routes again that have been at rest for long enough.
    pub(crate) fn release_damped(&mut self, now: Instant, out: &mut impl Sink) {
        let at = self.s.tick(now).floor.0;
        for i in 0..self.s.peers.len() {
            let Some(damper) = self.s.peers[i].as_mut().and_then(|p| p.damper.as_mut()) else {
                continue;
            };
            if damper.next().is_none_or(|next| next > at) {
                continue;
            }
            let free = damper.release(at);
            let id = PeerId::at(i);
            self.rejudge_damped(id, free, now, out);
        }
    }

    fn rejudge_damped(&mut self, id: PeerId, keys: Vec<Key>, now: Instant, out: &mut impl Sink) {
        if keys.is_empty() {
            return;
        }
        let mut scratch = self.scratch.take().unwrap_or_default();
        self.judge_damped(id, keys, &mut scratch);
        self.finish(&mut scratch, now, out);
        self.scratch = Some(scratch);
    }

    /// The routes that flapped lately, of `peer` or of every neighbor, in the
    /// order of neighbor and prefix.
    #[must_use]
    pub fn damped(&self, peer: Option<IpAddr>, now: Instant) -> Vec<Damped> {
        let Some(clock) = self.s.clock else {
            return Vec::new();
        };
        let now = clock.now(now).floor.0;
        let mut all: Vec<Damped> = (self.s.peers.iter().flatten())
            .filter(|p| peer.is_none_or(|a| a == p.info.addr))
            .filter_map(|p| Some((p.info.addr, p.damper.as_ref()?)))
            .flat_map(|(addr, d)| {
                (d.flaps.iter()).map(move |((_, prefix, path_id), f)| Damped {
                    peer: addr,
                    prefix: *prefix,
                    path_id: *path_id,
                    penalty: d.penalty(f, now) / SCALE,
                    reuse_in: f.suppressed.then(|| d.reuse_in(f, now)),
                })
            })
            .collect();
        all.sort_unstable_by_key(|d| (d.peer, d.prefix, d.path_id));
        all
    }

    /// Forget what the routes of `peer`, or of every neighbor, did: they are
    /// used at once. How many were not.
    pub fn clear_damping(
        &mut self,
        peer: Option<IpAddr>,
        now: Instant,
        out: &mut impl Sink,
    ) -> usize {
        let mut freed = 0;
        for (i, slot) in (0..self.s.peers.len()).zip(0..) {
            let Some(p) = self.s.peers[i].as_mut() else {
                continue;
            };
            if peer.is_some_and(|a| a != p.info.addr) {
                continue;
            }
            let Some(damper) = &mut p.damper else {
                continue;
            };
            let new = Damper::new(damper.by);
            let old = std::mem::replace(&mut **damper, new);
            let free: Vec<Key> = (old.flaps.into_iter())
                .filter_map(|(key, f)| f.suppressed.then_some(key))
                .collect();
            freed += free.len();
            self.rejudge_damped(PeerId(slot), free, now, out);
        }
        freed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The defaults of `docs/config.md`.
    const BY: Damping = Damping {
        suppress: 6000,
        reuse: 750,
        half_life: 900,
        max_suppress: 3600,
    };

    fn key(n: u8) -> Key {
        let prefix = format!("192.0.{n}.0/24").parse().unwrap();
        (AddressFamily::IPV4_UNICAST, prefix, 0)
    }

    #[test]
    fn a_penalty_halves_in_a_half_life() {
        for (seconds, left) in [
            (0, 8000),
            (900, 4000),
            (1800, 2000),
            (450, 5656),
            (225, 6727),
            (2700, 1000),
        ] {
            let got = decay(8000 * SCALE, seconds, 900) / SCALE;
            assert!(got.abs_diff(left) <= 1, "{seconds}: {got} {left}");
        }
        assert_eq!(decay(u32::MAX, 900 * 40, 900), 0);
        // However short the steps it is made in.
        let halved = (0..900).fold(8000 * SCALE, |p, _| decay(p, 1, 900)) / SCALE;
        assert!(halved.abs_diff(4000) <= 20, "{halved}");
        // Never more than before.
        let all: Vec<u32> = (0..4000).map(|s| decay(CEILING * SCALE, s, 900)).collect();
        assert!(all.windows(2).all(|w| w[0] >= w[1]));
    }

    #[test]
    fn the_ceiling_is_what_the_longest_time_allows() {
        // 750 doubled four times.
        assert!(BY.ceiling().abs_diff(12_000) <= 1, "{}", BY.ceiling());
        let long = Damping {
            max_suppress: 86_400,
            ..BY
        };
        assert_eq!(long.ceiling(), CEILING);
    }

    #[test]
    fn a_route_is_suppressed_by_flapping_and_used_again_at_rest() {
        let mut d = Damper::new(BY);
        // Withdrawn every 10 seconds: a little less than 1000 more each time.
        let mut now = 100;
        let mut flaps = 0;
        while !d.note(key(1), Event::Withdrawn, now) {
            flaps += 1;
            now += 10;
        }
        assert_eq!(flaps, 6);
        assert!(d.suppresses(key(1).0, key(1).1, 0));
        assert!(!d.suppresses(key(2).0, key(2).1, 0));
        // It goes on, up to the ceiling, and is told of once.
        for _ in 0..50 {
            now += 10;
            assert!(!d.note(key(1), Event::Withdrawn, now));
        }
        assert_eq!(d.release(now + BY.max_suppress - 60), []);
        let mut free = Vec::new();
        for s in (now..=now + BY.max_suppress + TICK).step_by(5) {
            free.extend(d.release(s));
        }
        assert_eq!(free, [key(1)]);
        assert!(!d.suppresses(key(1).0, key(1).1, 0));
        // And forgotten in the end.
        let mut at = now;
        while let Some(next) = d.next() {
            assert!(next > at);
            at = next;
            assert_eq!(d.release(at), []);
        }
        assert!(d.flaps.is_empty());
        assert!(
            at < now + BY.max_suppress + 3 * BY.half_life,
            "{}",
            at - now
        );
    }

    #[test]
    fn changes_cost_half_and_the_rest_is_bounded() {
        let mut d = Damper::new(BY);
        for n in 0..11 {
            assert!(!d.note(key(1), Event::Changed, 7), "{n}");
        }
        assert!(d.note(key(1), Event::Changed, 7));
        for i in 0..u32::try_from(MOST).unwrap() + 100 {
            let prefix = Prefix::new(std::net::Ipv4Addr::from(i << 8).into(), 24).unwrap();
            d.note(
                (AddressFamily::IPV4_UNICAST, prefix, 0),
                Event::Withdrawn,
                7,
            );
        }
        assert_eq!(d.flaps.len(), MOST);
    }
}
