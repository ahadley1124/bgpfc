//! Pacing of advertisements: the `MinRouteAdvertisementIntervalTimer`
//! (MRAI), kept per peer and destination.
//!
//! Implements: RFC 4271 §9.2.1.1 (a minimum interval between two
//! advertisements of a destination to a peer; the last route selected
//! goes out when the interval ends; a shorter interval for internal
//! peers), §10 (the 30 s and 5 s suggested defaults, jitter in
//! [0.75, 1.0]).
//!
//! The RIB stores no Adj-RIB-Out: what a peer has is what export makes of
//! the Loc-RIB, every change of which is sent as it happens, except for
//! the destinations pacing holds back, for which `Held` keeps what the
//! peer has meanwhile. So the time of each advertisement is kept only
//! while it can still hold one back, for an interval: one `Pacing` per
//! peer and family has
//!
//! - the second the whole Adj-RIB-Out was last sent at once (the initial
//!   one, a route refresh), which stands for every destination the peer
//!   has and has heard of no later;
//! - the destinations advertised one by one in the seconds of the last
//!   interval, a sorted list per second (an IPv4 destination is five
//!   octets there), so that sending a table to a peer costs it a few
//!   megabytes for an interval and nothing after;
//! - the destinations withdrawn less than an interval after they were last
//!   advertised, with when that was, so that a route flapping through
//!   withdrawals is still paced;
//! - the destinations held back, until when, and what the peer has.
//!
//! It never reads the clock: callers pass the time in. Wake-ups are for whole
//! seconds, of which an interval has few: each `Pacing` has a list of
//! destinations for each, and one deadline queue owned by [`crate::Rib`] has one entry for
//! each list, so there is no timer or thread per destination, nor an entry there. A second queue there sweeps each `Pacing`
//! when what it remembers expires: the second being filled is sorted once
//! it has passed, and what can no longer hold anything back is forgotten,
//! so that a peer that hears nothing more does not keep it.
//!
//! Memory follows the destinations, not the churn (AGENTS.md §3). Each
//! destination has at most one wake-up that counts, however often it changes,
//! and a held destination stays held when its route changes back, so its
//! interval is drawn once. The destinations that may wait at once, held
//! back or remembered after a withdrawal, are bounded by the most routes
//! the Adj-RIB-Out ever held, but are 1024 at the least and 4096 at the most
//! ([`MAX_WAITING`]), and the
//! advertisements remembered by twice that: past the bound, a change goes
//! out at once and a withdrawal or an advertisement is not remembered, so
//! that a peer cannot grow the RIB by announcing and withdrawing ever new
//! destinations within its prefix limit, and a change of a whole table does
//! not have a copy of it wait for each peer. Those that wait for a peer that is
//! behind with reading are not bounded: there is nowhere else for them to go.
//!
//! Time is counted in whole seconds (`Tick`) since the first instant the
//! RIB was given. Advertisement times round up and the current time rounds
//! down, so an interval is never shortened; it can grow by up to two
//! seconds, a constant bound that RFC 4271 §9.2.1.1 accepts ("any
//! technique that ensures that the interval ... will be at least
//! `MinRouteAdvertisementIntervalTimer`, and will also ensure that a
//! constant upper bound on the interval is acceptable"). Whole seconds
//! also make destinations held back at about the same time leave
//! together, packed into as few UPDATEs as the message size allows.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use bgpfc_wire::prefix::{Ipv4Key, Prefix};
use bgpfc_wire::update::PeerKind;

use crate::pool::SetNumber;
use crate::prefix_map::Buckets;

/// RFC 4271 §10: "The suggested default value for the
/// `MinRouteAdvertisementIntervalTimer` on EBGP connections is 30 seconds."
pub const EBGP_DEFAULT_INTERVAL: Duration = Duration::from_secs(30);

/// RFC 4271 §10: "The suggested default value for the
/// `MinRouteAdvertisementIntervalTimer` on IBGP connections is 5 seconds."
/// Shorter than the external one, as RFC 4271 §9.2.1.1 (a) asks.
pub const IBGP_DEFAULT_INTERVAL: Duration = Duration::from_secs(5);

/// The RFC 4271 §10 default interval for a session of `kind`.
#[must_use]
pub const fn default_interval(kind: PeerKind) -> Duration {
    match kind {
        PeerKind::External => EBGP_DEFAULT_INTERVAL,
        PeerKind::Internal | PeerKind::Confederation => IBGP_DEFAULT_INTERVAL,
    }
}

/// Whole seconds since the RIB's epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Tick(pub(crate) u32);

impl Tick {
    /// Not at a time, but once the peer has read what waits for it: what is held back until
    /// then has no wake-up.
    pub(crate) const CAUGHT_UP: Tick = Tick(u32::MAX);

    /// `secs` seconds later.
    fn after(self, secs: u32) -> Tick {
        Tick(self.0.saturating_add(secs))
    }
}

/// The current time as pacing sees it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Now {
    /// The last whole second at or before the instant: what has
    /// certainly passed.
    pub(crate) floor: Tick,
    /// The first whole second at or after it: when an advertisement made
    /// now is recorded as made.
    pub(crate) ceil: Tick,
}

/// Turns instants into [`Tick`]s and back.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Clock {
    epoch: Instant,
}

impl Clock {
    /// A clock whose tick zero is `epoch`.
    pub(crate) const fn new(epoch: Instant) -> Clock {
        Clock { epoch }
    }

    /// `t` in ticks. An instant before the epoch counts as the epoch,
    /// which only makes intervals longer.
    pub(crate) fn now(&self, t: Instant) -> Now {
        let d = t.saturating_duration_since(self.epoch);
        let floor = u32::try_from(d.as_secs()).unwrap_or(u32::MAX);
        let ceil = if d.subsec_nanos() == 0 {
            floor
        } else {
            floor.saturating_add(1)
        };
        Now {
            floor: Tick(floor),
            ceil: Tick(ceil),
        }
    }

    /// The instant `tick` starts, if the platform can represent it.
    pub(crate) fn instant(&self, tick: Tick) -> Option<Instant> {
        self.epoch
            .checked_add(Duration::from_secs(u64::from(tick.0)))
    }
}

/// `d` in whole seconds, rounded up.
fn secs_ceil(d: Duration) -> u32 {
    let s = d.as_secs() + u64::from(d.subsec_nanos() != 0);
    u32::try_from(s).unwrap_or(u32::MAX)
}

/// RFC 4271 §10 jitter: a uniformly distributed factor in [0.75, 1.0],
/// freshly drawn each time a timer is set. A tiny xorshift generator
/// keeps the RIB pure and deterministic for a given seed; seed zero
/// disables jitter so that tests see exact intervals. (The FSM has the
/// same generator; the RIB does not depend on the FSM crate.)
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Jitter {
    state: u64,
}

impl Jitter {
    /// Seed zero means "no jitter".
    pub(crate) const fn new(seed: u64) -> Jitter {
        Jitter { state: seed }
    }

    /// Scale `base` by a fresh factor in [0.75, 1.0].
    pub(crate) fn apply(&mut self, base: Duration) -> Duration {
        if self.state == 0 {
            return base;
        }
        // xorshift64*; quality is irrelevant here, only spread.
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        let r = self.state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        // Factor = 0.75 + 0.25 * (r / 2^64), in nanoseconds without
        // floating point: base * 3/4 + base/4 * fraction.
        let nanos = base.as_nanos();
        let quarter = nanos / 4;
        let fraction = u128::from(r >> 32);
        let extra = quarter * fraction / (1u128 << 32);
        let total = nanos - quarter + extra;
        Duration::from_nanos(u64::try_from(total).unwrap_or(u64::MAX))
    }
}

/// The pacing parameters of one peer at one moment.
pub(crate) struct Pace<'a> {
    /// The peer's interval; zero sends every change at once.
    pub(crate) interval: Duration,
    /// It is behind with reading what it was sent: every route waits until it is not, and
    /// what is withdrawn goes, once for each destination.
    pub(crate) is_behind: bool,
    /// The current time.
    pub(crate) now: Now,
    /// The jitter source.
    pub(crate) jitter: &'a mut Jitter,
}

/// Whether a destination the peer is to be told about goes now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Offer {
    /// Advertise it now.
    Now,
    /// Hold it back until the tick: the caller holds it ([`Pacing::hold`])
    /// and schedules a wake-up then, and whatever the route is at that
    /// time goes out.
    Hold(Tick),
}

/// A destination held back, and what the peer has for it meanwhile.
#[derive(Debug)]
pub(crate) struct Held {
    /// When its interval ends.
    pub(crate) due: Tick,
    has: Has,
}

/// What a peer has of a destination that is held back.
#[derive(Debug)]
enum Has {
    Nothing,
    /// Paths (RFC 7911), which the RIB keeps itself.
    Paths,
    /// The route it was last sent.
    Set(SetNumber),
}

impl Has {
    fn of(set: Option<SetNumber>) -> Has {
        set.map_or(Has::Nothing, Has::Set)
    }

    fn paths(has: bool) -> Has {
        if has { Has::Paths } else { Has::Nothing }
    }

    fn into_set(self) -> Option<SetNumber> {
        match self {
            Has::Set(n) => Some(n),
            Has::Nothing | Has::Paths => None,
        }
    }
}

impl Held {
    /// Whether the peer has anything for the destination meanwhile.
    pub(crate) fn had(&self) -> bool {
        !matches!(self.has, Has::Nothing)
    }

    /// The route it has, unless it is paths that it has.
    pub(crate) fn set(&self) -> Option<&SetNumber> {
        match &self.has {
            Has::Set(n) => Some(n),
            Has::Nothing | Has::Paths => None,
        }
    }

    /// The same, for the caller to give back to the pool
    /// ([`crate::pool::AttrPool::let_go`]).
    pub(crate) fn into_set(self) -> Option<SetNumber> {
        self.has.into_set()
    }
}

/// What a wake-up for one destination found.
#[derive(Debug, Default)]
pub(crate) struct Wake {
    /// The destination's interval ended: it is no longer held, and its
    /// route now goes out if it is not what the peer has.
    pub(crate) released: Option<Held>,
    /// Wake up again then: woken before the interval ended.
    pub(crate) again: Option<Tick>,
}

/// However few routes an Adj-RIB-Out has held, this many of its
/// destinations may wait at once (see the module documentation).
pub(crate) const MIN_WAITING: usize = 1024;

/// However many it has held, no more than this many may, for each peer, family and
/// RIB thread.
///
/// The interval is there for routes that flap, which are few at a time. When a whole
/// table changes, as when a transit goes, there is a wait for each destination and peer,
/// which took hundreds of megabytes, and more and smaller UPDATEs once they went.
///
/// NOTE(interop): past the bound a change goes out before the interval of RFC 4271 §9.2.1.1
/// is over, as every change does in BIRD, which has no such interval.
pub(crate) const MAX_WAITING: usize = 4096;

/// The destinations advertised one by one in one second, sorted.
#[derive(Debug)]
struct Second {
    at: Tick,
    v4: Box<[Ipv4Key]>,
    v6: Box<[Prefix]>,
    /// A bit for each of them, of eight or more there are for one: most that are not among them
    /// have none, so that they are not looked for in all the seconds of an interval.
    marks: Box<[u64]>,
}

impl Second {
    fn new(at: Tick, mut v4: Vec<Ipv4Key>, mut v6: Vec<Prefix>) -> Second {
        v4.sort_unstable();
        v6.sort_unstable();
        let words = (v4.len() + v6.len()).div_ceil(8).next_power_of_two();
        let mut marks = vec![0; words].into_boxed_slice();
        let v4_marks = v4.iter().map(|k| mark(Ok(*k)));
        for (word, bit) in v4_marks.chain(v6.iter().map(|p| mark(Err(*p)))) {
            marks[word & (words - 1)] |= bit;
        }
        Second {
            at,
            v4: v4.into_boxed_slice(),
            v6: v6.into_boxed_slice(),
            marks,
        }
    }

    /// Whether a destination is among them, `mark` being its.
    ///
    /// Time: O(log n), n of them, and mostly O(1) if it is not.
    fn has(&self, key: Result<Ipv4Key, Prefix>, (word, bit): (usize, u64)) -> bool {
        self.marks[word & (self.marks.len() - 1)] & bit != 0
            && match key {
                Ok(k) => self.v4.binary_search(&k).is_ok(),
                Err(p) => self.v6.binary_search(&p).is_ok(),
            }
    }
}

/// Which word of the marks of a second is a destination's, once cut down to those there are, and
/// which bit of it. Whoever finds many with the same mark has them looked for, and no more.
fn mark(key: Result<Ipv4Key, Prefix>) -> (usize, u64) {
    let bits = match key {
        Ok(k) => k.to_bits(),
        Err(Prefix::V6 { addr, len }) => {
            let bits = addr.to_bits();
            // invariant: 64 bits.
            let half = |n: u128| u64::try_from(n & u128::from(u64::MAX)).unwrap_or_default();
            (half(bits >> 64)).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ half(bits) ^ u64::from(len)
        }
        Err(Prefix::V4 { addr, len }) => u64::from(addr.to_bits()) << 8 | u64::from(len),
        Err(Prefix::Object(n)) => u32::from_be_bytes(n).into(),
    };
    let mixed = bits.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    // invariant: 26 bits.
    let word = usize::try_from(mixed >> 38).unwrap_or_default();
    (word, 1 << (mixed >> 32 & 63))
}

/// Values by destination, an IPv4 one in five octets.
///
/// In the hash tables of the RIB, which grow and shrink a bucket at a time: one that holds a
/// table back for a slow peer has no moment with two of it.
#[derive(Debug)]
struct ByPrefix<V> {
    v4: Buckets<Ipv4Key, V>,
    other: Buckets<Prefix, V>,
}

impl<V> Default for ByPrefix<V> {
    fn default() -> Self {
        ByPrefix {
            v4: Buckets::default(),
            other: Buckets::default(),
        }
    }
}

impl<V> ByPrefix<V> {
    fn len(&self) -> usize {
        self.v4.len() + self.other.len()
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get(&self, prefix: Prefix) -> Option<&V> {
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4.get(k),
            None => self.other.get(prefix),
        }
    }

    fn get_mut(&mut self, prefix: Prefix) -> Option<&mut V> {
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4.get_mut(k),
            None => self.other.get_mut(prefix),
        }
    }

    /// Whether it is new.
    fn insert(&mut self, prefix: Prefix, value: V) -> bool {
        if let Some(there) = self.get_mut(prefix) {
            *there = value;
            return false;
        }
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4.insert_new(k, value),
            None => self.other.insert_new(prefix, value),
        }
        true
    }

    fn remove(&mut self, prefix: Prefix) -> Option<V> {
        match Ipv4Key::new(prefix) {
            Some(k) => self.v4.remove(k),
            None => self.other.remove(prefix),
        }
    }

    fn iter(&self) -> impl Iterator<Item = (Prefix, &V)> {
        let v4 = self.v4.iter().map(|(k, v)| (k.prefix(), v));
        v4.chain(self.other.iter())
    }

    /// Take out the values that `is_over` says to.
    ///
    /// Time: O(n).
    fn remove_if(&mut self, is_over: impl Fn(&V) -> bool) {
        let over = self.iter().filter(|(_, v)| is_over(v));
        let over: Vec<Prefix> = over.map(|(p, _)| p).collect();
        for prefix in over {
            self.remove(prefix);
        }
    }

    /// Heap octets.
    fn heap_bytes(&self) -> usize {
        self.v4.heap_bytes() + self.other.heap_bytes()
    }
}

/// A destination that is held back, or has a wake-up queued, or both.
#[derive(Debug, Default)]
struct Wait {
    /// When the one wake-up comes that counts for it: it is on that tick's list
    /// ([`Pacing::lists`]). On another's it is by a wake-up that this one replaced, which is
    /// ignored. It outlives the hold, so that a destination that leaves and is held again is
    /// not put on a list once more. Never `None` for one that is held, but until the peer has
    /// caught up.
    wakes: Option<Tick>,
    held: Option<Held>,
}

// With the key of an IPv4 destination and its place on a list 30 octets, and a few for the
// table: a peer that is behind with reading may have a whole table here.
const _: () = assert!(size_of::<Wait>() == 20);

/// The destinations to wake at one tick.
#[derive(Debug, Default)]
struct List {
    v4: Vec<Ipv4Key>,
    other: Vec<Prefix>,
}

/// One peer's RFC 4271 §9.2.1.1 state for one family (see the module
/// documentation).
#[derive(Debug, Default)]
pub(crate) struct Pacing {
    /// When the whole Adj-RIB-Out was last sent at once.
    bulk: Option<Tick>,
    /// The second being filled with advertisements, and what it has.
    open: Option<Tick>,
    opened: ByPrefix<()>,
    /// The seconds before, oldest first.
    seconds: VecDeque<Second>,
    /// Advertisements in `seconds` and the open second.
    logged: usize,
    /// Withdrawn destinations whose last advertisement is younger than an
    /// interval, with when that was.
    withdrawn: ByPrefix<Tick>,
    /// The destinations held back, and those with a wake-up queued.
    waits: ByPrefix<Wait>,
    /// How many of them are held back.
    held: usize,
    /// Which to wake at each tick that has any. The RIB has one [`crate::Deadline`] for each
    /// of these.
    lists: BTreeMap<Tick, List>,
    /// The most routes the Adj-RIB-Out has held.
    peak: usize,
    /// The longest interval the peer has had, in seconds: how long an
    /// advertisement is remembered.
    keep: u32,
    /// The sweep queued, if any ([`Self::queue_sweep`]).
    sweep: Option<Tick>,
}

impl Pacing {
    /// The Adj-RIB-Out now holds `routes` routes.
    pub(crate) fn note_routes(&mut self, routes: usize) {
        self.peak = self.peak.max(routes);
    }

    /// More of a table goes out `now`, which stands for when all of it did.
    pub(crate) fn sent_now(&mut self, now: Now) {
        self.bulk = Some(now.ceil);
    }

    /// Whether nothing is held back.
    pub(crate) fn holds_none(&self) -> bool {
        self.held == 0
    }

    /// Whether `prefix` is held back, and what the peer has meanwhile.
    pub(crate) fn held(&self, prefix: Prefix) -> Option<&Held> {
        if self.held == 0 {
            return None;
        }
        self.waits.get(prefix)?.held.as_ref()
    }

    fn held_mut(&mut self, prefix: Prefix) -> Option<&mut Held> {
        self.waits.get_mut(prefix)?.held.as_mut()
    }

    /// `prefix` is held back from now on.
    fn put_held(&mut self, prefix: Prefix, held: Held) {
        let before = if let Some(w) = self.waits.get_mut(prefix) {
            w.held.replace(held)
        } else {
            let (wakes, held) = (None, Some(held));
            self.waits.insert(prefix, Wait { wakes, held });
            None
        };
        debug_assert!(before.is_none(), "it is held already");
        self.held += usize::from(before.is_none());
    }

    /// `prefix` is held back no longer, for the peer is told of it now whatever it has.
    /// The wake-up it may have stays, and finds nothing to do then.
    pub(crate) fn take_held(&mut self, prefix: Prefix) -> Option<Held> {
        if self.held == 0 {
            return None;
        }
        let wait = self.waits.get_mut(prefix)?;
        let held = wait.held.take()?;
        self.held -= 1;
        if wait.wakes.is_none() {
            self.waits.remove(prefix);
        }
        Some(held)
    }

    /// The destinations held back, with what the peer has for each.
    pub(crate) fn all_held(&self) -> impl Iterator<Item = (Prefix, &Held)> {
        (self.waits.iter()).filter_map(|(p, w)| Some((p, w.held.as_ref()?)))
    }

    /// What the destinations held back left the peer with, as the peer
    /// goes.
    pub(crate) fn into_held(self) -> impl Iterator<Item = Held> {
        let mut waits = self.waits;
        let all: Vec<Prefix> = waits.iter().map(|(p, _)| p).collect();
        all.into_iter()
            .filter_map(move |p| waits.get_mut(p)?.held.take())
    }

    /// How many destinations are held back.
    #[cfg(test)]
    pub(crate) fn held_count(&self) -> usize {
        self.held
    }

    /// How many wake-ups are queued, those that no longer count among them.
    ///
    /// Time: O(t), t the ticks that something waits for.
    pub(crate) fn wake_ups(&self) -> usize {
        self.lists
            .values()
            .map(|l| l.v4.len() + l.other.len())
            .sum()
    }

    /// How many destinations pacing remembers beyond the Adj-RIB-Out:
    /// held back, remembered after a withdrawal, or with a wake-up queued,
    /// and the advertisements of the last interval.
    ///
    /// Time: as [`Pacing::wake_ups`].
    pub(crate) fn remembered(&self) -> usize {
        self.held + self.withdrawn.len() + self.wake_ups() + self.logged
    }

    /// Heap octets this has room for, but for the nodes of a small tree.
    ///
    /// Time: O(n), n what is remembered, a bucket of up to 32 at a time.
    pub(crate) fn heap_bytes(&self) -> usize {
        let seconds: usize = self
            .seconds
            .iter()
            .map(|s| {
                s.v4.len() * size_of::<Ipv4Key>()
                    + s.v6.len() * size_of::<Prefix>()
                    + size_of_val(&*s.marks)
            })
            .sum();
        let list = |l: &List| {
            l.v4.capacity() * size_of::<Ipv4Key>() + l.other.capacity() * size_of::<Prefix>()
        };
        self.withdrawn.heap_bytes()
            + self.waits.heap_bytes()
            + self.lists.len() * size_of::<(Tick, List)>()
            + self.lists.values().map(list).sum::<usize>()
            + self.opened.heap_bytes()
            + self.seconds.capacity() * size_of::<Second>()
            + seconds
    }

    /// The bound on destinations that may wait (module documentation).
    fn bound(&self) -> usize {
        self.peak.clamp(MIN_WAITING, MAX_WAITING)
    }

    /// Whether `prefix`, which is not held, may wait for its interval to end: fewer
    /// destinations wait than the bound allows, or it is among them after a withdrawal.
    fn may_wait(&self, prefix: Prefix) -> bool {
        self.held + self.withdrawn.len() < self.bound() || self.withdrawn.get(prefix).is_some()
    }

    /// When `prefix` was last advertised, as far as that can still hold
    /// it back: `had` says whether the peer has a route to it now. A
    /// destination the peer has was advertised one by one, or in the last
    /// whole Adj-RIB-Out, or so long ago that it does not matter; one it
    /// does not have was advertised before a withdrawal remembered.
    fn last(&self, prefix: Prefix, had: bool) -> Option<Tick> {
        if had {
            self.logged_at(prefix).max(self.bulk)
        } else if self.withdrawn.is_empty() {
            None
        } else {
            self.withdrawn.get(prefix).copied()
        }
    }

    /// When `prefix` was last advertised one by one, if that is still
    /// remembered.
    fn logged_at(&self, prefix: Prefix) -> Option<Tick> {
        if self.logged == 0 {
            return None;
        }
        if self.open.is_some() && self.opened.get(prefix).is_some() {
            return self.open;
        }
        let key = Ipv4Key::new(prefix).ok_or(prefix);
        let mark = mark(key);
        let mut seconds = self.seconds.iter().rev();
        seconds.find(|s| s.has(key, mark)).map(|s| s.at)
    }

    /// A destination that is not held is to be advertised to the peer;
    /// `had` says whether the peer has a route to it now.
    ///
    /// RFC 4271 §9.2.1.1: a new route to a destination goes out only once
    /// an interval has passed since the last advertisement of it, and
    /// then the latest one, so a route that changes several times while
    /// held goes out once. A destination never advertised to the peer,
    /// or not for an interval, goes out at once.
    pub(crate) fn offer(&mut self, prefix: Prefix, had: bool, pace: &mut Pace<'_>) -> Offer {
        if pace.is_behind {
            // As many as there are destinations: there is nowhere else for them to go.
            return Offer::Hold(Tick::CAUGHT_UP);
        }
        if pace.interval.is_zero() {
            return Offer::Now;
        }
        // Past the bound on waiting destinations it goes out now, whenever the last one did:
        // asked first, for most of a table that changes whole is past it.
        if !self.may_wait(prefix) {
            return Offer::Now;
        }
        if let Some(last) = self.last(prefix, had) {
            // RFC 4271 §10: the timer is jittered each time it is set.
            let due = last.after(secs_ceil(pace.jitter.apply(pace.interval)));
            if due > pace.now.floor {
                return Offer::Hold(due);
            }
        }
        Offer::Now
    }

    /// Hold `prefix` back until `due`, the peer having `has` meanwhile.
    pub(crate) fn hold(&mut self, prefix: Prefix, due: Tick, has: Option<SetNumber>) {
        let has = Has::of(has);
        self.put_held(prefix, Held { due, has });
    }

    /// As [`Self::hold`], for a destination the peer has paths of, if
    /// `has_paths` (RFC 7911): the RIB works out what is to go out when
    /// the interval ends from the paths it has sent.
    pub(crate) fn hold_paths(&mut self, prefix: Prefix, due: Tick, has_paths: bool) {
        let has = Has::paths(has_paths);
        self.put_held(prefix, Held { due, has });
    }

    /// Whether `prefix` is held back, and the peer has paths of it.
    pub(crate) fn holds_paths(&self, prefix: Prefix) -> Option<bool> {
        self.held(prefix).map(|h| matches!(h.has, Has::Paths))
    }

    /// The peer has, or has not, paths of the held destination `prefix`
    /// meanwhile (RFC 7911): some were withdrawn at once.
    pub(crate) fn set_held_paths(&mut self, prefix: Prefix, has_paths: bool) {
        if let Some(h) = self.held_mut(prefix) {
            h.has = Has::paths(has_paths);
        }
    }

    /// A held destination's paths were all withdrawn at once: as
    /// [`Self::withdrew_held`], for a destination of paths.
    pub(crate) fn withdrew_held_paths(&mut self, prefix: Prefix, pace: &Pace<'_>) {
        let had = self.held(prefix).is_some_and(Held::had);
        let remembered = had && self.withdrew(prefix, pace);
        if remembered {
            if let Some(h) = self.held_mut(prefix) {
                h.has = Has::Nothing;
            }
        } else {
            self.take_held(prefix);
        }
    }

    /// `prefix` was advertised now: remember when, for an interval, unless
    /// the bound says otherwise. It is no longer a withdrawn destination.
    pub(crate) fn advertised(&mut self, prefix: Prefix, pace: &Pace<'_>) {
        if pace.interval.is_zero() {
            return;
        }
        if !self.withdrawn.is_empty() {
            self.withdrawn.remove(prefix);
        }
        self.keep = self.keep.max(secs_ceil(pace.interval));
        let at = pace.now.ceil;
        if self.open != Some(at) {
            self.close_open();
            self.forget(pace.now);
            self.open = Some(at);
        }
        if self.logged >= 2 * self.bound() {
            return;
        }
        let is_new = self.opened.insert(prefix, ());
        self.logged += usize::from(is_new);
    }

    /// The peer's route to `prefix` was withdrawn now, at once whatever
    /// the interval: remember when it was last advertised while that can
    /// hold back the route coming back. Whether it is remembered.
    ///
    /// NOTE(interop): RFC 4271 §9.2.1.1 paces withdrawals too ("an
    /// advertisement and/or withdrawal of routes"). Withdrawals go out at
    /// once instead, by the maintainer's decision (issue #66): holding one
    /// back prolongs a blackhole, and BIRD and FRR send withdrawals
    /// immediately. A withdrawal neither waits for nor restarts the
    /// interval; the last advertisement's time is kept so that a route
    /// flapping through withdrawals is still paced.
    pub(crate) fn withdrew(&mut self, prefix: Prefix, pace: &Pace<'_>) -> bool {
        if pace.interval.is_zero() {
            return false;
        }
        self.keep = self.keep.max(secs_ceil(pace.interval));
        let Some(last) = self.last(prefix, true) else {
            return false;
        };
        // Past the bound on waiting destinations it is not remembered.
        if last.after(secs_ceil(pace.interval)) > pace.now.floor
            && (self.may_wait(prefix) || self.held(prefix).is_some())
        {
            self.withdrawn.insert(prefix, last);
            true
        } else {
            if !self.withdrawn.is_empty() {
                self.withdrawn.remove(prefix);
            }
            false
        }
    }

    /// A held destination's route went away, and the peer's was withdrawn
    /// at once. It stays held while its last advertisement is remembered,
    /// so that the route coming back waits for the same interval end; the
    /// release finds nothing to send if it does not. What the peer had is for the caller to
    /// give back.
    pub(crate) fn withdrew_held(&mut self, prefix: Prefix, pace: &Pace<'_>) -> Option<SetNumber> {
        let had = self.held(prefix).is_some_and(Held::had);
        let remembered = had && self.withdrew(prefix, pace);
        if remembered {
            {
                let held = self.held_mut(prefix)?;
                std::mem::replace(&mut held.has, Has::Nothing).into_set()
            }
        } else {
            // Nothing to pace from: it is no longer held.
            self.take_held(prefix).and_then(Held::into_set)
        }
    }

    /// A wake-up for `prefix` is needed at `at`: whether the caller must
    /// queue a [`crate::Deadline`] for then, being the first. Nothing is done when one
    /// is queued for `prefix` for then or earlier, since a
    /// wake-up that comes early finds what is left to do and asks again
    /// ([`Wake::again`]).
    ///
    /// Time: O(log t), t the seconds of an interval.
    pub(crate) fn queue(&mut self, prefix: Prefix, at: Tick) -> bool {
        if at == Tick::CAUGHT_UP {
            return false;
        }
        if let Some(w) = self.waits.get_mut(prefix) {
            if w.wakes.is_some_and(|queued| queued <= at) {
                return false;
            }
            w.wakes = Some(at);
        } else {
            let (wakes, held) = (Some(at), None);
            self.waits.insert(prefix, Wait { wakes, held });
        }
        let mut first = false;
        let list = self.lists.entry(at).or_insert_with(|| {
            first = true;
            List::default()
        });
        match Ipv4Key::new(prefix) {
            Some(k) => list.v4.push(k),
            None => list.other.push(prefix),
        }
        first
    }

    /// The [`crate::Deadline`] for `at` came due: the destinations to wake then, in order, each
    /// to be asked for with [`Self::fired`]. There are none if the list is of a session that
    /// has ended.
    ///
    /// Time: O(n log n), n the destinations.
    pub(crate) fn due(&mut self, at: Tick) -> Vec<Prefix> {
        let List { mut v4, mut other } = self.lists.remove(&at).unwrap_or_default();
        v4.sort_unstable();
        other.sort_unstable();
        v4.into_iter().map(Ipv4Key::prefix).chain(other).collect()
    }

    /// A queued wake-up for `prefix` at `at` came due: whether it is the
    /// one [`Self::queue`] last asked for (then it is used up), rather
    /// than one an earlier wake-up replaced.
    pub(crate) fn fired(&mut self, prefix: Prefix, at: Tick) -> bool {
        let Some(wait) = self.waits.get_mut(prefix) else {
            return false;
        };
        if wait.wakes != Some(at) {
            return false;
        }
        wait.wakes = None;
        if wait.held.is_none() {
            self.waits.remove(prefix);
        }
        true
    }

    /// A wake-up for `prefix` came at `now` (after [`Self::fired`] said
    /// so). A peer that `is_behind` is not told yet.
    pub(crate) fn wake(&mut self, prefix: Prefix, now: Now, is_behind: bool) -> Wake {
        let mut wake = Wake::default();
        if let Some(h) = self.held_mut(prefix) {
            if h.due == Tick::CAUGHT_UP {
                // Held back for that since.
            } else if h.due <= now.floor && is_behind {
                h.due = Tick::CAUGHT_UP;
            } else if h.due <= now.floor {
                wake.released = self.take_held(prefix);
            } else {
                // Woken early, by a wake-up queued for something else.
                wake.again = Some(h.due);
            }
        }
        wake
    }

    /// The destinations held back until the peer has caught up.
    ///
    /// Time: O(n), n the destinations held back.
    pub(crate) fn put_off(&self) -> Vec<Prefix> {
        let put_off = self.all_held().filter(|(_, h)| h.due == Tick::CAUGHT_UP);
        put_off.map(|(p, _)| p).collect()
    }

    /// Whether there is none of those.
    ///
    /// Time: as [`Pacing::put_off`].
    pub(crate) fn puts_off_none(&self) -> bool {
        self.all_held().all(|(_, h)| h.due != Tick::CAUGHT_UP)
    }

    /// `prefix` is held back no longer, if it was until the peer has caught up.
    pub(crate) fn take_put_off(&mut self, prefix: Prefix) -> Option<Held> {
        let is_put_off = self.held(prefix)?.due == Tick::CAUGHT_UP;
        is_put_off.then(|| self.take_held(prefix)).flatten()
    }

    /// The peer is sent the whole Adj-RIB-Out from now on: the initial one (RFC
    /// 4271 §9.2) or a route refresh (RFC 2918 §4), which re-advertises
    /// held destinations as they are when it gets there ([`Self::take_held`]) and restarts
    /// every interval. Wake-ups already queued stay, and find nothing to do then.
    pub(crate) fn readvertise(&mut self, now: Now) {
        self.bulk = Some(now.ceil);
        // Every advertisement logged is at or before this one, which
        // stands for them all.
        self.open = None;
        self.opened = ByPrefix::default();
        self.seconds = VecDeque::new();
        self.logged = 0;
    }

    /// The peer's interval changed to `pace.interval`: move every held
    /// destination's release to its last advertisement plus the new
    /// interval (now, when that has passed). Returns the new wake-ups.
    pub(crate) fn reschedule(&mut self, pace: &mut Pace<'_>) -> Vec<(Prefix, Tick)> {
        self.keep = self.keep.max(secs_ceil(pace.interval));
        let mut waits = std::mem::take(&mut self.waits);
        let mut out = Vec::with_capacity(self.held);
        let all: Vec<Prefix> = waits.iter().map(|(p, _)| p).collect();
        for prefix in all {
            let held = waits.get_mut(prefix).and_then(|w| w.held.as_mut());
            let Some(h) = held.filter(|h| h.due != Tick::CAUGHT_UP) else {
                continue;
            };
            h.due = match self.last(prefix, h.had()) {
                Some(l) if !pace.interval.is_zero() => {
                    l.after(secs_ceil(pace.jitter.apply(pace.interval)))
                }
                _ => pace.now.floor,
            };
            out.push((prefix, h.due));
        }
        self.waits = waits;
        out
    }

    /// When a sweep has something to do, if pacing remembers anything:
    /// the open second ends, or the oldest advertisement or withdrawal
    /// expires.
    fn expiry(&self) -> Option<Tick> {
        if self.open.is_some() {
            return self.open;
        }
        let logged = self.seconds.front().map(|s| s.at);
        let withdrawn = self.withdrawn.iter().map(|(_, at)| *at).min();
        logged
            .into_iter()
            .chain(withdrawn)
            .min()
            .map(|at| at.after(self.keep))
    }

    /// A sweep is needed at the returned tick: none is queued for then or
    /// earlier. The open second is swept as soon as it ends; otherwise a
    /// sweep already queued asks for the next when it comes, which can be
    /// up to an interval late for a withdrawal remembered meanwhile, and
    /// spares each UPDATE a search of the withdrawals.
    pub(crate) fn queue_sweep(&mut self) -> Option<Tick> {
        let at = match self.open {
            Some(open) => open,
            None if self.sweep.is_some() => return None,
            None => self.expiry()?,
        };
        if self.sweep.is_some_and(|queued| queued <= at) {
            return None;
        }
        self.sweep = Some(at);
        self.sweep
    }

    /// A queued sweep for `at` came at `now`: forget what has expired.
    /// Returns the next sweep to queue, if any.
    pub(crate) fn swept(&mut self, at: Tick, now: Now) -> Option<Tick> {
        if self.sweep != Some(at) {
            return None;
        }
        self.sweep = None;
        if self.open.is_some_and(|open| open <= now.floor) {
            self.close_open();
        }
        self.forget(now);
        self.queue_sweep()
    }

    /// Move the open second into the sorted ones.
    fn close_open(&mut self) {
        if let Some(at) = self.open.take() {
            let opened = std::mem::take(&mut self.opened);
            let v4: Vec<Ipv4Key> = opened.v4.iter().map(|(k, ())| k).collect();
            let v6: Vec<Prefix> = opened.other.iter().map(|(p, ())| p).collect();
            if !v4.is_empty() || !v6.is_empty() {
                self.seconds.push_back(Second::new(at, v4, v6));
            }
        }
    }

    /// Forget what can no longer hold anything back at `now`.
    fn forget(&mut self, now: Now) {
        while let Some(s) = self.seconds.front()
            && s.at.after(self.keep) <= now.floor
        {
            self.logged -= s.v4.len() + s.v6.len();
            self.seconds.pop_front();
        }
        let keep = self.keep;
        self.withdrawn.remove_if(|at| at.after(keep) <= now.floor);
        self.compact();
    }

    /// Give back the memory of a list that churn left mostly empty. The tables do so
    /// by themselves.
    pub(crate) fn compact(&mut self) {
        if self.seconds.capacity() > 64 && self.seconds.len() < self.seconds.capacity() / 4 {
            self.seconds.shrink_to_fit();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IV: Duration = Duration::from_secs(30);

    /// Exactly `secs` seconds after the epoch.
    fn at(secs: u32) -> Now {
        Now {
            floor: Tick(secs),
            ceil: Tick(secs),
        }
    }

    /// Half a second after `secs`.
    fn mid(secs: u32) -> Now {
        Now {
            floor: Tick(secs),
            ceil: Tick(secs + 1),
        }
    }

    fn pfx(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn pace(jitter: &mut Jitter, now: Now, interval: Duration) -> Pace<'_> {
        Pace {
            interval,
            is_behind: false,
            now,
            jitter,
        }
    }

    /// What the RIB does with a destination to be advertised at `now`
    /// that is not held: advertise it, or hold it with `had` as what the
    /// peer has meanwhile.
    fn change(pc: &mut Pacing, prefix: Prefix, had: Option<&u32>, now: Now) -> Offer {
        change_with(pc, prefix, had, now, IV)
    }

    fn change_with(
        pc: &mut Pacing,
        prefix: Prefix,
        had: Option<&u32>,
        now: Now,
        interval: Duration,
    ) -> Offer {
        let mut j = Jitter::new(0);
        let pace = &mut pace(&mut j, now, interval);
        let offer = pc.offer(prefix, had.is_some(), pace);
        match offer {
            Offer::Now => pc.advertised(prefix, pace),
            Offer::Hold(due) => {
                pc.hold(prefix, due, had.copied().map(SetNumber::of));
                pc.queue(prefix, due);
            }
        }
        offer
    }

    /// The peer's route to `prefix` is withdrawn at `now`.
    fn withdraw(pc: &mut Pacing, prefix: Prefix, now: Now) -> bool {
        let mut j = Jitter::new(0);
        pc.withdrew(prefix, &pace(&mut j, now, IV))
    }

    #[test]
    fn defaults_follow_rfc4271_section_10() {
        assert_eq!(
            default_interval(PeerKind::External),
            Duration::from_secs(30)
        );
        assert_eq!(default_interval(PeerKind::Internal), Duration::from_secs(5));
        // RFC 4271 §9.2.1.1 (a): shorter for internal peers.
        assert!(IBGP_DEFAULT_INTERVAL < EBGP_DEFAULT_INTERVAL);
    }

    #[test]
    fn clock_rounds_advertisements_up_and_now_down() {
        let t0 = Instant::now();
        let c = Clock::new(t0);
        assert_eq!(c.now(t0), at(0));
        assert_eq!(c.now(t0 + Duration::from_millis(1500)), mid(1));
        // Before the epoch counts as the epoch.
        if let Some(before) = t0.checked_sub(Duration::from_secs(5)) {
            assert_eq!(c.now(before), at(0));
        }
        assert_eq!(c.instant(Tick(7)), Some(t0 + Duration::from_secs(7)));
        assert_eq!(secs_ceil(Duration::from_millis(22_500)), 23);
        assert_eq!(secs_ceil(Duration::ZERO), 0);
    }

    #[test]
    fn first_advertisement_goes_out_at_once_then_changes_wait() {
        let mut pc = Pacing::default();
        let d = pfx("192.0.2.0/24");
        let a = 1;
        assert_eq!(change(&mut pc, d, None, at(0)), Offer::Now);
        // RFC 4271 §9.2.1.1: the next one waits until 0 + 30, the peer
        // keeping what it has meanwhile.
        assert_eq!(change(&mut pc, d, Some(&a), at(1)), Offer::Hold(Tick(30)));
        let held = pc.held(d).unwrap();
        assert_eq!(held.due, Tick(30));
        assert_eq!(held.set(), Some(&SetNumber::of(a)));
        // Woken early, it asks to be woken again when it is due.
        let w = pc.wake(d, at(29), false);
        assert!(w.released.is_none());
        assert_eq!(w.again, Some(Tick(30)));
        assert!(pc.fired(d, Tick(30)));
        let w = pc.wake(d, at(30), false);
        assert_eq!(w.again, None);
        assert_eq!(w.released.unwrap().into_set(), Some(SetNumber::of(a)));
        assert_eq!(pc.held_count(), 0);
        // The release is an advertisement too, and restarts the interval.
        let mut j = Jitter::new(0);
        pc.advertised(d, &pace(&mut j, at(30), IV));
        assert_eq!(change(&mut pc, d, Some(&a), at(45)), Offer::Hold(Tick(60)));
    }

    #[test]
    fn a_change_after_the_interval_goes_out_at_once() {
        let mut pc = Pacing::default();
        let d = pfx("192.0.2.0/24");
        change(&mut pc, d, None, at(0));
        assert_eq!(change(&mut pc, d, Some(&1), at(30)), Offer::Now);
        assert_eq!(pc.held_count(), 0);
    }

    #[test]
    fn withdrawals_go_out_at_once_and_keep_pacing_the_route() {
        let mut pc = Pacing::default();
        let d = pfx("192.0.2.0/24");
        let a = 1;
        change(&mut pc, d, None, at(0));
        // Not delayed (issue #66), even inside the interval, and the time
        // of the advertisement is kept.
        assert!(withdraw(&mut pc, d, at(1)));
        // The route comes back: still paced from the advertisement at 0,
        // with nothing at the peer meanwhile.
        assert_eq!(change(&mut pc, d, None, at(3)), Offer::Hold(Tick(30)));
        assert!(pc.held(d).unwrap().set().is_none());
        let w = pc.wake(d, at(30), false);
        assert!(w.released.unwrap().set().is_none());
        // Once the interval is over the withdrawal is forgotten, and the
        // route is new again.
        assert_eq!(pc.swept(Tick(0), at(31)), None);
        pc.sweep = Some(Tick(30));
        assert_eq!(pc.swept(Tick(30), at(31)), None);
        assert_eq!(pc.withdrawn.len(), 0);
        assert_eq!(change(&mut pc, d, Some(&a), at(31)), Offer::Now);
    }

    #[test]
    fn a_held_route_that_goes_stays_held_without_what_the_peer_had() {
        let mut pc = Pacing::default();
        let d = pfx("192.0.2.0/24");
        let a = 1;
        change(&mut pc, d, None, at(0));
        assert_eq!(change(&mut pc, d, Some(&a), at(1)), Offer::Hold(Tick(30)));
        // The peer's route is withdrawn at once and handed back for the
        // interner; the destination stays held, so that the route coming
        // back waits for the same end.
        let mut j = Jitter::new(0);
        let gone = pc.withdrew_held(d, &pace(&mut j, at(2), IV));
        assert_eq!(gone, Some(SetNumber::of(a)));
        let held = pc.held(d).unwrap();
        assert_eq!((held.due, held.set().is_none()), (Tick(30), true));
        assert!(pc.take_held(d).is_some());
        // Past the interval nothing is remembered: it is no longer held.
        change(&mut pc, d, None, at(40));
        assert_eq!(change(&mut pc, d, Some(&a), at(41)), Offer::Hold(Tick(70)));
        let gone = pc.withdrew_held(d, &pace(&mut j, at(75), IV));
        assert!(gone.is_some());
        assert_eq!(pc.held_count(), 0);
    }

    #[test]
    fn one_wake_up_is_queued_per_destination() {
        let mut pc = Pacing::default();
        let (d, e) = (pfx("192.0.2.0/24"), pfx("198.51.100.0/24"));
        assert!(pc.queue(d, Tick(30)));
        // One for then or earlier is queued already.
        assert!(!pc.queue(d, Tick(30)));
        assert!(!pc.queue(d, Tick(40)));
        // An earlier one replaces it; the replaced one is ignored.
        assert!(pc.queue(d, Tick(20)));
        assert!(pc.queue(e, Tick(40)));
        assert!(!pc.fired(d, Tick(30)));
        assert!(pc.fired(d, Tick(20)));
        assert!(!pc.fired(d, Tick(20)));
        assert!(pc.fired(e, Tick(40)));
        // Each came off the list of its tick.
        assert_eq!(pc.wake_ups(), 3);
        assert_eq!(pc.due(Tick(20)), [d]);
        assert_eq!(pc.due(Tick(30)), [d]);
        assert_eq!(pc.due(Tick(40)), [e]);
        assert_eq!(pc.due(Tick(40)), []);
        assert_eq!((pc.remembered(), pc.waits.len()), (0, 0));
    }

    #[test]
    fn a_tick_has_one_deadline_and_a_list_in_order() {
        let mut pc = Pacing::default();
        let v6 = pfx("2001:db8::/32");
        let (d, e) = (pfx("192.0.2.0/24"), pfx("198.51.100.0/24"));
        // The first for a tick asks for a deadline, and no other does.
        assert!(pc.queue(v6, Tick(30)));
        assert!(!pc.queue(e, Tick(30)));
        assert!(!pc.queue(d, Tick(30)));
        assert!(pc.queue(pfx("203.0.113.0/24"), Tick(31)));
        assert_eq!(pc.due(Tick(30)), [d, e, v6]);
        // With the list gone, the next one asks again.
        assert!(pc.fired(d, Tick(30)));
        assert!(pc.queue(d, Tick(30)));
    }

    #[test]
    fn a_wake_up_outlives_the_hold_it_was_for() {
        // Held, told of with the whole table, and held again: the wake-up that is
        // queued serves the second hold too, coming early.
        let mut pc = Pacing::default();
        let d = pfx("192.0.2.0/24");
        pc.hold(d, Tick(30), None);
        assert!(pc.queue(d, Tick(30)));
        assert!(pc.take_held(d).is_some());
        assert_eq!((pc.held_count(), pc.wake_ups()), (0, 1));
        pc.hold(d, Tick(40), Some(SetNumber::of(1)));
        assert!(!pc.queue(d, Tick(40)));
        assert_eq!((pc.held_count(), pc.wake_ups()), (1, 1));
        assert_eq!(pc.due(Tick(30)), [d]);
        assert!(pc.fired(d, Tick(30)));
        let wake = pc.wake(d, at(30), false);
        assert_eq!(
            (wake.released.is_none(), wake.again),
            (true, Some(Tick(40)))
        );
        assert!(pc.queue(d, Tick(40)));
        assert_eq!(pc.due(Tick(40)), [d]);
        assert!(pc.fired(d, Tick(40)));
        assert!(pc.wake(d, at(40), false).released.unwrap().set().is_some());
        assert_eq!((pc.remembered(), pc.waits.len()), (0, 0));
    }

    #[test]
    fn waiting_destinations_are_bounded_by_the_adj_rib_out() {
        // A peer that has one route at a time, while ever new destinations
        // come and go: pacing remembers at most MIN_WAITING of them, well
        // below MAX_WAITING, which is for one that has many.
        const { assert!(MIN_WAITING < MAX_WAITING) };
        let mut pc = Pacing::default();
        pc.note_routes(1);
        let a = 1;
        let prefixes: Vec<Prefix> = (0..u32::try_from(MIN_WAITING).unwrap() + 10)
            .map(|i| pfx(&format!("10.{}.{}.0/24", i >> 8, i & 0xff)))
            .collect();
        for (i, &d) in prefixes.iter().enumerate() {
            assert_eq!(change(&mut pc, d, None, at(0)), Offer::Now);
            assert_eq!(withdraw(&mut pc, d, at(0)), i < MIN_WAITING, "{i}");
        }
        assert_eq!(pc.withdrawn.len(), MIN_WAITING);
        // A remembered one coming back waits; one past the bound goes out.
        let (first, last) = (prefixes[0], prefixes[prefixes.len() - 1]);
        assert_eq!(change(&mut pc, first, None, at(1)), Offer::Hold(Tick(30)));
        assert_eq!(change(&mut pc, last, None, at(1)), Offer::Now);
        // A change to it goes out at once too: nothing more may wait.
        assert_eq!(change(&mut pc, last, Some(&a), at(2)), Offer::Now);
        // When the interval is over, everything is forgotten and the
        // memory given back.
        assert_eq!(pc.due(Tick(30)), [first]);
        assert!(pc.fired(first, Tick(30)));
        assert!(pc.wake(first, at(30), false).released.is_some());
        let mut sweep = pc.queue_sweep();
        while let Some(s) = sweep {
            sweep = pc.swept(s, at(s.0));
        }
        assert_eq!(pc.remembered(), 0);
        assert!(pc.heap_bytes() < MIN_WAITING, "{}", pc.heap_bytes());
    }

    #[test]
    fn a_full_adj_rib_out_may_have_max_waiting_destinations_wait() {
        // The bound follows the most routes the Adj-RIB-Out held: a table
        // larger than MIN_WAITING withdrawn at once is remembered whole, but
        // for what is past MAX_WAITING.
        let mut pc = Pacing::default();
        let n = u32::try_from(MAX_WAITING).unwrap() + 10;
        let prefixes: Vec<Prefix> = (0..n)
            .map(|i| pfx(&format!("10.{}.{}.0/24", i >> 8, i & 0xff)))
            .collect();
        pc.note_routes(prefixes.len());
        for &d in &prefixes {
            change(&mut pc, d, None, at(0));
        }
        for (i, &d) in prefixes.iter().enumerate() {
            assert_eq!(withdraw(&mut pc, d, at(1)), i < MAX_WAITING, "{i}");
        }
        assert_eq!(pc.withdrawn.len(), MAX_WAITING);
        // One remembered waits as it comes back, one that is not goes out, and the
        // next change of it as well.
        let (first, last) = (prefixes[0], prefixes[prefixes.len() - 1]);
        assert_eq!(change(&mut pc, first, None, at(2)), Offer::Hold(Tick(30)));
        assert_eq!(change(&mut pc, last, None, at(2)), Offer::Now);
        assert_eq!(change(&mut pc, last, Some(&1), at(3)), Offer::Now);
    }

    #[test]
    fn a_table_that_changes_whole_waits_up_to_the_bound() {
        // Each destination of a table that was sent at once changes: MAX_WAITING of them
        // are held back, and the others go out. One that is held stays so.
        let mut pc = Pacing::default();
        let n = u32::try_from(MAX_WAITING).unwrap() + 10;
        let prefixes: Vec<Prefix> = (0..n)
            .map(|i| pfx(&format!("10.{}.{}.0/24", i >> 8, i & 0xff)))
            .collect();
        pc.note_routes(prefixes.len());
        pc.readvertise(at(0));
        let a = 1;
        for (i, &d) in prefixes.iter().enumerate() {
            let offer = change(&mut pc, d, Some(&a), at(1));
            let expected = if i < MAX_WAITING {
                Offer::Hold(Tick(30))
            } else {
                Offer::Now
            };
            assert_eq!(offer, expected, "{i}");
        }
        assert_eq!(pc.held_count(), MAX_WAITING);
        // Once some have gone, others may wait.
        assert!(pc.fired(prefixes[0], Tick(30)));
        assert!(pc.wake(prefixes[0], at(30), false).released.is_some());
        let last = prefixes[prefixes.len() - 1];
        assert_eq!(
            change(&mut pc, last, Some(&a), at(30)),
            Offer::Hold(Tick(31))
        );
    }

    #[test]
    fn advertisements_are_remembered_for_an_interval_within_twice_the_bound() {
        let mut pc = Pacing::default();
        pc.note_routes(1);
        let n = u32::try_from(MIN_WAITING).unwrap() * 2;
        let prefixes: Vec<Prefix> = (0..=n)
            .map(|i| pfx(&format!("10.{}.{}.0/24", i >> 8, i & 0xff)))
            .collect();
        for &d in &prefixes {
            change(&mut pc, d, None, at(0));
        }
        assert_eq!(pc.logged, 2 * MIN_WAITING);
        // One remembered waits, the one past the bound does not.
        let a = 1;
        assert_eq!(
            change(&mut pc, prefixes[0], Some(&a), at(1)),
            Offer::Hold(Tick(30))
        );
        assert_eq!(
            change(&mut pc, prefixes[prefixes.len() - 1], Some(&a), at(1)),
            Offer::Now
        );
    }

    #[test]
    fn a_withdrawal_after_the_interval_is_not_remembered() {
        let mut pc = Pacing::default();
        let d = pfx("192.0.2.0/24");
        change(&mut pc, d, None, at(0));
        assert!(!withdraw(&mut pc, d, at(40)));
        assert_eq!(pc.withdrawn.len(), 0);
    }

    #[test]
    fn destinations_are_paced_independently() {
        let mut pc = Pacing::default();
        let (d, e) = (pfx("192.0.2.0/24"), pfx("2001:db8::/32"));
        let a = 1;
        change(&mut pc, d, None, at(0));
        assert_eq!(change(&mut pc, d, Some(&a), at(1)), Offer::Hold(Tick(30)));
        // e has its own interval: its first advertisement is not held, and
        // its next change waits for e's interval, not d's.
        assert_eq!(change(&mut pc, e, None, mid(9)), Offer::Now);
        assert_eq!(change(&mut pc, e, Some(&a), at(11)), Offer::Hold(Tick(40)));
    }

    #[test]
    fn interval_zero_turns_pacing_off() {
        let mut pc = Pacing::default();
        let d = pfx("192.0.2.0/24");
        let a = 1;
        for _ in 0..5 {
            assert_eq!(
                change_with(&mut pc, d, None, at(0), Duration::ZERO),
                Offer::Now
            );
            assert_eq!(
                change_with(&mut pc, d, Some(&a), at(0), Duration::ZERO),
                Offer::Now
            );
            let mut j = Jitter::new(0);
            assert!(!pc.withdrew(d, &pace(&mut j, at(0), Duration::ZERO)));
        }
        assert_eq!(pc.remembered(), 0);
        assert_eq!(pc.queue_sweep(), None);
    }

    #[test]
    fn jitter_shortens_the_interval_within_rfc_bounds() {
        // RFC 4271 §10: the factor is in [0.75, 1.0] and drawn anew each
        // time the timer is set.
        let mut j = Jitter::new(0x1234_5678_9abc_def0);
        let mut dues = std::collections::HashSet::new();
        let d = pfx("192.0.2.0/24");
        for _ in 0..200 {
            let mut pc = Pacing::default();
            change(&mut pc, d, None, at(0));
            let Offer::Hold(Tick(due)) = pc.offer(d, true, &mut pace(&mut j, at(1), IV)) else {
                panic!("held");
            };
            assert!((23..=30).contains(&due), "{due}");
            dues.insert(due);
        }
        assert!(dues.len() > 3, "{dues:?}");
        assert_eq!(Jitter::new(0).apply(IV), IV);
    }

    #[test]
    fn readvertise_restarts_intervals_and_forgets_the_log() {
        let mut pc = Pacing::default();
        let (d, e) = (pfx("192.0.2.0/24"), pfx("198.51.100.0/24"));
        let a = 1;
        change(&mut pc, d, None, at(0));
        change(&mut pc, e, None, at(0));
        assert_eq!(change(&mut pc, d, Some(&a), at(5)), Offer::Hold(Tick(30)));
        // A refresh at 10 stands for every advertisement before it, and what
        // is held is told of as it gets there.
        pc.readvertise(at(10));
        assert!(pc.take_held(d).is_some());
        assert!(pc.take_held(e).is_none());
        assert_eq!((pc.held_count(), pc.logged), (0, 0));
        // The interval runs from the refresh, for both.
        assert_eq!(change(&mut pc, d, Some(&a), at(20)), Offer::Hold(Tick(40)));
        assert_eq!(change(&mut pc, e, Some(&a), at(20)), Offer::Hold(Tick(40)));
    }

    #[test]
    fn a_peer_that_is_behind_is_told_of_nothing_until_it_has_caught_up() {
        let mut pc = Pacing::default();
        let (d, e) = (pfx("192.0.2.0/24"), pfx("198.51.100.0/24"));
        let mut jitter = Jitter::default();
        // One held back for its interval is not told of at its end.
        change(&mut pc, d, None, at(0));
        assert_eq!(change(&mut pc, d, Some(&1), at(5)), Offer::Hold(Tick(30)));
        assert!(pc.fired(d, Tick(30)));
        let wake = pc.wake(d, at(30), true);
        assert!(wake.released.is_none() && wake.again.is_none());
        // Neither is one that never was, whatever the interval, and nothing wakes it.
        let mut behind = pace(&mut jitter, at(31), Duration::ZERO);
        behind.is_behind = true;
        assert_eq!(
            pc.offer(e, false, &mut behind),
            Offer::Hold(Tick::CAUGHT_UP)
        );
        pc.hold(e, Tick::CAUGHT_UP, None);
        assert!(!pc.queue(e, Tick::CAUGHT_UP));
        assert!(!pc.puts_off_none());
        let mut all = pc.put_off();
        all.sort_unstable();
        assert_eq!(all, [d, e]);
        assert!(pc.take_put_off(d).unwrap().set().is_some());
        assert!(pc.take_put_off(e).unwrap().set().is_none());
        assert!(pc.puts_off_none());
    }

    #[test]
    fn a_new_interval_moves_held_destinations() {
        let mut pc = Pacing::default();
        let d = pfx("192.0.2.0/24");
        change(&mut pc, d, None, at(0));
        change(&mut pc, d, Some(&1), at(1));
        let mut j = Jitter::new(0);
        let mut pace = pace(&mut j, at(2), Duration::from_secs(5));
        assert_eq!(pc.reschedule(&mut pace), vec![(d, Tick(5))]);
        pace.interval = Duration::ZERO;
        assert_eq!(pc.reschedule(&mut pace), vec![(d, Tick(2))]);
        assert!(pc.wake(d, at(2), false).released.is_some());
    }

    #[test]
    fn a_longer_interval_keeps_withdrawn_times_longer() {
        let mut pc = Pacing::default();
        let d = pfx("192.0.2.0/24");
        change(&mut pc, d, None, at(0));
        assert!(withdraw(&mut pc, d, at(1)));
        // The interval grows to 60 s: the withdrawal is kept until then.
        let mut j = Jitter::new(0);
        pc.reschedule(&mut pace(&mut j, at(10), Duration::from_secs(60)));
        pc.forget(at(40));
        assert_eq!(
            change_with(&mut pc, d, None, at(40), Duration::from_secs(60)),
            Offer::Hold(Tick(60))
        );
        pc.forget(at(60));
        assert_eq!(pc.withdrawn.len(), 0);
    }

    #[test]
    fn sweeps_sort_the_second_that_ended_and_forget_what_expired() {
        let mut pc = Pacing::default();
        let (d, e) = (pfx("192.0.2.0/24"), pfx("2001:db8::/32"));
        let a = 1;
        // Advertisements in the second up to tick 1 are logged as made
        // then: the sweep comes when that second is over.
        change(&mut pc, d, None, mid(0));
        assert_eq!(pc.queue_sweep(), Some(Tick(1)));
        assert_eq!(pc.queue_sweep(), None);
        assert_eq!(pc.swept(Tick(1), at(1)), Some(Tick(31)));
        assert_eq!((pc.open, pc.seconds.len()), (None, 1));
        assert_eq!(pc.logged_at(d), Some(Tick(1)));
        // A later second is swept as soon as it ends, ahead of the queued
        // sweep, which then has nothing to do but ask again.
        change(&mut pc, e, None, mid(2));
        assert_eq!(pc.queue_sweep(), Some(Tick(3)));
        assert_eq!(pc.swept(Tick(31), at(3)), None);
        assert_eq!(pc.swept(Tick(3), at(3)), Some(Tick(31)));
        assert_eq!(pc.logged_at(e), Some(Tick(3)));
        // Each second is forgotten an interval after it.
        assert_eq!(pc.swept(Tick(31), at(31)), Some(Tick(33)));
        assert_eq!((pc.logged_at(d), pc.logged), (None, 1));
        assert_eq!(change(&mut pc, d, Some(&a), at(31)), Offer::Now);
        assert_eq!(change(&mut pc, e, Some(&a), at(32)), Offer::Hold(Tick(33)));
        assert_eq!(pc.due(Tick(33)), [e]);
        assert!(pc.fired(e, Tick(33)));
        assert!(pc.wake(e, at(33), false).released.is_some());
        let mut sweep = pc.queue_sweep();
        while let Some(s) = sweep {
            sweep = pc.swept(s, at(s.0.max(62)));
        }
        assert_eq!(pc.remembered(), 0);
    }

    /// What is in a second is found in it, and nothing else is, whatever their marks are.
    #[test]
    fn a_second_has_what_was_advertised_in_it() {
        let v4 = |n: u32| Prefix::V4 {
            addr: std::net::Ipv4Addr::from(n << 8),
            len: 24,
        };
        let v6 = |n: u32| Prefix::V6 {
            addr: std::net::Ipv6Addr::from_bits(u128::from(n) << 80),
            len: 48,
        };
        for n in [1, 2, 9, 300] {
            let some = (0..n).map(|n| n * 3);
            let keys = some.clone().map(|n| Ipv4Key::new(v4(n)).unwrap());
            let all = Second::new(Tick(1), keys.collect(), some.map(v6).collect());
            let has = |p| {
                let key = Ipv4Key::new(p).ok_or(p);
                all.has(key, mark(key))
            };
            for k in 0..3 * n {
                assert_eq!((has(v4(k)), has(v6(k))), (k % 3 == 0, k % 3 == 0), "{k}");
            }
            // Mostly without a look.
            let looks = (0..1000).filter(|k| {
                let (word, bit) = mark(Err(v6(10_000 + k)));
                all.marks[word & (all.marks.len() - 1)] & bit != 0
            });
            assert!(looks.count() < 250, "{n}");
        }
    }
}
