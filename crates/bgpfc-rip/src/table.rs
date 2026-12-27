//! The destinations: what the neighbors say of each, and what they are told of it.

use std::net::IpAddr;

/// Milliseconds since the process started.
pub(crate) type Tick = u64;
/// A time that does not come: of routes over a demand circuit, which hold until it goes or the
/// neighbor starts anew (RFC 2091 §3).
pub(crate) const NEVER: Tick = Tick::MAX;

/// One way that a route goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hop {
    /// The router.
    pub gateway: IpAddr,
    /// The interface to it.
    pub interface: u32,
    /// Its share of the traffic among several.
    pub weight: u16,
}

/// What the neighbors say of a destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// How far it is.
    pub metric: u8,
    /// The tag that it came with; 0 if they do not agree on it.
    pub tag: u16,
    /// Where it goes, the greatest share first; at least one.
    pub hops: Vec<Hop>,
    /// The neighbor that says so, unless routes may have several next hops.
    pub from: Option<IpAddr>,
}

/// What a neighbor said of a destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Learned {
    /// The number of the neighbor.
    pub(crate) neighbor: u32,
    /// The next hop, if it is not the neighbor itself.
    pub(crate) next_hop: Option<Box<IpAddr>>,
    /// With that of the interface.
    pub(crate) metric: u8,
    pub(crate) tag: u16,
    pub(crate) expires: Tick,
}

impl Learned {
    /// Whether it says the same.
    pub(crate) fn is_same(&self, other: &Learned) -> bool {
        (self.metric, self.tag, &self.next_hop) == (other.metric, other.tag, &other.next_hop)
    }
}

/// Whether others are told of a destination.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum State {
    /// They are not: neighbors have said something of it alone.
    #[default]
    Unsaid,
    /// They are.
    Valid,
    /// They are told that it is gone, for a while.
    Gone,
}

/// What others are told.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Outgoing {
    pub(crate) state: State,
    pub(crate) metric: u8,
    pub(crate) tag: u16,
    /// The interface that it was learned on, if a neighbor of ours has it.
    pub(crate) from: Option<u32>,
    /// Where it goes.
    pub(crate) interface: Option<u32>,
    pub(crate) next_hop: Option<Box<IpAddr>>,
    /// When its metric changed.
    pub(crate) changed: Tick,
}

/// A destination.
#[derive(Clone, Debug, Default)]
pub(crate) struct Destination {
    /// What neighbors say, those that are the nearest and equally near alone.
    pub(crate) learned: Box<[Learned]>,
    pub(crate) told: Outgoing,
}

impl Destination {
    /// Have `f` change what neighbors say.
    pub(crate) fn change<T>(&mut self, f: impl FnOnce(&mut Vec<Learned>) -> T) -> T {
        let mut all = std::mem::take(&mut self.learned).into_vec();
        let out = f(&mut all);
        self.learned = all.into();
        out
    }
}
