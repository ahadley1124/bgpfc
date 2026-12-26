//! When each route last changed, for those who want to know (`route-times`).
//!
//! It is kept beside the tables, so that a route takes no more there while nobody does, and a
//! number of four octets with its prefix where somebody does. A route that comes again as it was
//! has not changed.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, PathId};

use crate::prefix_map::PrefixMap;
use crate::store::{FamilyMap, PeerId};
use crate::{IpAddr, Rib, Scratch};

/// How many of the units that a time is kept in there are in a second: it is right to 63 ms, for
/// eight years.
const UNITS: u32 = 16;

/// A route by whose it is: its peer, and its Path Identifier.
type From = (PeerId, u32);

/// A route that changed.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timed {
    pub(crate) from: From,
    pub(crate) to: (AddressFamily, Prefix),
    /// It is not there any more.
    pub(crate) gone: bool,
}

/// The time of every route.
#[derive(Debug)]
pub(crate) struct Times {
    /// What they are counted from.
    epoch: Instant,
    /// Those with the Path Identifier 0, which are all but the ones of neighbors that send
    /// several, by the slot of the peer.
    usual: Vec<FamilyMap<PrefixMap<u32>>>,
    paths: HashMap<(From, AddressFamily, Prefix), u32>,
}

impl Times {
    fn new(epoch: Instant) -> Times {
        Times {
            epoch,
            usual: Vec::new(),
            paths: HashMap::new(),
        }
    }

    /// Take note of `route`, which changed at `now`.
    ///
    /// Time: O(1).
    pub(crate) fn note(&mut self, route: Timed, now: Instant) {
        let since = now.saturating_duration_since(self.epoch).as_millis() * u128::from(UNITS);
        let at = u32::try_from(since / 1000).unwrap_or(u32::MAX);
        let ((peer, path), (family, prefix)) = (route.from, route.to);
        if path != 0 {
            let key = (route.from, family, prefix);
            if route.gone {
                self.paths.remove(&key);
            } else {
                self.paths.insert(key, at);
            }
            return;
        }
        if self.usual.len() <= peer.index() {
            self.usual.resize_with(peer.index() + 1, FamilyMap::default);
        }
        let map = self.usual[peer.index()].or_default(family);
        if route.gone {
            map.remove(prefix);
        } else {
            map.insert(prefix, at);
        }
    }

    /// Forget the routes of `peer`, which are all gone.
    pub(crate) fn forget(&mut self, peer: PeerId) {
        if let Some(map) = self.usual.get_mut(peer.index()) {
            *map = FamilyMap::default();
        }
        self.paths.retain(|((p, _), ..), _| *p != peer);
    }

    /// Time: O(1).
    fn get(&self, (peer, path): From, family: AddressFamily, prefix: Prefix) -> Option<Instant> {
        let at = if path == 0 {
            self.usual.get(peer.index())?.get(family)?.get(prefix)
        } else {
            self.paths.get(&((peer, path), family, prefix))
        };
        let millis = u64::from(*at?) * 1000 / u64::from(UNITS);
        Some(self.epoch + Duration::from_millis(millis))
    }
}

impl Rib {
    /// Keep when each route last changed from `now` on, or no longer.
    ///
    /// Time: O(n), n the routes there are, if it is turned on.
    pub fn set_times(&mut self, on: bool, now: Instant) {
        if on == self.s.times.is_some() {
            return;
        }
        self.scratch.timed = on.then(Vec::new);
        self.s.times = on.then(|| {
            let mut times = Times::new(now);
            for (family, table) in self.tables.iter() {
                for (prefix, dest) in table.iter() {
                    for (r, path) in dest.iter() {
                        let route = Timed {
                            from: (r.peer(), path),
                            to: (family, prefix),
                            gone: false,
                        };
                        times.note(route, now);
                    }
                }
            }
            times
        });
    }

    /// Whether [`Rib::set_times`] has it so.
    #[must_use]
    pub fn has_times(&self) -> bool {
        self.s.times.is_some()
    }

    /// When the route of `peer` to `prefix` last changed, by the Path Identifier it came with if
    /// it did with one; `None` if that is not kept.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn changed_at(
        &self,
        family: AddressFamily,
        prefix: Prefix,
        (peer, path): (IpAddr, Option<PathId>),
    ) -> Option<Instant> {
        let from = (self.s.id(peer)?, path.map_or(0, |p| p.0));
        self.s.times.as_ref()?.get(from, family, prefix)
    }

    /// Take note of what `scratch` has of routes that changed, at `now`.
    ///
    /// Time: O(n), n those routes.
    pub(crate) fn note_times(&mut self, scratch: &mut Scratch, now: Instant) {
        if let (Some(times), Some(timed)) = (&mut self.s.times, &mut scratch.timed) {
            for route in timed.drain(..) {
                times.note(route, now);
            }
            timed.shrink_to(Scratch::KEEP);
        }
    }
}
