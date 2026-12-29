//! When each route last changed, for those who want to know (`route-times`).
//!
//! A destination has it beside each of its routes ([`crate::store::Timed`]), in four octets, and
//! has no room for it while nobody wants to know. A route that comes again as it was has not
//! changed.

use std::time::{Duration, Instant};

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, PathId};

use crate::store::PeerId;
use crate::{IpAddr, Rib, Scratch};

/// How many of the units that a time is kept in there are in a second: it is right to 63 ms, for
/// eight years.
const UNITS: u32 = 16;

/// A route that changed: its peer and its Path Identifier, and its destination.
pub(crate) type Changed = ((PeerId, u32), (AddressFamily, Prefix));

/// `now` as the routes have it, counted from `epoch`. Never zero, which is that it is not known.
///
/// Time: O(1).
fn units(epoch: Instant, now: Instant) -> u32 {
    let since = now.saturating_duration_since(epoch).as_millis() * u128::from(UNITS);
    u32::try_from(since / 1000).unwrap_or(u32::MAX).max(1)
}

impl Rib {
    /// Keep when each route last changed from `now` on, or no longer.
    ///
    /// Time: O(n), n the routes there are, if it is turned on or off.
    pub fn set_times(&mut self, on: bool, now: Instant) {
        if on == self.s.times.is_some() {
            return;
        }
        self.scratch.get_or_insert_default().timed = on.then(Vec::new);
        self.s.times = on.then_some(now);
        let at = units(now, now);
        for (_, table) in self.tables.iter_mut() {
            table.for_each_mut(|dest| {
                if on {
                    (0..dest.len()).for_each(|i| dest.set_at(i, at));
                } else {
                    dest.forget_times();
                }
            });
        }
    }

    /// Whether [`Rib::set_times`] has it so.
    #[must_use]
    pub fn has_times(&self) -> bool {
        self.s.times.is_some()
    }

    /// When the route of `peer` to `prefix` last changed, by the Path Identifier it came with if
    /// it did with one; `None` if that is not kept.
    ///
    /// Time: O(k), k the routes to the destination.
    #[must_use]
    pub fn changed_at(
        &self,
        family: AddressFamily,
        prefix: Prefix,
        (peer, path): (IpAddr, Option<PathId>),
    ) -> Option<Instant> {
        let epoch = self.s.times?;
        let dest = self.tables.get(family)?.get(prefix)?;
        let i = dest.position(self.s.id(peer)?, path.map_or(0, |p| p.0))?;
        let at = Some(dest.at(i)).filter(|at| *at != 0)?;
        let millis = u64::from(at) * 1000 / u64::from(UNITS);
        Some(epoch + Duration::from_millis(millis))
    }

    /// Take note of what `scratch` has of routes that changed, at `now`.
    ///
    /// Time: O(k) for each of those routes, k the routes to its destination.
    pub(crate) fn note_times(&mut self, scratch: &mut Scratch, now: Instant) {
        let (Some(epoch), Some(timed)) = (self.s.times, &mut scratch.timed) else {
            return;
        };
        let at = units(epoch, now);
        for ((peer, path), (family, prefix)) in timed.drain(..) {
            let dest = (self.tables.get_mut(family)).and_then(|t| t.get_mut(prefix));
            // It may be gone again.
            if let Some(mut dest) = dest
                && let Some(i) = dest.position(peer, path)
            {
                dest.set_at(i, at);
            }
        }
        timed.shrink_to(Scratch::KEEP);
    }
}
