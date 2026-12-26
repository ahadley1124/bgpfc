//! What an IGP tells others of the routes in use: a configuration may have it tell of those
//! that are not its own, as policy says. What it has found itself comes in with
//! [`Rib::learn`].

use std::collections::HashMap;
use std::net::IpAddr;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;

use crate::attrs::Forward;
use crate::store::Route;
use crate::{Output, Policies as _, Rib, Sessions, Sink};

/// What an IGP tells others of a route from outside.
///
/// Router advertisements have a preference and a lifetime in the place of a metric and a tag:
/// `metric` is 0 without a preference, else one more than the number that policy has for it, and
/// `type_2` says whether `tag` is a lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Told {
    /// Whether the metric is of OSPF's second type, above any cost inside.
    pub type_2: bool,
    /// Whether the route is one that it has found itself: RIP tells others of its own routes
    /// as the table has them.
    pub is_its_own: bool,
    /// The metric.
    pub metric: u32,
    /// The tag.
    pub tag: u32,
    /// The neighbor that the route goes to itself, and the number of the interface; what policy
    /// says of it does not count.
    pub via: Option<(IpAddr, u32)>,
    /// Of a route that it has found itself, and that it tells others of only if it is told so
    /// here, as Babel: the router that it is from and its sequence number there.
    pub of: Option<(u64, u16)>,
}

/// What each IGP was asked to tell, by its place among [`crate::Policies::igps`].
pub(crate) type Telling = HashMap<(usize, Prefix), Told>;

impl Sessions {
    /// Have the IGPs tell of `new`, now the best route to `prefix`, as policy says.
    ///
    /// Time: O(i), i the IGPs, and what policy takes for each.
    pub(crate) fn tell_igps(
        &mut self,
        (family, prefix): (AddressFamily, Prefix),
        new: Option<&Route>,
        out: &mut impl Sink,
    ) {
        let via = new.and_then(|r| {
            if r.attrs.marks().forward != Forward::NextHop {
                return None;
            }
            let hop = self.nexthops.hop(r.next_hop())?;
            let is_neighbor = !hop.is_link() && !hop.is_discard();
            Some((hop.gateway, hop.oif.filter(|_| is_neighbor)?))
        });
        for igp in 0..self.cx.policies.igps() {
            let told = new.and_then(|r| {
                let from = self.peer(r.peer).info.addr;
                let rov = r.effective_rov();
                self.say_way(&*self.cx.policies, prefix, &r.attrs);
                let told = (self.cx.policies).for_igp(igp, from, (family, prefix), &r.attrs, rov);
                told.map(|told| Told { via, ..told })
            });
            let key = (igp, prefix);
            if self.telling.get(&key).copied() == told {
                continue;
            }
            match told {
                Some(told) => self.telling.insert(key, told),
                None => self.telling.remove(&key),
            };
            out.put(Output::Igp { igp, prefix, told });
        }
    }
}

impl Rib {
    /// Whether the IGP in the place `igp` tells others of `prefix`.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn tells(&self, igp: usize, prefix: Prefix) -> bool {
        self.s.telling.contains_key(&(igp, prefix))
    }

    /// How many routes of IPv4 and of IPv6 each IGP tells others of, of `igps`.
    ///
    /// Time: O(n), n all of them.
    #[must_use]
    pub fn told(&self, igps: usize) -> Vec<[usize; 2]> {
        let mut counts = vec![[0; 2]; igps];
        for (igp, prefix) in self.s.telling.keys() {
            if let Some(of) = counts.get_mut(*igp) {
                of[usize::from(prefix.addr().is_ipv6())] += 1;
            }
        }
        counts
    }

    /// Have the IGP in each place go by this one of `places` from now on, or be gone. One that is
    /// in none of them has been told of nothing yet, which [`Rib::tell_igps`] makes good.
    ///
    /// Time: O(n), n what they were told.
    pub fn move_igps(&mut self, places: &[Option<usize>]) {
        if places.iter().enumerate().all(|(i, to)| *to == Some(i)) {
            return;
        }
        let before = std::mem::take(&mut self.s.telling).into_iter();
        let moved = before.filter_map(|((igp, prefix), told)| {
            let to = places.get(igp).copied().flatten()?;
            Some(((to, prefix), told))
        });
        self.s.telling = moved.collect();
    }

    /// Look at every route in use again for the IGPs, as after a change of policy. With
    /// `anew`, they have forgotten what they were told.
    ///
    /// Time: O(n i), n the destinations, i the IGPs.
    pub fn tell_igps(&mut self, anew: bool, out: &mut impl Sink) {
        let mut before = std::mem::take(&mut self.s.telling);
        if !anew {
            self.s.telling.clone_from(&before);
        }
        let igps = self.s.cx.policies.igps();
        if igps == 0 && before.is_empty() {
            return;
        }
        for family in [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST] {
            let Some(table) = self.tables.get(family) else {
                continue;
            };
            for (prefix, dest) in table.after(None) {
                let best = self.s.best(dest);
                self.s.tell_igps((family, prefix), best.as_ref(), out);
                for igp in 0..igps {
                    before.remove(&(igp, prefix));
                }
            }
        }
        // Of IGPs that there are no longer, and of destinations.
        for (key @ (igp, prefix), _) in before {
            if self.s.telling.remove(&key).is_some() && igp < igps {
                let told = None;
                out.put(Output::Igp { igp, prefix, told });
            }
        }
    }
}
