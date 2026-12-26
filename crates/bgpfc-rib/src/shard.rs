//! One table over several cores: which of several RIBs has a destination, and what each of them
//! is given of an UPDATE.
//!
//! Each of the RIBs, a part, has every route to its destinations and no other route, so that it
//! chooses among them, tells the neighbors and the kernel, and needs nothing of the others. The
//! destinations of one block of addresses are in one part, as an origin announces neighboring
//! prefixes with one set of attributes, which is then kept once. Destinations that are no IP
//! prefixes are all in the first part.
//!
//! What the parts have in common of a session is in its [`Joint`]: how many routes there are,
//! for the limits of RFC 4271 §6.7.

use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Mutex, PoisonError};

use bgpfc_wire::nlri::Objects;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::{DecodedUpdate, PathIds, UpdateMessage};

use crate::limits::{Counted, Mark, PrefixLimit};

/// One of several RIBs that have a table together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shard {
    /// Its place among them, from 0.
    pub index: usize,
    /// How many there are.
    pub of: usize,
}

impl Default for Shard {
    fn default() -> Shard {
        Shard { index: 0, of: 1 }
    }
}

/// The most parts a table may have.
pub const MOST: usize = 1024;

impl Shard {
    /// Whether the routes to `prefix` are in this one.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn has(self, prefix: Prefix) -> bool {
        self.of == 1 || Shard::place(prefix, self.of) == self.index
    }

    /// Which of `of` parts has the routes to `prefix`.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn place(prefix: Prefix, of: usize) -> usize {
        // The blocks of addresses that are not divided: a /16 of IPv4, and a /32 of IPv6, what
        // the registries give one network at the least.
        let block = match prefix {
            Prefix::V4 { addr, .. } => u64::from(addr.to_bits() >> 16),
            // Apart from those of IPv4.
            Prefix::V6 { addr, .. } => {
                let first = u64::from(addr.segments()[0]) << 16 | u64::from(addr.segments()[1]);
                first | 1 << 40
            }
            Prefix::Object(_) => return 0,
        };
        // Neighboring blocks are to be far apart: the fraction of the golden ratio.
        let spread = block.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let spread = (spread ^ (spread >> 32)).wrapping_mul(0xd6e8_feb8_6659_fd93) >> 32;
        // It is less than `of`, which is a `usize`.
        usize::try_from((spread * of as u64) >> 32).unwrap_or(0)
    }
}

/// What each of `of` parts is given of `update`, with its place, in their order: the routes to its
/// destinations. What is about a whole family is for all.
///
/// Time: O(n + k a), n the routes, k the parts they are in, a the attributes.
#[must_use]
pub fn split(update: DecodedUpdate, of: usize) -> Vec<(usize, DecodedUpdate)> {
    if of == 1 {
        return vec![(0, update)];
    }
    let (mut first, mut several) = (None, false);
    for prefix in prefixes(&update.message) {
        let place = Shard::place(prefix, of);
        several |= *first.get_or_insert(place) != place;
    }
    let objects = |m: &UpdateMessage| {
        (m.mp_reach.as_ref()).is_some_and(|r| has_some(&r.objects))
            || (m.mp_unreach.as_ref()).is_some_and(|r| has_some(&r.objects))
    };
    let mixed = objects(&update.message) && first.is_some_and(|p| p != 0);
    if !several && !mixed && update.disabled.is_empty() {
        return vec![(first.unwrap_or(0), update)];
    }
    let mut wanted = vec![!update.disabled.is_empty(); of];
    wanted[0] |= objects(&update.message);
    for prefix in prefixes(&update.message) {
        wanted[Shard::place(prefix, of)] = true;
    }
    let places = (0..of).filter(|p| wanted[*p]);
    places.map(|p| (p, part(&update, p, of))).collect()
}

fn has_some(o: &Objects) -> bool {
    !o.all.is_empty() || o.discarded > 0
}

/// Every IP prefix of `m`.
fn prefixes(m: &UpdateMessage) -> impl Iterator<Item = Prefix> + '_ {
    let reach = m.mp_reach.iter().flat_map(|r| &r.nlri);
    let unreach = m.mp_unreach.iter().flat_map(|r| &r.withdrawn);
    let all = m
        .nlri
        .iter()
        .chain(&m.withdrawn)
        .chain(reach)
        .chain(unreach);
    all.copied()
}

/// Those of `prefixes`, with their identifiers `ids` if they have any, that are in `place`.
fn those<T: Copy>(
    prefixes: &[Prefix],
    ids: &[T],
    (place, of): (usize, usize),
) -> (Vec<Prefix>, Vec<T>) {
    let mine = |p: &Prefix| Shard::place(*p, of) == place;
    let kept = prefixes.iter().copied().filter(mine).collect();
    let with = prefixes.iter().zip(ids).filter(|(p, _)| mine(p));
    (kept, with.map(|(_, id)| *id).collect())
}

/// What the part `place` of `of` is given of `update`.
fn part(update: &DecodedUpdate, place: usize, of: usize) -> DecodedUpdate {
    let (m, at) = (&update.message, (place, of));
    let none = PathIds::default();
    let ids = m.path_ids.as_deref().unwrap_or(&none);
    let mut own = PathIds::default();
    let (nlri, withdrawn);
    (nlri, own.nlri) = those(&m.nlri, &ids.nlri, at);
    (withdrawn, own.withdrawn) = those(&m.withdrawn, &ids.withdrawn, at);
    let mut mp_reach = m.mp_reach.clone();
    if let Some(r) = &mut mp_reach {
        (r.nlri, own.mp_reach) = those(&r.nlri, &ids.mp_reach, at);
        if place != 0 {
            r.objects = Objects::default();
        }
    }
    let mut mp_unreach = m.mp_unreach.clone();
    if let Some(r) = &mut mp_unreach {
        (r.withdrawn, own.mp_unreach) = those(&r.withdrawn, &ids.mp_unreach, at);
        if place != 0 {
            r.objects = Objects::default();
        }
    }
    DecodedUpdate {
        message: UpdateMessage {
            withdrawn,
            nlri,
            mp_reach: mp_reach.filter(|r| !r.nlri.is_empty() || has_some(&r.objects)),
            mp_unreach: mp_unreach.filter(|r| !r.withdrawn.is_empty() || has_some(&r.objects)),
            attributes: m.attributes.clone(),
            partial: m.partial,
            path_ids: m.path_ids.is_some().then(|| Box::new(own)),
        },
        treated_as_withdraw: update.treated_as_withdraw.clone(),
        discarded: update.discarded.clone(),
        disabled: update.disabled.clone(),
    }
}

/// The families and what is counted of them that [`Joint`] has numbers of.
const COUNTED: [(AddressFamily, Counted); 6] = [
    (AddressFamily::IPV4_UNICAST, Counted::Kept),
    (AddressFamily::IPV4_UNICAST, Counted::Accepted),
    (AddressFamily::IPV4_UNICAST, Counted::Received),
    (AddressFamily::IPV6_UNICAST, Counted::Kept),
    (AddressFamily::IPV6_UNICAST, Counted::Accepted),
    (AddressFamily::IPV6_UNICAST, Counted::Received),
];

/// What the parts of a table have in common of a session: how many routes the neighbor has sent
/// to all of them, and what has been said of its limits.
#[derive(Debug, Default)]
pub struct Joint {
    totals: [AtomicIsize; COUNTED.len()],
    pub(crate) marks: Mutex<Vec<((Counted, AddressFamily), Mark)>>,
    /// One of them has ended the session for a limit.
    ended: AtomicBool,
}

impl Joint {
    /// Whether nobody else has ended the session yet.
    pub(crate) fn ends(&self) -> bool {
        !self.ended.swap(true, Ordering::Relaxed)
    }
}

/// How one part stands with the [`Joint`] of a session.
#[derive(Debug)]
pub(crate) struct Common {
    pub(crate) joint: std::sync::Arc<Joint>,
    /// What the others know of this one.
    known: [isize; COUNTED.len()],
}

impl Common {
    pub(crate) fn new(joint: std::sync::Arc<Joint>) -> Common {
        Common {
            joint,
            known: Default::default(),
        }
    }

    /// Whether the parts have what `limit` counts in common.
    pub(crate) fn counts(limit: &PrefixLimit) -> bool {
        Common::at(limit).is_some()
    }

    fn at(limit: &PrefixLimit) -> Option<usize> {
        (COUNTED.iter()).position(|(f, c)| (*f, *c) == (limit.family, limit.counted))
    }

    /// The routes that the other parts have, as far as they have said, of those that `limit`
    /// counts.
    ///
    /// Time: O(1).
    pub(crate) fn others(&self, limit: &PrefixLimit) -> usize {
        let Some(i) = Common::at(limit) else { return 0 };
        let all = self.joint.totals[i].load(Ordering::Relaxed);
        usize::try_from(all - self.known[i]).unwrap_or(0)
    }

    /// Tell the others that there are `count` here now of what `limit` counts. How many there
    /// were in all before, and how many there are.
    ///
    /// Time: O(1).
    pub(crate) fn say(&mut self, limit: &PrefixLimit, count: usize) -> Option<(usize, usize)> {
        let i = Common::at(limit)?;
        let count = isize::try_from(count).unwrap_or(isize::MAX);
        let more = count - std::mem::replace(&mut self.known[i], count);
        let before = self.joint.totals[i].fetch_add(more, Ordering::Relaxed);
        let size = |n| usize::try_from(n).unwrap_or(0);
        Some((size(before), size(before + more)))
    }

    /// Do something with what has been said of the limits.
    pub(crate) fn marks<T>(
        &self,
        f: impl FnOnce(&mut Vec<((Counted, AddressFamily), Mark)>) -> T,
    ) -> T {
        f(&mut self
            .joint
            .marks
            .lock()
            .unwrap_or_else(PoisonError::into_inner))
    }
}

#[cfg(test)]
mod tests {
    use bgpfc_wire::mp::{MpReach, MpUnreach, NextHop};
    use bgpfc_wire::types::PathId;
    use proptest::prelude::*;

    use super::*;

    fn prefix() -> impl Strategy<Value = Prefix> {
        prop_oneof![
            (any::<u32>(), 0u8..=32)
                .prop_map(|(a, l)| Prefix::new(std::net::Ipv4Addr::from_bits(a).into(), l)),
            (any::<u128>(), 0u8..=128)
                .prop_map(|(a, l)| Prefix::new(std::net::Ipv6Addr::from_bits(a).into(), l)),
        ]
        .prop_map(Option::unwrap)
    }

    fn update(all: &[Prefix], gone: &[Prefix], ids: bool) -> DecodedUpdate {
        let of = |v4: bool, from: &[Prefix]| -> Vec<Prefix> {
            let is = |p: &&Prefix| p.addr().is_ipv4() == v4;
            from.iter().filter(is).copied().collect()
        };
        let (nlri, withdrawn) = (of(true, all), of(true, gone));
        let (reach, unreach) = (of(false, all), of(false, gone));
        let number = |v: &Vec<Prefix>| (1..).take(v.len()).map(PathId).collect::<Vec<_>>();
        let path_ids = ids.then(|| {
            Box::new(PathIds {
                nlri: number(&nlri),
                withdrawn: number(&withdrawn),
                mp_reach: number(&reach),
                mp_unreach: number(&unreach),
            })
        });
        DecodedUpdate {
            message: UpdateMessage {
                nlri,
                withdrawn,
                mp_reach: (!reach.is_empty()).then(|| MpReach {
                    family: AddressFamily::IPV6_UNICAST,
                    next_hop: NextHop::None,
                    nlri: reach,
                    objects: Objects::default(),
                }),
                mp_unreach: (!unreach.is_empty()).then(|| MpUnreach {
                    family: AddressFamily::IPV6_UNICAST,
                    withdrawn: unreach,
                    objects: Objects::default(),
                }),
                attributes: Vec::new(),
                partial: bgpfc_wire::attribute::Partial::NONE,
                path_ids,
            },
            ..DecodedUpdate::default()
        }
    }

    proptest! {
        /// Every route is given to one part, the one that has its destination, with its Path
        /// Identifier, and none is empty.
        #[test]
        fn every_route_goes_to_the_part_that_has_it(
            all in prop::collection::vec(prefix(), 0..20),
            gone in prop::collection::vec(prefix(), 0..20),
            ids in any::<bool>(),
            of in 1usize..9,
        ) {
            let whole = update(&all, &gone, ids);
            let sorted = |mut v: Vec<_>| { v.sort_unstable(); v };
            let paths = |u: &DecodedUpdate| {
                let m = &u.message;
                let none = PathIds::default();
                let ids = m.path_ids.as_deref().unwrap_or(&none);
                let of = |list: &[Prefix], ids: &[PathId], kind: u8| -> Vec<_> {
                    assert!(ids.is_empty() || ids.len() == list.len());
                    let id = |i| ids.get(i).map(|id: &PathId| id.0);
                    list.iter().enumerate().map(|(i, p)| (kind, *p, id(i))).collect()
                };
                let reach = m.mp_reach.as_ref().map_or(&[][..], |r| &r.nlri);
                let unreach = m.mp_unreach.as_ref().map_or(&[][..], |r| &r.withdrawn);
                [
                    of(&m.nlri, &ids.nlri, 0),
                    of(&m.withdrawn, &ids.withdrawn, 1),
                    of(reach, &ids.mp_reach, 2),
                    of(unreach, &ids.mp_unreach, 3),
                ]
                .concat()
            };
            let parts = split(whole.clone(), of);
            let mut together = Vec::new();
            for (place, u) in &parts {
                let its = paths(u);
                prop_assert!(!its.is_empty() || all.is_empty() && gone.is_empty());
                let shard = Shard { index: *place, of };
                prop_assert!(its.iter().all(|(_, p, _)| shard.has(*p)));
                together.extend(its);
            }
            prop_assert_eq!(sorted(together), sorted(paths(&whole)));
            prop_assert!(parts.is_sorted_by_key(|(place, _)| *place));
        }
    }

    /// The blocks of a full table are spread over the parts evenly, however many there are.
    #[test]
    fn blocks_are_spread_evenly() {
        for of in [2, 3, 4, 7, 16, 64, 200] {
            let mut count = vec![0usize; of];
            let v4 = (0u32..1 << 16).map(|n| std::net::Ipv4Addr::from_bits(n << 16).into());
            for addr in v4 {
                count[Shard::place(Prefix::new(addr, 16).unwrap(), of)] += 1;
            }
            let fair = (1 << 16) / of;
            assert!(
                count.iter().all(|n| n.abs_diff(fair) < fair / 5 + 20),
                "{of}: {count:?}"
            );
        }
    }
}
