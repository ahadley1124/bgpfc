//! Sorted lists of destinations in few octets.
//!
//! The next-hop index ([`crate::nexthop`]) has each destination once for every next hop
//! that it has a route through: as often as there are routes, about. And each table has its
//! destinations in order, in blocks of a hundred ([`crate::prefix_map`]). Such a list is only
//! ever read from the beginning, and what comes next to each other in it is near: a
//! destination takes its length and how far it is from the one before, two octets most of
//! the time where an IPv4 one has five and an IPv6 one twenty.

use std::cmp::Ordering;
use std::iter::Peekable;
use std::marker::PhantomData;
use std::net::Ipv6Addr;

use bgpfc_wire::prefix::{Ipv4Key, Prefix};

/// What a list is of.
pub(crate) trait Listed: Ord + Copy {
    /// The bits of an address.
    const WIDTH: u8;

    /// Its length and its address, with no host bit set; or [`OBJECT`] and a number.
    fn split(self) -> (u8, u128);

    /// The other way round.
    fn join(len: u8, address: u128) -> Self;
}

/// Stands for the length of what has none and comes after all that have one.
const OBJECT: u8 = u8::MAX;

/// In place of the length: it follows.
const LONG: u8 = 0x7f;

/// With the length: the next one there is, with no distance after it.
const NEXT: u8 = 0x80;

impl Listed for Ipv4Key {
    const WIDTH: u8 = 32;

    fn split(self) -> (u8, u128) {
        let bits = self.to_bits();
        // invariant: the low octet.
        let len = u8::try_from(bits & 0xff).unwrap_or(OBJECT);
        (len, u128::from(bits >> 8))
    }

    fn join(len: u8, address: u128) -> Ipv4Key {
        let bits = u32::try_from(address).ok();
        let addr = bits.map(std::net::Ipv4Addr::from_bits);
        // invariant: made of one.
        addr.and_then(|addr| Ipv4Key::new(Prefix::V4 { addr, len }))
            .expect("invariant: an IPv4 destination was put in")
    }
}

impl Listed for Prefix {
    const WIDTH: u8 = 128;

    fn split(self) -> (u8, u128) {
        match self {
            // Those have a key of their own; as the IPv6 one that stands for it.
            Prefix::V4 { addr, len } => (96 + len, addr.to_ipv6_mapped().to_bits()),
            Prefix::V6 { addr, len } => (len, addr.to_bits()),
            Prefix::Object(n) => (OBJECT, u32::from_be_bytes(n).into()),
        }
    }

    fn join(len: u8, address: u128) -> Prefix {
        if len == OBJECT {
            // invariant: 32 bits.
            let n = u32::try_from(address).unwrap_or_default();
            return Prefix::Object(n.to_be_bytes());
        }
        Prefix::V6 {
            addr: Ipv6Addr::from_bits(address),
            len,
        }
    }
}

#[cfg(test)]
impl Listed for u32 {
    const WIDTH: u8 = 32;

    fn split(self) -> (u8, u128) {
        (32, self.into())
    }

    fn join(_: u8, address: u128) -> u32 {
        address.try_into().unwrap()
    }
}

/// `address` without the host bits it has at length `len`, moved to the right.
fn network<K: Listed>(len: u8, address: u128) -> u128 {
    let host = if len == OBJECT { 0 } else { K::WIDTH - len };
    address.checked_shr(host.into()).unwrap_or(0)
}

/// A sorted list, each member once.
#[derive(Clone, Debug)]
pub(crate) struct Sorted<K> {
    octets: Vec<u8>,
    len: usize,
    of: PhantomData<K>,
}

impl<K> Default for Sorted<K> {
    fn default() -> Self {
        Sorted {
            octets: Vec::new(),
            len: 0,
            of: PhantomData,
        }
    }
}

impl<K: Listed> Sorted<K> {
    /// Of `members`, which are sorted and each there once.
    ///
    /// Time: O(n).
    pub(crate) fn of(members: &[K]) -> Sorted<K> {
        let mut all = Sorted {
            octets: Vec::with_capacity(2 * members.len()),
            ..Sorted::default()
        };
        let mut last = (0, 0);
        for k in members {
            last = all.push(last, *k);
        }
        all.octets.shrink_to_fit();
        all
    }

    /// How many there are.
    ///
    /// Time: O(1).
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// The members in order.
    ///
    /// Time: O(1), and each O(1).
    pub(crate) fn iter(&self) -> impl Iterator<Item = K> + '_ {
        let mut octets = self.octets.iter().copied();
        let mut last = (0, 0);
        std::iter::from_fn(move || {
            let first = octets.next()?;
            let len = match first & !NEXT {
                LONG => octets.next()?,
                len => len,
            };
            let mut distance = u128::from(first & NEXT != 0);
            if distance == 0 {
                for shift in (0..).step_by(7) {
                    let octet = octets.next()?;
                    distance |= u128::from(octet & 0x7f) << shift;
                    if octet & 0x80 == 0 {
                        break;
                    }
                }
            }
            let host = if len == OBJECT { 0 } else { K::WIDTH - len };
            let network = before::<K>(last, len) + distance;
            last = (len, network.checked_shl(host.into()).unwrap_or(0));
            Some(K::join(last.0, last.1))
        })
    }

    /// The list with the members of `added` too, and without those of `removed`, both
    /// sorted: one that is in the list or in `added` goes for each there.
    ///
    /// Time: O(n), n the members of the three.
    pub(crate) fn merged(&self, added: &[K], removed: &[K]) -> Sorted<K> {
        let mut all = Sorted {
            octets: Vec::with_capacity(self.octets.len() + 2 * added.len()),
            ..Sorted::default()
        };
        let mut last = (0, 0);
        let mut removed = removed.iter().peekable();
        let (mut old, mut new) = (self.iter().peekable(), added.iter().copied().peekable());
        while let Some(k) = lesser(&mut old, &mut new) {
            if removed.next_if_eq(&&k).is_none() {
                last = all.push(last, k);
            }
        }
        // Little room is left most of the time: the guess is a good one.
        if all.octets.capacity() > all.octets.len() / 8 * 9 {
            all.octets.shrink_to_fit();
        }
        all
    }

    /// Add `k` at the end, after `last`. What it is as `last`.
    fn push(&mut self, last: (u8, u128), k: K) -> (u8, u128) {
        let (len, address) = k.split();
        let mut distance = network::<K>(len, address) - before::<K>(last, len);
        let next = if distance == 1 { NEXT } else { 0 };
        if len < LONG {
            self.octets.push(len | next);
        } else {
            self.octets.extend([LONG | next, len]);
        }
        while distance != 1 || next == 0 {
            // invariant: seven bits.
            let low = u8::try_from(distance & 0x7f).unwrap_or(0);
            distance >>= 7;
            let more = distance != 0;
            self.octets.push(low | if more { 0x80 } else { 0 });
            if !more {
                break;
            }
        }
        self.len += 1;
        (len, address)
    }

    /// Heap octets.
    #[cfg(any(test, feature = "profiling"))]
    pub(crate) fn heap_bytes(&self) -> usize {
        self.octets.capacity()
    }
}

/// What the distance of one of length `len` that comes after `last` counts from.
fn before<K: Listed>(last: (u8, u128), len: u8) -> u128 {
    if len == OBJECT && last.0 != OBJECT {
        return 0;
    }
    network::<K>(len, last.1)
}

/// Take the lesser of the first of `a` and of `b`.
fn lesser<K: Ord>(
    a: &mut Peekable<impl Iterator<Item = K>>,
    b: &mut Peekable<impl Iterator<Item = K>>,
) -> Option<K> {
    match (a.peek(), b.peek()) {
        (Some(x), Some(y)) if x.cmp(y) != Ordering::Greater => a.next(),
        (Some(_), None) => a.next(),
        _ => b.next(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;

    use proptest::prelude::*;

    use super::*;

    fn v4() -> impl Strategy<Value = Ipv4Key> {
        (any::<u32>(), 0u8..=32, any::<bool>()).prop_map(|(bits, len, near)| {
            // Many next to each other, too.
            let bits = if near { bits & 0x0a00_1fff } else { bits };
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            let addr = Ipv4Addr::from_bits(bits & mask);
            Ipv4Key::new(Prefix::V4 { addr, len }).unwrap()
        })
    }

    fn others() -> impl Strategy<Value = Prefix> {
        let v6 = (any::<u128>(), 0u8..=128, any::<bool>()).prop_map(|(bits, len, near)| {
            let bits = if near {
                0x2001 << 112 | bits & 0xffff << 64
            } else {
                bits
            };
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            let addr = Ipv6Addr::from_bits(bits & mask);
            Prefix::V6 { addr, len }
        });
        prop_oneof![3 => v6, 1 => any::<[u8; 4]>().prop_map(Prefix::Object)]
    }

    /// `first`, then `more` in and `gone` out, against a set.
    fn agrees<K: Listed + std::fmt::Debug>(
        first: Vec<K>,
        more: &[K],
        gone: &[usize],
    ) -> Result<(), TestCaseError> {
        let first: BTreeSet<K> = first.into_iter().collect();
        let all = Sorted::default().merged(&first.iter().copied().collect::<Vec<_>>(), &[]);
        prop_assert_eq!(all.len(), first.len());
        prop_assert!(all.iter().eq(first.iter().copied()));
        let more: BTreeSet<K> = (more.iter().copied())
            .filter(|k| !first.contains(k))
            .collect();
        let mut model: BTreeSet<K> = first.union(&more).copied().collect();
        let gone: BTreeSet<K> = (gone.iter())
            .filter_map(|i| model.iter().nth(i % model.len().max(1)).copied())
            .collect();
        model.retain(|k| !gone.contains(k));
        let [more, gone] = [more, gone].map(|s| s.into_iter().collect::<Vec<_>>());
        let all = all.merged(&more, &gone);
        prop_assert_eq!(all.len(), model.len());
        prop_assert!(all.iter().eq(model.iter().copied()), "{:?}", model);
        Ok(())
    }

    proptest! {
        #[test]
        fn a_list_is_what_was_put_in(
            first in prop::collection::vec(v4(), 0..60),
            more in prop::collection::vec(v4(), 0..20),
            gone in prop::collection::vec(any::<usize>(), 0..20),
        ) {
            agrees(first, &more, &gone)?;
        }

        #[test]
        fn a_list_of_others_is_what_was_put_in(
            first in prop::collection::vec(others(), 0..60),
            more in prop::collection::vec(others(), 0..20),
            gone in prop::collection::vec(any::<usize>(), 0..20),
        ) {
            agrees(first, &more, &gone)?;
        }
    }

    /// The networks of a table take what the documentation says.
    #[test]
    fn neighbors_take_an_octet_or_two() {
        let key = |n: u32| {
            let addr = Ipv4Addr::from_bits(0x0100_0000 + (n << 8));
            Ipv4Key::new(Prefix::V4 { addr, len: 24 }).unwrap()
        };
        let every = |step| (0..10_000u32).step_by(step).map(key).collect::<Vec<_>>();
        let one = Sorted::default().merged(&every(1), &[]);
        assert!(one.heap_bytes() < 10_010, "{}", one.heap_bytes());
        let third = Sorted::default().merged(&every(3), &[]);
        assert!(third.heap_bytes() < 6_700, "{}", third.heap_bytes());
    }
}
