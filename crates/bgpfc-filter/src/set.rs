//! Sets: of what has a number, as ranges, and of prefixes, by their lengths.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bgpfc_wire::prefix::Prefix;

use crate::value::{Type, Value};

/// A set of what has a number ([`Value::key`]): ranges in order that do not overlap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Set {
    /// What it is a set of; [`Type::Void`] for an empty one.
    of: Type,
    ranges: Ranges,
}

/// Those of 32 bits, which most are, take a quarter of what the others do.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ranges {
    Short(Box<[(u32, u32)]>),
    Long(Box<[(u128, u128)]>),
}

/// Whether `key` is in one of `ranges`.
///
/// Time: O(log r), r the ranges.
fn holds<T: Copy + Ord>(ranges: &[(T, T)], key: T) -> bool {
    let after = ranges.partition_point(|r| r.0 <= key);
    after > 0 && ranges[after - 1].1 >= key
}

impl Set {
    /// The set of what is `of` a type, given as the first and the last of each range.
    #[must_use]
    pub fn new(of: Type, mut ranges: Vec<(u128, u128)>) -> Set {
        ranges.sort_unstable();
        let mut joined: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
        for r in ranges {
            match joined.last_mut() {
                Some(last) if r.0 <= last.1 => last.1 = last.1.max(r.1),
                _ => joined.push(r),
            }
        }
        let short = |r: &(u128, u128)| Some((u32::try_from(r.0).ok()?, u32::try_from(r.1).ok()?));
        let ranges = match joined.iter().map(short).collect::<Option<Box<[_]>>>() {
            Some(all) => Ranges::Short(all),
            None => Ranges::Long(joined.into()),
        };
        Set { of, ranges }
    }

    /// What it is a set of; [`Type::Void`] for an empty one.
    #[must_use]
    pub fn of(&self) -> Type {
        self.of
    }

    /// Whether what has the number `key` is in it.
    ///
    /// Time: O(log r), r the ranges.
    #[must_use]
    pub fn holds(&self, key: u128) -> bool {
        match &self.ranges {
            Ranges::Short(r) => u32::try_from(key).is_ok_and(|k| holds(r, k)),
            Ranges::Long(r) => holds(r, key),
        }
    }

    /// The first and the last of each range.
    #[must_use]
    pub fn ranges(&self) -> Vec<(u128, u128)> {
        match &self.ranges {
            Ranges::Short(r) => r.iter().map(|r| (r.0.into(), r.1.into())).collect(),
            Ranges::Long(r) => r.to_vec(),
        }
    }

    /// Whether all there is in it is IPv4 addresses, which router IDs may be compared with.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn is_ipv4(&self) -> bool {
        let is = |key| matches!(Value::from_key(Type::Ip, key), Value::Ip(IpAddr::V4(_)));
        // They are in order, and those of IPv4 next to each other.
        let ends = match &self.ranges {
            Ranges::Short(r) => (r.first().zip(r.last())).map(|(a, b)| (a.0.into(), b.1.into())),
            Ranges::Long(r) => (r.first().zip(r.last())).map(|(a, b)| (a.0, b.1)),
        };
        self.of == Type::Ip && ends.is_none_or(|(first, last)| is(first) && is(last))
    }
}

impl fmt::Display for Set {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[")?;
        for (i, (from, to)) in self.ranges().into_iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            Value::from_key(self.of, from).fmt(f)?;
            if from != to {
                write!(f, "..{}", Value::from_key(self.of, to))?;
            }
        }
        f.write_str("]")
    }
}

/// A prefix of a set, and how long those may be that are in it: `10.0.0.0/8{16,24}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pattern {
    /// The prefix.
    pub prefix: Prefix,
    /// The least length.
    pub least: u8,
    /// The greatest.
    pub most: u8,
}

/// A set of prefixes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixSet(Kind);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    V4(Lengths<u32, u64>),
    V6(Lengths<u128, u128>),
}

/// Prefixes by their length, each with a bit for each length that those in it may have.
/// That of a whole address has the bit of its length less one, which only the default
/// route has as well: [`Lengths::holds`] tells them apart.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Lengths<A, M> {
    /// Whether the default route is in it.
    default: bool,
    of: Box<[OneLength<A, M>]>,
}

/// The prefixes of one length, in order.
type OneLength<A, M> = (u8, Box<[(A, M)]>);

trait Bits: Copy + Ord + std::ops::BitOr<Output = Self> {
    /// The first `len` bits of it.
    fn first(self, len: u8) -> Self;
    /// The one with the bit `n` alone.
    fn bit(n: u8) -> Self;
    fn has(self, n: u8) -> bool;
}

macro_rules! bits {
    ($t:ty) => {
        impl Bits for $t {
            fn first(self, len: u8) -> Self {
                let host = <$t>::BITS - u32::from(len);
                (<$t>::MAX.checked_shl(host).unwrap_or(0)) & self
            }
            fn bit(n: u8) -> Self {
                1 << n
            }
            fn has(self, n: u8) -> bool {
                self >> n & 1 == 1
            }
        }
    };
}
bits!(u32);
bits!(u64);
bits!(u128);

impl<A: Bits, M: Bits> Lengths<A, M> {
    fn new(patterns: impl Iterator<Item = (A, Pattern)>) -> Self {
        let mut all: Vec<(u8, A, M)> = Vec::new();
        let mut default = false;
        for (addr, p) in patterns {
            let own = p.prefix.prefix_len();
            default |= p.least == 0;
            // Those longer than the prefix are within it.
            for len in p.least.max(own).max(1)..=p.most {
                all.push((own, addr, M::bit(len - 1)));
            }
            // Those shorter have it within them: one of each length.
            for len in p.least.max(1)..=p.most.min(own.saturating_sub(1)) {
                all.push((len, addr.first(len), M::bit(len - 1)));
            }
        }
        all.sort_unstable();
        all.dedup_by(|b, a| {
            let same = (a.0, a.1) == (b.0, b.1);
            if same {
                a.2 = a.2 | b.2;
            }
            same
        });
        let of = all.chunk_by(|a, b| a.0 == b.0);
        let of = of.map(|c| (c[0].0, c.iter().map(|e| (e.1, e.2)).collect()));
        Lengths {
            default,
            of: of.collect(),
        }
    }

    /// Time: O(l log p), l the lengths there are and p the prefixes of one.
    fn holds(&self, addr: A, len: u8) -> bool {
        if len == 0 {
            return self.default;
        }
        self.of
            .iter()
            .take_while(|(own, _)| *own <= len)
            .any(|(own, all)| {
                let found = all.binary_search_by_key(&addr.first(*own), |e| e.0);
                found.is_ok_and(|i| all[i].1.has(len - 1))
            })
    }
}

impl PrefixSet {
    /// The one with nothing in it.
    #[must_use]
    pub fn empty() -> PrefixSet {
        PrefixSet(Kind::V4(Lengths::new(std::iter::empty())))
    }

    /// The set of `patterns`, which are all of the kind that the first is of; `None` if they
    /// are not.
    #[must_use]
    pub fn new(patterns: &[Pattern]) -> Option<PrefixSet> {
        let is_v4 = |p: &Pattern| matches!(p.prefix, Prefix::V4 { .. });
        let first = patterns.first()?;
        if !patterns.iter().all(|p| is_v4(p) == is_v4(first)) {
            return None;
        }
        Some(PrefixSet(if is_v4(first) {
            Kind::V4(Lengths::new(patterns.iter().filter_map(
                |p| match p.prefix.addr() {
                    IpAddr::V4(a) => Some((a.to_bits(), *p)),
                    IpAddr::V6(_) => None,
                },
            )))
        } else {
            Kind::V6(Lengths::new(patterns.iter().filter_map(
                |p| match p.prefix.addr() {
                    IpAddr::V4(_) => None,
                    IpAddr::V6(a) => Some((a.to_bits(), *p)),
                },
            )))
        }))
    }

    /// Whether `p` is in it.
    ///
    /// Time: O(l log p), l the lengths there are and p the prefixes of one.
    #[must_use]
    pub fn holds(&self, p: Prefix) -> bool {
        match (&self.0, p) {
            (Kind::V4(all), Prefix::V4 { .. }) => match p.addr() {
                IpAddr::V4(a) => all.holds(a.to_bits(), p.prefix_len()),
                IpAddr::V6(_) => false,
            },
            (Kind::V6(all), Prefix::V6 { .. }) => match p.addr() {
                IpAddr::V6(a) => all.holds(a.to_bits(), p.prefix_len()),
                IpAddr::V4(_) => false,
            },
            _ => false,
        }
    }
}

impl fmt::Display for PrefixSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut all: Vec<String> = Vec::new();
        let mut each = |addr: IpAddr, len: u8, has: &dyn Fn(u8) -> bool, host: u8| {
            let mut from = None;
            for n in 1..=host + 1 {
                match (from, n <= host && has(n - 1)) {
                    (None, true) => from = Some(n),
                    (Some(least), false) => {
                        let most = n - 1;
                        all.push(if (least, most) == (len, len) {
                            format!("{addr}/{len}")
                        } else {
                            format!("{addr}/{len}{{{least},{most}}}")
                        });
                        from = None;
                    }
                    _ => {}
                }
            }
        };
        let default = match &self.0 {
            Kind::V4(l) => {
                for (len, own) in &l.of {
                    for (a, m) in own {
                        each(Ipv4Addr::from_bits(*a).into(), *len, &|n| m.has(n), 32);
                    }
                }
                l.default.then_some("0.0.0.0/0")
            }
            Kind::V6(l) => {
                for (len, own) in &l.of {
                    for (a, m) in own {
                        each(Ipv6Addr::from_bits(*a).into(), *len, &|n| m.has(n), 128);
                    }
                }
                l.default.then_some("::/0")
            }
        };
        let default = default.map(str::to_owned);
        let all: Vec<String> = default.into_iter().chain(all).collect();
        write!(f, "[{}]", all.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// As the manual says it: "the first min(len1, len2) bits of ip1 and ip2 are identical
    /// and l <= len1 <= h".
    fn by_the_manual(p: Prefix, pattern: &Pattern) -> bool {
        let least = p.prefix_len().min(pattern.prefix.prefix_len());
        let bits = |p: Prefix| match p.addr() {
            IpAddr::V4(a) => a.to_bits().first(least),
            IpAddr::V6(_) => unreachable!(),
        };
        bits(p) == bits(pattern.prefix) && (pattern.least..=pattern.most).contains(&p.prefix_len())
    }

    fn prefix() -> impl Strategy<Value = Prefix> {
        // Few of them, so that they meet.
        (0u32..16, 0u8..=32).prop_map(|(a, len)| {
            let addr = (a << 28 | a).first(len);
            Prefix::new(Ipv4Addr::from_bits(addr).into(), len).unwrap()
        })
    }

    proptest! {
        #[test]
        fn a_prefix_is_in_a_set_as_the_manual_says(
            net in prefix(),
            patterns in proptest::collection::vec((prefix(), 0u8..=32, 0u8..=32), 1..6),
        ) {
            let patterns: Vec<Pattern> = patterns.into_iter().map(|(prefix, a, b)| Pattern {
                prefix, least: a.min(b), most: a.max(b),
            }).collect();
            let set = PrefixSet::new(&patterns).unwrap();
            let is = patterns.iter().any(|p| by_the_manual(net, p));
            prop_assert_eq!(set.holds(net), is, "{} in {}", net, set);
        }

        #[test]
        fn a_number_is_in_a_set_if_it_is_in_a_range(
            n in 0u128..40,
            ranges in proptest::collection::vec((0u128..40, 0u128..8), 0..6),
            long in any::<bool>(),
        ) {
            let up = if long { 1 << 40 } else { 0 };
            let ranges: Vec<_> = ranges.into_iter().map(|(a, n)| (a + up, a + n + up)).collect();
            let is = ranges.iter().any(|(a, b)| (*a..=*b).contains(&(n + up)));
            prop_assert_eq!(Set::new(Type::Ec, ranges).holds(n + up), is);
        }
    }
}
