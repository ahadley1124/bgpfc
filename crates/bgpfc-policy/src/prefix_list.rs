//! Prefix matching with length bounds (`docs/config.md`, "Prefix entries").

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bgpfc_config::ast::PrefixEntry;
use bgpfc_wire::prefix::Prefix;

/// A compiled prefix entry: the covering prefix and the allowed length
/// range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefixRule {
    prefix: Prefix,
    min_len: u8,
    max_len: u8,
}

impl PrefixRule {
    /// From a config entry: no bounds means the exact length; `le` alone
    /// allows the entry's length up to `le`; `ge` alone allows `ge` up to
    /// the address size.
    #[must_use]
    pub fn new(e: &PrefixEntry) -> PrefixRule {
        let own = e.prefix.prefix_len();
        let max = match e.prefix {
            Prefix::V4 { .. } => 32,
            Prefix::V6 { .. } | Prefix::Object(_) => 128,
        };
        let (min_len, max_len) = match (e.ge, e.le) {
            (None, None) => (own, own),
            (Some(ge), None) => (ge, max),
            (None, Some(le)) => (own, le),
            (Some(ge), Some(le)) => (ge, le),
        };
        PrefixRule {
            prefix: e.prefix,
            min_len,
            max_len,
        }
    }

    /// Whether `p` lies inside the rule's prefix with an allowed length.
    #[must_use]
    pub fn matches(&self, p: Prefix) -> bool {
        let len = p.prefix_len();
        if len < self.min_len || len > self.max_len || len < self.prefix.prefix_len() {
            return false;
        }
        match (self.prefix.addr(), p.addr()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let bits = self.prefix.prefix_len();
                bits == 0 || (u32::from(a) ^ u32::from(b)) >> (32 - u32::from(bits)) == 0
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let bits = self.prefix.prefix_len();
                bits == 0 || (u128::from(a) ^ u128::from(b)) >> (128 - u32::from(bits)) == 0
            }
            _ => false,
        }
    }
}

/// The mask of an IPv4 network of `bits` bits, of any `bits`: the fields of a
/// [`Prefix`] are public, so one may be longer than an address.
fn mask4(bits: u8) -> u32 {
    let host = 32u32.saturating_sub(u32::from(bits));
    u32::MAX.checked_shl(host).unwrap_or(0)
}

/// [`mask4`] of IPv6.
fn mask6(bits: u8) -> u128 {
    let host = 128u32.saturating_sub(u32::from(bits));
    u128::MAX.checked_shl(host).unwrap_or(0)
}

/// A [`PrefixRule`] of an IPv4 prefix as a list stores it: a list can have
/// hundreds of thousands, and [`Prefix`] has the room of IPv6 in it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct V4Rule {
    addr: Ipv4Addr,
    len: u8,
    min_len: u8,
    max_len: u8,
}

const _: () = assert!(size_of::<V4Rule>() == 7 && align_of::<V4Rule>() == 1);

impl V4Rule {
    fn matches(self, addr: u32, len: u8) -> bool {
        len >= self.min_len
            && len <= self.max_len
            && len >= self.len
            && (addr ^ self.addr.to_bits()) & mask4(self.len) == 0
    }

    fn range(self) -> (Prefix, u8, u8) {
        let prefix = Prefix::V4 {
            addr: self.addr,
            len: self.len,
        };
        (prefix, self.min_len, self.max_len)
    }
}

/// The `len` of a [`V6Rule`] that is of a [`Prefix::Object`], whose number is in
/// the first octets of `addr`. No prefix is that long.
const OBJECT: u8 = u8::MAX;

/// A [`PrefixRule`] of any other prefix as a list stores it.
#[derive(Clone, Copy, PartialEq, Eq)]
struct V6Rule {
    addr: Ipv6Addr,
    len: u8,
    min_len: u8,
    max_len: u8,
}

const _: () = assert!(size_of::<V6Rule>() == 19 && align_of::<V6Rule>() == 1);

impl V6Rule {
    fn matches(&self, addr: u128, len: u8) -> bool {
        // An object has no address, and is matched as `::/0` is.
        let bits = if self.len == OBJECT { 0 } else { self.len };
        len >= self.min_len
            && len <= self.max_len
            && len >= bits
            && (addr ^ self.addr.to_bits()) & mask6(bits) == 0
    }

    fn range(&self) -> (Prefix, u8, u8) {
        let prefix = if self.len == OBJECT {
            let [a, b, c, d, ..] = self.addr.octets();
            Prefix::Object([a, b, c, d])
        } else {
            Prefix::V6 {
                addr: self.addr,
                len: self.len,
            }
        };
        (prefix, self.min_len, self.max_len)
    }
}

/// A compiled prefix list: any rule matching is a match.
#[derive(Clone, PartialEq, Eq)]
pub struct PrefixList {
    v4: Box<[V4Rule]>,
    v6: Box<[V6Rule]>,
    /// For [`PrefixList::ranges`], which keeps the order of the entries: a bit
    /// for each, set where it is in `v6`. Empty if one of the two is.
    order: Box<[u8]>,
}

// There is one of these for each list, not for each entry.
const _: () = assert!(size_of::<PrefixList>() == 6 * size_of::<usize>());

impl PrefixList {
    /// Compile the entries.
    #[must_use]
    pub fn new(entries: &[PrefixEntry]) -> PrefixList {
        let fours = entries
            .iter()
            .filter(|e| matches!(e.prefix, Prefix::V4 { .. }))
            .count();
        let sixes = entries.len() - fours;
        let mut v4 = Vec::with_capacity(fours);
        let mut v6 = Vec::with_capacity(sixes);
        let mixed = fours > 0 && sixes > 0;
        let mut order = vec![0u8; if mixed { entries.len().div_ceil(8) } else { 0 }];
        for (i, e) in entries.iter().enumerate() {
            let PrefixRule {
                prefix,
                min_len,
                max_len,
            } = PrefixRule::new(e);
            let (addr, len) = match prefix {
                Prefix::V4 { addr, len } => {
                    v4.push(V4Rule {
                        addr,
                        len,
                        min_len,
                        max_len,
                    });
                    continue;
                }
                // Longer than an address, it matches nothing either way, but
                // must not be taken for an object.
                Prefix::V6 { addr, len } => (addr, len.min(OBJECT - 1)),
                Prefix::Object([a, b, c, d]) => {
                    let number = [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                    (Ipv6Addr::from(number), OBJECT)
                }
            };
            v6.push(V6Rule {
                addr,
                len,
                min_len,
                max_len,
            });
            if let Some(byte) = order.get_mut(i / 8) {
                *byte |= 1 << (i % 8);
            }
        }
        PrefixList {
            v4: v4.into_boxed_slice(),
            v6: v6.into_boxed_slice(),
            order: order.into_boxed_slice(),
        }
    }

    /// Whether any entry matches `p`.
    #[must_use]
    pub fn matches(&self, p: Prefix) -> bool {
        let len = p.prefix_len();
        match p.addr() {
            IpAddr::V4(a) => {
                let a = a.to_bits();
                self.v4.iter().any(|r| r.matches(a, len))
            }
            IpAddr::V6(a) => {
                let a = a.to_bits();
                self.v6.iter().any(|r| r.matches(a, len))
            }
        }
    }

    /// Every entry: a prefix, and how many bits of prefixes within it are matched, at
    /// least and at most.
    pub fn ranges(&self) -> impl Iterator<Item = (Prefix, u8, u8)> {
        Ranges {
            list: self,
            fours: 0,
            sixes: 0,
        }
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Whether the list has no entries (and so matches nothing).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// As the list of rules that it was made of.
impl fmt::Debug for PrefixList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rules: Vec<PrefixRule> = self
            .ranges()
            .map(|(prefix, min_len, max_len)| PrefixRule {
                prefix,
                min_len,
                max_len,
            })
            .collect();
        f.debug_struct("PrefixList").field("rules", &rules).finish()
    }
}

/// [`PrefixList::ranges`]: how far it has come in each family.
struct Ranges<'a> {
    list: &'a PrefixList,
    fours: usize,
    sixes: usize,
}

impl Iterator for Ranges<'_> {
    type Item = (Prefix, u8, u8);

    fn next(&mut self) -> Option<Self::Item> {
        let at = self.fours + self.sixes;
        let six = match self.list.order.get(at / 8) {
            Some(byte) => byte & (1 << (at % 8)) != 0,
            None => self.list.v4.is_empty(),
        };
        if six {
            let r = self.list.v6.get(self.sixes)?;
            self.sixes += 1;
            Some(r.range())
        } else {
            let r = self.list.v4.get(self.fours)?;
            self.fours += 1;
            Some(r.range())
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.list.len() - self.fours - self.sixes;
        (left, Some(left))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn entry(s: &str, ge: Option<u8>, le: Option<u8>) -> PrefixEntry {
        PrefixEntry {
            prefix: s.parse().unwrap(),
            ge,
            le,
        }
    }

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn exact_and_bounded_matches() {
        let exact = PrefixRule::new(&entry("10.0.0.0/8", None, None));
        assert!(exact.matches(p("10.0.0.0/8")));
        assert!(!exact.matches(p("10.1.0.0/16")));
        assert!(!exact.matches(p("11.0.0.0/8")));
        let le = PrefixRule::new(&entry("10.0.0.0/8", None, Some(24)));
        assert!(le.matches(p("10.0.0.0/8")));
        assert!(le.matches(p("10.1.2.0/24")));
        assert!(!le.matches(p("10.1.2.0/25")));
        assert!(!le.matches(p("10.0.0.0/7")));
        let ge = PrefixRule::new(&entry("10.0.0.0/8", Some(24), None));
        assert!(!ge.matches(p("10.1.0.0/16")));
        assert!(ge.matches(p("10.1.2.3/32")));
        let both = PrefixRule::new(&entry("2001:db8::/32", Some(48), Some(64)));
        assert!(both.matches(p("2001:db8:1::/48")));
        assert!(both.matches(p("2001:db8:1:2::/64")));
        assert!(!both.matches(p("2001:db8::/32")));
        assert!(!both.matches(p("2001:db9:1::/48")));
        assert!(!both.matches(p("10.0.0.0/8")));
        let any = PrefixRule::new(&entry("0.0.0.0/0", None, Some(32)));
        assert!(any.matches(p("203.0.113.0/24")));
        assert!(!any.matches(p("2001:db8::/32")));
        let any6 = PrefixRule::new(&entry("::/0", Some(0), Some(128)));
        assert!(any6.matches(p("2001:db8::/32")));
    }

    #[test]
    fn list_is_any_of() {
        let list = PrefixList::new(&[
            entry("10.0.0.0/8", None, Some(32)),
            entry("192.168.0.0/16", None, Some(32)),
        ]);
        assert_eq!(list.len(), 2);
        assert!(!list.is_empty());
        assert!(list.matches(p("192.168.1.0/24")));
        assert!(list.matches(p("10.9.9.9/32")));
        assert!(!list.matches(p("172.16.0.0/12")));
        assert!(PrefixList::new(&[]).is_empty());
    }

    /// What the packed list has to agree with: a scan of the rules as they
    /// were made.
    fn check(entries: &[PrefixEntry], routes: &[Prefix]) {
        let list = PrefixList::new(entries);
        let rules: Vec<PrefixRule> = entries.iter().map(PrefixRule::new).collect();
        for &route in routes {
            let plain = rules.iter().any(|r| r.matches(route));
            assert_eq!(list.matches(route), plain, "{route:?} in {rules:?}");
        }
        assert_eq!(list.len(), rules.len());
        assert_eq!(list.is_empty(), rules.is_empty());
        let ranges: Vec<_> = list.ranges().collect();
        let given: Vec<_> = (rules.iter())
            .map(|r| (r.prefix, r.min_len, r.max_len))
            .collect();
        assert_eq!(ranges, given);
        let mut all = list.ranges();
        for left in (0..=rules.len()).rev() {
            assert_eq!(all.size_hint(), (left, Some(left)));
            all.next();
        }
        assert_eq!(
            format!("{list:?}"),
            format!("PrefixList {{ rules: {rules:?} }}")
        );
    }

    #[test]
    fn mixed_families() {
        let entries = [
            entry("10.0.0.0/8", None, None),
            entry("2001:db8::/32", Some(48), Some(64)),
            entry("10.0.0.0/8", None, Some(24)),
            entry("172.16.0.0/12", Some(24), None),
            entry("2001:db8:ffff::/48", None, None),
        ];
        let routes = [
            "10.0.0.0/8",
            "10.1.0.0/16",
            "10.1.2.0/24",
            "10.1.2.0/25",
            "10.0.0.0/7",
            "11.0.0.0/8",
            "172.16.1.0/24",
            "172.16.1.1/32",
            "172.16.0.0/16",
            "2001:db8::/32",
            "2001:db8:1::/48",
            "2001:db8:1:2::/64",
            "2001:db8:1:2::/65",
            "2001:db9:1::/48",
            "2001:db8:ffff::/48",
            "::/0",
            "0.0.0.0/0",
        ];
        check(&entries, &routes.map(p));
        assert!(PrefixList::new(&entries).matches(p("2001:db8:1::/48")));
        check(&[], &routes.map(p));
    }

    #[test]
    fn lists_differ_by_order() {
        let (a, b) = (
            entry("10.0.0.0/8", None, None),
            entry("2001:db8::/32", None, None),
        );
        let one = PrefixList::new(&[a, b]);
        assert_eq!(one, PrefixList::new(&[a, b]));
        assert_ne!(one, PrefixList::new(&[b, a]));
    }

    #[test]
    fn field_extremes() {
        let top4 = "255.255.255.255/32";
        let top6 = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128";
        let entries = [
            entry(top4, Some(32), Some(32)),
            entry(top6, Some(128), Some(128)),
            entry("0.0.0.0/0", Some(0), Some(0)),
            entry("::/0", Some(0), Some(0)),
            entry("128.0.0.0/1", Some(1), Some(32)),
            entry("8000::/1", Some(1), Some(128)),
            // Bounds that no file can have are kept as they are.
            entry("192.0.2.0/24", Some(255), Some(255)),
            entry("2001:db8::/32", Some(0), Some(255)),
        ];
        let routes = [
            top4,
            top6,
            "255.255.255.254/32",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/128",
            "0.0.0.0/0",
            "::/0",
            "128.0.0.0/1",
            "8000::/1",
            "192.0.2.0/24",
            "2001:db8::1/128",
        ];
        check(&entries, &routes.map(p));
    }

    #[test]
    fn objects() {
        let object = Prefix::Object([255, 1, 2, 3]);
        let routes = [
            object,
            p("::/0"),
            p("::/1"),
            p("2001:db8::/32"),
            p("0.0.0.0/0"),
        ];
        for (ge, le) in [(None, None), (None, Some(255)), (Some(1), None)] {
            let of_object = PrefixEntry {
                prefix: object,
                ge,
                le,
            };
            check(&[of_object], &routes);
            check(&[entry("10.0.0.0/8", None, None), of_object], &routes);
        }
        let all = PrefixList::new(&[entry("::/0", None, None)]);
        assert!(all.matches(object));
    }

    #[test]
    fn prefixes_longer_than_an_address() {
        let long = |prefix| PrefixEntry {
            prefix,
            ge: None,
            le: None,
        };
        let v4 = Prefix::V4 {
            addr: Ipv4Addr::BROADCAST,
            len: 255,
        };
        let v6 = Prefix::V6 {
            addr: Ipv6Addr::UNSPECIFIED,
            len: 255,
        };
        let list = PrefixList::new(&[long(v4), long(v6)]);
        for route in ["255.255.255.255/32", "::/0", "::/128"] {
            assert!(!list.matches(p(route)));
        }
        assert!(!list.matches(Prefix::Object([0; 4])));
        // Nor does it panic on a route of that length.
        assert!(list.matches(v4));
        assert!(!matches!(
            list.ranges().nth(1),
            Some((Prefix::Object(_), ..))
        ));
    }

    /// Few addresses and lengths, so that routes often fall inside rules.
    fn any_prefix() -> impl Strategy<Value = Prefix> {
        let octet = prop_oneof![Just(0u8), Just(1), Just(0x80), Just(0xff), any::<u8>()];
        let v4 = (prop::array::uniform4(octet.clone()), 0..=32u8)
            .prop_map(|(a, len)| Prefix::new(IpAddr::from(a), len).unwrap());
        let v6 = (prop::array::uniform16(octet), 0..=128u8)
            .prop_map(|(a, len)| Prefix::new(IpAddr::from(a), len).unwrap());
        let object = any::<[u8; 4]>().prop_map(Prefix::Object);
        prop_oneof![4 => v4, 4 => v6, 1 => object]
    }

    fn any_bound() -> impl Strategy<Value = Option<u8>> {
        prop_oneof![
            Just(None),
            (0..=128u8).prop_map(Some),
            (0..=32u8).prop_map(Some),
            any::<u8>().prop_map(Some),
        ]
    }

    proptest! {
        #[test]
        fn as_a_plain_scan(
            entries in prop::collection::vec((any_prefix(), any_bound(), any_bound()), 0..24),
            others in prop::collection::vec(any_prefix(), 0..16),
            lens in prop::collection::vec(0..=128u8, 8),
        ) {
            let entries: Vec<PrefixEntry> = (entries.into_iter())
                .map(|(prefix, ge, le)| PrefixEntry { prefix, ge, le })
                .collect();
            let mut routes = others;
            // Routes at and within the rules' own networks, at other lengths.
            for e in &entries {
                if !e.prefix.is_object() {
                    routes.push(e.prefix);
                    routes.extend(lens.iter().filter_map(|&l| Prefix::new(e.prefix.addr(), l)));
                }
            }
            check(&entries, &routes);
        }
    }
}
