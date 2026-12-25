//! The keys of routers, which signatures of paths are checked with.
//!
//! Implements: RFC 8210 §5.10 (what a cache says of each: a Router Key), RFC 8205 §5.2, step 2
//! ("look up all valid (AS Number, Public Key, Subject Key Identifier) triples in which the AS
//! matches").

use std::collections::BTreeSet;
use std::fmt;
use std::ops::Bound;

use bgpfc_wire::types::Asn;

/// A Subject Key Identifier, which names a key.
pub type Ski = [u8; 20];

/// The key of a router of an AS.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouterKey {
    /// The AS.
    pub asn: Asn,
    /// What signatures name the key by.
    pub ski: Ski,
    /// The key: a `SubjectPublicKeyInfo` (RFC 8608 §3).
    pub spki: Box<[u8]>,
}

impl fmt::Display for RouterKey {
    /// `router key AS65000 ab4d910f...`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "router key {} ", self.asn)?;
        self.ski.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for RouterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The keys of all routers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouterKeys(BTreeSet<RouterKey>);

impl RouterKeys {
    /// Add `key`; whether it was not there.
    pub fn insert(&mut self, key: RouterKey) -> bool {
        self.0.insert(key)
    }

    /// Remove `key`; whether it was there.
    pub fn remove(&mut self, key: &RouterKey) -> bool {
        self.0.remove(key)
    }

    /// Whether `key` is there.
    #[must_use]
    pub fn contains(&self, key: &RouterKey) -> bool {
        self.0.contains(key)
    }

    /// The keys of `asn` that `ski` names: one, unless two have the same name.
    pub fn find(&self, asn: Asn, ski: Ski) -> impl Iterator<Item = &[u8]> {
        let from = RouterKey {
            asn,
            ski,
            spki: Box::default(),
        };
        self.0
            .range((Bound::Included(from), Bound::Unbounded))
            .take_while(move |k| (k.asn, k.ski) == (asn, ski))
            .map(|k| &*k.spki)
    }

    /// Every key, by AS and name.
    pub fn iter(&self) -> impl Iterator<Item = &RouterKey> {
        self.0.iter()
    }

    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_found_by_its_as_and_name() {
        let key = |asn, name, spki: &[u8]| RouterKey {
            asn: Asn(asn),
            ski: [name; 20],
            spki: spki.into(),
        };
        let mut all = RouterKeys::default();
        for k in [
            key(1, 1, b"a"),
            key(1, 2, b"b"),
            key(1, 2, b"c"),
            key(2, 2, b"d"),
        ] {
            assert!(all.insert(k.clone()) && !all.insert(k));
        }
        let found = |asn, name| all.find(Asn(asn), [name; 20]).collect::<Vec<_>>();
        assert_eq!(found(1, 1), [b"a"]);
        assert_eq!(found(1, 2), [b"b", b"c"]);
        assert_eq!(found(2, 1), [b""; 0]);
        assert!(all.remove(&key(2, 2, b"d")) && !all.contains(&key(2, 2, b"d")));
        assert_eq!((all.len(), all.is_empty()), (3, false));
        assert!(
            all.iter()
                .next()
                .unwrap()
                .to_string()
                .starts_with("router key AS1 0101")
        );
    }
}
