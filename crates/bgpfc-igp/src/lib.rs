//! What the link-state protocols, OSPF and IS-IS, have in common: the checksum of what
//! they flood, the secrets they sign with, when to calculate routes, and next hops.
#![forbid(unsafe_code)]

pub mod checksum;
mod key;
mod schedule;

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;

pub use key::{Key, Refused, pad};
pub use schedule::Schedule;

/// Where a route goes: out of an interface, and to a router on it unless the
/// destination is there itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hop {
    /// The interface.
    pub interface: u32,
    /// The router.
    pub gateway: Option<IpAddr>,
}

/// Things that many have, by number.
#[derive(Debug)]
pub struct Shared<T> {
    all: Vec<T>,
    numbers: HashMap<T, u32>,
}

impl<T> Default for Shared<T> {
    fn default() -> Self {
        Shared {
            all: Vec::new(),
            numbers: HashMap::new(),
        }
    }
}

impl<T: Clone + Eq + Hash> Shared<T> {
    /// The number of `value`, a new one if it has none yet.
    pub fn number(&mut self, value: T) -> u32 {
        if let Some(n) = self.numbers.get(&value) {
            return *n;
        }
        let n = u32::try_from(self.all.len()).unwrap_or(u32::MAX);
        self.all.push(value.clone());
        self.numbers.insert(value, n);
        n
    }

    /// What has `number`.
    ///
    /// # Panics
    /// If [`Shared::number`] never gave it.
    #[must_use]
    pub fn get(&self, number: u32) -> &T {
        // invariant: numbers come from `number` alone.
        &self.all[usize::try_from(number).unwrap_or(usize::MAX)]
    }
}
