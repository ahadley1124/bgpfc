//! What policy keeps with a route that is no attribute of BGP: a preference before all that
//! BGP compares, and attributes of the operator's own, for export policy to see. None of it
//! is ever sent.

use std::net::IpAddr;
use std::sync::Arc;

use crate::fec::Labeling;
use crate::multipath::Weighted;

/// What a route has besides its attributes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Extra {
    /// The first thing that routes are compared by, the greater before the lesser; `None`
    /// for what routes of their source have ([`Extra::preference_of`]).
    pub preference: Option<u32>,
    /// Which of several sources of our own routes it is from, by a number that the
    /// configuration gives them.
    pub source: Option<u16>,
    /// Among routes of protocols of one kind with the same preference the one with the lowest
    /// is used.
    pub rank: u32,
    /// Where it goes, if that is several ways at once, its next hop being the first of them; or
    /// all there is to know of that ([`Forward::Hops`](crate::Forward::Hops)).
    pub hops: Option<Arc<[Weighted]>>,
    /// Of one that has come from another table: the neighbor it was from there.
    pub from: Option<IpAddr>,
    /// Of one likewise, what its next hop costs, if that is known.
    pub cost: Option<u32>,
    /// Its label here.
    pub label: Labeling,
    /// The operator's own attributes, each by a number and in octets that policy alone knows
    /// the meaning of; in the order of the numbers.
    pub own: Vec<(u32, Box<[u8]>)>,
}

impl Extra {
    /// What routes of our own have, without another.
    pub const OURS: u32 = 200;
    /// What those of neighbors have.
    pub const LEARNED: u32 = 100;

    /// The preference of a route, of our own if `ours`, that has none given.
    #[must_use]
    pub const fn preference_of(ours: bool) -> u32 {
        if ours { Extra::OURS } else { Extra::LEARNED }
    }

    /// The attribute `number`.
    #[must_use]
    pub fn get(&self, number: u32) -> Option<&[u8]> {
        let at = self.own.binary_search_by_key(&number, |o| o.0).ok()?;
        Some(&self.own[at].1)
    }

    /// Give it the attribute `number`, or take it away.
    pub fn set(&mut self, number: u32, value: Option<Box<[u8]>>) {
        match (self.own.binary_search_by_key(&number, |o| o.0), value) {
            (Ok(at), Some(v)) => self.own[at].1 = v,
            (Ok(at), None) => {
                self.own.remove(at);
            }
            (Err(at), Some(v)) => self.own.insert(at, (number, v)),
            (Err(_), None) => {}
        }
    }
}
