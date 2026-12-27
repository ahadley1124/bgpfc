//! The link state database of one scope: the LSAs as they came, and how old they
//! are.
//!
//! Implements: RFC 2328 §12.2, §14.

use std::collections::BTreeMap;

use crate::Version;
use crate::lsa::{Lsa, LsaHeader, LsaKey, MAX_AGE};

/// Seconds on the clock of the engine, which starts at [`MAX_AGE`] so that no LSA
/// is older than it.
pub(crate) type Seconds = u32;

/// An LSA in the database.
#[derive(Debug)]
pub(crate) struct Entry {
    /// As it came, whose age is that of when it came.
    pub(crate) lsa: Lsa,
    /// When it was originated, by its age then.
    born: Seconds,
    /// When it came.
    pub(crate) arrived: Seconds,
    /// It is on its way out: kept until every neighbor knows (§14).
    pub(crate) leaving: bool,
    /// It says something else than the one before it, or there was none.
    pub(crate) is_news: bool,
    /// When a neighbor got it from us first, or zero.
    pub(crate) told: Seconds,
}

// AGENTS.md §9, step 30: a database can have an LSA for every route.
const _: () = assert!(size_of::<Entry>() <= 32);

impl Entry {
    pub(crate) fn age(&self, now: Seconds) -> u16 {
        if self.leaving {
            return MAX_AGE;
        }
        let age = now.saturating_sub(self.born);
        u16::try_from(age).unwrap_or(MAX_AGE).min(MAX_AGE)
    }

    /// Its header, with the age that it has now.
    pub(crate) fn header(&self, version: Version, now: Seconds) -> LsaHeader {
        LsaHeader {
            age: self.age(now),
            ..self.lsa.header(version)
        }
    }

    /// When it is `age` old.
    pub(crate) fn when(&self, age: u16) -> Seconds {
        self.born + u32::from(age)
    }
}

/// The LSAs of a link, of an area, or of all areas.
#[derive(Debug, Default)]
pub(crate) struct Db(pub(crate) BTreeMap<LsaKey, Entry>);

impl Db {
    pub(crate) fn get(&self, key: &LsaKey) -> Option<&Entry> {
        self.0.get(key)
    }

    /// The LSAs of a kind that are not on their way out, with their headers.
    pub(crate) fn live(
        &self,
        version: Version,
        kind: crate::lsa::LsType,
        now: Seconds,
    ) -> impl Iterator<Item = (&LsaKey, LsaHeader, &[u8])> {
        (self.0.range(LsaKey::all_of(kind)))
            .map(move |(key, e)| (key, e.header(version, now), e.lsa.body()))
            .filter(|(_, header, _)| !header.is_max_age())
    }

    /// Put in `lsa`; whether what it says is new (§13.2): "The LSA's Options field
    /// has changed", it goes or comes back, or its body is another.
    pub(crate) fn install(&mut self, version: Version, lsa: Lsa, now: Seconds) -> bool {
        let header = lsa.header(version);
        let age = header.age.min(MAX_AGE);
        let mut entry = Entry {
            is_news: false,
            born: now - u32::from(age),
            arrived: now,
            leaving: age == MAX_AGE,
            told: 0,
            lsa,
        };
        let is_new = |old: &Entry| {
            old.lsa.header(version).options != header.options
                || old.leaving != entry.leaving
                || old.lsa.body() != entry.lsa.body()
        };
        let changed = self.0.get(&header.key).map_or(!entry.leaving, is_new);
        entry.is_news = changed;
        self.0.insert(header.key, entry);
        changed
    }
}
