//! A router on the other side of a link, and how far the two have got.
//!
//! Implements: RFC 2328 §10 (the data structure and the states).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::ops::Deref;
use std::time::Instant;

use crate::lsa::{LsaHeader, LsaKey};
use crate::packet::{Description, Flags, Options};

/// How far a conversation has got (§10.1). "Attempt" is of links that we do not
/// have.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    /// Nothing heard lately.
    Down,
    /// It is heard, and has not heard us.
    Init,
    /// Each hears the other.
    TwoWay,
    /// Finding out who leads.
    ExStart,
    /// Telling each other what they have.
    Exchange,
    /// Fetching what the other has and we do not.
    Loading,
    /// Both have the same.
    Full,
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            State::Down => "down",
            State::Init => "init",
            State::TwoWay => "2-way",
            State::ExStart => "exstart",
            State::Exchange => "exchange",
            State::Loading => "loading",
            State::Full => "full",
        })
    }
}

/// How much of the database a neighbor has been told of: the databases in turn,
/// each in the order of its keys. LSAs that come in behind are flooded to it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Told {
    #[default]
    Nothing,
    Link(LsaKey),
    /// All of the link's.
    Links,
    Area(LsaKey),
    /// All of the area's.
    Areas,
    As(LsaKey),
    Everything,
}

/// We say that a neighbor is there though it has yet to come back (RFC 3623 §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Grace {
    /// Until then.
    pub(crate) until: Instant,
    /// What it ends for then.
    pub(crate) why: &'static str,
}

/// A neighbor.
#[derive(Clone, Debug)]
pub struct Neighbor {
    /// Its Router ID.
    pub router: Ipv4Addr,
    /// Where its packets come from.
    pub address: IpAddr,
    /// Its number for its interface (version 3).
    pub interface: u32,
    /// How far we have got.
    pub state: State,
    /// Since when.
    pub since: Instant,
    /// Its Router Priority.
    pub priority: u8,
    /// Who it says is Designated Router, and Backup.
    pub designated: Ipv4Addr,
    /// The Backup Designated Router that it has.
    pub backup: Ipv4Addr,
    /// What it can do.
    pub options: Options,
    /// When it is gone if nothing is heard.
    pub dead_at: Instant,

    /// Whether we lead the exchange.
    pub(crate) master: bool,
    /// The sequence number of the exchange.
    pub(crate) sequence: u32,
    /// The last Description that came: its flags, options and number.
    pub(crate) last: Option<(Flags, Options, u32)>,
    /// The last one that we sent, for a slave to repeat.
    pub(crate) sent: Option<Description>,
    pub(crate) told: Told,
    /// When to send the Description again.
    pub(crate) describe_at: Option<Instant>,

    /// What it has and we want (§10.9).
    pub(crate) wanted: BTreeMap<LsaKey, LsaHeader>,
    /// Those of them that we have asked for.
    pub(crate) asked: BTreeSet<LsaKey>,
    pub(crate) ask_at: Option<Instant>,

    /// What we sent and it did not acknowledge, and when to send it again (§13.6).
    pub(crate) unacknowledged: BTreeMap<LsaKey, Instant>,
    /// When the first of these is due, or before.
    pub(crate) resend_at: Option<Instant>,
    /// The last sequence number of its signed packets, by kind.
    pub(crate) signed: [Option<u64>; 6],
    /// It starts again, and we help it.
    pub(crate) grace: Option<Grace>,
}

impl Neighbor {
    /// One just heard.
    pub(crate) fn new(router: Ipv4Addr, address: IpAddr, now: Instant, dead_at: Instant) -> Self {
        Neighbor {
            router,
            address,
            interface: 0,
            state: State::Down,
            since: now,
            priority: 0,
            designated: Ipv4Addr::UNSPECIFIED,
            backup: Ipv4Addr::UNSPECIFIED,
            options: Options::default(),
            dead_at,
            master: false,
            sequence: 0,
            last: None,
            sent: None,
            told: Told::Nothing,
            describe_at: None,
            wanted: BTreeMap::new(),
            asked: BTreeSet::new(),
            ask_at: None,
            unacknowledged: BTreeMap::new(),
            resend_at: None,
            signed: [None; 6],
            grace: None,
        }
    }

    /// Whether our LSAs say that it is adjacent: it is, or we help it to start again, and go on
    /// saying so "regardless of the adjacency's current synchronization state" (RFC 3623 §3).
    #[must_use]
    pub const fn is_adjacent(&self) -> bool {
        matches!(self.state, State::Full) || self.grace.is_some()
    }

    /// Forget the exchange: "the Link state retransmission list, Database summary
    /// list and Link state request list are cleared" (§10.3).
    pub(crate) fn forget(&mut self) {
        self.last = None;
        self.sent = None;
        self.told = Told::Nothing;
        self.describe_at = None;
        self.wanted.clear();
        self.asked.clear();
        self.ask_at = None;
        self.unacknowledged.clear();
        self.resend_at = None;
    }

    /// How many LSAs it has yet to acknowledge, and how many we want of it.
    #[must_use]
    pub fn backlog(&self) -> (usize, usize) {
        (self.unacknowledged.len(), self.wanted.len())
    }

    /// When something is to be done about it next.
    pub(crate) fn deadline(&self) -> Instant {
        // One that is gone and helped is not dead again.
        let first = match self.grace {
            Some(grace) if self.state == State::Down => grace.until,
            Some(grace) => grace.until.min(self.dead_at),
            None => self.dead_at,
        };
        [self.describe_at, self.ask_at, self.resend_at]
            .into_iter()
            .flatten()
            .fold(first, Instant::min)
    }
}

/// The neighbors on an interface.
#[derive(Debug, Default)]
pub struct Neighbors {
    all: BTreeMap<Ipv4Addr, Neighbor>,
    /// When something is to be done about the first of them, if none may have changed since that
    /// was worked out.
    first: Cell<Option<Instant>>,
}

impl Neighbors {
    /// Those there are, any of which may be changed.
    fn change(&mut self) -> &mut BTreeMap<Ipv4Addr, Neighbor> {
        self.first.set(None);
        &mut self.all
    }

    pub(crate) fn get_mut(&mut self, router: Ipv4Addr) -> Option<&mut Neighbor> {
        self.change().get_mut(&router)
    }

    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut Neighbor> {
        self.change().values_mut()
    }

    pub(crate) fn get_or_insert(
        &mut self,
        router: Ipv4Addr,
        new: impl FnOnce() -> Neighbor,
    ) -> &mut Neighbor {
        self.change().entry(router).or_insert_with(new)
    }

    pub(crate) fn remove(&mut self, router: Ipv4Addr) -> Option<Neighbor> {
        self.change().remove(&router)
    }

    /// When something is to be done about one of them.
    ///
    /// Time: O(1), and O(n) once after some may have changed, n the neighbors.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        let find = || self.all.values().map(Neighbor::deadline).min();
        self.first.set(self.first.get().or_else(find));
        self.first.get()
    }
}

impl Deref for Neighbors {
    type Target = BTreeMap<Ipv4Addr, Neighbor>;

    fn deref(&self) -> &Self::Target {
        &self.all
    }
}
