//! A router on a link, and what the way to it costs (RFC 8966 §3.4).

use std::net::Ipv6Addr;
use std::time::Duration;

use crate::auth::{INDEX, NONCE};
use crate::config::{InterfaceConfig, LinkKind};
use crate::engine::{Micros, NEVER, micros};
use crate::packet::INFINITY;

/// How long one is kept of which there is no Hello yet.
const FIRST_HELLO: Micros = 60_000_000;
/// How many Hellos count (§A.1).
const HISTORY: u8 = 16;
/// Neither of two times that are farther apart than this says how long a packet took
/// (RFC 9616 §3.3).
///
/// NOTE(interop): 3 minutes are recommended there, and BIRD has 10.
const OLDEST_TIME: i32 = 600_000_000;

/// The number of a neighbor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NeighborId(pub(crate) u32);

/// What is known of the counter of a neighbor (RFC 8967 §3.2).
#[derive(Clone, Debug, Default)]
pub(crate) struct Counters {
    /// The last one of what was sent to us alone, and that of what was sent to all: those come
    /// in another order than they were sent in on some links. Both are of one index.
    pub(crate) last: Option<([u32; 2], Vec<u8>)>,
    /// Our challenge that is not answered yet, and until when it may be.
    pub(crate) nonce: Option<([u8; NONCE], Micros)>,
    /// Before that there is no other.
    pub(crate) next_challenge: Micros,
    /// Nor an answer to one of its.
    pub(crate) next_reply: Micros,
}

/// A neighbor.
#[derive(Clone, Debug)]
pub struct Neighbor {
    /// The number of the interface.
    pub interface: u32,
    /// Its link-local address there.
    pub address: Ipv6Addr,
    /// What it costs us to receive from it, as it is told.
    pub rxcost: u16,
    /// What it says that it costs it to receive from us.
    pub txcost: u16,
    /// What the way to it costs.
    pub cost: u16,
    /// The last Hellos, the newest in the lowest bit: 1 for one that came.
    hellos: u16,
    /// How many of them there should have been.
    expected: u8,
    /// The sequence number of the next.
    next_seqno: u16,
    /// How often they come.
    interval: Micros,
    /// When the next one is late.
    pub(crate) hello_expiry: Micros,
    /// When what it said of us is too old.
    pub(crate) ihu_expiry: Micros,
    /// When it is forgotten if there is no Hello.
    pub(crate) first_expiry: Micros,
    /// How many of our Hellos go out before it is told again that it is heard; 0 for the next.
    pub(crate) ihu_in: u8,
    /// When its last Hello was sent, by its clock, and when it came, by ours.
    pub(crate) heard: Option<(u32, u32)>,
    /// How long a packet takes to it and back, smoothed; 0 if that is not known.
    rtt: u32,
    /// Some packet of its had the right code and counter.
    pub is_authentic: bool,
    pub(crate) counters: Counters,
}

impl Neighbor {
    pub(crate) fn new(interface: u32, address: Ipv6Addr, now: Micros) -> Neighbor {
        Neighbor {
            interface,
            address,
            rxcost: INFINITY,
            txcost: INFINITY,
            cost: INFINITY,
            hellos: 0,
            expected: 0,
            next_seqno: 0,
            interval: 0,
            hello_expiry: NEVER,
            ihu_expiry: NEVER,
            first_expiry: now + FIRST_HELLO,
            ihu_in: 0,
            heard: None,
            rtt: 0,
            is_authentic: false,
            counters: Counters::default(),
        }
    }

    /// How many of the last Hellos came.
    #[must_use]
    pub fn hellos(&self) -> u32 {
        self.hellos.count_ones()
    }

    /// How long a packet takes to it and back (RFC 9616), if that is known.
    #[must_use]
    pub fn rtt(&self) -> Duration {
        Duration::from_micros(self.rtt.into())
    }

    /// Whether it has said hello.
    pub(crate) fn is_heard(&self) -> bool {
        self.expected > 0
    }

    /// When something of it is to be looked at.
    pub(crate) fn due(&self) -> Micros {
        (self.hello_expiry)
            .min(self.ihu_expiry)
            .min(self.first_expiry)
    }

    /// Take a Hello (§A.1).
    ///
    /// NOTE(interop): one that comes earlier than expected takes one less out of the history
    /// than §A.1 has it, as in BIRD, and one that is far off begins a new history and leaves
    /// the routes.
    pub(crate) fn hello(&mut self, seqno: u16, interval: Micros, now: Micros) {
        let ahead = seqno.wrapping_sub(self.next_seqno);
        let behind = u16::MAX - ahead;
        if self.expected == 0 || ahead == 0 {
        } else if ahead <= HISTORY.into() {
            self.hellos = self.hellos.checked_shl(ahead.into()).unwrap_or(0);
            // invariant: 16 at most.
            let missed = u8::try_from(ahead).unwrap_or(HISTORY);
            self.expected = (self.expected + missed).min(HISTORY);
        } else if behind < HISTORY.into() {
            self.hellos >>= behind;
            let gone = u8::try_from(behind).unwrap_or(HISTORY);
            self.expected = self.expected.saturating_sub(gone);
        } else {
            (self.hellos, self.expected) = (0, 0);
        }
        self.hellos = self.hellos << 1 | 1;
        self.next_seqno = seqno.wrapping_add(1);
        self.expected = (self.expected + 1).min(HISTORY);
        // §3.4.1: one with an interval of 0 "does not establish a new promise".
        if interval > 0 {
            self.interval = interval;
            self.hello_expiry = now + interval * 3 / 2;
            self.first_expiry = NEVER;
        }
    }

    /// No Hello came in time (§A.1); whether any of the last ones did.
    pub(crate) fn miss(&mut self, now: Micros) -> bool {
        while self.hellos != 0 && self.hello_expiry <= now {
            self.hellos <<= 1;
            self.expected = (self.expected + 1).min(HISTORY);
            self.hello_expiry += self.interval;
        }
        self.hellos != 0
    }

    /// The Hello of a packet that came at `came` was sent at `sent`, by its clock, and with it
    /// came that it got ours, which we had sent at `heard.0`, at `heard.1` (RFC 9616 §3.2).
    pub(crate) fn sample(&mut self, sent: u32, heard: (u32, u32), came: u32, decay: u16) {
        let its = sent.wrapping_sub(heard.1).cast_signed();
        let all = came.wrapping_sub(heard.0).cast_signed();
        // §3.3: "very old timestamps or nonsensical timestamps MUST NOT be used".
        let is_usable = |t: i32| (0..=OLDEST_TIME).contains(&t);
        if !is_usable(its) || !is_usable(all) {
            return;
        }
        let new = u64::from(all.saturating_sub(its).max(0).cast_unsigned());
        let decay = u64::from(decay.min(256));
        // §4.1.
        let next = match u64::from(self.rtt) {
            0 => new,
            old => (decay * new + (256 - decay) * old) / 256,
        };
        self.rtt = u32::try_from(next).unwrap_or(u32::MAX);
    }

    /// Work out what the link costs (§3.4.3); whether that is something else for routes.
    pub(crate) fn price(&mut self, link: &InterfaceConfig) -> bool {
        let (came, all) = (self.hellos.count_ones(), u32::from(self.expected));
        let infinite = u32::from(INFINITY);
        let (mut rx, mut tx) = (infinite, infinite);
        if link.up && came > 0 {
            match link.kind {
                LinkKind::Wired(limit) if came * 16 < u32::from(limit) * all => {}
                LinkKind::Wired(_) => (rx, tx) = (link.rxcost.into(), self.txcost.into()),
                // The nominal cost by the part of Hellos that come, for both directions: what
                // it says of the other has that in it.
                LinkKind::Wireless => {
                    rx = u32::from(link.rxcost) * all / came;
                    tx = u32::from(self.txcost) * all / came;
                }
            }
            tx = (tx + self.delay(link)).min(infinite);
        }
        let cut = |n: u32| u16::try_from(n).unwrap_or(INFINITY);
        // §3.4.3: "the cost is strictly positive".
        let (rx, tx) = (cut(rx), cut(tx).max(1));
        if rx != self.rxcost {
            self.rxcost = rx;
            self.ihu_in = 0;
        }
        std::mem::replace(&mut self.cost, tx) != tx
    }

    /// What the time that packets take adds (RFC 9616 §4.2).
    fn delay(&self, link: &InterfaceConfig) -> u32 {
        let r = &link.rtt;
        let (rtt, min, max) = (u64::from(self.rtt), micros(r.min), micros(r.max));
        let cost = u32::from(r.cost);
        if rtt <= min {
            0
        } else if rtt < max {
            let part = u64::from(cost) * (rtt - min) / (max - min);
            u32::try_from(part).unwrap_or(cost)
        } else {
            cost
        }
    }

    /// Whether a packet with this counter and index is newer than all before it (RFC 8967 §4.3);
    /// `None` if nothing is known of the index.
    pub(crate) fn is_newer(&mut self, counter: u32, index: &[u8], to_us: bool) -> Option<bool> {
        let (last, known) = self.counters.last.as_mut()?;
        if known != index {
            return None;
        }
        let last = &mut last[usize::from(to_us)];
        let is_newer = counter > *last;
        if is_newer {
            *last = counter;
        }
        Some(is_newer)
    }

    /// It has answered our challenge: from now on this is its index.
    pub(crate) fn meet(&mut self, counter: u32, index: &[u8]) {
        debug_assert!(index.len() <= INDEX);
        self.counters.last = Some(([counter; 2], index.to_vec()));
        // §4.3.1.3: "the nonce stored in the neighbour table for this neighbour SHOULD be
        // discarded".
        self.counters.nonce = None;
    }
}
