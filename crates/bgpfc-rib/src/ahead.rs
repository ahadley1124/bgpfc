//! Looking ahead: a destination in a table of a million is nowhere near the processor, and each
//! of the four steps to its routes waits a hundred nanoseconds for main memory, one after the
//! other. Who knows which UPDATEs come next has all of that fetched for a group of destinations
//! together ([`Rib::look_ahead`]), so that the waits are one.
//!
//! It is all hints: what is chosen and told is the same without them.

use bgpfc_sys::fetch;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::{DecodedUpdate, UpdateMessage};

use crate::Rib;
use crate::pool::AttrPool;
use crate::shard::Shard;
use crate::store::{Destination, Table};

/// How many destinations are fetched together: enough for the first to be there when the last
/// has been asked for, and few enough not to push each other out of the nearest cache.
pub(crate) const GROUP: usize = 32;

/// How many UPDATEs at the most: they have some five destinations each.
const UPDATES: usize = 12;

/// Destinations of one family to fetch.
struct Group {
    all: [Prefix; GROUP],
    len: usize,
}

impl Group {
    const fn new() -> Group {
        Group {
            all: [Prefix::Object([0; 4]); GROUP],
            len: 0,
        }
    }

    /// Take from `prefixes` those that are in `shard`, as long as there is room.
    fn add(&mut self, prefixes: &mut impl Iterator<Item = Prefix>, shard: Shard) {
        let mut mine = prefixes.filter(|p| shard.has(*p));
        for to in &mut self.all[self.len..] {
            let Some(p) = mine.next() else {
                return;
            };
            *to = p;
            self.len += 1;
        }
    }

    /// Fetch the destinations, their routes, and the attributes that a new route is compared with.
    fn fetch(&self, table: &Table, pool: &AttrPool) {
        let there = table.fetch(&self.all[..self.len]);
        let there = there.iter().copied().flatten();
        there.clone().for_each(Destination::fetch);
        let foremost = there.flat_map(Destination::foremost).flatten();
        foremost.clone().for_each(|r| pool.fetch(r));
        foremost.for_each(|r| fetch(&**pool.attrs(r)));
    }
}

/// The destinations of one UPDATE, of which those after the first group are fetched when it is
/// nearly their turn: the first were before the UPDATE's ([`Rib::look_ahead`]).
pub(crate) struct Ahead<I> {
    later: I,
    shard: Shard,
    /// How many have had their turn.
    done: usize,
}

impl<I: Iterator<Item = Prefix>> Ahead<I> {
    /// `all` that the UPDATE names, of which those in `shard` have their turn.
    pub(crate) fn new(all: I, shard: Shard) -> Ahead<I> {
        Ahead {
            later: all,
            shard,
            done: 0,
        }
    }

    /// It is the turn of the next one, in `table`.
    ///
    /// Time: O(1), and a look at each that is not in the shard.
    pub(crate) fn go_on(&mut self, table: Option<&Table>, pool: &AttrPool) {
        if self.done.is_multiple_of(GROUP) {
            let mut group = Group::new();
            group.add(&mut self.later, self.shard);
            if let Some(table) = table.filter(|_| self.done > 0) {
                group.fetch(table, pool);
            }
        }
        self.done += 1;
    }
}

/// What `m` has of IP prefixes: the family and the prefixes that come first.
fn first(m: &UpdateMessage) -> (AddressFamily, &[Prefix]) {
    let v4 = AddressFamily::IPV4_UNICAST;
    if !m.nlri.is_empty() {
        return (v4, &m.nlri);
    }
    if let Some(r) = &m.mp_reach {
        return (r.family, &r.nlri);
    }
    if let Some(u) = &m.mp_unreach {
        return (u.family, &u.withdrawn);
    }
    (v4, &m.withdrawn)
}

impl Rib {
    /// Fetch from main memory the destinations that the first of `updates` are about, as many as
    /// a group is, and of one family. How many of the UPDATEs that were: one at the least, if
    /// there is any.
    ///
    /// Time: O(1), and a look at each destination of theirs that is not in this part of the table.
    pub fn look_ahead<'a>(
        &self,
        updates: impl Iterator<Item = &'a DecodedUpdate> + Clone,
    ) -> usize {
        // Another core has written them.
        let updates = updates.take(UPDATES);
        for update in updates.clone() {
            let m = &update.message;
            fetch(&m.nlri);
            fetch(&m.attributes);
            fetch(&m.mp_reach);
            fetch(&update.treated_as_withdraw);
        }
        for update in updates.clone() {
            first(&update.message).1.first().map(fetch);
            update.message.attributes.chunks(2).take(3).for_each(fetch);
        }
        let (mut group, mut of, mut n) = (Group::new(), None, 0);
        for update in updates {
            let (family, prefixes) = first(&update.message);
            if *of.get_or_insert(family) != family || group.len == GROUP {
                break;
            }
            group.add(&mut prefixes.iter().copied(), self.shard);
            n += 1;
        }
        if let Some(table) = of.and_then(|family| self.tables.get(family)) {
            group.fetch(table, &self.s.nexthops.pool);
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use bgpfc_wire::mp::MpUnreach;
    use bgpfc_wire::nlri::Objects;
    use bgpfc_wire::types::Asn;

    use super::*;
    use crate::tests::{attrs, peer};
    use crate::{Output, PeerInfo};

    const V4: AddressFamily = AddressFamily::IPV4_UNICAST;
    const V6: AddressFamily = AddressFamily::IPV6_UNICAST;

    fn net(n: u32) -> Prefix {
        Prefix::new(Ipv4Addr::from_bits(0x1400_0000 + (n << 8)).into(), 24).unwrap()
    }

    fn update(message: UpdateMessage) -> DecodedUpdate {
        DecodedUpdate {
            message,
            ..DecodedUpdate::default()
        }
    }

    fn announce(nlri: Vec<Prefix>, path: &[u32]) -> DecodedUpdate {
        update(attrs(path, "10.0.0.1").to_update(V4, nlri))
    }

    fn withdraw(withdrawn: Vec<Prefix>) -> DecodedUpdate {
        update(UpdateMessage {
            withdrawn,
            ..UpdateMessage::default()
        })
    }

    fn up(rib: &mut Rib) -> PeerInfo {
        let one = peer("10.0.0.1", 65_001, 1);
        rib.peer_up(one.clone(), Instant::now(), &mut Vec::new());
        one
    }

    #[test]
    fn groups_are_the_destinations_of_the_part_in_their_order() {
        let all: Vec<Prefix> = (0..5000).map(|n| net(n * 77)).collect();
        for of in [1, 4] {
            let shard = Shard { index: of - 1, of };
            let mine: Vec<Prefix> = all.iter().copied().filter(|p| shard.has(*p)).collect();
            assert!(mine.len() > 2 * GROUP);
            let mut later = all.iter().copied();
            let mut found = Vec::new();
            loop {
                let mut group = Group::new();
                group.add(&mut later, shard);
                found.extend_from_slice(&group.all[..group.len]);
                if group.len < GROUP {
                    break;
                }
            }
            assert_eq!(found, mine);
        }
    }

    #[test]
    fn as_many_updates_as_a_group_is_are_looked_at() {
        let mut rib = Rib::new(Asn(65_000));
        up(&mut rib);
        let look = |all: &[DecodedUpdate]| rib.look_ahead(all.iter());
        assert_eq!(look(&[]), 0);
        let few = || announce(vec![net(1), net(2)], &[65_001]);
        assert_eq!(look(&[few(), few()]), 2);
        assert_eq!(look(&vec![few(); 100]), UPDATES);
        // One that is a group by itself, and the next one is another.
        let many = || announce((0..500).map(net).collect(), &[65_001]);
        assert_eq!(look(&[many(), few()]), 1);
        assert_eq!(look(&[few(), many(), few()]), 2);
        // Another family is another table.
        let v6 = update(UpdateMessage {
            mp_unreach: Some(MpUnreach {
                family: V6,
                withdrawn: vec!["2001:db8::/32".parse().unwrap()],
                objects: Objects::default(),
            }),
            ..UpdateMessage::default()
        });
        assert_eq!(look(&[few(), v6.clone(), few()]), 1);
        assert_eq!(look(&[v6, few()]), 1);
        // One with nothing in it, an End-of-RIB, is still one.
        assert_eq!(look(&[withdraw(Vec::new())]), 1);
    }

    /// The hints change nothing of what is told: a RIB that looks ahead, at anything, does the
    /// same as one that does not.
    #[test]
    fn it_makes_no_difference() {
        let now = Instant::now();
        let mut updates = Vec::new();
        for round in 0..6u32 {
            for n in 0..40 {
                let from = n * 37 % 200;
                let nets: Vec<Prefix> = (from..from + 1 + n * n % 90).map(net).collect();
                updates.push(if (n + round) % 3 == 2 {
                    withdraw(nets)
                } else {
                    announce(nets, &[65_001, 65_100 + n % 7 + round])
                });
            }
        }
        let run = |ahead: bool| {
            let mut rib = Rib::new(Asn(65_000));
            let two = peer("10.0.0.2", 65_002, 2);
            rib.peer_up(two, now, &mut Vec::new());
            let one = up(&mut rib);
            let mut out: Vec<Output> = Vec::new();
            for (i, update) in updates.iter().enumerate() {
                if ahead {
                    rib.look_ahead(updates[i..].iter());
                }
                rib.update(one.addr, update, now, &mut out);
            }
            format!("{out:?}")
        };
        assert_eq!(run(true), run(false));
    }
}
