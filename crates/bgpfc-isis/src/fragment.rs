//! What a node says, divided into LSPs, of which each thing stays where it is: a prefix
//! that comes or goes is no news for the LSPs of all others.
//!
//! Implements: RFC 1142 §7.3.4 ("Once a particular adjacency has been assigned to a
//! particular LSP Number, it is desirable that it not be moved to another LSP Number").

use std::collections::BTreeMap;

use crate::id::NodeId;
use crate::tlv;
use bgpfc_wire::prefix::Prefix;

/// Something that may be in any LSP of a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Item {
    /// An adjacent node, in a topology, by a circuit.
    Neighbor(u16, NodeId, u32),
    /// A prefix, in a topology.
    Prefix(u16, Prefix),
}

impl Item {
    /// The type of its TLV, and what is in that before the first item.
    fn head(&self) -> Head {
        let mt = |topology: u16, standard: u8, other: u8| match topology {
            tlv::STANDARD => (standard, None),
            t => (other, Some(t)),
        };
        match self {
            Item::Neighbor(t, ..) => mt(*t, tlv::NEIGHBORS, tlv::NEIGHBORS_MT),
            Item::Prefix(_, p) if p.addr().is_ipv4() => (tlv::PREFIXES_V4, None),
            Item::Prefix(t, _) => mt(*t, tlv::PREFIXES_V6, tlv::PREFIXES_V6_MT),
        }
    }
}

/// Octets of the largest item, an IPv6 prefix with a tag.
const LARGEST: usize = 32;

/// Octets that `octets` of items of one type can need with their TLVs, however they fall.
const fn with_heads(octets: usize) -> usize {
    octets + 4 * octets.div_ceil(255 - 2 - LARGEST)
}

/// A type of TLV, and the topology that is in it.
type Head = (u8, Option<u16>);
/// Octets of items by type and topology.
type Used = BTreeMap<Head, usize>;

/// Where everything is.
#[derive(Debug, Default)]
pub(crate) struct Fragments {
    places: BTreeMap<Item, u8>,
}

impl Fragments {
    /// Divide `items` with their octets into LSPs with room for `room` octets, the first
    /// for `first`, and give back the TLVs of each that has any, with how many items had
    /// no room.
    pub(crate) fn divide(
        &mut self,
        items: &BTreeMap<Item, Vec<u8>>,
        first: usize,
        room: usize,
    ) -> (BTreeMap<u8, Vec<u8>>, usize) {
        let mut used: Vec<Used> = Vec::new();
        let mut take = |number: u8, item: &Item, len: usize| {
            let at = usize::from(number);
            if used.len() <= at {
                used.resize_with(at + 1, Used::default);
            }
            let there = &mut used[at];
            let of = |k: &Head| if *k == item.head() { len } else { 0 };
            let before: usize = (there.iter()).map(|(k, n)| with_heads(n + of(k))).sum();
            let new = if there.contains_key(&item.head()) {
                0
            } else {
                with_heads(len)
            };
            let fits = before + new <= if number == 0 { first } else { room };
            if fits {
                *there.entry(item.head()).or_default() += len;
            }
            fits
        };
        self.places.retain(|item, number| {
            items
                .get(item)
                .is_some_and(|octets| take(*number, item, octets.len()))
        });
        let (mut from, mut lost) = (0, 0);
        for (item, octets) in items {
            if self.places.contains_key(item) {
                continue;
            }
            // Those before had no room for the last one, and hardly have for this.
            let Some(number) = (from..=u8::MAX).find(|n| take(*n, item, octets.len())) else {
                lost += 1;
                continue;
            };
            from = number;
            self.places.insert(*item, number);
        }
        (self.write(items), lost)
    }

    fn write(&self, items: &BTreeMap<Item, Vec<u8>>) -> BTreeMap<u8, Vec<u8>> {
        let mut groups: BTreeMap<(u8, Head), Vec<&[u8]>> = BTreeMap::new();
        for (item, number) in &self.places {
            if let Some(octets) = items.get(item) {
                groups
                    .entry((*number, item.head()))
                    .or_default()
                    .push(octets);
            }
        }
        let mut out: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
        for ((number, (kind, topology)), octets) in groups {
            let head = topology.map_or(Vec::new(), |t| t.to_be_bytes().to_vec());
            let to = out.entry(number).or_default();
            tlv::push_all(to, kind, &head, octets.into_iter());
        }
        out
    }
}
