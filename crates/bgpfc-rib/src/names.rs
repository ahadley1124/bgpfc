//! The destinations that are no IP prefixes: each gets a number, by which the
//! RIB keeps routes to it as it keeps those to a prefix ([`Prefix::Object`]).
//!
//! So one RIB serves every family, and what it does with a route, from the
//! Adj-RIB-In to a graceful restart, is written once. A family differs in how
//! its NLRI is read ([`bgpfc_wire::nlri`]) and in what its routes are for: those
//! to an IP prefix say where to send packets, and the rest are to be handed on,
//! to neighbors and to whoever uses them here ([`Forward::Nowhere`]).
//!
//! A number is for as long as there are routes to its destination.
//!
//! [`Forward::Nowhere`]: crate::Forward::Nowhere

use std::collections::HashMap;
use std::sync::Arc;

use bgpfc_wire::nlri::{Codec, Nlri, Objects};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::{DecodedUpdate, UpdateMessage};
use bgpfc_wire::vpn::{self, Label};

use crate::edge::{Distinguishers, Imported, Vrf};

/// Numbers below which it is not worth looking for unused ones.
const FEW: usize = 1024;

/// The numbered destinations.
#[derive(Debug, Default)]
pub struct Names {
    /// By number; a free number has none.
    all: Vec<Option<(AddressFamily, Arc<[u8]>)>>,
    index: HashMap<AddressFamily, HashMap<Arc<[u8]>, u32>>,
    free: Vec<u32>,
    /// How many there were after the last look for unused ones.
    kept: usize,
    /// What the prefixes of the RIB are called outside of the VRF that it is of.
    vrf: Option<Box<Vrf>>,
    distinguishers: Distinguishers,
}

impl Names {
    /// The destination that `nlri` of `family` is to.
    fn number(&mut self, family: AddressFamily, nlri: &Nlri) -> Prefix {
        let there = self.index.get(&family).and_then(|i| i.get(&*nlri.key));
        let id = if let Some(id) = there {
            *id
        } else {
            let key: Arc<[u8]> = Arc::from(&*nlri.key);
            let id = self.free.pop().unwrap_or_else(|| {
                self.all.push(None);
                // invariant: fewer than 2^32 destinations fit in memory.
                u32::try_from(self.all.len() - 1).unwrap()
            });
            self.all[at(id)] = Some((family, Arc::clone(&key)));
            self.index.entry(family).or_default().insert(key, id);
            id
        };
        Prefix::Object(id.to_be_bytes())
    }

    /// The destination `key` of `family`.
    ///
    /// Time: O(1).
    pub(crate) fn number_of(&mut self, family: AddressFamily, key: Box<[u8]>) -> Prefix {
        let rest = Box::default();
        self.number(family, &Nlri { key, rest })
    }

    /// The number that the destination `key` of `family` has.
    #[must_use]
    pub fn find(&self, family: AddressFamily, key: &[u8]) -> Option<Prefix> {
        let id = self.index.get(&family)?.get(key)?;
        Some(Prefix::Object(id.to_be_bytes()))
    }

    fn all_of(&mut self, family: AddressFamily, objects: &Objects) -> Vec<Prefix> {
        let all = objects.all.iter();
        all.map(|n| self.number(family, n)).collect()
    }

    /// `update` with the numbers of its destinations in place of their names,
    /// if it has any.
    pub fn read(&mut self, update: &DecodedUpdate) -> Option<DecodedUpdate> {
        let m = &update.message;
        let any = m
            .mp_reach
            .as_ref()
            .is_some_and(|r| !r.objects.all.is_empty())
            || (m.mp_unreach.as_ref()).is_some_and(|u| !u.objects.all.is_empty());
        if !any {
            return None;
        }
        let mut update = update.clone();
        if let Some(r) = &mut update.message.mp_reach {
            r.nlri.extend(self.all_of(r.family, &r.objects));
        }
        if let Some(u) = &mut update.message.mp_unreach {
            u.withdrawn.extend(self.all_of(u.family, &u.objects));
        }
        Some(update)
    }

    /// The reverse of [`Names::read`], for an UPDATE about to be sent.
    /// `rest` is what the NLRI of routes say besides their destinations.
    pub(crate) fn write(&self, m: &mut UpdateMessage, rest: &[u8]) {
        let named = |numbers: &mut Vec<Prefix>, rest: &[u8]| -> Objects {
            let nlri = |p| {
                let key = match p {
                    Prefix::Object(_) => self.key(p)?.1.into(),
                    _ => vpn::labeled_key(self.vrf().map(|v| v.rd), p),
                };
                Some(Nlri {
                    key,
                    rest: rest.into(),
                })
            };
            let all: Vec<Nlri> = numbers.drain(..).filter_map(nlri).collect();
            all.into()
        };
        if let Some(r) = (m.mp_reach.as_mut()).filter(|r| Codec::of(r.family).is_some()) {
            r.objects = named(&mut r.nlri, rest);
        }
        if let Some(u) = (m.mp_unreach.as_mut()).filter(|u| Codec::of(u.family).is_some()) {
            u.objects = named(&mut u.withdrawn, &[]);
        }
    }

    /// The VRF that the RIB is of, if it is part of a VPN.
    #[must_use]
    pub fn vrf(&self) -> Option<&Vrf> {
        self.vrf.as_deref()
    }

    /// The VRF that the RIB is of. Before any neighbor comes.
    pub(crate) fn set_vrf(&mut self, vrf: Vrf) {
        self.vrf = Some(Box::new(vrf));
    }

    /// What `update` from a neighbor in the VPN is for the VRF ([`Vrf::import`]).
    pub(crate) fn import(&mut self, update: &DecodedUpdate) -> Imported {
        match &self.vrf {
            Some(vrf) => vrf.import(&mut self.distinguishers, update),
            None => Imported::default(),
        }
    }

    /// What the NLRI of `family` for an IP prefix has more of than the prefix: a label of
    /// three octets, and the distinguisher.
    pub(crate) fn more_octets(&self, family: AddressFamily) -> usize {
        match Codec::of(family) {
            Some(Codec::Labeled { vpn: true, .. }) if self.vrf.is_some() => 11,
            Some(Codec::Labeled { vpn: false, .. }) => 3,
            _ => 0,
        }
    }

    /// The family and the octets that name the destination `p`, if it is a
    /// numbered one.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn key(&self, p: Prefix) -> Option<(AddressFamily, &[u8])> {
        let Prefix::Object(id) = p else { return None };
        let (family, key) = self.all.get(at(u32::from_be_bytes(id)))?.as_ref()?;
        Some((*family, key))
    }

    /// The family of the routes to `p`: of a prefix, unicast.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn family(&self, p: Prefix) -> AddressFamily {
        self.key(p).map_or(p.family(), |(family, _)| family)
    }

    /// The label that `p` is, if it is one of ours ([`AddressFamily::LABELS`]).
    ///
    /// Time: O(1).
    #[must_use]
    pub fn label(&self, p: Prefix) -> Option<Label> {
        let (family, key) = self.key(p)?;
        let key = key
            .first_chunk()
            .filter(|_| family == AddressFamily::LABELS)?;
        Label::new(u32::from_be_bytes(*key))
    }

    /// The same, to keep.
    #[must_use]
    pub fn name(&self, p: Prefix) -> Option<(AddressFamily, Arc<[u8]>)> {
        let Prefix::Object(id) = p else { return None };
        self.all.get(at(u32::from_be_bytes(id)))?.clone()
    }

    /// `p` for people: the prefix, or what a numbered one is.
    #[must_use]
    pub fn show(&self, p: Prefix) -> String {
        match self.key(p).and_then(|(f, key)| Some((Codec::of(f)?, key))) {
            Some((codec, key)) => codec.show(key).to_string(),
            None => self
                .label(p)
                .map_or_else(|| p.to_string(), |l| l.to_string()),
        }
    }

    /// What import and export policy are asked about for a route to `p`: the IP
    /// prefix in the name of a numbered destination, if it has one, so that
    /// `match prefix` holds for a flow specification by its destination, and for a
    /// route of a VPN.
    #[must_use]
    pub fn subject(&self, p: Prefix) -> Prefix {
        let named = self.key(p).and_then(|(f, key)| Codec::of(f)?.prefix(key));
        named.unwrap_or(p)
    }

    /// Octets of `p` in an UPDATE at the most, with `rest` for what its NLRI says
    /// besides.
    pub(crate) fn wire_len(&self, p: Prefix, rest: usize) -> usize {
        match self.key(p) {
            Some((family, key)) => {
                Codec::of(family).map_or(key.len(), |codec| codec.wire_len(key, rest))
            }
            None => 1 + usize::from(p.prefix_len().div_ceil(8)),
        }
    }

    /// Whether it is time to look for numbers that no route has any more: there
    /// are twice as many as were left the last time.
    pub(crate) fn is_untidy(&self) -> bool {
        self.len() >= 2 * self.kept.max(FEW)
    }

    /// Free the numbers of the destinations that `used` does not know.
    pub(crate) fn sweep(&mut self, used: impl Fn(AddressFamily, Prefix) -> bool) {
        for (id, slot) in (0u32..).zip(&mut self.all) {
            let gone = slot.take_if(|(f, _)| !used(*f, Prefix::Object(id.to_be_bytes())));
            if let Some((family, key)) = gone {
                if let Some(index) = self.index.get_mut(&family) {
                    index.remove(&key);
                }
                self.free.push(id);
            }
        }
        self.kept = self.len();
        for index in self.index.values_mut() {
            index.shrink_to(2 * index.len());
        }
    }

    /// How many destinations have a number.
    #[must_use]
    pub fn len(&self) -> usize {
        self.index.values().map(HashMap::len).sum()
    }

    /// Whether none has.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn at(id: u32) -> usize {
    // invariant: handed out as the length of a Vec.
    usize::try_from(id).unwrap()
}
