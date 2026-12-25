//! NLRI of the families whose destinations are no IP prefixes.
//!
//! Implements: RFC 4760 §5 as far as such families share it. Each has a codec
//! ([`Codec`]) that takes its NLRI apart into what says which destination a
//! route is to, and what else the NLRI says of the route: two NLRI are of one
//! destination when their keys are the same octets. The rest of what BGP does
//! with a route is the same for every family, and knows none of them.

use std::fmt;

use crate::mp::NextHop;
use crate::prefix::NlriError;
use crate::reader::{Reader, WriteBytes as _};
use crate::types::{AddressFamily, PathId};
use crate::{flow, link_state};

/// The NLRI of one route.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Nlri {
    /// The destination, in canonical form.
    pub key: Box<[u8]>,
    /// What the NLRI has besides, which another route to the destination may
    /// have otherwise.
    pub rest: Box<[u8]>,
}

/// The NLRI of an attribute.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Objects {
    /// One for each route, in order.
    pub all: Vec<Nlri>,
    /// How many more there were that could not be used, while those after them
    /// could (RFC 7606 §5.4, "NLRI discard").
    pub discarded: usize,
}

impl From<Vec<Nlri>> for Objects {
    fn from(all: Vec<Nlri>) -> Objects {
        Objects { all, discarded: 0 }
    }
}

/// How the NLRI of a family is read and written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    /// BGP Link-State (RFC 9552).
    LinkState,
    /// Flow specifications (RFC 8955, RFC 8956).
    Flow {
        /// For IPv6 packets.
        v6: bool,
    },
}

impl Codec {
    /// The codec of `family`, if its destinations are no IP prefixes and it is
    /// known.
    #[must_use]
    pub const fn of(family: AddressFamily) -> Option<Codec> {
        match (family.afi.to_u16(), family.safi.to_u8()) {
            (link_state::AFI, link_state::SAFI) => Some(Codec::LinkState),
            (afi @ (1 | 2), flow::SAFI) => Some(Codec::Flow { v6: afi == 2 }),
            _ => None,
        }
    }

    /// Whether a next hop of `len` octets may be on NLRI of the family.
    #[must_use]
    pub const fn takes_next_hop(self, len: u8) -> bool {
        match self {
            // RFC 9552 §5.5: "4 octets or 16 octets", as RFC 2545 has it.
            Codec::LinkState => matches!(len, 4 | 16 | 32),
            // RFC 8955 §4: it "MUST be ignored".
            Codec::Flow { .. } => true,
        }
    }

    /// Read a next hop of `len` octets.
    pub(crate) fn next_hop(self, r: &mut Reader<'_>, len: u8) -> Option<NextHop> {
        if !self.takes_next_hop(len) {
            return None;
        }
        if let Codec::Flow { .. } = self {
            r.take(len.into()).ok()?;
            return Some(NextHop::None);
        }
        NextHop::by_length(r, len)
    }

    fn read(self, r: &mut Reader<'_>) -> Result<Option<Nlri>, NlriError> {
        match self {
            Codec::LinkState => link_state::read(r),
            Codec::Flow { v6 } => flow::read(r, v6).map(Some),
        }
    }

    /// Append `nlri`.
    pub fn write(self, nlri: &Nlri, out: &mut Vec<u8>) {
        match self {
            Codec::LinkState => out.put_bytes(&nlri.key),
            Codec::Flow { .. } => flow::write(&nlri.key, out),
        }
    }

    /// Octets of `nlri` on the wire, without a Path Identifier.
    #[must_use]
    pub fn wire_len(self, nlri: &Nlri) -> usize {
        match self {
            Codec::LinkState => nlri.key.len(),
            Codec::Flow { .. } => flow::wire_len(&nlri.key),
        }
    }

    /// Read a whole field, each NLRI with a Path Identifier in front when
    /// `add_path` (RFC 7911 §3).
    ///
    /// # Errors
    /// [`NlriError`] when the lengths in it do not add up.
    pub fn decode(self, bytes: &[u8], add_path: bool) -> Result<(Objects, Vec<PathId>), NlriError> {
        let mut r = Reader::new(bytes);
        let (mut objects, mut ids) = (Objects::default(), Vec::new());
        while !r.is_empty() {
            let id = if add_path {
                Some(PathId(r.u32().map_err(|_| NlriError::Truncated)?))
            } else {
                None
            };
            if let Some(nlri) = self.read(&mut r)? {
                objects.all.push(nlri);
                ids.extend(id);
            } else {
                objects.discarded += 1;
            }
        }
        Ok((objects, ids))
    }

    /// Append `all`, with the Path Identifiers `ids` unless there are none.
    pub fn encode(self, all: &[Nlri], ids: &[PathId], out: &mut Vec<u8>) {
        for (i, nlri) in all.iter().enumerate() {
            if let Some(id) = ids.get(i) {
                out.put_u32(id.0);
            }
            self.write(nlri, out);
        }
    }

    /// The destination `key` as people read it.
    #[must_use]
    pub fn show(self, key: &[u8]) -> Shown<'_> {
        Shown { codec: self, key }
    }
}

/// Displays a destination.
#[derive(Clone, Copy, Debug)]
pub struct Shown<'a> {
    codec: Codec,
    key: &'a [u8],
}

impl fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.codec {
            Codec::LinkState => link_state::show(self.key, f),
            Codec::Flow { v6 } => flow::show(self.key, v6, f),
        }
    }
}
