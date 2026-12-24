//! Reading: a file record by record, and what bgpfc writes parsed.

use std::fmt;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bgpfc_wire::mp::NextHop;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::reader::Reader;
use bgpfc_wire::types::{Afi, Asn, PathId};

use crate::{HEADER_LEN, Peer, PeerIndex, Session, StateChange, bgp4mp, kind, table};

/// Records larger than this are refused rather than allocated.
const MAX_RECORD: usize = 64 * 1024 * 1024;

/// A malformed or unusable dump.
#[derive(Debug)]
pub enum MrtError {
    /// Reading the file failed.
    Io(io::Error),
    /// A record is shorter than its fields say.
    Truncated(&'static str),
    /// A field has a value the RFC does not allow.
    Invalid(String),
    /// A RIB record came before the `PEER_INDEX_TABLE`.
    NoPeerIndex,
    /// The chosen peer index is not in the table.
    NoSuchPeer(u16),
}

impl fmt::Display for MrtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MrtError::Io(e) => write!(f, "{e}"),
            MrtError::Truncated(what) => write!(f, "truncated {what}"),
            MrtError::Invalid(m) => f.write_str(m),
            MrtError::NoPeerIndex => f.write_str("RIB record before the PEER_INDEX_TABLE"),
            MrtError::NoSuchPeer(i) => write!(f, "no peer with index {i}"),
        }
    }
}

impl std::error::Error for MrtError {}

impl From<io::Error> for MrtError {
    fn from(e: io::Error) -> Self {
        MrtError::Io(e)
    }
}

/// One route of a RIB record (RFC 6396 §4.3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RibEntry<'a> {
    /// Index into the `PEER_INDEX_TABLE`.
    pub peer: u16,
    /// When the route was learned, Unix seconds.
    pub originated: u32,
    /// Its Path Identifier, in a record that has them (RFC 8050 §4.1).
    pub path_id: Option<PathId>,
    /// The path attributes as dumped.
    pub attributes: &'a [u8],
}

/// A RIB record: one prefix and every peer's route to it (RFC 6396
/// §4.3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rib<'a> {
    /// Sequence number.
    pub sequence: u32,
    /// The prefix.
    pub prefix: Prefix,
    /// The routes.
    pub entries: Vec<RibEntry<'a>>,
}

/// One parsed record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record<'a> {
    /// `PEER_INDEX_TABLE`.
    PeerIndex(PeerIndex),
    /// `RIB_IPV4_UNICAST` or `RIB_IPV6_UNICAST`, or one of them with Path
    /// Identifiers.
    Rib(Rib<'a>),
    /// A BGP message.
    Message {
        /// Whose session it came over.
        session: Session,
        /// Whether its `AS_PATH` has four-octet ASNs.
        four_octet_as: bool,
        /// Whether its prefixes have Path Identifiers.
        path_ids: bool,
        /// The message, header included.
        octets: &'a [u8],
    },
    /// A change of a session's state.
    StateChange(StateChange),
    /// Anything else, skipped.
    Other {
        /// MRT type.
        kind: u16,
        /// MRT subtype.
        subtype: u16,
    },
}

/// Parse the message of a record of `kind` and `subtype`.
///
/// # Errors
/// [`MrtError`] for a malformed message.
pub fn parse_record(kind: u16, subtype: u16, body: &[u8]) -> Result<Record<'_>, MrtError> {
    match kind {
        kind::TABLE_DUMP_V2 => match subtype {
            table::PEER_INDEX_TABLE => parse_peer_index(body).map(Record::PeerIndex),
            table::RIB_IPV4_UNICAST => parse_rib(body, Afi::Ipv4, false).map(Record::Rib),
            table::RIB_IPV6_UNICAST => parse_rib(body, Afi::Ipv6, false).map(Record::Rib),
            table::RIB_IPV4_UNICAST_ADDPATH => parse_rib(body, Afi::Ipv4, true).map(Record::Rib),
            table::RIB_IPV6_UNICAST_ADDPATH => parse_rib(body, Afi::Ipv6, true).map(Record::Rib),
            _ => Ok(Record::Other { kind, subtype }),
        },
        kind::BGP4MP => parse_bgp4mp(kind, subtype, body),
        // The microseconds come first (RFC 6396 §3).
        kind::BGP4MP_ET => match body.get(4..) {
            Some(body) => parse_bgp4mp(kind, subtype, body),
            None => Err(MrtError::Truncated("extended timestamp")),
        },
        _ => Ok(Record::Other { kind, subtype }),
    }
}

fn parse_bgp4mp(kind: u16, subtype: u16, body: &[u8]) -> Result<Record<'_>, MrtError> {
    let t = |_| MrtError::Truncated("BGP4MP record");
    let (four_octet_as, path_ids) = match subtype {
        bgp4mp::MESSAGE => (false, false),
        bgp4mp::MESSAGE_AS4 | bgp4mp::STATE_CHANGE_AS4 => (true, false),
        bgp4mp::MESSAGE_ADDPATH => (false, true),
        bgp4mp::MESSAGE_AS4_ADDPATH => (true, true),
        _ => return Ok(Record::Other { kind, subtype }),
    };
    let mut r = Reader::new(body);
    let mut asns = [Asn(0); 2];
    for asn in &mut asns {
        *asn = if four_octet_as {
            Asn(r.u32().map_err(t)?)
        } else {
            Asn::from(r.u16().map_err(t)?)
        };
    }
    let _interface = r.u16().map_err(t)?;
    let family = r.u16().map_err(t)?;
    let mut addr = || -> Result<IpAddr, MrtError> {
        Ok(match family {
            1 => IpAddr::from(r.array::<4>().map_err(t)?),
            2 => IpAddr::from(r.array::<16>().map_err(t)?),
            other => {
                return Err(MrtError::Invalid(format!(
                    "BGP4MP record of address family {other}"
                )));
            }
        })
    };
    let (peer, local) = (addr()?, addr()?);
    let session = Session {
        peer_as: asns[0],
        local_as: asns[1],
        peer,
        local: Some(local).filter(|l| !l.is_unspecified()),
    };
    if subtype == bgp4mp::STATE_CHANGE_AS4 {
        return Ok(Record::StateChange(StateChange {
            session,
            old: r.u16().map_err(t)?,
            new: r.u16().map_err(t)?,
        }));
    }
    Ok(Record::Message {
        session,
        four_octet_as,
        path_ids,
        octets: r.rest(),
    })
}

fn parse_peer_index(body: &[u8]) -> Result<PeerIndex, MrtError> {
    let t = |_| MrtError::Truncated("PEER_INDEX_TABLE");
    let mut r = Reader::new(body);
    let collector = Ipv4Addr::from(r.array::<4>().map_err(t)?);
    let view_len = usize::from(r.u16().map_err(t)?);
    let view = String::from_utf8_lossy(r.take(view_len).map_err(t)?).into_owned();
    let count = r.u16().map_err(t)?;
    let mut peers = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        // Bit 0: IPv6 address; bit 1: four-octet AS.
        let peer_type = r.u8().map_err(t)?;
        let bgp_id = Ipv4Addr::from(r.array::<4>().map_err(t)?);
        let addr = if peer_type & 0x01 == 0 {
            IpAddr::V4(Ipv4Addr::from(r.array::<4>().map_err(t)?))
        } else {
            IpAddr::V6(Ipv6Addr::from(r.array::<16>().map_err(t)?))
        };
        let asn = if peer_type & 0x02 == 0 {
            Asn::from(r.u16().map_err(t)?)
        } else {
            Asn(r.u32().map_err(t)?)
        };
        peers.push(Peer { bgp_id, addr, asn });
    }
    Ok(PeerIndex {
        collector,
        view,
        peers,
    })
}

fn parse_rib(body: &[u8], afi: Afi, path_ids: bool) -> Result<Rib<'_>, MrtError> {
    let t = |_| MrtError::Truncated("RIB record");
    let mut r = Reader::new(body);
    let sequence = r.u32().map_err(t)?;
    // The same <length, prefix> encoding as NLRI (RFC 6396 §4.3.2).
    let prefix = Prefix::decode(&mut r, afi)
        .map_err(|e| MrtError::Invalid(format!("RIB record prefix: {e}")))?;
    let count = r.u16().map_err(t)?;
    let mut entries = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let peer = r.u16().map_err(t)?;
        let originated = r.u32().map_err(t)?;
        let path_id = if path_ids {
            Some(PathId(r.u32().map_err(t)?))
        } else {
            None
        };
        let len = usize::from(r.u16().map_err(t)?);
        let attributes = r.take(len).map_err(t)?;
        entries.push(RibEntry {
            peer,
            originated,
            path_id,
            attributes,
        });
    }
    Ok(Rib {
        sequence,
        prefix,
        entries,
    })
}

/// A record's type, subtype and message.
pub type RawRecord<'a> = (u16, u16, &'a [u8]);

/// Reads records one at a time from a stream.
#[derive(Debug)]
pub struct Records<R> {
    inner: R,
    body: Vec<u8>,
}

impl<R: Read> Records<R> {
    /// Records from `inner`.
    pub fn new(inner: R) -> Records<R> {
        Records {
            inner,
            body: Vec::new(),
        }
    }

    /// Read the next record's header and message; its type, subtype and
    /// message, or `None` at a clean end of file.
    ///
    /// # Errors
    /// I/O errors, a record cut short, or one over 64 MiB.
    pub fn next_record(&mut self) -> Result<Option<RawRecord<'_>>, MrtError> {
        let mut header = [0u8; HEADER_LEN];
        let mut got = 0;
        while got < HEADER_LEN {
            match self.inner.read(&mut header[got..])? {
                0 if got == 0 => return Ok(None),
                0 => return Err(MrtError::Truncated("record header")),
                n => got += n,
            }
        }
        let mut r = Reader::new(&header);
        // invariant: the header buffer is exactly HEADER_LEN octets.
        let _timestamp = r.u32().unwrap_or(0);
        let kind = r.u16().unwrap_or(0);
        let subtype = r.u16().unwrap_or(0);
        let len = r.u32().unwrap_or(0) as usize;
        if len > MAX_RECORD {
            return Err(MrtError::Invalid(format!("record of {len} octets")));
        }
        self.body.resize(len, 0);
        self.inner
            .read_exact(&mut self.body)
            .map_err(|_| MrtError::Truncated("record"))?;
        Ok(Some((kind, subtype, &self.body)))
    }
}

/// The next hop of a dumped `MP_REACH_NLRI`: the RFC 6396 §4.3.4 form
/// (length, address), or the full RFC 4760 form some dumpers write.
#[must_use]
pub fn next_hop_of(v: &[u8]) -> Option<NextHop> {
    let (len, rest) = v.split_first()?;
    let addr = if usize::from(*len) + 1 == v.len() {
        rest
    } else {
        // AFI (2), SAFI (1), length (1), address.
        let len = usize::from(*v.get(3)?);
        v.get(4..4 + len)?
    };
    match addr.len() {
        4 => Some(NextHop::Ipv4(Ipv4Addr::from(
            <[u8; 4]>::try_from(addr).ok()?,
        ))),
        16 | 32 => {
            let global = Ipv6Addr::from(<[u8; 16]>::try_from(&addr[..16]).ok()?);
            let link_local = addr
                .get(16..32)
                .and_then(|l| <[u8; 16]>::try_from(l).ok())
                .map(Ipv6Addr::from);
            Some(NextHop::Ipv6 { global, link_local })
        }
        _ => None,
    }
}
