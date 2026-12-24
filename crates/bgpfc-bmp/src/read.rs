//! Messages, read back.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bgpfc_wire::reader::{Reader, Truncated};
use bgpfc_wire::types::{AddressFamily, Afi, Asn, Safi};

use crate::{Down, HEADER_LEN, Peer, Session, Stat, VERSION, flag, kind};

/// A malformed message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BmpError {
    /// Another version than 3.
    Version(u8),
    /// The Message Length is less than its header.
    Length(u32),
    /// A field ends after the message does.
    Truncated,
    /// Something this reader does not know.
    Unknown(&'static str, u16),
}

impl fmt::Display for BmpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BmpError::Version(v) => write!(f, "BMP version {v}"),
            BmpError::Length(n) => write!(f, "message length {n}"),
            BmpError::Truncated => f.write_str("truncated message"),
            BmpError::Unknown(what, n) => write!(f, "unknown {what} {n}"),
        }
    }
}

impl std::error::Error for BmpError {}

impl From<Truncated> for BmpError {
    fn from(_: Truncated) -> BmpError {
        BmpError::Truncated
    }
}

/// A per-peer header (RFC 7854 §4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerPeer {
    /// Whom the message is about.
    pub peer: Peer,
    /// The flags, those of [`flag`].
    pub flags: u8,
    /// The time, in seconds and microseconds since 1970; zero if unknown.
    pub time: (u32, u32),
}

/// A message (RFC 7854 §4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message<'a> {
    /// Routes that came or went: a BGP UPDATE with its header.
    RouteMonitoring(PerPeer, &'a [u8]),
    /// Statistics.
    Statistics(PerPeer, Vec<Stat>),
    /// A session ended.
    PeerDown(PerPeer, Down),
    /// The Loc-RIB is no longer monitored (RFC 9069 §5.3), with the
    /// information that follows the reason.
    LocRibDown(PerPeer, Vec<(u16, String)>),
    /// A session came up, or the Loc-RIB is monitored, with the information
    /// that follows the OPENs.
    PeerUp(PerPeer, Session, Vec<(u16, String)>),
    /// The router says what it is.
    Initiation(Vec<(u16, String)>),
    /// The router ends the BMP session for the reason with this code.
    Termination(u16),
    /// A message type this reader does not know.
    Other(u8),
}

/// Read the first message of `octets`, and how long it is. `None` if there
/// is not all of it yet.
///
/// # Errors
/// [`BmpError`] if it is malformed.
pub fn parse(octets: &[u8]) -> Result<Option<(Message<'_>, usize)>, BmpError> {
    let mut r = Reader::new(octets);
    let Some(header) = octets.get(..HEADER_LEN) else {
        return Ok(None);
    };
    if header[0] != VERSION {
        return Err(BmpError::Version(header[0]));
    }
    r.take(1)?;
    let claimed = r.u32()?;
    let len = usize::try_from(claimed)
        .ok()
        .filter(|n| *n >= HEADER_LEN)
        .ok_or(BmpError::Length(claimed))?;
    if octets.len() < len {
        return Ok(None);
    }
    let kind = r.u8()?;
    let mut r = r.sub(len - HEADER_LEN)?;
    Ok(Some((body(kind, &mut r)?, len)))
}

fn body<'a>(kind: u8, r: &mut Reader<'a>) -> Result<Message<'a>, BmpError> {
    Ok(match kind {
        kind::ROUTE_MONITORING => Message::RouteMonitoring(per_peer(r)?, r.rest()),
        kind::STATISTICS => {
            let peer = per_peer(r)?;
            let count = r.u32()?;
            let mut stats = Vec::new();
            for _ in 0..count {
                stats.push(stat(r)?);
            }
            Message::Statistics(peer, stats)
        }
        kind::PEER_DOWN => {
            let peer = per_peer(r)?;
            let down = match r.u8()? {
                1 => Down::LocalNotification(r.rest().to_vec()),
                2 => Down::LocalEvent(r.u16()?),
                3 => Down::RemoteNotification(r.rest().to_vec()),
                4 => Down::RemoteClosed,
                5 => Down::Deconfigured,
                6 => return Ok(Message::LocRibDown(peer, information(r)?)),
                n => return Err(BmpError::Unknown("Peer Down reason", n.into())),
            };
            Message::PeerDown(peer, down)
        }
        kind::PEER_UP => {
            let peer = per_peer(r)?;
            let local = address(r, peer.flags & flag::V != 0)?;
            let session = Session {
                local,
                local_port: r.u16()?,
                remote_port: r.u16()?,
                sent_open: pdu(r)?,
                received_open: pdu(r)?,
            };
            Message::PeerUp(peer, session, information(r)?)
        }
        kind::INITIATION => Message::Initiation(information(r)?),
        kind::TERMINATION => {
            while !r.is_empty() {
                let (kind, len) = (r.u16()?, r.u16()?);
                let mut value = r.sub(len.into())?;
                if kind == 1 {
                    return Ok(Message::Termination(value.u16()?));
                }
            }
            return Err(BmpError::Truncated);
        }
        other => Message::Other(other),
    })
}

fn address(r: &mut Reader<'_>, v6: bool) -> Result<IpAddr, BmpError> {
    if v6 {
        let octets: [u8; 16] = r.take(16)?.try_into().map_err(|_| BmpError::Truncated)?;
        return Ok(Ipv6Addr::from(octets).into());
    }
    r.take(12)?;
    Ok(Ipv4Addr::from(r.u32()?).into())
}

fn per_peer(r: &mut Reader<'_>) -> Result<PerPeer, BmpError> {
    let (kind, flags) = (r.u8()?, r.u8()?);
    r.take(8)?;
    let addr = address(r, flags & flag::V != 0)?;
    let (asn, router_id) = (Asn(r.u32()?), Ipv4Addr::from(r.u32()?));
    let peer = match kind {
        0 => Peer::Neighbor {
            addr,
            asn,
            router_id,
        },
        3 => Peer::LocRib { asn, router_id },
        n => return Err(BmpError::Unknown("peer type", n.into())),
    };
    Ok(PerPeer {
        peer,
        flags,
        time: (r.u32()?, r.u32()?),
    })
}

fn stat(r: &mut Reader<'_>) -> Result<Stat, BmpError> {
    let (kind, len) = (r.u16()?, r.u16()?);
    let gauge = |r: &mut Reader<'_>| -> Result<u64, BmpError> {
        Ok(u64::from(r.u32()?) << 32 | u64::from(r.u32()?))
    };
    Ok(match len {
        4 => Stat::Counter(kind, r.u32()?),
        8 => Stat::Gauge(kind, gauge(r)?),
        11 => {
            let family = AddressFamily {
                afi: Afi::from_u16(r.u16()?),
                safi: Safi::from_u8(r.u8()?),
            };
            Stat::FamilyGauge(kind, family, gauge(r)?)
        }
        n => return Err(BmpError::Unknown("statistic of length", n)),
    })
}

/// A BGP message with its header (RFC 4271 §4.1).
fn pdu(r: &mut Reader<'_>) -> Result<Vec<u8>, BmpError> {
    let header = r.rest_peek().get(16..18).ok_or(BmpError::Truncated)?;
    let len = u16::from_be_bytes([header[0], header[1]]);
    Ok(r.take(len.into())?.to_vec())
}

fn information(r: &mut Reader<'_>) -> Result<Vec<(u16, String)>, BmpError> {
    let mut all = Vec::new();
    while !r.is_empty() {
        let (kind, len) = (r.u16()?, r.u16()?);
        let text = String::from_utf8_lossy(r.take(len.into())?).into_owned();
        all.push((kind, text));
    }
    Ok(all)
}
