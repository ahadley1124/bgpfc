//! Messages, written.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    Down, HEADER_LEN, Peer, Route, Session, Stat, TABLE_NAME, Termination, VERSION, View, flag,
    kind,
};

/// Information TLV types (RFC 7854 §4.4; RFC 9069 §5.2.1 for the third).
mod tlv {
    pub(super) const SYS_DESCR: u16 = 1;
    pub(super) const SYS_NAME: u16 = 2;
    pub(super) const TABLE_NAME: u16 = 3;
}

/// Append a message of `kind` whose body `body` writes. RFC 7854 §4.1: the
/// length is of the whole message, headers included.
fn message(out: &mut Vec<u8>, kind: u8, body: impl FnOnce(&mut Vec<u8>)) {
    let start = out.len();
    out.push(VERSION);
    out.extend([0; 4]);
    out.push(kind);
    debug_assert_eq!(out.len() - start, HEADER_LEN);
    body(out);
    // invariant: what the messages carry is bounded by the 16-bit lengths
    // of BGP messages and TLVs, so none comes near four gigabytes.
    let len = u32::try_from(out.len() - start).expect("a message of less than 4 GiB");
    out[start + 1..start + 5].copy_from_slice(&len.to_be_bytes());
}

/// RFC 7854 §4.2: an IPv4 address is in the last four octets, "with the 12
/// most significant bytes zero-filled".
fn address(out: &mut Vec<u8>, addr: IpAddr) {
    match bgpfc_wire::scope::raw(addr) {
        IpAddr::V4(a) => {
            out.extend([0; 12]);
            out.extend(a.octets());
        }
        IpAddr::V6(a) => out.extend(a.octets()),
    }
}

/// The per-peer header (RFC 7854 §4.2, RFC 8671 §4, RFC 9069 §5.1).
fn per_peer(out: &mut Vec<u8>, peer: &Peer, flags: u8, time: Option<SystemTime>) {
    let (kind, flags, addr, asn, router_id) = match *peer {
        Peer::Neighbor {
            addr,
            asn,
            router_id,
        } => {
            let v = if addr.is_ipv6() { flag::V } else { 0 };
            (0, flags | v, addr, asn, router_id)
        }
        // RFC 9069 §5.1: a zero address. §4.2: no flag but F, for a filter,
        // which there is none of.
        Peer::LocRib { asn, router_id } => (3, 0, Ipv4Addr::UNSPECIFIED.into(), asn, router_id),
    };
    out.push(kind);
    out.push(flags);
    // The Peer Distinguisher of the global instance.
    out.extend([0; 8]);
    address(out, addr);
    out.extend(asn.0.to_be_bytes());
    out.extend(router_id.octets());
    // "If zero, the time is unavailable."
    let since = time
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .unwrap_or_default();
    let secs = u32::try_from(since.as_secs()).unwrap_or(0);
    out.extend(secs.to_be_bytes());
    out.extend(since.subsec_micros().to_be_bytes());
}

/// An Information TLV (RFC 7854 §4.4), cut at what its length can say.
fn information(out: &mut Vec<u8>, kind: u16, text: &str) {
    let mut end = text.len().min(usize::from(u16::MAX));
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    out.extend(kind.to_be_bytes());
    let len = u16::try_from(end).unwrap_or(u16::MAX);
    out.extend(len.to_be_bytes());
    out.extend(&text.as_bytes()[..end]);
}

/// An Initiation message (RFC 7854 §4.3): "The sysDescr and sysName
/// Information TLVs MUST be sent".
pub fn initiation(out: &mut Vec<u8>, sys_descr: &str, sys_name: &str) {
    message(out, kind::INITIATION, |out| {
        information(out, tlv::SYS_DESCR, sys_descr);
        information(out, tlv::SYS_NAME, sys_name);
    });
}

/// A Termination message (RFC 7854 §4.5) with its reason, TLV type 1.
pub fn termination(out: &mut Vec<u8>, reason: Termination) {
    message(out, kind::TERMINATION, |out| {
        out.extend([0, 1, 0, 2]);
        out.extend(reason.code().to_be_bytes());
    });
}

/// A Route Monitoring message (RFC 7854 §4.6).
pub fn route_monitoring(out: &mut Vec<u8>, peer: &Peer, route: &Route<'_>) {
    let mut flags = match route.view {
        View::PrePolicy => 0,
        View::PostPolicy => flag::L,
        // RFC 8671 §5.1: "The L flag MUST be set to 1 to indicate
        // post-policy."
        View::AdjRibOut => flag::L | flag::O,
    };
    if route.two_octet_as {
        flags |= flag::A;
    }
    message(out, kind::ROUTE_MONITORING, |out| {
        per_peer(out, peer, flags, route.time);
        out.extend(route.update);
    });
}

/// A Peer Up Notification (RFC 7854 §4.10).
pub fn peer_up(out: &mut Vec<u8>, peer: &Peer, time: Option<SystemTime>, session: &Session) {
    message(out, kind::PEER_UP, |out| {
        // RFC 8671 §6: the O flag is zero but for routes.
        per_peer(out, peer, 0, time);
        address(out, session.local);
        out.extend(session.local_port.to_be_bytes());
        out.extend(session.remote_port.to_be_bytes());
        out.extend(&session.sent_open);
        out.extend(&session.received_open);
    });
}

/// The Peer Up Notification of the Loc-RIB (RFC 9069 §5.2), with the
/// fabricated OPEN `open`, header and all.
pub fn loc_rib_up(out: &mut Vec<u8>, peer: &Peer, time: Option<SystemTime>, open: &[u8]) {
    message(out, kind::PEER_UP, |out| {
        per_peer(out, peer, 0, time);
        // No local address, and no ports.
        out.extend([0; 20]);
        // "Repeat of the same sent OPEN message."
        out.extend(open);
        out.extend(open);
        information(out, tlv::TABLE_NAME, TABLE_NAME);
    });
}

/// A Peer Down Notification (RFC 7854 §4.9).
pub fn peer_down(out: &mut Vec<u8>, peer: &Peer, time: Option<SystemTime>, down: &Down) {
    message(out, kind::PEER_DOWN, |out| {
        per_peer(out, peer, 0, time);
        match down {
            Down::LocalNotification(pdu) => {
                out.push(1);
                out.extend(pdu);
            }
            Down::LocalEvent(event) => {
                out.push(2);
                out.extend(event.to_be_bytes());
            }
            Down::RemoteNotification(pdu) => {
                out.push(3);
                out.extend(pdu);
            }
            Down::RemoteClosed => out.push(4),
            Down::Deconfigured => out.push(5),
        }
    });
}

/// The Peer Down Notification of the Loc-RIB: "MUST use reason code 6"
/// (RFC 9069 §5.3), with the name its Peer Up had.
pub fn loc_rib_down(out: &mut Vec<u8>, peer: &Peer, time: Option<SystemTime>) {
    message(out, kind::PEER_DOWN, |out| {
        per_peer(out, peer, 0, time);
        out.push(6);
        information(out, tlv::TABLE_NAME, TABLE_NAME);
    });
}

/// A Statistics Report (RFC 7854 §4.8). None is written without a
/// statistic: "at least one statistic MUST be carried in it".
pub fn statistics(out: &mut Vec<u8>, peer: &Peer, time: Option<SystemTime>, stats: &[Stat]) {
    if stats.is_empty() {
        return;
    }
    message(out, kind::STATISTICS, |out| {
        // RFC 8671 §6.2: these "MUST have the O flag set to zero".
        per_peer(out, peer, 0, time);
        let count = u32::try_from(stats.len()).unwrap_or(u32::MAX);
        out.extend(count.to_be_bytes());
        for stat in stats {
            match *stat {
                Stat::Counter(kind, n) => {
                    out.extend(kind.to_be_bytes());
                    out.extend(4u16.to_be_bytes());
                    out.extend(n.to_be_bytes());
                }
                Stat::Gauge(kind, n) => {
                    out.extend(kind.to_be_bytes());
                    out.extend(8u16.to_be_bytes());
                    out.extend(n.to_be_bytes());
                }
                Stat::FamilyGauge(kind, family, n) => {
                    out.extend(kind.to_be_bytes());
                    out.extend(11u16.to_be_bytes());
                    out.extend(family.afi.to_u16().to_be_bytes());
                    out.push(family.safi.to_u8());
                    out.extend(n.to_be_bytes());
                }
            }
        }
    });
}
