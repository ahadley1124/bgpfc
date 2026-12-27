//! Four neighbors that send whatever octets the input has: the RIB must never panic, every
//! UPDATE it sends must be one that a neighbor takes without an error (RFC 7606), and once
//! the sessions are down nothing is left of what they sent.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use bgpfc_rib::{Output, PeerInfo, Rib, SessionOptions};
use bgpfc_wire::header::HEADER_LEN;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::{
    AddPathFamilies, Confederation, DecodeContext, ExternalLocalPref, NextHops, PeerKind,
    UpdateMessage,
};

const LOCAL_AS: Asn = Asn(65_000);

fn families() -> Vec<AddressFamily> {
    AddressFamily::KNOWN.iter().map(|(f, _)| *f).collect()
}

fn peers() -> Vec<PeerInfo> {
    let peer = |addr: &str, local: &str, asn: u32, id: u32| PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: addr.parse().expect("an address"),
        local_addr: local.parse().expect("an address"),
        remote_as: Asn(asn),
        router_id: RouterId::new(id).expect("an identifier"),
        kind: if Asn(asn) == LOCAL_AS {
            PeerKind::Internal
        } else {
            PeerKind::External
        },
        families: families(),
        receive_families: families(),
        four_octet_as: true,
        extended_messages: false,
        route_refresh: true,
        extended_next_hop: vec![AddressFamily::IPV4_UNICAST],
        advertisement_interval: Duration::ZERO,
        prefix_limits: Vec::new(),
        add_path_receive: Vec::new(),
        add_path_send: Vec::new(),
        role: None,
        restart: None,
        enhanced_refresh: None,
        reflector: None,
        options: SessionOptions::default(),
    };
    vec![
        peer("10.0.0.1", "10.0.0.254", 65_001, 1),
        peer("2001:db8::2", "2001:db8::fe", 65_002, 2),
        peer("10.0.0.3", "10.0.0.254", 65_000, 3),
        peer("10.0.0.4", "10.0.0.254", 65_004, 4),
    ]
}

fn context(kind: PeerKind) -> DecodeContext {
    DecodeContext {
        local_pref: ExternalLocalPref::Discarded,
        signed_paths: bgpfc_wire::bgpsec::SignedFamilies::NONE,
        confederation: Confederation::Outside,
        next_hops: NextHops::Global,
        four_octet_as: true,
        peer: kind,
        allow_as_set: false,
        extended_next_hop: true,
        add_path: AddPathFamilies::NONE,
    }
}

/// What was sent is what the other side can take.
fn sent(all: &[Output], infos: &[PeerInfo]) {
    for out in all {
        let Some((to, messages)) = out.updates() else {
            continue;
        };
        for addr in to {
            let info = infos.iter().find(|i| i.addr == addr).expect("a neighbor");
            // To an internal neighbor of ours we are an internal one.
            let ctx = context(info.kind);
            for m in messages {
                assert!(m.len() <= 4096, "{} octets", m.len());
                let d = UpdateMessage::decode(&m[HEADER_LEN..], &ctx).expect("a valid UPDATE");
                assert!(
                    d.treated_as_withdraw.is_none(),
                    "{:?}",
                    d.treated_as_withdraw
                );
            }
        }
    }
}

/// Check the properties above for one input: operations of one octet, whose upper bits name
/// the neighbor, each UPDATE with its length before it.
pub(crate) fn check(data: &[u8]) {
    let infos = peers();
    let mut now = Instant::now();
    let mut rib = Rib::new(LOCAL_AS);
    let mut out = Vec::new();
    for info in &infos {
        rib.peer_up(info.clone(), now, &mut out);
    }
    let mut rest = data;
    while let Some((op, after)) = rest.split_first() {
        rest = after;
        let info = &infos[usize::from(op >> 6)];
        let addr: IpAddr = info.addr;
        now += Duration::from_millis(100);
        match op & 0x3f {
            0 => rib.peer_down(addr, now, &mut out),
            1 => {
                // The peer thread says that a session is down before another comes up.
                rib.peer_down(addr, now, &mut out);
                rib.peer_up(info.clone(), now, &mut out);
            }
            2 => {
                let f = families();
                let n = rest.first().map_or(0, |b| usize::from(*b));
                rib.refresh(addr, f[n % f.len()], now, &mut out);
            }
            3 => rib.flush(now, &mut out),
            _ => {
                let Some((len, after)) = rest.split_at_checked(2) else {
                    break;
                };
                let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
                let (body, after) = after.split_at(len.min(after.len()));
                rest = after;
                match UpdateMessage::decode(body, &context(info.kind)) {
                    Ok(update) => rib.update(addr, &update, now, &mut out),
                    // The session ends (RFC 4271 §6.3).
                    Err(_) => rib.peer_down(addr, now, &mut out),
                }
            }
        }
        sent(&out, &infos);
        out.clear();
    }
    for info in &infos {
        rib.peer_down(info.addr, now, &mut out);
    }
    for f in families() {
        assert_eq!(rib.loc_rib(f).count(), 0, "{f:?}");
    }
    assert_eq!(rib.routes_held(), 0);
}
