//! What arrives on a link must never make an OSPF process panic, whatever its
//! version and whatever state it is in. Every packet that it sends in answer can be
//! read, every LSA in one has a good checksum, and it always has something to do
//! next, at the latest the next Hello.
//!
//! The input is an octet that says which version, what kind of link and whether the
//! process is in two areas, and then steps: an octet for how much time passes (times
//! 100 ms), one for the kind of packet, one with the length, and as much of it. Kind
//! 0 is a whole packet; 1 to 5 are the bodies of packets from a neighbor; 6 is one
//! LSA, as the two octets of its type, its Link State ID, its router, its age, its
//! sequence number and its body, for which the lengths and checksums are filled in.
//!
//! Shared by the fuzz target of this name and by the test that replays
//! `fuzz/seeds` (AGENTS.md §5).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use bgpfc_ospf::auth::Auth;
use bgpfc_ospf::config::{BACKBONE, InterfaceConfig};
use bgpfc_ospf::engine::{ALL_ROUTERS_V4, ALL_ROUTERS_V6};
use bgpfc_ospf::lsa::{LsType, Lsa, LsaHeader, LsaKey};
use bgpfc_ospf::packet::{Body, Frame, Header, encode};
use bgpfc_ospf::{
    AreaConfig, Config, End, External, Kind, Manner, Ospf, Output, Restart, Role, Statics, Version,
};
use bgpfc_wire::types::Afi;

const US: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const NEIGHBOR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

fn interface(
    version: Version,
    afi: Afi,
    index: u32,
    area: Ipv4Addr,
    kind: Kind,
) -> InterfaceConfig {
    let v4: IpAddr = Ipv4Addr::from(0xc000_0201 + (index << 8)).into();
    let v6: IpAddr = "fe80::1".parse().expect("an address");
    let addresses = match afi {
        Afi::Ipv4 => vec![(v4, 24)],
        _ => vec![("2001:db8::1".parse().expect("an address"), 64)],
    };
    InterfaceConfig {
        index,
        name: String::new(),
        instance: instance(version, afi),
        area,
        kind,
        has_link: true,
        cost: 10,
        hello: 10,
        dead: 40,
        wait: 40,
        retransmit: 5,
        delay: 1,
        priority: 1,
        auth: Auth::None,
        mtu: 1500,
        longest: 1500,
        ignore_mtu: true,
        source: if version == Version::V2 { v4 } else { v6 },
        addresses,
        mask: 24,
        end: End::Address,
        everybody: None,
        no_link_lsa: false,
        statics: Statics::default(),
    }
}

/// The first Instance ID of the family (RFC 5838 §2.1).
fn instance(version: Version, afi: Afi) -> u8 {
    match (version, afi) {
        (Version::V3, Afi::Ipv4) => 64,
        _ => 0,
    }
}

/// Look at what the process put out.
fn watch(version: Version, out: &mut Vec<Output>) {
    for o in out.drain(..) {
        if let Output::Send { packet, .. } = o {
            let frame = Frame::read(version, &packet).expect("a header");
            assert!(version == Version::V3 || frame.is_intact());
            if let Body::Update(lsas) = frame.body().expect("a body") {
                assert!(lsas.iter().all(Lsa::is_intact));
            }
        }
    }
}

/// The LSA that `data` stands for.
fn lsa(version: Version, data: &[u8]) -> Option<Lsa> {
    let (head, body) = data.split_first_chunk::<16>()?;
    let word = |at: usize| u32::from_be_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
    let header = LsaHeader {
        age: u16::from_be_bytes([head[10], head[11]]),
        options: 2,
        key: LsaKey::new(
            LsType(u16::from_be_bytes([head[0], head[1]])),
            word(2),
            word(6).into(),
        ),
        sequence: word(12).cast_signed(),
        checksum: 0,
        len: 0,
    };
    Some(Lsa::build(version, header, body))
}

/// The packet that a step stands for.
fn packet((version, instance, from): (Version, u8, IpAddr), kind: u8, step: &[u8]) -> Vec<u8> {
    if kind == 0 {
        return step.to_vec();
    }
    let header = Header {
        version,
        kind,
        router: NEIGHBOR,
        area: BACKBONE,
        instance,
    };
    let lsas = lsa(version, step).filter(|_| kind == 6);
    let mut packet = encode(header, &Body::Update(lsas.into_iter().collect()));
    if kind != 6 {
        packet.truncate(Header::size(version));
        packet[1] = kind;
        packet.extend_from_slice(step);
        let len = u16::try_from(packet.len()).expect("at most 24 and 255 octets");
        packet[2..4].copy_from_slice(&len.to_be_bytes());
    }
    Auth::None.sign(version, &mut packet, (from, 0), 1);
    packet
}

pub(crate) fn check(data: &[u8]) {
    let Some((which, mut rest)) = data.split_first() else {
        return;
    };
    let (version, afi) = match which & 3 {
        0 | 1 => (Version::V2, Afi::Ipv4),
        2 => (Version::V3, Afi::Ipv6),
        _ => (Version::V3, Afi::Ipv4),
    };
    let kind = if which & 4 == 0 {
        Kind::PointToPoint
    } else {
        Kind::Broadcast
    };
    let mut areas = BTreeMap::from([(BACKBONE, AreaConfig::default())]);
    if which & 8 != 0 {
        areas.insert(US, AreaConfig::default());
    }
    let instance = instance(version, afi);
    let config = Config {
        version,
        afi,
        router: US,
        areas,
        max_paths: 4,
        stub_router: false,
        manner: Manner::Rfc,
        rfc1583: false,
        restart: Restart::Helps,
        role: Role::ProviderEdge,
        merge_externals: true,
    };
    let mut now = Instant::now();
    let mut ospf = Ospf::new(config, now, 1);
    let mut out = Vec::new();
    ospf.interface_up(interface(version, afi, 1, BACKBONE, kind), now, &mut out);
    if which & 8 != 0 {
        ospf.interface_up(interface(version, afi, 2, US, kind), now, &mut out);
    }
    let external = External {
        type_2: true,
        metric: 20,
        tag: 1,
        forward: None,
    };
    let prefix = match afi {
        Afi::Ipv4 => "203.0.113.1".parse::<IpAddr>(),
        _ => "2001:db8:1::1".parse(),
    };
    let prefix = bgpfc_wire::prefix::Prefix::host(prefix.expect("an address"));
    ospf.set_external(prefix, Some(external), now);
    let (from, to): (IpAddr, IpAddr) = match version {
        Version::V2 => ([192, 0, 3, 2].into(), ALL_ROUTERS_V4.into()),
        Version::V3 => (
            "fe80::2".parse().expect("an address"),
            ALL_ROUTERS_V6.into(),
        ),
    };
    while let [time, kind, len, more @ ..] = rest {
        let (step, after) = more.split_at(usize::from(*len).min(more.len()));
        rest = after;
        let end = now + Duration::from_millis(100) * u32::from(*time);
        while let Some(at) = ospf.deadline().filter(|at| *at <= end) {
            now = now.max(at);
            ospf.tick(now, &mut out);
            watch(version, &mut out);
        }
        now = end;
        let packet = packet((version, instance, from), *kind, step);
        ospf.receive(1, (from, to), &packet, now, &mut out);
        watch(version, &mut out);
        let next = ospf.deadline().expect("a hello to come");
        assert!(next <= now + Duration::from_secs(10));
        // What it shows of itself can be shown.
        assert_eq!(ospf.table().iter().count(), ospf.table().len());
        let _ = ospf
            .database(now)
            .map(|(_, h, _)| h.key.to_string().len())
            .sum::<usize>();
    }
}
