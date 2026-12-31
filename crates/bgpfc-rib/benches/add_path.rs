//! What it takes to send several paths of each prefix to many peers (RFC 7911): the memory for
//! what each has been sent, and the time that a table and single changes take.
//! `BGPFC_BENCH_ROUTES` (100000) and `BGPFC_BENCH_RECEIVERS` (20) say how many prefixes and
//! receivers there are. Two peers have a path to each prefix.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use bgpfc_rib::{Output, PathLimit, PeerInfo, Rib, Sink};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::{DecodedUpdate, PeerKind, UpdateMessage};

const V4: AddressFamily = AddressFamily::IPV4_UNICAST;
/// Prefixes that share a path, and come in one UPDATE.
const PER_PATH: u32 = 6;

/// Drops all outputs.
struct Nobody;

impl Sink for Nobody {
    fn put(&mut self, _: Output) {}
}

fn peer(i: u8, receives: bool) -> PeerInfo {
    let all = vec![(V4, PathLimit::All)];
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)),
        local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
        remote_as: Asn(65_000 + u32::from(i)),
        router_id: RouterId::new(u32::from(i)).unwrap(),
        kind: PeerKind::External,
        families: vec![V4],
        receive_families: vec![V4],
        four_octet_as: true,
        extended_messages: false,
        route_refresh: true,
        extended_next_hop: Vec::new(),
        advertisement_interval: Duration::ZERO,
        prefix_limits: Vec::new(),
        add_path_receive: Vec::new(),
        add_path_send: if receives { all } else { Vec::new() },
        role: None,
        restart: None,
        enhanced_refresh: None,
        reflector: None,
        options: bgpfc_rib::SessionOptions::default(),
    }
}

/// Peer `i`'s path to the prefixes from number `first` up to `end`, `more` ASes longer.
fn update(i: u8, (first, end): (u32, u32), more: u32) -> DecodedUpdate {
    let mut path = vec![Asn(65_000 + u32::from(i))];
    path.extend((0..3 + more).map(|k| Asn(200_000 + (first * 7 + k) % 80_000)));
    let prefix = |n: u32| Prefix::V4 {
        addr: Ipv4Addr::from(0x0b00_0000 + (n << 8)),
        len: 24,
    };
    DecodedUpdate {
        message: UpdateMessage {
            nlri: (first..end).map(prefix).collect(),
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::sequence(&path)),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, i)),
            ],
            ..UpdateMessage::default()
        },
        ..DecodedUpdate::default()
    }
}

fn resident() -> f64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let pages = statm.split(' ').nth(1).and_then(|n| n.parse::<u32>().ok());
    f64::from(pages.unwrap_or(0)) / 256.0
}

fn setting(name: &str, default: u32) -> u32 {
    let value = std::env::var(name).ok().and_then(|v| v.parse().ok());
    value.unwrap_or(default)
}

fn main() {
    let routes = setting("BGPFC_BENCH_ROUTES", 100_000);
    let receivers = u8::try_from(setting("BGPFC_BENCH_RECEIVERS", 20)).unwrap_or(20);
    let now = Instant::now();
    let mut rib = Rib::new(Asn(65_000));
    for i in [1, 2] {
        rib.peer_up(peer(i, false), now, &mut Nobody);
        for first in (0..routes).step_by(PER_PATH as usize) {
            let part = (first, (first + PER_PATH).min(routes));
            rib.update(peer(i, false).addr, &update(i, part, 0), now, &mut Nobody);
        }
    }
    let before = resident();
    println!("{routes} prefixes with 2 paths: {before:.1} MiB resident");
    let start = Instant::now();
    for i in 0..receivers {
        rib.peer_up(peer(100 + i, true), now, &mut Nobody);
    }
    let took = start.elapsed().as_secs_f64() * 1e3 / f64::from(receivers);
    let after = resident();
    let each = (after - before) * f64::from(1 << 20) / f64::from(routes) / f64::from(receivers);
    println!("{receivers} receivers up: {took:.1} ms each, {after:.1} MiB resident");
    println!("for each receiver and prefix: {each:.1} octets");
    let changes = 5_000.min(routes);
    let start = Instant::now();
    for n in 0..changes {
        let change = update(1, (n, n + 1), 1);
        rib.update(peer(1, false).addr, &change, now, &mut Nobody);
    }
    let took = start.elapsed().as_secs_f64() * 1e6 / f64::from(changes);
    println!("one route changes: {took:.1} us for all receivers");
}
