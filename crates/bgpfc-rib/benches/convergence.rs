//! How long a RIB takes to converge, and what it costs to hold, with several
//! full tables: a peer comes up, single routes change, the peer that is best
//! for its share of the destinations goes down. `BGPFC_BENCH_ROUTES` (1000000)
//! and `BGPFC_BENCH_PEERS` (9) say how many, and `BGPFC_BENCH_MIXED=1` has the
//! prefixes of a path lie anywhere, as they do in the Internet, and not one after
//! the other. Std only: criterion would build the tables anew for each sample.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use bgpfc_rib::{Output, PeerInfo, Rib, Sink};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::community::Community;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::{DecodedUpdate, PeerKind, UpdateMessage};

/// Prefixes that share a path, about what the Internet has.
const PER_PATH: u32 = 6;

/// Prefix number `n`: a /24, the next one after that of `n - 1` unless they are
/// `mixed`.
fn prefix(n: u32, mixed: bool) -> Prefix {
    // Each step makes each of 2^21 numbers another one of them.
    let n = if mixed {
        (0..3).fold(n, |n, _| {
            let n = (n ^ n >> 11).wrapping_mul(0x9e37_79b1) & 0x1f_ffff;
            n ^ n >> 9
        })
    } else {
        n
    };
    Prefix::V4 {
        addr: Ipv4Addr::from(0x0100_0000 + (n << 8)),
        len: 24,
    }
}

fn peer(i: u8) -> PeerInfo {
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)),
        local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
        remote_as: Asn(65_000 + u32::from(i)),
        router_id: RouterId::new(u32::from(i)).unwrap(),
        kind: PeerKind::External,
        families: vec![AddressFamily::IPV4_UNICAST],
        receive_families: vec![AddressFamily::IPV4_UNICAST],
        four_octet_as: true,
        extended_messages: false,
        route_refresh: true,
        extended_next_hop: Vec::new(),
        advertisement_interval: Duration::ZERO,
        prefix_limits: Vec::new(),
        add_path_receive: Vec::new(),
        add_path_send: Vec::new(),
        role: None,
        restart: None,
        enhanced_refresh: None,
        reflector: None,
        options: bgpfc_rib::SessionOptions::default(),
    }
}

/// The part of peer `i`'s table that has path number `set`. Its paths are
/// shortest for every `peers`th set.
fn update(i: u8, peers: u8, set: u32, (routes, mixed): (u32, bool)) -> DecodedUpdate {
    let first = set * PER_PATH;
    let mut path = vec![Asn(65_000 + u32::from(i))];
    let longer = u32::from(i) != 1 + set % u32::from(peers);
    path.extend((0..3 + u32::from(longer)).map(|k| Asn(200_000 + (set * 7 + k) % 80_000)));
    DecodedUpdate {
        message: UpdateMessage {
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::sequence(&path)),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, i)),
                PathAttribute::Communities(vec![Community(set), Community(set + 1)]),
            ],
            nlri: (first..(first + PER_PATH).min(routes))
                .map(|n| prefix(n, mixed))
                .collect(),
            ..UpdateMessage::default()
        },
        treated_as_withdraw: None,
        discarded: Vec::new(),
        disabled: Vec::new(),
    }
}

/// Counts what the FIB is told; the rest is dropped as it comes.
#[derive(Default)]
struct Told {
    fib: usize,
    /// When the FIB was told last.
    at: Option<Instant>,
    messages: usize,
}

impl Sink for Told {
    fn put(&mut self, output: Output) {
        match output {
            Output::Fib(_) => {
                self.fib += 1;
                self.at = Some(Instant::now());
            }
            Output::Send { messages, .. } | Output::SendAll { messages, .. } => {
                self.messages += messages.len();
            }
            _ => {}
        }
    }
}

fn resident() -> usize {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let pages = statm
        .split(' ')
        .nth(1)
        .and_then(|n| n.parse::<usize>().ok());
    pages.unwrap_or(0) * 4096
}

fn mib(octets: usize) -> f64 {
    // Good enough for a report.
    u32::try_from(octets / 1024).map_or(f64::NAN, f64::from) / 1024.0
}

fn setting(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn main() {
    let routes = setting("BGPFC_BENCH_ROUTES", 1_000_000);
    let peers = u8::try_from(setting("BGPFC_BENCH_PEERS", 9)).unwrap_or(9);
    let mixed = setting("BGPFC_BENCH_MIXED", 0) != 0;
    assert!(!mixed || routes + PER_PATH <= 1 << 21, "each prefix once");
    let sets = routes.div_ceil(PER_PATH);
    let now = Instant::now();
    let mut rib = Rib::new(Asn(64_500));
    let mut told = Told::default();
    let before = resident();
    for i in 1..=peers {
        // Only the RIB's part is timed, not the making of the messages.
        let (mut spent, mut longest) = (Duration::ZERO, Duration::ZERO);
        rib.peer_up(peer(i), now, &mut told);
        for from in (0..sets).step_by(1024) {
            let part: Vec<DecodedUpdate> = (from..(from + 1024).min(sets))
                .map(|set| update(i, peers, set, (routes, mixed)))
                .collect();
            let start = Instant::now();
            let mut at = start;
            for u in &part {
                rib.update(peer(i).addr, u, now, &mut told);
                let done = Instant::now();
                longest = longest.max(done - at);
                at = done;
            }
            spent += at - start;
        }
        println!(
            "peer {i} up: {:7.1} ms, {:5.1} for one UPDATE at most, {:6.1} MiB resident",
            spent.as_secs_f64() * 1e3,
            longest.as_secs_f64() * 1e3,
            mib(resident().saturating_sub(before))
        );
    }
    // One UPDATE at a time, of one route.
    let changes: Vec<DecodedUpdate> = (0..100_000)
        .map(|k| {
            let set = k * 97 % sets;
            let mut u = update(1, peers, set + 1, (routes + PER_PATH, mixed));
            u.message.nlri = vec![prefix(set * PER_PATH, mixed)];
            u
        })
        .collect();
    let start = Instant::now();
    for u in &changes {
        rib.update(peer(1).addr, u, now, &mut told);
    }
    println!(
        "one route: {:7.1} ns",
        start.elapsed().as_secs_f64() * 1e9 / 1e5
    );
    for i in 2..=peers {
        told = Told::default();
        let start = Instant::now();
        rib.peer_down(peer(i).addr, now, &mut told);
        println!(
            "peer {i} down: {:7.1} ms, {:7.1} until the FIB has all {} routes, {} messages, {:6.1} MiB",
            start.elapsed().as_secs_f64() * 1e3,
            told.at.map_or(0.0, |at| (at - start).as_secs_f64() * 1e3),
            told.fib,
            told.messages,
            mib(resident().saturating_sub(before))
        );
    }
    black_box(&rib);
}
