//! How long a RIB takes to converge, and what it costs to hold, with several
//! full tables: a peer comes up, the routes behind the best ones are put in order once things are
//! calm, single routes change, the peer that is best
//! for its share of the destinations goes down. `BGPFC_BENCH_ROUTES` (1000000)
//! and `BGPFC_BENCH_PEERS` (9) say how many, and `BGPFC_BENCH_MIXED=1` has the
//! prefixes of a path lie anywhere, as they do in the Internet, and not one after
//! the other. `BGPFC_BENCH_V6=1` has them be IPv6 ones, and `BGPFC_BENCH_PER_PATH` (6)
//! says how many come in one UPDATE. `BGPFC_BENCH_OWN_ORDER=1` has each peer send its paths in an
//! order of its own. Std only: criterion would build the tables anew for each
//! sample.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use bgpfc_rib::{Output, PeerInfo, Rib, Sink};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::community::Community;
use bgpfc_wire::mp::{MpReach, NextHop};
use bgpfc_wire::nlri::Objects;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::{DecodedUpdate, PeerKind, UpdateMessage};

/// What the tables are like.
#[derive(Clone, Copy)]
struct Shape {
    routes: u32,
    /// Prefixes that share a path, and come in one UPDATE.
    per_path: u32,
    mixed: bool,
    v6: bool,
}

/// Prefix number `n`: a /24 or a /48, the next one after that of `n - 1` unless they
/// are mixed.
fn prefix(n: u32, Shape { mixed, v6, .. }: Shape) -> Prefix {
    // Each step makes each of 2^21 numbers another one of them.
    let n = if mixed {
        (0..3).fold(n, |n, _| {
            let n = (n ^ n >> 11).wrapping_mul(0x9e37_79b1) & 0x1f_ffff;
            n ^ n >> 9
        })
    } else {
        n
    };
    if v6 {
        return Prefix::V6 {
            addr: Ipv6Addr::from_bits((0x2001_0000_0000 + u128::from(n)) << 80),
            len: 48,
        };
    }
    Prefix::V4 {
        addr: Ipv4Addr::from(0x0100_0000 + (n << 8)),
        len: 24,
    }
}

fn peer(i: u8, v6: bool) -> PeerInfo {
    let family = if v6 {
        AddressFamily::IPV6_UNICAST
    } else {
        AddressFamily::IPV4_UNICAST
    };
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)),
        local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
        remote_as: Asn(65_000 + u32::from(i)),
        router_id: RouterId::new(u32::from(i)).unwrap(),
        kind: PeerKind::External,
        families: vec![family],
        receive_families: vec![family],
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
fn update(i: u8, peers: u8, set: u32, shape: Shape) -> DecodedUpdate {
    let first = set * shape.per_path;
    let mut path = vec![Asn(65_000 + u32::from(i))];
    let longer = u32::from(i) != 1 + set % u32::from(peers);
    path.extend((0..3 + u32::from(longer)).map(|k| Asn(200_000 + (set * 7 + k) % 80_000)));
    let prefixes = (first..(first + shape.per_path).min(shape.routes)).map(|n| prefix(n, shape));
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath::sequence(&path)),
        PathAttribute::Communities(vec![Community(set), Community(set + 1)]),
    ];
    let mut message = UpdateMessage::default();
    if shape.v6 {
        message.mp_reach = Some(MpReach {
            family: AddressFamily::IPV6_UNICAST,
            next_hop: NextHop::Ipv6 {
                global: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i.into()),
                link_local: None,
            },
            nlri: prefixes.collect(),
            objects: Objects::default(),
        });
    } else {
        attributes.push(PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, i)));
        message.nlri = prefixes.collect();
    }
    message.attributes = attributes;
    DecodedUpdate {
        message,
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

/// How far apart in the table two paths are that peer `i` sends one after the other, with
/// `sets` of them: no factor of that many, so that it comes to each.
fn own_step(i: u8, sets: u32) -> u32 {
    let is_coprime = |a: u32| {
        let (mut a, mut b) = (a, sets);
        while b != 0 {
            (a, b) = (b, a % b);
        }
        a == 1
    };
    (7919 * u32::from(i)..=u32::MAX)
        .find(|a| is_coprime(*a))
        .unwrap_or(1)
}

/// Have the RIB do all that it leaves for when things are calm, and say how long that takes.
fn settle(rib: &mut Rib, told: &mut Told) {
    let (mut spent, mut longest, mut pages) = (Duration::ZERO, Duration::ZERO, 0);
    while let Some(at) = rib.next_deadline() {
        let start = Instant::now();
        rib.flush(at, told);
        let took = start.elapsed();
        (spent, longest, pages) = (spent + took, longest.max(took), pages + 1);
    }
    println!(
        "routes in order: {:7.1} ms, {pages} pages, {:5.2} ms for one at most",
        spent.as_secs_f64() * 1e3,
        longest.as_secs_f64() * 1e3,
    );
}

fn main() {
    let routes = setting("BGPFC_BENCH_ROUTES", 1_000_000);
    let peers = u8::try_from(setting("BGPFC_BENCH_PEERS", 9)).unwrap_or(9);
    let mixed = setting("BGPFC_BENCH_MIXED", 0) != 0;
    let v6 = setting("BGPFC_BENCH_V6", 0) != 0;
    // About what the Internet has.
    let per_path = setting("BGPFC_BENCH_PER_PATH", 6).max(1);
    let own_order = setting("BGPFC_BENCH_OWN_ORDER", 0) != 0;
    let shape = Shape {
        routes,
        per_path,
        mixed,
        v6,
    };
    assert!(!mixed || routes + per_path <= 1 << 21, "each prefix once");
    let sets = routes.div_ceil(per_path);
    let now = Instant::now();
    let mut rib = Rib::new(Asn(64_500));
    let mut told = Told::default();
    let before = resident();
    for i in 1..=peers {
        // Only the RIB's part is timed, not the making of the messages.
        let (mut spent, mut longest) = (Duration::ZERO, Duration::ZERO);
        rib.peer_up(peer(i, v6), now, &mut told);
        let step = if own_order { own_step(i, sets) } else { 1 };
        for from in (0..sets).step_by(1024) {
            let part: Vec<DecodedUpdate> = (from..(from + 1024).min(sets))
                .map(|n| {
                    // invariant: less than `sets`.
                    let set = u64::from(n) * u64::from(step) % u64::from(sets);
                    update(i, peers, u32::try_from(set).unwrap(), shape)
                })
                .collect();
            let start = Instant::now();
            let mut at = start;
            for u in &part {
                rib.update(peer(i, v6).addr, u, now, &mut told);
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
    let trimmed = || {
        bgpfc_sys::give_back_free_memory();
        mib(resident().saturating_sub(before))
    };
    println!("once calm: 0 ms, {:6.1} MiB resident", trimmed());
    settle(&mut rib, &mut told);
    // One UPDATE at a time, of one route.
    let changes: Vec<DecodedUpdate> = (0..100_000)
        .map(|k| {
            let set = k * 97 % sets;
            let more = Shape {
                routes: routes + per_path,
                ..shape
            };
            let mut u = update(1, peers, set + 1, more);
            let one = vec![prefix(set * shape.per_path, shape)];
            match &mut u.message.mp_reach {
                Some(mp) => mp.nlri = one,
                None => u.message.nlri = one,
            }
            u
        })
        .collect();
    let start = Instant::now();
    for u in &changes {
        rib.update(peer(1, v6).addr, u, now, &mut told);
    }
    println!(
        "one route: {:7.1} ns",
        start.elapsed().as_secs_f64() * 1e9 / 1e5
    );
    for i in 2..=peers {
        told = Told::default();
        let start = Instant::now();
        rib.peer_down(peer(i, v6).addr, now, &mut told);
        println!(
            "peer {i} down: {:7.1} ms, {:7.1} until the FIB has all {} routes, {} messages, {:6.1} MiB",
            start.elapsed().as_secs_f64() * 1e3,
            told.at.map_or(0.0, |at| (at - start).as_secs_f64() * 1e3),
            told.fib,
            told.messages,
            mib(resident().saturating_sub(before))
        );
        settle(&mut rib, &mut told);
        if i <= 5 {
            println!("calm after {i}: 0 ms, {:6.1} MiB resident", trimmed());
        }
    }
    black_box(&rib);
}
