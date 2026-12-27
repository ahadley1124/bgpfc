//! What one of each thing that a RIB does takes in a table of a given size, for
//! `scripts/calls.py`, which counts the instructions, calls and allocations with valgrind: what
//! is O(1) takes as many whatever the size is. `BGPFC_BENCH_ROUTES` (50000) says how many
//! destinations there are; each of `BGPFC_BENCH_PEERS` (3) peers has a route to every one, and one
//! more is told of them.
//!
//! Each thing is done as often as the line says that comes before it, once a line has come back.

use std::hint::black_box;
use std::io::{BufRead, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bgpfc_rib::{AttrSet, Imported, Output, PeerInfo, Policies, Rib, Sink, Verdict};
use bgpfc_rpki::{AffectedPrefixes, RovState, ValidationChange, ValidationSource, Vrp, VrpSet};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::community::Community;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::{DecodedUpdate, PeerKind, UpdateMessage};

/// How often each thing is done.
const TIMES: u32 = 1000;
/// Prefixes that share a path.
const PER_PATH: u32 = 6;
const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

fn addr(i: u8) -> IpAddr {
    Ipv4Addr::new(10, 0, 0, i).into()
}

fn peer(i: u8) -> PeerInfo {
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: addr(i),
        local_addr: addr(254),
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
        add_path_send: Vec::new(),
        role: None,
        restart: None,
        enhanced_refresh: None,
        reflector: None,
        options: bgpfc_rib::SessionOptions::default(),
    }
}

fn prefix(n: u32) -> Prefix {
    Prefix::V4 {
        addr: Ipv4Addr::from(0x0100_0000 + (n << 8)),
        len: 24,
    }
}

/// An UPDATE of peer `i` for `prefixes`, with a path of `longer` more ASes than the least and
/// one that is that of `set`.
fn update(i: u8, prefixes: Vec<Prefix>, set: u32, longer: u32) -> DecodedUpdate {
    let mut path = vec![Asn(65_000 + u32::from(i))];
    path.extend((0..3 + longer).map(|k| Asn(200_000 + (set * 7 + k) % 80_000)));
    let message = UpdateMessage {
        nlri: prefixes,
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::sequence(&path)),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, i)),
            PathAttribute::Communities(vec![Community(set), Community(set + 1)]),
        ],
        ..UpdateMessage::default()
    };
    DecodedUpdate {
        message,
        ..DecodedUpdate::default()
    }
}

fn withdrawal(prefix: Prefix) -> DecodedUpdate {
    let message = UpdateMessage {
        withdrawn: vec![prefix],
        ..UpdateMessage::default()
    };
    DecodedUpdate {
        message,
        ..DecodedUpdate::default()
    }
}

/// Import policy that gives every route one more community.
struct Marking(u32);

impl Policies for Marking {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> Imported {
        let mut a = attrs.unpack();
        let mut all = a.communities.to_vec();
        all.push(Community(self.0));
        all.sort_unstable();
        a.communities = all.into();
        Verdict::Modified(a.into()).into()
    }

    /// It does the same to all with the same attributes, as most policies do.
    fn import_next(
        &self,
        route: (&PeerInfo, AddressFamily, Prefix),
        attrs: &AttrSet,
        rov: RovState,
        last: &mut Option<usize>,
    ) -> (Option<Verdict>, Option<RovState>, bool) {
        if last.replace(0).is_some() {
            return (None, None, false);
        }
        let (peer, family, prefix) = route;
        let made = self.import(peer, family, prefix, attrs, rov);
        (Some(made.verdict), made.rov, false)
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Verdict {
        Verdict::Accept
    }
}

struct Nowhere;

impl Sink for Nowhere {
    fn put(&mut self, output: Output) {
        black_box(output);
    }
}

/// The path of peer `i` for `set`: that of the first is the shortest, and that of the last the
/// longest.
fn longer(i: u8) -> u32 {
    u32::from(i) - 1
}

fn give(rib: &mut Rib, i: u8, all: &[DecodedUpdate], now: Instant) {
    for u in all {
        rib.update(addr(i), u, now, &mut Nowhere);
    }
}

/// Say what is done next and how often, and wait until it is to be.
fn next(what: &str, times: u32) {
    println!("{what}: {times}");
    let _ = std::io::stdout().flush();
    let _ = std::io::stdin().lock().read_line(&mut String::new());
}

fn setting(name: &str, default: u32) -> u32 {
    let set = std::env::var(name).ok().and_then(|v| v.parse().ok());
    set.unwrap_or(default)
}

/// `n` of them all over the table, the same whatever its size.
fn some(routes: u32, offset: u32) -> Vec<u32> {
    let sets = routes / PER_PATH;
    let step = sets / TIMES;
    (0..TIMES)
        .map(|k| (k * step + offset % step) * PER_PATH + offset % PER_PATH)
        .collect()
}

/// Every route goes through another import policy, twice: first it was changed by none.
fn import_again(rib: &mut Rib, peers: u8, routes: u32, now: Instant) {
    let all: Vec<IpAddr> = (1..=peers).map(addr).collect();
    for (what, mark) in [
        ("import policy marks", 0xfa00_0001),
        ("and marks otherwise", 0xfa00_0002),
    ] {
        next(what, routes * u32::from(peers));
        rib.set_policies(Box::new(Marking(mark)), &[], now, &mut Nowhere);
        rib.reimport(&all, now, &mut Nowhere);
        while rib.is_importing() {
            rib.import_more(now, &mut Nowhere);
        }
    }
}

fn main() {
    let routes = setting("BGPFC_BENCH_ROUTES", 50_000).max(10 * TIMES * PER_PATH);
    let now = Instant::now();
    let mut rib = Rib::new(Asn(64_500));
    rib.set_page(256);
    let peers = u8::try_from(setting("BGPFC_BENCH_PEERS", 3).clamp(3, 99)).unwrap_or(3);
    for i in 1..=peers + 1 {
        rib.peer_up(peer(i), now, &mut Nowhere);
    }
    for i in 1..=peers {
        for set in 0..routes / PER_PATH {
            let these = (set * PER_PATH..(set + 1) * PER_PATH).map(prefix).collect();
            rib.update(
                addr(i),
                &update(i, these, set, longer(i)),
                now,
                &mut Nowhere,
            );
        }
    }
    let one = |i: u8, n: u32, set: u32, more: u32| update(i, vec![prefix(n)], set, more);
    let each = |i: u8, offset: u32, change: u32| -> Vec<DecodedUpdate> {
        let all = some(routes, offset).into_iter();
        all.map(|n| one(i, n, n / PER_PATH + change, longer(i)))
            .collect()
    };
    let gone = |offset| -> Vec<DecodedUpdate> {
        let all = some(routes, offset).into_iter();
        all.map(|n| withdrawal(prefix(n))).collect()
    };
    let new: Vec<_> = (0..TIMES).map(|k| one(1, routes + 100 + k, k, 0)).collect();
    let (same, behind, best) = (each(1, 0, 0), each(3, 1, 1), each(1, 2, 1));
    let (first, other) = (gone(3), gone(4));
    let last: Vec<_> = (0..TIMES)
        .map(|k| withdrawal(prefix(routes + 100 + k)))
        .collect();
    let of: Vec<Prefix> = some(routes, 5).into_iter().map(prefix).collect();
    // One for every second destination, that its routes agree with but for the AS.
    let vrp = |n: u32| Vrp::new(prefix(n), 24, Asn(64_999)).unwrap();
    let mut vrps: Arc<VrpSet> = Arc::new((0..routes).step_by(2).map(vrp).collect());
    // The first of them has every route validated.
    rib.validation_changed(
        ValidationChange {
            source: Arc::clone(&vrps) as Arc<dyn ValidationSource>,
            affected: AffectedPrefixes::All,
            aspa: false,
            keys: false,
        },
        now,
        &mut Nowhere,
    );
    while rib.is_importing() {
        rib.import_more(now, &mut Nowhere);
    }
    for (what, i, all) in [
        ("new destination", 1, new),
        ("same again", 1, same),
        ("behind the best", 3, behind),
        ("best changes", 1, best),
        ("best withdrawn", 1, first),
        ("another withdrawn", 3, other),
        ("only one withdrawn", 1, last),
    ] {
        next(what, TIMES);
        give(&mut rib, i, &all, now);
    }
    next("routes of a destination", TIMES);
    for p in &of {
        black_box(rib.candidates(V4, *p));
    }
    next("longest match", TIMES);
    for p in &of {
        black_box(rib.longest_match(V4, *p));
    }
    next("one VRP changes", 100);
    for k in 0..100 {
        // As the RTR client does it: the set from before is in use until this one is.
        let vrp = vrp(k * 2 * PER_PATH + 1);
        let mut new = VrpSet::clone(&vrps);
        new.insert(vrp);
        vrps = Arc::new(new);
        let change = ValidationChange {
            source: Arc::clone(&vrps) as Arc<dyn ValidationSource>,
            affected: AffectedPrefixes::from_vrps([vrp]),
            aspa: false,
            keys: false,
        };
        rib.validation_changed(change, now, &mut Nowhere);
    }
    next("counts of a neighbor", TIMES);
    for _ in 0..TIMES {
        black_box((rib.peer_stats(addr(1)), rib.totals(V4), rib.next_deadline()));
    }
    // It has no route, and is told of a page.
    next("empty neighbor up", 10);
    for i in 101..111 {
        rib.peer_up(peer(i), now, &mut Nowhere);
    }
    next("and down", 10);
    for i in 101..111 {
        rib.peer_down(addr(i), now, &mut Nowhere);
    }
    import_again(&mut rib, peers, routes, now);
    next("end", 1);
    black_box(&rib);
}
