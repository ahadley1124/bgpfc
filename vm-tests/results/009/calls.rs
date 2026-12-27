//! What one operation of the RIB costs, for a tool that counts (callgrind): `CALLS_OP` says which,
//! done to `CALLS_M` destinations of `CALLS_N`, which `CALLS_R` neighbors have each. Only what
//! `measured` calls is to be counted.
#![allow(missing_docs)]

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use bgpfc_rib::nexthop::{KernelChange, KernelRoute, KernelUpdate, OnLink, Via};
use bgpfc_rib::{AttrSet, Imported, Output, PeerInfo, Policies, Rib, Sink, Verdict};
use bgpfc_rpki::RovState;
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::community::Community;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::{DecodedUpdate, PeerKind, UpdateMessage};

fn prefix(n: u32) -> Prefix {
    let n = (0..3).fold(n, |n, _| {
        let n = (n ^ n >> 11).wrapping_mul(0x9e37_79b1) & 0x1f_ffff;
        n ^ n >> 9
    });
    Prefix::V4 {
        addr: Ipv4Addr::from(0x0100_0000 + (n << 8)),
        len: 24,
    }
}

fn peer(i: u16) -> PeerInfo {
    let family = AddressFamily::IPV4_UNICAST;
    let [hi, lo] = i.to_be_bytes();
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: IpAddr::V4(Ipv4Addr::new(10, 0, hi, lo)),
        local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 255, 254)),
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

struct Simple {
    alike: bool,
    pref: Option<u32>,
}
impl Policies for Simple {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        a: &AttrSet,
        _: RovState,
    ) -> Imported {
        let Some(pref) = self.pref else {
            return Verdict::Accept.into();
        };
        let mut a = a.unpack();
        a.local_pref = Some(pref);
        Verdict::Modified(a.into()).into()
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
    fn exports_alike(&self, _: &PeerInfo, _: &PeerInfo) -> bool {
        self.alike
    }
}

/// UPDATEs of `per` prefixes each from peer `i`, for the prefixes below `n`, with a path `len` long.
fn table(i: u16, n: u32, per: u32, len: u32, tag: u32) -> Vec<DecodedUpdate> {
    (0..n.div_ceil(per))
        .map(|set| {
            let mut path = vec![Asn(65_000 + u32::from(i))];
            path.extend((1..len).map(|k| Asn(200_000 + (set * 7 + k) % 80_000)));
            let [hi, lo] = i.to_be_bytes();
            let message = UpdateMessage {
                attributes: vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath::sequence(&path)),
                    PathAttribute::Communities(vec![Community(set), Community(set + 1 + tag)]),
                    PathAttribute::NextHop(Ipv4Addr::new(10, 0, hi, lo)),
                ],
                nlri: (set * per..((set + 1) * per).min(n)).map(prefix).collect(),
                ..Default::default()
            };
            DecodedUpdate {
                message,
                ..Default::default()
            }
        })
        .collect()
}

fn withdrawn(n: u32, per: u32) -> Vec<DecodedUpdate> {
    (0..n.div_ceil(per))
        .map(|set| DecodedUpdate {
            message: UpdateMessage {
                withdrawn: (set * per..((set + 1) * per).min(n)).map(prefix).collect(),
                ..Default::default()
            },
            ..Default::default()
        })
        .collect()
}

#[derive(Default)]
struct Told {
    fib: usize,
    sent: usize,
}
impl Sink for Told {
    fn put(&mut self, o: Output) {
        match o {
            Output::Fib(_) => self.fib += 1,
            Output::Send { messages, .. } | Output::SendAll { messages, .. } => {
                self.sent += messages.len()
            }
            _ => {}
        }
    }
}

fn setting(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[inline(never)]
fn measured(f: &mut dyn FnMut()) {
    f();
    black_box(());
}

fn timed(f: &mut dyn FnMut()) {
    let start = Instant::now();
    measured(f);
    println!("us={}", start.elapsed().as_micros());
}

fn route(p: Prefix, gateway: Option<IpAddr>) -> KernelRoute {
    KernelRoute {
        is_shared: false,
        protocol: 4,
        prefix: p,
        metric: 0,
        via: Via::Unicast {
            gateway,
            oif: 2,
            onlink: false,
            labels: Default::default(),
        },
    }
}

fn main() {
    let op = std::env::var("CALLS_OP").unwrap_or_default();
    let (n, m) = (setting("CALLS_N", 10_000), setting("CALLS_M", 3_000));
    let (r, listeners) = (setting("CALLS_R", 2), setting("CALLS_L", 2));
    let per = setting("CALLS_PER", 6);
    let alike = setting("CALLS_ALIKE", 1) != 0;
    let now = Instant::now();
    let mut rib = Rib::with_policies(Asn(64_500), Box::new(Simple { alike, pref: None }));
    let mut out = Told::default();
    if op.starts_with("kernel") {
        let net: Prefix = "10.0.0.0/16".parse().unwrap();
        rib.kernel(
            KernelUpdate::Table {
                routes: vec![route(net, None)],
                links: vec![(2, "eth0".into())],
                addresses: vec![],
                link_locals: vec![],
                networks: Vec::<OnLink>::new(),
            },
            now,
            &mut out,
        );
    }
    let r16 = u16::try_from(r).unwrap();
    for i in 1..=r16 + u16::try_from(listeners).unwrap() {
        rib.peer_up(peer(i), now, &mut out);
    }
    for i in 1..=r16 {
        for u in table(i, n, per, 4 + u32::from(i), 0) {
            rib.update(peer(i).addr, &u, now, &mut out);
        }
    }
    let x = peer(60_000);
    let up = !matches!(op.as_str(), "up");
    if up {
        rib.peer_up(x.clone(), now, &mut out);
    }
    let (long, short, other) = (
        table(60_000, m, per, 60, 0),
        table(60_000, m, per, 2, 0),
        table(60_000, m, per, 2, 9),
    );
    let gone = withdrawn(m, per);
    let mut ready = |rib: &mut Rib, all: &[DecodedUpdate]| {
        for u in all {
            rib.update(x.addr, u, now, &mut out);
        }
    };
    match op.as_str() {
        "same" | "attrs" | "gone_best" | "down" => ready(&mut rib, &short),
        "gone_behind" | "down_behind" => ready(&mut rib, &long),
        _ => {}
    }
    let mut out = Told::default();
    let mut all = |rib: &mut Rib, all: &[DecodedUpdate], out: &mut Told| {
        for u in all {
            rib.update(x.addr, u, now, out);
        }
    };
    let done = match op.as_str() {
        "new" => {
            // Destinations that nobody has yet.
            let fresh: Vec<DecodedUpdate> =
                table(60_000, n + m, per, 2, 0).split_off((n / per + 1) as usize);
            timed(&mut || all(&mut rib, &fresh, &mut out));
            fresh.iter().map(|u| u.message.nlri.len() as u32).sum()
        }
        "behind" => {
            timed(&mut || all(&mut rib, &long, &mut out));
            m
        }
        "better" => {
            timed(&mut || all(&mut rib, &short, &mut out));
            m
        }
        "same" => {
            timed(&mut || all(&mut rib, &short, &mut out));
            m
        }
        "attrs" => {
            timed(&mut || all(&mut rib, &other, &mut out));
            m
        }
        "gone_best" | "gone_behind" => {
            timed(&mut || all(&mut rib, &gone, &mut out));
            m
        }
        "down" | "down_behind" => {
            timed(&mut || rib.peer_down(x.addr, now, &mut out));
            m
        }
        "up" => {
            timed(&mut || rib.peer_up(x.clone(), now, &mut out));
            n
        }
        "flush" => {
            timed(&mut || {
                for _ in 0..1000 {
                    rib.flush(now, &mut out);
                }
            });
            1000
        }
        "deadline" => {
            timed(&mut || {
                for _ in 0..1000 {
                    black_box(rib.next_deadline());
                }
            });
            1000
        }
        "stats" => {
            timed(&mut || {
                for _ in 0..1000 {
                    black_box(rib.peer_stats(peer(1).addr));
                }
            });
            1000
        }
        "totals" => {
            timed(&mut || {
                for _ in 0..1000 {
                    black_box(rib.totals(AddressFamily::IPV4_UNICAST));
                }
            });
            1000
        }
        "reload_import" => {
            timed(&mut || {
                rib.set_policies(
                    Box::new(Simple {
                        alike,
                        pref: Some(200),
                    }),
                    &[],
                    now,
                    &mut out,
                );
                rib.reimport(&[peer(1).addr], now, &mut out);
            });
            n
        }
        "reload_export" => {
            let to: Vec<IpAddr> = vec![peer(r16 + 1).addr];
            timed(&mut || {
                rib.set_policies(Box::new(Simple { alike, pref: None }), &to, now, &mut out)
            });
            n
        }
        "kernel_hop" => {
            // Another way to the neighbor whose routes are the best.
            let c = KernelChange::Route(route(
                Prefix::new(peer(1).addr, 32).unwrap(),
                Some(peer(60_001).addr),
            ));
            timed(&mut || rib.kernel(KernelUpdate::Changes(vec![c.clone()]), now, &mut out));
            n
        }
        "kernel_other" => {
            let c: Vec<_> = (0..1000u32)
                .map(|k| {
                    KernelChange::Route(route(
                        Prefix::new(Ipv4Addr::from(0xac10_0000 + k * 256).into(), 24).unwrap(),
                        Some(peer(60_001).addr),
                    ))
                })
                .collect();
            timed(&mut || {
                for c in &c {
                    rib.kernel(KernelUpdate::Changes(vec![c.clone()]), now, &mut out);
                }
            });
            1000
        }
        _ => panic!("CALLS_OP"),
    };
    println!("done={done} fib={} sent={}", out.fib, out.sent);
}
