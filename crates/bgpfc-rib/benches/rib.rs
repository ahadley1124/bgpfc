//! RIB insert and withdraw at scale (AGENTS.md §5, benches row), from one
//! peer and from two that send the same table, as a multi-homed network
//! has it, churn
//! under the RFC 4271 §9.2.1.1 advertisement interval, validating
//! routes again when the validation source changes (RFC 6811 §4), with the
//! routes held until the first data under `startup hold` too, and
//! importing a peer's routes again from the Adj-RIB-In when its import
//! policy changes (RFC 4271 §3), and a next hop that covers a full table
//! no longer resolving, resolving again or moving (RFC 4271 §9.1.2), and
//! the Only to Customer procedures of sessions with BGP Roles (RFC 9234
//! §5). The
//! default sizes are a fraction of a full table so the bench finishes
//! quickly; set `BGPFC_BENCH_ROUTES` to 1250000 for the full-table figure.
//! The `add_path` group is the cost of RFC 7911: three paths to every
//! prefix from one peer, and the same sent to a peer that takes them. The
//! `restart` group is the cost of RFC 4724 §4.2: a session that ends with
//! its table kept as stale routes, the table sent again, and the sweep at
//! the End-of-RIB marker. The `refresh` group is the cost of RFC 7313 §4,
//! the same three steps for a route refresh of a session that stays up,
//! and the table sent to a peer that takes the brackets.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bgpfc_rib::nexthop::{KernelChange, KernelRoute, KernelUpdate, Via};
use bgpfc_rib::{
    AttrSet, Enforcement, EnhancedRefresh, Imported, Output, PathLimit, PeerInfo, PeerRestart,
    Policies, Restart, Retention, Rib, RovState, Startup, Verdict,
};
use bgpfc_rpki::{AffectedPrefixes, ValidationChange, ValidationSource, Vrp, VrpSet};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::mp::{MpReach, NextHop};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::role::Role;
use bgpfc_wire::types::{AddressFamily, Asn, PathId, RouterId};
use bgpfc_wire::update::{DecodedUpdate, PathIds, PeerKind, UpdateMessage};
use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, Criterion};

/// Run one RIB input and collect what it produced.
fn outputs(input: impl FnOnce(&mut Vec<Output>)) -> Vec<Output> {
    let mut out = Vec::new();
    input(&mut out);
    out
}

/// Give the RIB `updates` from `from` at `now`, with one output buffer
/// for them all, as the daemon does.
fn feed<'a>(
    rib: &mut Rib,
    from: IpAddr,
    updates: impl IntoIterator<Item = &'a DecodedUpdate>,
    now: Instant,
    out: &mut Vec<Output>,
) {
    for u in updates {
        rib.update(from, u, now, out);
        black_box(&*out);
        out.clear();
    }
}

/// An external peer with no advertisement interval.
fn peer(i: u8) -> PeerInfo {
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)),
        local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
        remote_as: Asn(65_000 + u32::from(i)),
        router_id: RouterId::new(u32::from(i)).unwrap(),
        kind: PeerKind::External,
        families: vec![AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST],
        receive_families: vec![AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST],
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

/// An external peer with the RFC 4271 §10 default interval of 30 s.
fn paced_peer(i: u8) -> PeerInfo {
    PeerInfo {
        advertisement_interval: Duration::from_secs(30),
        prefix_limits: Vec::new(),
        role: None,
        ..peer(i)
    }
}

/// An internal peer: it is sent `LOCAL_PREF` (RFC 4271 §5.1.5), so a
/// change of it reaches the peer.
fn internal(i: u8) -> PeerInfo {
    PeerInfo {
        remote_as: Asn(65_000),
        kind: PeerKind::Internal,
        ..peer(i)
    }
}

/// Import policy that gives every route `LOCAL_PREF` `.0`; export takes
/// every route.
struct Pref(u32);

impl Policies for Pref {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        a: &AttrSet,
        _: RovState,
    ) -> Imported {
        let mut a = a.unpack();
        a.local_pref = Some(self.0);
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
}

/// `n` routes in UPDATEs of 200 prefixes, with a different `AS_PATH` every
/// 50 messages so attribute sets are shared but not identical. `origin`
/// is the last AS of every path, so a second set with another one changes
/// every route.
fn updates(n: u32, v6: bool, peer_as: u32, origin: u32) -> Vec<DecodedUpdate> {
    let mut out = Vec::new();
    let mut i = 0u32;
    while i < n {
        let mut message = UpdateMessage::default();
        let path = AsPath::sequence(&[Asn(peer_as), Asn(1 + (i / 10_000) % 500), Asn(origin)]);
        message.attributes = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(path),
        ];
        let nlri: Vec<Prefix> = (i..(i + 200).min(n))
            .map(|k| {
                if v6 {
                    // One /48 each, from 2001:db8::/32 on: the third group
                    // takes the low 16 bits of `k`, the second the rest.
                    let [_, hi, mid, lo] = k.to_be_bytes();
                    Prefix::new(
                        IpAddr::V6(Ipv6Addr::new(
                            0x2001,
                            0xdb8 + u16::from(hi),
                            u16::from_be_bytes([mid, lo]),
                            0,
                            0,
                            0,
                            0,
                            0,
                        )),
                        48,
                    )
                    .unwrap()
                } else {
                    Prefix::new(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + (k << 8))), 24).unwrap()
                }
            })
            .collect();
        if v6 {
            message.mp_reach = Some(MpReach {
                objects: bgpfc_wire::nlri::Objects::default(),
                family: AddressFamily::IPV6_UNICAST,
                next_hop: NextHop::Ipv6 {
                    global: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                    link_local: None,
                },
                nlri,
            });
        } else {
            message
                .attributes
                .push(PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)));
            message.nlri = nlri;
        }
        out.push(DecodedUpdate {
            message,
            treated_as_withdraw: None,
            discarded: Vec::new(),
            disabled: Vec::new(),
        });
        i += 200;
    }
    out
}

fn bench(c: &mut Criterion) {
    let routes: u32 = std::env::var("BGPFC_BENCH_ROUTES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000);
    let v4 = updates(routes * 4 / 5, false, 65_001, 7);
    let v6 = updates(routes / 5, true, 65_001, 7);
    let mut group = c.benchmark_group("rib");
    group.sample_size(10);
    group.bench_function(format!("insert_{routes}_from_one_peer_to_one_peer"), |b| {
        b.iter(|| {
            let now = Instant::now();
            let mut rib = Rib::new(Asn(65_000));
            let mut out = Vec::new();
            outputs(|o| rib.peer_up(peer(1), now, o));
            outputs(|o| rib.peer_up(peer(2), now, o));
            feed(&mut rib, peer(1).addr, v4.iter().chain(&v6), now, &mut out);
            rib
        });
    });
    // Every destination heard from two peers: what the RIB keeps per
    // destination beyond the first route shows here and not above.
    let v4_other = updates(routes * 4 / 5, false, 65_003, 7);
    let v6_other = updates(routes / 5, true, 65_003, 7);
    group.bench_function(format!("insert_{routes}_from_two_peers_to_one_peer"), |b| {
        b.iter(|| {
            let now = Instant::now();
            let mut rib = Rib::new(Asn(65_000));
            let mut out = Vec::new();
            outputs(|o| rib.peer_up(peer(1), now, o));
            outputs(|o| rib.peer_up(peer(2), now, o));
            outputs(|o| rib.peer_up(peer(3), now, o));
            feed(&mut rib, peer(1).addr, v4.iter().chain(&v6), now, &mut out);
            feed(
                &mut rib,
                peer(3).addr,
                v4_other.iter().chain(&v6_other),
                now,
                &mut out,
            );
            rib
        });
    });
    group.bench_function(format!("withdraw_{routes}_on_peer_down"), |b| {
        b.iter_batched(
            || {
                let now = Instant::now();
                let mut rib = Rib::new(Asn(65_000));
                let mut out = Vec::new();
                outputs(|o| rib.peer_up(peer(1), now, o));
                outputs(|o| rib.peer_up(peer(2), now, o));
                feed(&mut rib, peer(1).addr, v4.iter().chain(&v6), now, &mut out);
                rib
            },
            |mut rib| black_box(outputs(|o| rib.peer_down(peer(1).addr, Instant::now(), o))),
            criterion::BatchSize::LargeInput,
        );
    });
    // RFC 4271 §9.2.1.1 at scale: every route was just advertised to a
    // peer with a 30 s interval, then changes three times inside it. As
    // many as may wait are held (one wake-up per destination), and one flush at
    // the end of the interval sends the latest route of each; the changes
    // of the others go out at once.
    let churn: Vec<Vec<DecodedUpdate>> = (8..11)
        .map(|origin| {
            let mut u = updates(routes * 4 / 5, false, 65_001, origin);
            u.extend(updates(routes / 5, true, 65_001, origin));
            u
        })
        .collect();
    group.bench_function(format!("mrai_churn_{routes}_three_times_then_flush"), |b| {
        b.iter_batched(
            || {
                let t0 = Instant::now();
                let mut rib = Rib::new(Asn(65_000));
                let mut out = Vec::new();
                outputs(|o| rib.peer_up(peer(1), t0, o));
                outputs(|o| rib.peer_up(paced_peer(2), t0, o));
                feed(&mut rib, peer(1).addr, v4.iter().chain(&v6), t0, &mut out);
                (rib, t0)
            },
            |(mut rib, t0)| {
                let mut out = Vec::new();
                for (s, round) in (1u64..).zip(&churn) {
                    feed(
                        &mut rib,
                        peer(1).addr,
                        round,
                        t0 + Duration::from_secs(s),
                        &mut out,
                    );
                }
                black_box(outputs(|o| rib.flush(t0 + Duration::from_secs(30), o)))
            },
            criterion::BatchSize::LargeInput,
        );
    });
    group.finish();
    roles(c, routes, &v4, &v6);
    revalidation(c, routes, &v4, &v6);
    reimport(c, routes, &v4, &v6);
    nexthops(c, routes);
    add_path_receive(c, routes);
    add_path_send(c, routes);
    restart(c, routes, &v4, &v6);
    refresh(c, routes, &v4, &v6);
}

/// A peer that advertised Graceful Restart for both families, with the
/// Forwarding State bit.
fn gr_peer(i: u8) -> PeerInfo {
    PeerInfo {
        restart: Some(Restart {
            peer: Some(PeerRestart {
                long_lived: Vec::new(),
                restarting: false,
                families: vec![
                    (AddressFamily::IPV4_UNICAST, true),
                    (AddressFamily::IPV6_UNICAST, true),
                ],
            }),
            stale_time: Duration::from_secs(360),
        }),
        ..peer(i)
    }
}

/// RFC 4724 §4.2 at scale, against `insert_*_from_one_peer_to_one_peer`
/// (the table sent again where the routes are not there) and
/// `withdraw_*_on_peer_down` (the routes deleted): keeping the table as
/// stale routes when the session ends, replacing each stale route as the
/// peer sends it again, and removing what is left at its End-of-RIB.
fn restart(c: &mut Criterion, routes: u32, v4: &[DecodedUpdate], v6: &[DecodedUpdate]) {
    let mut group = c.benchmark_group("restart");
    group.sample_size(10);
    let retention = Retention {
        long_lived: Vec::new(),
        families: vec![AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST],
        restart_time: Duration::from_secs(120),
        notification: false,
    };
    let loaded = || {
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut out = Vec::new();
        outputs(|o| rib.peer_up(gr_peer(1), now, o));
        outputs(|o| rib.peer_up(peer(2), now, o));
        feed(&mut rib, peer(1).addr, v4.iter().chain(v6), now, &mut out);
        (rib, now)
    };
    let retained = || {
        let (mut rib, now) = loaded();
        outputs(|o| {
            rib.peer_retain(peer(1).addr, &retention, now, o);
        });
        (rib, now)
    };
    group.bench_function(format!("keep_{routes}_as_stale_on_session_end"), |b| {
        b.iter_batched(
            loaded,
            |(mut rib, now)| {
                black_box(outputs(|o| {
                    rib.peer_retain(peer(1).addr, &retention, now, o);
                }));
                rib
            },
            criterion::BatchSize::LargeInput,
        );
    });
    group.bench_function(format!("send_{routes}_again_over_stale_routes"), |b| {
        b.iter_batched(
            retained,
            |(mut rib, now)| {
                let mut out = Vec::new();
                outputs(|o| rib.peer_up(gr_peer(1), now, o));
                feed(&mut rib, peer(1).addr, v4.iter().chain(v6), now, &mut out);
                rib
            },
            criterion::BatchSize::LargeInput,
        );
    });
    group.bench_function(format!("remove_{routes}_stale_at_end_of_rib"), |b| {
        b.iter_batched(
            || {
                let (mut rib, now) = retained();
                outputs(|o| rib.peer_up(gr_peer(1), now, o));
                (rib, now)
            },
            |(mut rib, now)| {
                for family in [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST] {
                    black_box(outputs(|o| rib.end_of_rib(peer(1).addr, family, now, o)));
                }
                rib
            },
            criterion::BatchSize::LargeInput,
        );
    });
    group.finish();
}

/// RFC 4271 §3 (a) at scale: a reload that changes the import policy of
/// the peer that sent the table imports every route of it again from the
/// Adj-RIB-In (`Rib::reimport`), as `set_policies` and `reimport` do on
/// the RIB thread. `same` gives the routes what they had, so that only the
/// walk and the policy cost; the other changes the `LOCAL_PREF` of every
/// route, so that every destination is decided again, changed in the FIB
/// and sent again to an internal peer.
fn reimport(c: &mut Criterion, routes: u32, v4: &[DecodedUpdate], v6: &[DecodedUpdate]) {
    let now = Instant::now();
    let mut rib = Rib::with_policies(Asn(65_000), Box::new(Pref(100)));
    let mut out = Vec::new();
    outputs(|o| rib.peer_up(peer(1), now, o));
    outputs(|o| rib.peer_up(internal(2), now, o));
    feed(&mut rib, peer(1).addr, v4.iter().chain(v6), now, &mut out);
    let from = [peer(1).addr];
    let reload = |rib: &mut Rib, pref: u32| {
        outputs(|o| {
            rib.set_policies(Box::new(Pref(pref)), &[], now, o);
            rib.reimport(&from, now, o);
        })
    };
    let mut group = c.benchmark_group("rib");
    group.sample_size(10);
    group.bench_function(format!("reimport_same_{routes}"), |b| {
        b.iter(|| black_box(reload(&mut rib, 100)));
    });
    let mut flip = false;
    group.bench_function(format!("reimport_{routes}"), |b| {
        b.iter(|| {
            flip = !flip;
            black_box(reload(&mut rib, if flip { 200 } else { 100 }))
        });
    });
    group.finish();
}

/// A peer that negotiated Enhanced Route Refresh.
fn refresh_peer(i: u8) -> PeerInfo {
    PeerInfo {
        enhanced_refresh: Some(EnhancedRefresh {
            stale_time: Duration::from_secs(360),
            peer_graceful_restart: false,
        }),
        ..peer(i)
    }
}

/// RFC 7313 §4 at scale, against the `restart` group (the same steps for a
/// session that ended): the peer's `BoRR` marking its table as stale, the
/// table sent again over the stale routes, its `EoRR` removing what is
/// left (everything, and nothing); and our table sent to a peer with the
/// capability, against a peer without it, where only two small messages
/// differ.
fn refresh(c: &mut Criterion, routes: u32, v4: &[DecodedUpdate], v6: &[DecodedUpdate]) {
    let (v4_family, v6_family) = (AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST);
    let mut group = c.benchmark_group("refresh");
    group.sample_size(10);
    let loaded = || {
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut out = Vec::new();
        outputs(|o| rib.peer_up(refresh_peer(1), now, o));
        outputs(|o| rib.peer_up(peer(2), now, o));
        feed(&mut rib, peer(1).addr, v4.iter().chain(v6), now, &mut out);
        (rib, now)
    };
    let begun = || {
        let (mut rib, now) = loaded();
        for family in [v4_family, v6_family] {
            outputs(|o| {
                rib.refresh_begin(peer(1).addr, family, now, o);
            });
        }
        (rib, now)
    };
    group.bench_function(format!("mark_{routes}_as_stale_at_borr"), |b| {
        b.iter_batched(
            loaded,
            |(mut rib, now)| {
                for family in [v4_family, v6_family] {
                    black_box(outputs(|o| {
                        rib.refresh_begin(peer(1).addr, family, now, o);
                    }));
                }
                rib
            },
            criterion::BatchSize::LargeInput,
        );
    });
    group.bench_function(format!("send_{routes}_again_over_stale_routes"), |b| {
        b.iter_batched(
            begun,
            |(mut rib, now)| {
                let mut out = Vec::new();
                feed(&mut rib, peer(1).addr, v4.iter().chain(v6), now, &mut out);
                rib
            },
            criterion::BatchSize::LargeInput,
        );
    });
    group.bench_function(format!("remove_{routes}_stale_at_eorr"), |b| {
        b.iter_batched(
            begun,
            |(mut rib, now)| {
                for family in [v4_family, v6_family] {
                    black_box(outputs(|o| rib.refresh_end(peer(1).addr, family, now, o)));
                }
                rib
            },
            criterion::BatchSize::LargeInput,
        );
    });
    group.bench_function(format!("end_with_none_of_{routes}_stale_at_eorr"), |b| {
        b.iter_batched(
            || {
                let (mut rib, now) = begun();
                let mut out = Vec::new();
                feed(&mut rib, peer(1).addr, v4.iter().chain(v6), now, &mut out);
                (rib, now)
            },
            |(mut rib, now)| {
                for family in [v4_family, v6_family] {
                    black_box(outputs(|o| rib.refresh_end(peer(1).addr, family, now, o)));
                }
                rib
            },
            criterion::BatchSize::LargeInput,
        );
    });
    // Our side: a refresh to a peer that asked for it, with the brackets
    // and without.
    for (label, to) in [("with", refresh_peer(3)), ("without", peer(3))] {
        group.bench_function(
            format!("send_{routes}_to_a_peer_{label}_the_brackets"),
            |b| {
                b.iter_batched(
                    || {
                        let (mut rib, now) = loaded();
                        outputs(|o| rib.peer_up(to.clone(), now, o));
                        (rib, now)
                    },
                    |(mut rib, now)| {
                        for family in [v4_family, v6_family] {
                            black_box(outputs(|o| rib.refresh(peer(3).addr, family, now, o)));
                        }
                        rib
                    },
                    criterion::BatchSize::LargeInput,
                );
            },
        );
    }
    group.finish();
}

/// RFC 9234 §5 at scale, against the first case above, which is the same
/// load with no Roles: a table from a provider (ours Customer: every
/// attribute set gains the attribute on the way in) sent to a customer
/// (ours Provider: it goes out as it is), and one from a customer sent to a
/// peer (ours Peer: every set gains ours on the way out).
fn roles(c: &mut Criterion, routes: u32, v4: &[DecodedUpdate], v6: &[DecodedUpdate]) {
    let with = |i: u8, role: Role| PeerInfo {
        role: Some(role),
        ..peer(i)
    };
    let mut group = c.benchmark_group("rib");
    group.sample_size(10);
    for (name, from, to) in [
        (
            "from_a_provider_to_a_customer",
            Role::Customer,
            Role::Provider,
        ),
        ("from_a_customer_to_a_peer", Role::Provider, Role::Peer),
    ] {
        group.bench_function(format!("insert_{routes}_{name}"), |b| {
            b.iter(|| {
                let now = Instant::now();
                let mut rib = Rib::new(Asn(65_000));
                let mut out = Vec::new();
                outputs(|o| rib.peer_up(with(1, from), now, o));
                outputs(|o| rib.peer_up(with(2, to), now, o));
                feed(&mut rib, peer(1).addr, v4.iter().chain(v6), now, &mut out);
                rib
            });
        });
    }
    group.finish();
}

/// RFC 6811 §4 at scale. Every route of a table from one peer, exported to
/// another, has a VRP of its own and is Valid. A delta gives a share of
/// them, spread over the table, to another AS, so that they turn Invalid,
/// and the next iteration gives them back: every iteration changes the
/// same number of routes, found from the changed prefixes alone. `all`
/// turns validation on and off, so that every route changes state.
fn revalidation(c: &mut Criterion, routes: u32, v4: &[DecodedUpdate], v6: &[DecodedUpdate]) {
    let prefixes: Vec<Prefix> = v4
        .iter()
        .chain(v6)
        .flat_map(|u| {
            let m = &u.message;
            m.nlri
                .iter()
                .chain(m.mp_reach.iter().flat_map(|r| &r.nlri))
                .copied()
        })
        .collect();
    let vrp = |p: Prefix, asn: u32| Vrp::new(p, p.prefix_len(), Asn(asn)).unwrap();
    let valid: VrpSet = prefixes.iter().map(|p| vrp(*p, 7)).collect();
    let valid: Arc<dyn ValidationSource> = Arc::new(valid);
    let now = Instant::now();
    let mut rib = Rib::new(Asn(65_000));
    let mut out = Vec::new();
    outputs(|o| rib.peer_up(peer(1), now, o));
    outputs(|o| rib.peer_up(peer(2), now, o));
    feed(&mut rib, peer(1).addr, v4.iter().chain(v6), now, &mut out);
    let on = || ValidationChange {
        keys: false,
        source: Arc::clone(&valid),
        affected: AffectedPrefixes::All,
        aspa: false,
    };
    outputs(|o| rib.validation_changed(on(), now, o));

    let mut group = c.benchmark_group("rib");
    group.sample_size(10);
    let n = prefixes.len();
    for changed in [1000, n / 10] {
        let moved: Vec<Prefix> = prefixes
            .iter()
            .step_by((n / changed.max(1)).max(1))
            .copied()
            .collect();
        let mut invalid: VrpSet = prefixes.iter().map(|p| vrp(*p, 7)).collect();
        for p in &moved {
            invalid.remove(vrp(*p, 7));
            invalid.insert(vrp(*p, 8));
        }
        let invalid: Arc<dyn ValidationSource> = Arc::new(invalid);
        let affected = AffectedPrefixes::from_vrps(moved.iter().map(|p| vrp(*p, 8)));
        let mut flip = false;
        group.bench_function(format!("revalidate_{}_of_{routes}", moved.len()), |b| {
            b.iter(|| {
                flip = !flip;
                let source = if flip { &invalid } else { &valid };
                let change = ValidationChange {
                    keys: false,
                    source: Arc::clone(source),
                    affected: affected.clone(),
                    aspa: false,
                };
                black_box(outputs(|o| rib.validation_changed(change, now, o)))
            });
        });
        // Leave every route Valid for the next case.
        if flip {
            outputs(|o| rib.validation_changed(on(), now, o));
        }
    }
    let mut flip = false;
    group.bench_function(format!("revalidate_all_{routes}"), |b| {
        b.iter(|| {
            flip = !flip;
            let change = if flip {
                ValidationChange::disabled()
            } else {
                on()
            };
            black_box(outputs(|o| rib.validation_changed(change, now, o)))
        });
    });
    // A reload that changes the enforcement mode judges every route again
    // (`Rib::set_enforcement`): the same walk as `all`, with the states
    // kept. Every route is Valid here, so none moves.
    if flip {
        outputs(|o| rib.validation_changed(on(), now, o));
    }
    let mut drop = false;
    group.bench_function(format!("set_enforcement_{routes}"), |b| {
        b.iter(|| {
            drop = !drop;
            let mode = if drop {
                Enforcement::DropInvalid
            } else {
                Enforcement::Off
            };
            black_box(outputs(|o| rib.set_enforcement(mode, now, o)))
        });
    });
    startup(&mut group, &mut rib, &on, routes);
    group.finish();
}

/// `startup hold` (`Rib::set_startup`) on `rib`, whose routes `on` makes
/// Valid: without validation data every route is held, and the first full
/// set releases the table, to the FIB and the other peer; turning
/// validation off holds it all again. The walk of `revalidate_all`, with
/// every route moving between held and used.
fn startup(
    group: &mut BenchmarkGroup<'_, WallTime>,
    rib: &mut Rib,
    on: &dyn Fn() -> ValidationChange,
    routes: u32,
) {
    let now = Instant::now();
    outputs(|o| rib.validation_changed(on(), now, o));
    outputs(|o| rib.set_startup(Startup::Hold, now, o));
    let mut flip = false;
    group.bench_function(format!("revalidate_all_held_{routes}"), |b| {
        b.iter(|| {
            flip = !flip;
            let change = if flip {
                ValidationChange::disabled()
            } else {
                on()
            };
            black_box(outputs(|o| rib.validation_changed(change, now, o)))
        });
    });
    // A reload that changes the setting while the routes wait for data
    // holds or releases every route, with the states kept.
    if !flip {
        outputs(|o| rib.validation_changed(ValidationChange::disabled(), now, o));
    }
    let mut hold = true;
    group.bench_function(format!("set_startup_{routes}"), |b| {
        b.iter(|| {
            hold = !hold;
            let startup = if hold { Startup::Hold } else { Startup::Accept };
            black_box(outputs(|o| rib.set_startup(startup, now, o)))
        });
    });
}

/// `n` IPv4 routes as [`updates`] makes them, with next hop `next_hop`.
fn updates_via(n: u32, peer_as: u32, origin: u32, next_hop: Ipv4Addr) -> Vec<DecodedUpdate> {
    let mut out = updates(n, false, peer_as, origin);
    for u in &mut out {
        for a in &mut u.message.attributes {
            if let PathAttribute::NextHop(n) = a {
                *n = next_hop;
            }
        }
    }
    out
}

/// RFC 4271 §9.1.2 at scale (design: the RIB stall when one next hop
/// covers a full table). One external peer sends `routes` IPv4 routes
/// through next hop 192.0.2.1, on a network the kernel's table has as
/// connected, and a second peer is up to export to:
///
/// - `next_hop_unresolved`: the connected route goes, so every route is
///   held, every destination leaves the FIB and is withdrawn from the
///   other peer;
/// - `next_hop_resolved_again`: it comes back;
/// - `next_hop_moved`: the connected route is replaced by one through a
///   gateway on another interface, and back: every route goes to the FIB
///   again through the new hop, with no decision and no UPDATE;
/// - `next_hop_flip_1000_of`: a second next hop with 1000 routes of its
///   own resolves and stops resolving in the same table: the cost follows
///   its 1000 routes, not the table (the index of next hop to
///   destinations).
///
/// Only the change measured is timed in the first two; its reverse,
/// which sets the next iteration up, is not.
fn unicast(gateway: Option<IpAddr>, oif: u32) -> Via {
    Via::Unicast {
        gateway,
        oif,
        onlink: false,
        labels: bgpfc_wire::encap::Stack::default(),
    }
}

/// A route to the network of an interface.
fn connected(prefix: Prefix, oif: u32) -> KernelRoute {
    KernelRoute {
        is_shared: false,
        protocol: 2,
        prefix,
        metric: 0,
        via: unicast(None, oif),
    }
}

fn nexthops(c: &mut Criterion, routes: u32) {
    let net = |a: u8, b: u8, c: u8, len: u8| {
        Prefix::new(IpAddr::V4(Ipv4Addr::new(a, b, c, 0)), len).unwrap()
    };
    let lan = net(192, 0, 2, 24);
    let other = net(198, 51, 100, 24);
    let change = |changes: Vec<KernelChange>| KernelUpdate::Changes(changes);
    let gone = |prefix: Prefix| change(vec![KernelChange::Gone { prefix, metric: 0 }]);
    let back = |prefix: Prefix, oif: u32| change(vec![KernelChange::Route(connected(prefix, oif))]);
    let now = Instant::now();
    let mut rib = Rib::new(Asn(65_000));
    let mut out = Vec::new();
    outputs(|o| {
        rib.kernel(
            KernelUpdate::Table {
                faults: Vec::new(),
                networks: Vec::new(),
                link_locals: Vec::new(),
                addresses: Vec::new(),
                routes: vec![connected(lan, 2), connected(other, 3)],
                links: Vec::new(),
            },
            now,
            o,
        );
    });
    outputs(|o| rib.peer_up(peer(1), now, o));
    outputs(|o| rib.peer_up(peer(2), now, o));
    outputs(|o| rib.peer_up(peer(3), now, o));
    let table = updates_via(routes, 65_001, 7, Ipv4Addr::new(192, 0, 2, 1));
    feed(&mut rib, peer(1).addr, &table, now, &mut out);
    // 1000 routes of their own, from 100.64.0.0/24 on, through 198.51.100.1.
    let mut few = updates_via(1000, 65_003, 7, Ipv4Addr::new(198, 51, 100, 1));
    for u in &mut few {
        for p in &mut u.message.nlri {
            let IpAddr::V4(a) = p.addr() else {
                continue;
            };
            let [_, b, c, _] = a.octets();
            *p = net(100, 64 + b, c, 24);
        }
    }
    feed(&mut rib, peer(3).addr, &few, now, &mut out);
    assert_eq!(
        rib.loc_rib(AddressFamily::IPV4_UNICAST).count(),
        usize::try_from(routes).unwrap() + 1000
    );

    let mut group = c.benchmark_group("rib");
    group.sample_size(10);
    // One direction timed, the other not.
    let timed = |rib: &mut Rib, measured: &KernelUpdate, reverse: &KernelUpdate, iters: u64| {
        let mut total = Duration::ZERO;
        for _ in 0..iters {
            let start = Instant::now();
            black_box(outputs(|o| rib.kernel(measured.clone(), now, o)));
            total += start.elapsed();
            black_box(outputs(|o| rib.kernel(reverse.clone(), now, o)));
        }
        total
    };
    group.bench_function(format!("next_hop_unresolved_{routes}"), |b| {
        b.iter_custom(|iters| timed(&mut rib, &gone(lan), &back(lan, 2), iters));
    });
    group.bench_function(format!("next_hop_resolved_again_{routes}"), |b| {
        b.iter_custom(|iters| {
            outputs(|o| rib.kernel(gone(lan), now, o));
            let total = timed(&mut rib, &back(lan, 2), &gone(lan), iters);
            outputs(|o| rib.kernel(back(lan, 2), now, o));
            total
        });
    });
    let through = change(vec![KernelChange::Route(KernelRoute {
        is_shared: false,
        protocol: 4,
        prefix: lan,
        metric: 0,
        via: unicast(Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), 3),
    })]);
    let mut moved = false;
    group.bench_function(format!("next_hop_moved_{routes}"), |b| {
        b.iter(|| {
            moved = !moved;
            let update = if moved { through.clone() } else { back(lan, 2) };
            black_box(outputs(|o| rib.kernel(update, now, o)))
        });
    });
    if moved {
        outputs(|o| rib.kernel(back(lan, 2), now, o));
    }
    let mut flipped = false;
    group.bench_function(format!("next_hop_flip_1000_of_{routes}"), |b| {
        b.iter(|| {
            flipped = !flipped;
            let update = if flipped { gone(other) } else { back(other, 3) };
            black_box(outputs(|o| rib.kernel(update, now, o)))
        });
    });
    group.finish();
}

/// `updates` as a peer sends them with ADD-PATH: every prefix with Path
/// Identifier `id`.
fn with_path_id(updates: &[DecodedUpdate], id: u32) -> Vec<DecodedUpdate> {
    updates
        .iter()
        .map(|u| {
            let m = &u.message;
            let ids = PathIds {
                nlri: vec![PathId(id); m.nlri.len()],
                mp_reach: vec![PathId(id); m.mp_reach.as_ref().map_or(0, |r| r.nlri.len())],
                ..PathIds::default()
            };
            let mut u = u.clone();
            u.message.path_ids = Some(Box::new(ids));
            u
        })
        .collect()
}

/// A peer that sends three paths of each prefix (`receive`), or is sent up
/// to `limit` of them.
fn path_peer(i: u8, receive: bool, limit: Option<PathLimit>) -> PeerInfo {
    let families = [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST];
    PeerInfo {
        add_path_receive: if receive {
            families.to_vec()
        } else {
            Vec::new()
        },
        add_path_send: limit.map_or(Vec::new(), |l| families.map(|f| (f, l)).to_vec()),
        ..peer(i)
    }
}

/// Three plain peers' tables, each with its own origin: three paths to
/// every prefix, as three upstreams would send them.
fn plain_tables(routes: u32) -> Vec<Vec<DecodedUpdate>> {
    [(65_001u32, 7), (65_003, 8), (65_004, 9)]
        .iter()
        .map(|(asn, origin)| {
            let mut u = updates(routes * 4 / 5, false, *asn, *origin);
            u.extend(updates(routes / 5, true, *asn, *origin));
            u
        })
        .collect()
}

/// A RIB that has the three tables of `plain` from peers 1, 3 and 4.
fn with_three_tables(plain: &[Vec<DecodedUpdate>]) -> (Rib, Instant) {
    let now = Instant::now();
    let mut rib = Rib::new(Asn(65_000));
    let mut out = Vec::new();
    for (i, t) in [1u8, 3, 4].iter().zip(plain) {
        outputs(|o| rib.peer_up(peer(*i), now, o));
        feed(&mut rib, peer(*i).addr, t, now, &mut out);
    }
    (rib, now)
}

/// RFC 7911 at scale: what holding three paths to every prefix costs next
/// to holding one (`insert_*_from_one_peer_to_one_peer` above).
fn add_path_receive(c: &mut Criterion, routes: u32) {
    let mut group = c.benchmark_group("add_path");
    group.sample_size(10);
    let tables: Vec<Vec<DecodedUpdate>> = plain_tables(routes)
        .iter()
        .zip(1u32..)
        .map(|(t, id)| with_path_id(t, id))
        .collect();
    let load = || {
        let now = Instant::now();
        let mut rib = Rib::new(Asn(65_000));
        let mut out = Vec::new();
        outputs(|o| rib.peer_up(path_peer(1, true, None), now, o));
        outputs(|o| rib.peer_up(peer(2), now, o));
        for t in &tables {
            feed(&mut rib, peer(1).addr, t, now, &mut out);
        }
        rib
    };
    group.bench_function(format!("receive_{routes}_prefixes_3_paths_each"), |b| {
        b.iter(load);
    });
    group.bench_function(
        format!("withdraw_{routes}_prefixes_3_paths_each_on_peer_down"),
        |b| {
            b.iter_batched(
                load,
                |mut rib| black_box(outputs(|o| rib.peer_down(peer(1).addr, Instant::now(), o))),
                criterion::BatchSize::LargeInput,
            );
        },
    );
    group.finish();
}

/// What sending paths costs: the whole table to a peer that comes up, and
/// a round of changes to one of the paths of every prefix, to a peer sent
/// all the paths and to one sent the two best.
fn add_path_send(c: &mut Criterion, routes: u32) {
    let mut group = c.benchmark_group("add_path");
    group.sample_size(10);
    let plain = plain_tables(routes);
    let changed: Vec<DecodedUpdate> = {
        let mut u = updates(routes * 4 / 5, false, 65_003, 10);
        u.extend(updates(routes / 5, true, 65_003, 10));
        u
    };
    for (name, limit) in [("all", PathLimit::All), ("best_2", PathLimit::Best(2))] {
        group.bench_function(
            format!("send_{name}_of_3_paths_of_{routes}_prefixes_to_a_new_peer"),
            |b| {
                b.iter_batched(
                    || with_three_tables(&plain),
                    |(mut rib, now)| {
                        let sender = path_peer(5, false, Some(limit));
                        black_box(outputs(|o| rib.peer_up(sender, now, o)))
                    },
                    criterion::BatchSize::LargeInput,
                );
            },
        );
        group.bench_function(
            format!("change_one_of_3_paths_of_{routes}_prefixes_sent_{name}"),
            |b| {
                b.iter_batched(
                    || {
                        let (mut rib, now) = with_three_tables(&plain);
                        outputs(|o| rib.peer_up(path_peer(5, false, Some(limit)), now, o));
                        (rib, now)
                    },
                    |(mut rib, now)| {
                        let mut out = Vec::new();
                        feed(&mut rib, peer(3).addr, &changed, now, &mut out);
                        rib
                    },
                    criterion::BatchSize::LargeInput,
                );
            },
        );
    }
    group.finish();
}

/// Entry point; `criterion_main!` is not used because its generated items
/// lack docs and the workspace warns on that.
fn main() {
    let mut c = Criterion::default().configure_from_args();
    bench(&mut c);
    c.final_summary();
}
