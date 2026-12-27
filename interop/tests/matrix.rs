//! The rows of the interoperability matrix that take a speaker no real
//! implementation can stand in for (`bgp-stub`), or the same routes given
//! to several implementations: malformed UPDATEs with FRR and BIRD
//! watching, the choice of the best route against FRR's and BIRD's, an OLD
//! speaker on either side of a NEW one, IPv6 routes, and the end of a
//! session as FRR sees it. Every test is `#[ignore]`: needs root, `iproute2`, FRR and
//! BIRD.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use interop::bgp::{
    ORIGIN_IGP, Stub, StubOpts, announce, as_path, as_sequence, attribute, next_hop,
};
use interop::{
    BgpfcdOpts, Bird, BirdOpts, Daemon, Frr, Lab, NeighborOpts, OtherOpts, bgpfcctl, start_bgpfcd,
    wait_for,
};

const BGPFC_AS: u32 = 65_000;
const STUB_AS: u32 = 65_010;
const FRR_AS: u32 = 65_020;
const BIRD_AS: u32 = 65_030;
const SOON: Duration = Duration::from_secs(20);
const ESTABLISH: Duration = Duration::from_secs(40);

/// BIRD in the lab's C as a passive neighbor of bgpfcd's.
fn bird_in_c(lab: &Lab, ns: &str, remote_as: u32, protocol: &str) -> Bird {
    Bird::start(
        lab,
        ns,
        &BirdOpts {
            local_as: BIRD_AS,
            local: lab.c_addr,
            local_port: 179,
            neighbor: lab.a2_addr,
            neighbor_port: 179,
            remote_as,
            hold_time: 30,
            passive: true,
            statics: Vec::new(),
            channel: String::new(),
            protocol: protocol.to_owned(),
            export: String::new(),
        },
    )
}

/// FRR in the lab's B as a neighbor of bgpfcd's.
fn frr_in_b(lab: &Lab, asn: u32, remote_as: u32) -> Frr {
    Frr::start(
        lab,
        &lab.b,
        &OtherOpts {
            local_as: asn,
            local: lab.b_addr,
            neighbor: lab.a_addr,
            remote_as,
            networks: Vec::new(),
        },
    )
}

/// bgpfcd in A between a stub and FRR in B and BIRD in C, which get the
/// stub's routes.
struct Relay {
    stub: Stub,
    stub_addr: Ipv4Addr,
    frr: Frr,
    bird: Bird,
    bgpfcd: Daemon,
    lab: Lab,
}

impl Relay {
    fn start((tag, subnet): (&str, u8), our_as: u32, old_stub: bool, bird_is_old: bool) -> Relay {
        let mut lab = Lab::new(tag, subnet);
        let ns_c = lab.add_c();
        let stub_addr = lab.add_b_addr(21);
        let frr = frr_in_b(&lab, FRR_AS, our_as);
        // An OLD BIRD takes no four-octet AS for its neighbor's, and would
        // refuse the one bgpfcd has: it is told to take any external one.
        let bird = if bird_is_old {
            bird_in_c(&lab, &ns_c, 0, "enable as4 off; neighbor external;")
        } else {
            bird_in_c(&lab, &ns_c, our_as, "")
        };
        let mut neighbors = vec![
            NeighborOpts::new(stub_addr, STUB_AS),
            NeighborOpts::new(lab.b_addr, FRR_AS),
            NeighborOpts::new(lab.c_addr, BIRD_AS),
        ];
        for n in &mut neighbors {
            n.advertisement_interval = Some(0);
        }
        // Nothing listens there: the stub connects.
        neighbors[0].passive = true;
        let bgpfcd = start_bgpfcd(
            &lab,
            &lab.a,
            &BgpfcdOpts {
                listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
                neighbors,
                ..BgpfcdOpts::single(our_as, lab.a_addr, NeighborOpts::new(lab.b_addr, FRR_AS))
            },
        );
        let stub = Stub::start(
            &lab,
            &lab.b,
            tag,
            lab.a_addr,
            StubOpts {
                local: stub_addr,
                router_id: stub_addr,
                asn: STUB_AS,
                old: old_stub,
            },
        );
        stub.wait_up();
        let up = wait_for(ESTABLISH, || {
            bgpfcd.log_text().matches("session established").count() == 3
        });
        assert!(up, "{}", bgpfcd.log_text());
        Relay {
            stub,
            stub_addr,
            frr,
            bird,
            bgpfcd,
            lab,
        }
    }

    fn frr_route(&self, prefix: &str) -> String {
        self.frr
            .vtysh(&self.lab, &format!("show bgp ipv4 unicast {prefix}"))
    }

    fn bird_route(&self, prefix: &str) -> String {
        self.bird
            .birdc(&self.lab, &["show", "route", "all", prefix])
    }

    /// Wait until FRR and BIRD both have `prefix`, or both do not.
    fn both(&self, prefix: &str, have: bool, why: &str) {
        let settled = wait_for(SOON, || {
            self.frr_route(prefix).contains("65000") == have
                && self.bird_route(prefix).contains("BGP.as_path") == have
        });
        assert!(
            settled,
            "{why}: {prefix} wanted {have}\nfrr:\n{}\nbird:\n{}\n{}",
            self.frr_route(prefix),
            self.bird_route(prefix),
            self.bgpfcd.log_text()
        );
    }
}

/// Path attributes with a mistake that RFC 7606 has treated as a withdrawal
/// of the UPDATE's routes, each with its name and section.
fn malformed(hop: Ipv4Addr) -> Vec<(&'static str, Vec<Vec<u8>>)> {
    let (origin, path, hop) = (ORIGIN_IGP.to_vec(), as_path(&[STUB_AS]), next_hop(hop));
    let with = |extra: Vec<u8>| vec![origin.clone(), path.clone(), hop.clone(), extra];
    let mut overrun = origin.clone();
    overrun[2] = 200;
    vec![
        (
            "ORIGIN 9 (§7.1)",
            vec![attribute(0x40, 1, &[9]), path.clone(), hop.clone()],
        ),
        (
            "ORIGIN of two octets (§7.1)",
            vec![attribute(0x40, 1, &[0, 0]), path.clone(), hop.clone()],
        ),
        (
            "ORIGIN marked optional (§3 c)",
            vec![attribute(0xc0, 1, &[0]), path.clone(), hop.clone()],
        ),
        (
            "AS_PATH segment of no AS (§7.2)",
            vec![origin.clone(), attribute(0x40, 2, &[2, 0]), hop.clone()],
        ),
        (
            "AS_PATH segment overrun (§7.2)",
            vec![
                origin.clone(),
                attribute(0x40, 2, &[2, 9, 0, 0, 253, 242]),
                hop.clone(),
            ],
        ),
        (
            "AS_PATH segment type 9 (§7.2)",
            vec![
                origin.clone(),
                attribute(0x40, 2, &[9, 1, 0, 0, 253, 242]),
                hop.clone(),
            ],
        ),
        (
            "NEXT_HOP of three octets (§7.3)",
            vec![
                origin.clone(),
                path.clone(),
                attribute(0x40, 3, &[10, 99, 41]),
            ],
        ),
        ("no NEXT_HOP (§3 d)", vec![origin.clone(), path.clone()]),
        ("no ORIGIN (§3 d)", vec![path.clone(), hop.clone()]),
        (
            "MULTI_EXIT_DISC of three octets (§7.4)",
            with(attribute(0x80, 4, &[0, 0, 1])),
        ),
        (
            "COMMUNITIES of five octets (§7.8)",
            with(attribute(0xc0, 8, &[0, 1, 0, 1, 0])),
        ),
        (
            "attribute length past the attributes (§4)",
            vec![path.clone(), hop.clone(), overrun],
        ),
    ]
}

/// RFC 7606: a malformed attribute takes the routes of its UPDATE away
/// (§2, treat-as-withdraw) or is itself dropped (attribute discard), and
/// ends no session. FRR and BIRD, behind bgpfcd, see the route come, go and
/// come back for each.
#[test]
#[ignore = "needs root, frr, bird and iproute2"]
fn a_malformed_update_withdraws_its_routes_and_resets_nothing() {
    let mut r = Relay::start(("mx", 41), BGPFC_AS, false, false);
    let good = [
        ORIGIN_IGP.to_vec(),
        as_path(&[STUB_AS]),
        next_hop(r.stub_addr),
    ];
    let with = |extra: Vec<u8>| [&good[..], &[extra]].concat();
    let prefix = [192, 0, 2];

    for (why, attributes) in &malformed(r.stub_addr) {
        r.stub.send(&announce(&good, &[prefix]));
        r.both("192.0.2.0/24", true, why);
        r.stub.send(&announce(attributes, &[prefix]));
        r.both("192.0.2.0/24", false, why);
    }

    // Attribute discard: the route is taken without the attribute.
    let discarded = [
        (
            "ATOMIC_AGGREGATE of one octet (§7.6)",
            attribute(0x40, 6, &[1]),
        ),
        (
            "AGGREGATOR of six octets (§7.7)",
            attribute(0xc0, 7, &[253, 242, 192, 0, 2, 1]),
        ),
        (
            "LOCAL_PREF from an external neighbor (§7.5)",
            attribute(0x40, 5, &[0, 0, 0, 7]),
        ),
        ("a second ORIGIN (§3 g)", attribute(0x40, 1, &[2])),
    ];
    for (n, (why, extra)) in (0u8..).zip(discarded) {
        r.stub.send(&announce(&with(extra), &[[198, 51, n]]));
        r.both(&format!("198.51.{n}.0/24"), true, why);
    }

    // RFC 4271 §5: an unknown optional transitive attribute goes on, with
    // the Partial bit; an unknown optional non-transitive one does not.
    r.stub.send(&announce(
        &[
            &good[..],
            &[
                attribute(0xc0, 99, &[0xab, 0xcd]),
                attribute(0x80, 98, &[1]),
            ],
        ]
        .concat(),
        &[[203, 0, 113]],
    ));
    r.both("203.0.113.0/24", true, "unknown attributes");
    let route = r.bird_route("203.0.113.0/24");
    assert!(has_unknown(&route, "63", "ab cd"), "{route}");
    assert!(!has_unknown(&route, "62", ""), "{route}");

    assert!(!r.stub.is_closed(), "{}", r.stub.log_text());
    let log = r.bgpfcd.log_text();
    assert_eq!(log.matches("session established").count(), 3, "{log}");
    assert!(!log.contains("session down"), "{log}");
}

/// Whether BIRD shows an attribute that it does not know in `route`, with its code in hexadecimal
/// and with `value`, which version 3 does not show.
fn has_unknown(route: &str, code: &str, value: &str) -> bool {
    route.lines().map(str::trim).any(|l| {
        (l.strip_prefix("BGP.").and_then(|l| l.strip_prefix(code)))
            .is_some_and(|l| l.starts_with([' ', ':']) && l.contains(value))
            || l.strip_prefix("BGP.unknown_0x")
                .is_some_and(|l| l.starts_with(&format!("{code}:")))
    })
}

/// RFC 6793 with bgpfcd in a four-octet AS. The path an OLD neighbor passed
/// on, with `AS_TRANS` in it and the real AS in `AS4_PATH`, is put together
/// again for FRR, a NEW speaker (§4.2.3). BIRD, made an OLD one, is sent
/// `AS_TRANS` for both four-octet ASes, and puts the path together itself
/// from the `AS4_PATH` bgpfcd sends with it (§4.2.2).
/// RFC 10093 §2.2: Next Hop-Dependent Characteristics end where the next
/// hop changes, which is at bgpfcd for external neighbors, while an
/// attribute it does not know goes on (RFC 4271 §5).
#[test]
#[ignore = "needs root, frr, bird and iproute2"]
fn characteristics_stay_with_their_next_hop() {
    let mut r = Relay::start(("mc", 44), BGPFC_AS, false, false);
    let hop = r.stub_addr.octets();
    // The next hop is 4 octets of IPv4 unicast, then ELCv3 without a value.
    let characteristics = [&[0, 1, 1, 4][..], &hop, &[0, 1, 0, 0]].concat();
    r.stub.send(&announce(
        &[
            ORIGIN_IGP.to_vec(),
            as_path(&[STUB_AS]),
            next_hop(r.stub_addr),
            attribute(0xc0, 39, &characteristics),
            attribute(0xc0, 99, &[0xab]),
        ],
        &[[192, 0, 2]],
    ));
    r.both("192.0.2.0/24", true, "with attributes 39 and 99");
    let route = r.bird_route("192.0.2.0/24");
    assert!(has_unknown(&route, "63", "ab"), "{route}");
    assert!(!has_unknown(&route, "27", ""), "{route}");
    assert!(!r.stub.is_closed(), "{}", r.bgpfcd.log_text());
}

#[test]
#[ignore = "needs root, frr, bird and iproute2"]
fn old_speakers_on_both_sides_of_a_four_octet_as() {
    const OUR_AS: u32 = 4_200_000_000;
    const FAR_AS: u32 = 4_200_000_009;
    const AS_TRANS: u32 = 23_456;
    let mut r = Relay::start(("mo", 42), OUR_AS, true, true);
    let old_path = {
        let mut segment = vec![2, 2];
        for asn in [STUB_AS, AS_TRANS] {
            segment.extend_from_slice(&u16::try_from(asn).unwrap().to_be_bytes());
        }
        attribute(0x40, 2, &segment)
    };
    r.stub.send(&announce(
        &[
            ORIGIN_IGP.to_vec(),
            old_path,
            next_hop(r.stub_addr),
            attribute(0xc0, 17, &as_sequence(&[FAR_AS])),
        ],
        &[[192, 0, 2]],
    ));
    let at_frr = format!("{OUR_AS} {STUB_AS} {FAR_AS}");
    let at_bird = format!("BGP.as_path: {OUR_AS} {STUB_AS} {FAR_AS}");
    let settled = wait_for(SOON, || {
        r.frr_route("192.0.2.0/24").contains(&at_frr)
            && r.bird_route("192.0.2.0/24").contains(&at_bird)
    });
    assert!(
        settled,
        "frr:\n{}\nbird:\n{}\n{}",
        r.frr_route("192.0.2.0/24"),
        r.bird_route("192.0.2.0/24"),
        r.bgpfcd.log_text()
    );
}

/// bgpfcd's end reaches FRR as a Cease / Administrative Shutdown (RFC 4486
/// §4), not as a hold time that runs out.
#[test]
#[ignore = "needs root, frr, bird and iproute2"]
fn frr_sees_the_shutdown_at_once() {
    let mut r = Relay::start(("ms", 43), BGPFC_AS, false, false);
    assert!(r.bgpfcd.terminate(Duration::from_secs(10)));
    let neighbor = || {
        r.frr
            .vtysh(&r.lab, &format!("show bgp neighbors {}", r.lab.a_addr))
    };
    // The hold time is 30 s.
    let seen = wait_for(Duration::from_secs(5), || {
        neighbor().contains("Cease/Administrative Shutdown")
    });
    assert!(seen, "{}", neighbor());
}

/// FRR in B and BIRD in C, each with an IPv6 session to bgpfcd and one IPv6
/// route to give it.
fn ipv6_frr_and_bird(lab: &Lab, ns_c: &str) -> (Frr, Bird) {
    // With zebra: without the interfaces it knows from it, FRR refuses a
    // next hop with a link-local address.
    let frr = Frr::start_with_bfd(
        lab,
        &lab.b,
        &OtherOpts {
            local_as: FRR_AS,
            local: lab.b_addr,
            neighbor: lab.a_addr,
            remote_as: BGPFC_AS,
            networks: Vec::new(),
        },
        // bgpfcd starts after it, and refused once FRR waits two minutes by itself.
        " neighbor 2001:db8:9::1 remote-as 65000\n neighbor 2001:db8:9::1 timers connect 3\n\
         \x20address-family ipv6 unicast\n\
         \x20 network 2001:db8:f::/48\n  neighbor 2001:db8:9::1 activate\n\
         \x20exit-address-family\n",
    );
    let bird = Bird::start_with(
        lab,
        ns_c,
        &BirdOpts {
            local_as: BIRD_AS,
            local: lab.c_addr,
            local_port: 179,
            neighbor: lab.a2_addr,
            neighbor_port: 179,
            remote_as: BGPFC_AS,
            hold_time: 30,
            passive: true,
            statics: Vec::new(),
            channel: String::new(),
            protocol: String::new(),
            export: String::new(),
        },
        "protocol static { ipv6; route 2001:db8:b::/48 blackhole; }\n\
         protocol bgp six { local 2001:db8:8::2 as 65030; neighbor 2001:db8:8::1 as 65000;\n\
         \x20 ipv6 { import all; export all; }; }\n",
    );
    (frr, bird)
}

/// IPv6 routes over IPv6 sessions, from BIRD to FRR and from FRR to BIRD,
/// and from a stub that gives its next hop with a link-local address beside
/// the global one (RFC 2545 §3). Does nothing where the kernel has no IPv6.
#[test]
#[ignore = "needs root, frr, bird, iproute2 and IPv6"]
fn ipv6_routes_reach_frr_and_bird() {
    let mut lab = Lab::new("m6", 45);
    let ns_c = lab.add_c();
    if !lab.add_ipv6() {
        eprintln!("skipped: the kernel has no IPv6");
        return;
    }
    let v6 = |a: &str| a.parse::<IpAddr>().unwrap();
    let (frr, bird) = ipv6_frr_and_bird(&lab, &ns_c);
    let six = |addr: &str, asn| NeighborOpts {
        advertisement_interval: Some(0),
        extra: "families ipv6-unicast;".to_owned(),
        ..NeighborOpts::new(v6(addr), asn)
    };
    let stub_addr = lab.add_b_addr(21);
    let bgpfcd = start_bgpfcd(
        &lab,
        &lab.a,
        &BgpfcdOpts {
            listen: vec![lab.a_addr.into(), v6("2001:db8:9::1"), v6("2001:db8:8::1")],
            neighbors: vec![
                // FRR, whose listener has only its IPv4 address, connects.
                NeighborOpts {
                    passive: true,
                    ..six("2001:db8:9::2", FRR_AS)
                },
                six("2001:db8:8::2", BIRD_AS),
                NeighborOpts {
                    passive: true,
                    ..NeighborOpts::new(stub_addr, STUB_AS)
                },
            ],
            ..BgpfcdOpts::single(BGPFC_AS, lab.a_addr, NeighborOpts::new(stub_addr, STUB_AS))
        },
    );
    let mut stub = Stub::start(
        &lab,
        &lab.b,
        "six",
        lab.a_addr,
        StubOpts {
            local: stub_addr,
            router_id: stub_addr,
            asn: STUB_AS,
            old: false,
        },
    );
    stub.wait_up();
    // MP_REACH_NLRI (RFC 4760 §3): IPv6 unicast, 32 octets of next hop,
    // the reserved octet, 2001:db8:a::/48.
    let mut reach = vec![0, 2, 1, 32];
    for hop in ["2001:db8:9::2", "fe80::9"] {
        reach.extend_from_slice(&hop.parse::<Ipv6Addr>().unwrap().octets());
    }
    reach.extend_from_slice(&[0, 48, 0x20, 0x01, 0x0d, 0xb8, 0, 0x0a]);
    stub.send(&announce(
        &[
            ORIGIN_IGP.to_vec(),
            as_path(&[STUB_AS]),
            attribute(0x80, 14, &reach),
        ],
        &[],
    ));
    let at_frr = || frr.vtysh(&lab, "show bgp ipv6 unicast");
    let at_bird = || bird.birdc(&lab, &["show", "route", "all"]);
    let arrived = wait_for(ESTABLISH, || {
        let (frr, bird) = (at_frr(), at_bird());
        frr.contains("2001:db8:b::/48")
            && bird.contains("BGP.as_path: 65000 65020")
            && bird.contains("BGP.as_path: 65000 65010")
    });
    assert!(
        arrived,
        "frr:\n{}\nbird:\n{}\n{}",
        at_frr(),
        at_bird(),
        bgpfcd.log_text()
    );
    // RFC 4271 §5.1.3: a route is not to be "advertised to a peer using an address of that peer
    // as NEXT_HOP", and FRR has the one that the stub names. It has come to BIRD by now.
    assert!(!at_frr().contains("2001:db8:a::/48"), "{}", at_frr());
    // Our own addresses on each link are the next hop: the link-local one
    // too, as we share the link (RFC 2545 §3).
    let route = || frr.vtysh(&lab, "show bgp ipv6 unicast 2001:db8:b::/48");
    let both = wait_for(SOON, || {
        at_bird().contains("BGP.next_hop: 2001:db8:8::1 fe80::") && route().contains("(fe80::")
    });
    assert!(both, "{}\n{}", at_bird(), route());
    // A withdrawal goes the same way.
    let _ = bird.birdc(&lab, &["disable", "static2"]);
    let gone = wait_for(SOON, || !at_frr().contains("2001:db8:b::/48"));
    assert!(gone, "{}\n{}", at_frr(), bgpfcd.log_text());
}

/// How many destinations the speakers of the best-route test compete for.
const DESTINATIONS: u8 = 200;

/// A speaker of the best-route test: its host number and AS. The
/// identifiers run against the addresses, so that the two last steps of
/// RFC 4271 §9.1.2.2 differ.
const SPEAKERS: [(u8, u32); 5] = [
    (21, 65_101),
    (22, 65_101),
    (23, 65_102),
    (24, BGPFC_AS),
    (25, BGPFC_AS),
];

/// The UPDATEs of speaker `n` at `addr`: for most destinations a route
/// whose attributes are drawn from few values, so that the routes of the
/// speakers tie at every step of RFC 4271 §9.1.2.2. The draws are the same
/// on every run.
fn competing_routes(n: usize, addr: Ipv4Addr) -> Vec<Vec<u8>> {
    let (_, asn) = SPEAKERS[n];
    let internal = asn == BGPFC_AS;
    // Marsaglia's xorshift, seeded for the speaker.
    let mut state = 0x9e37_79b9_u32 ^ ((u32::try_from(n).unwrap() + 1) * 0x0101_0101);
    let mut draw = |of: usize| {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        usize::try_from(state >> 8).unwrap() % of
    };
    let mut updates = Vec::new();
    for third in 0..DESTINATIONS {
        if draw(5) == 0 {
            continue;
        }
        let mut path = vec![if internal {
            [65_101, 65_102, 65_103][draw(3)]
        } else {
            asn
        }];
        path.extend((0..draw(3)).map(|_| 65_200 + u32::try_from(draw(9)).unwrap()));
        let origin = [0, 0, 0, 1, 2][draw(5)];
        let mut attributes = vec![
            attribute(0x40, 1, &[origin]),
            as_path(&path),
            next_hop(addr),
        ];
        if draw(3) > 0 {
            let med = [0, 10, 20][draw(3)];
            attributes.push(attribute(0x80, 4, &[0, 0, 0, med]));
        }
        if internal {
            let preference = [90, 100, 100, 100, 110][draw(5)];
            attributes.push(attribute(0x40, 5, &[0, 0, 0, preference]));
        }
        updates.push(announce(&attributes, &[[10, 50, third]]));
    }
    updates
}

/// Start the speakers against whoever is at A, and send their routes; how
/// many there are, and the speakers.
fn compete(lab: &Lab, round: &str, addrs: &[Ipv4Addr]) -> (usize, Vec<Stub>) {
    let mut routes = 0;
    let mut stubs = Vec::new();
    for (n, addr) in addrs.iter().enumerate() {
        let mut stub = Stub::start(
            lab,
            &lab.b,
            &format!("{round}-{n}"),
            lab.a_addr,
            StubOpts {
                local: *addr,
                router_id: Ipv4Addr::new(192, 0, 2, 100 - u8::try_from(n).unwrap()),
                asn: SPEAKERS[n].1,
                old: false,
            },
        );
        stub.wait_up();
        for update in competing_routes(n, *addr) {
            stub.send(&update);
            routes += 1;
        }
        stubs.push(stub);
    }
    (routes, stubs)
}

/// The speaker each destination's best route is from.
type Best = BTreeMap<String, Ipv4Addr>;

/// Wait until `read` has said the same twice in a row, for every
/// destination.
fn settle(what: &str, read: impl Fn() -> Best) -> Best {
    let mut last = Best::new();
    let settled = wait_for(ESTABLISH, || {
        std::thread::sleep(Duration::from_secs(2));
        let now = read();
        let same = !now.is_empty() && now == last;
        last = now;
        same
    });
    assert!(settled, "{what} does not settle: {last:?}");
    last
}

fn bgpfcd_best(lab: &Lab, addrs: &[Ipv4Addr]) -> Best {
    let socket = lab.dir.join("ctl.sock");
    let _bgpfcd = start_bgpfcd(
        lab,
        &lab.a,
        &BgpfcdOpts {
            neighbors: addrs
                .iter()
                .zip(SPEAKERS)
                .map(|(addr, (_, asn))| NeighborOpts {
                    passive: true,
                    ..NeighborOpts::new(*addr, asn)
                })
                .collect(),
            extra: format!("control {{ socket {}; }}", socket.display()),
            ..BgpfcdOpts::single(
                BGPFC_AS,
                lab.a_addr,
                NeighborOpts::new(addrs[0], SPEAKERS[0].1),
            )
        },
    );
    let (_, _stubs) = compete(lab, "bgpfcd", addrs);
    settle("bgpfcd", || {
        let (out, _) = bgpfcctl(&socket, &["show", "routes", "ipv4"]);
        out.lines()
            .filter_map(|l| {
                let (route, from) = l.rsplit_once(" via ")?;
                let prefix = route.split_whitespace().next()?.trim_start_matches('*');
                Some((prefix.to_owned(), from.trim().parse().ok()?))
            })
            .collect()
    })
}

fn frr_best(lab: &Lab, addrs: &[Ipv4Addr]) -> Best {
    use std::fmt::Write as _;
    let (mut global, mut family) = (String::new(), String::new());
    // RFC 4271 §9.1.2.2 c compares MULTI_EXIT_DISC within a group of
    // routes from one AS, and f the identifiers whichever route is older;
    // FRR has to be asked for both.
    global.push_str(" bgp deterministic-med\n bgp bestpath compare-routerid\n");
    for (addr, (_, asn)) in addrs.iter().zip(SPEAKERS).skip(1) {
        let _ = writeln!(global, " neighbor {addr} remote-as {asn}");
        let _ = writeln!(family, "  neighbor {addr} activate");
    }
    let frr = Frr::start_with(
        lab,
        &lab.a,
        &OtherOpts {
            local_as: BGPFC_AS,
            local: lab.a_addr,
            neighbor: addrs[0],
            remote_as: SPEAKERS[0].1,
            networks: Vec::new(),
        },
        &global,
        &family,
    );
    let (_, _stubs) = compete(lab, "frr", addrs);
    settle("frr", || {
        // The first route of a destination has its prefix, the others do
        // not; the next hop, which is the speaker, follows the marks.
        let mut prefix = String::new();
        let mut best = Best::new();
        for line in frr.vtysh(lab, "show bgp ipv4 unicast").lines() {
            if !line.starts_with('*') {
                continue;
            }
            let (marks, rest) = line.split_at(3.min(line.len()));
            let mut words = rest.split_whitespace().peekable();
            if words.peek().is_some_and(|w| w.contains('/')) {
                words.next().unwrap_or_default().clone_into(&mut prefix);
            }
            if marks.contains('>')
                && let Some(hop) = words.next().and_then(|w| w.parse().ok())
            {
                best.insert(prefix.clone(), hop);
            }
        }
        best
    })
}

fn bird_best(lab: &Lab, addrs: &[Ipv4Addr]) -> Best {
    use std::fmt::Write as _;
    // The routes that resolve the next hops of internal ones.
    let mut others = "protocol direct { ipv4; }\n".to_owned();
    for (addr, (_, asn)) in addrs.iter().zip(SPEAKERS).skip(1) {
        let _ = writeln!(
            others,
            "protocol bgp {{ local {} as {BGPFC_AS}; neighbor {addr} as {asn}; passive on;\n\
             \x20 deterministic med on; ipv4 {{ import all; export none; }}; }}",
            lab.a_addr
        );
    }
    let bird = Bird::start_with(
        lab,
        &lab.a,
        &BirdOpts {
            local_as: BGPFC_AS,
            local: lab.a_addr,
            local_port: 179,
            neighbor: addrs[0],
            neighbor_port: 179,
            remote_as: SPEAKERS[0].1,
            hold_time: 90,
            passive: true,
            statics: Vec::new(),
            channel: String::new(),
            protocol: "deterministic med on;".to_owned(),
            export: "none".to_owned(),
        },
        &others,
    );
    let (_, _stubs) = compete(lab, "bird", addrs);
    settle("bird", || {
        let mut prefix = String::new();
        let mut best = Best::new();
        for line in bird.birdc(lab, &["show", "route", "primary"]).lines() {
            if let Some(hop) = line.trim().strip_prefix("via ") {
                if let Some(hop) = hop.split_whitespace().next().and_then(|h| h.parse().ok()) {
                    best.insert(prefix.clone(), hop);
                }
            } else if let Some(p) = line.split_whitespace().next() {
                p.clone_into(&mut prefix);
            }
        }
        best
    })
}

/// RFC 4271 §9.1.2.2: given the same routes from the same neighbors at the
/// same address, bgpfcd, FRR and BIRD choose the same ones.
#[test]
#[ignore = "needs root, frr, bird and iproute2"]
fn the_best_routes_are_those_of_frr_and_bird() {
    let lab = Lab::new("mb", 44);
    let addrs: Vec<Ipv4Addr> = SPEAKERS
        .iter()
        .map(|(host, _)| lab.add_b_addr(*host))
        .collect();
    let ours = bgpfcd_best(&lab, &addrs);
    let frr = frr_best(&lab, &addrs);
    let bird = bird_best(&lab, &addrs);
    assert!(
        ours.len() >= usize::from(DESTINATIONS) - 2,
        "{}",
        ours.len()
    );
    let differ = |theirs: &Best| -> Vec<String> {
        ours.iter()
            .filter(|(p, from)| theirs.get(*p) != Some(from))
            .map(|(p, from)| format!("{p}: {from}, they {:?}", theirs.get(p)))
            .collect()
    };
    assert_eq!(differ(&frr), Vec::<String>::new(), "frr");
    assert_eq!(differ(&bird), Vec::<String>::new(), "bird");
    // Every speaker wins somewhere, or the routes would test little.
    for addr in &addrs {
        assert!(ours.values().any(|from| from == addr), "{addr} never wins");
    }
}
