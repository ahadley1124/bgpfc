//! What the filters of a configuration in BIRD's language make of routes for OSPF, and of those
//! that OSPF has found ([`Policies::for_igp`], [`Policies::import`]).

use std::net::Ipv4Addr;

use bgpfc_policy::{Engine, OfOspf, bird};
use bgpfc_rib::igp::Told;
use bgpfc_rib::{
    Extra, Forward, LocalSource, Origination, Policies, Rib, RovState, local::Learned,
};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn};

const CONFIG: &str = "
router id 192.0.2.1;
protocol device { }
protocol static own { ipv4;
  route 10.0.0.0/24 blackhole;
  route 10.0.1.0/24 blackhole { ospf_metric1 = 33; };
  route 10.0.2.0/24 blackhole { ospf_metric2 = 44; ospf_tag = 9; };
  route 10.0.3.0/24 blackhole { ospf_metric1 = 5; ospf_metric2 = 44; };
  route 10.0.4.0/24 blackhole { ospf_metric1 = 99999999; };
  route 10.0.5.0/24 blackhole;
}
protocol ospf v2 one {
  ipv4 { import filter { if source = RTS_OSPF_EXT2 then { bgp_med = ospf_metric2; accept; }
      if ospf_metric1 > 50 then reject; accept; };
    export where source = RTS_STATIC && net != 10.0.5.0/24; };
  area 0 { interface \"a\"; };
}
protocol ospf v2 two { ipv4 { preference 77; export all; }; area 0 { interface \"b\"; }; }
";

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

fn engine() -> Engine {
    let config = bgpfc_config::parse_str("test", CONFIG).unwrap_or_else(|e| panic!("{e}"));
    Engine::new(&config).unwrap()
}

/// A RIB with the static routes, and what each of the two protocols has found.
fn rib(found: &[(u16, &str, OfOspf)]) -> Rib {
    let config = bgpfc_config::parse_str("test", CONFIG).unwrap();
    let mut rib = Rib::with_policies(Asn(64_512), Box::new(engine()));
    let now = std::time::Instant::now();
    let one = |n: &bgpfc_config::ast::Network| {
        let network = bgpfc_rib::Network {
            discard: true,
            source: n.source,
            ..bgpfc_rib::Network::default()
        };
        (n.prefix, network)
    };
    let networks = config.originate.unwrap().networks;
    let own = Origination {
        networks: networks.iter().map(one).collect(),
        ..Origination::default()
    };
    rib.set_origination(own, now, &mut Vec::new());
    for (source, prefix, of) in found {
        let route = Learned {
            ways: vec![(Some("10.1.0.2".parse().unwrap()), 2, 1)],
            cost: of.cost,
            rank: 0,
            own: of.kept(),
        };
        rib.learn(
            *source,
            vec![(p(prefix), Some(route))],
            now,
            &mut Vec::new(),
        );
    }
    rib
}

/// What the protocol in the place `igp` tells of the best route to `prefix`.
fn told(rib: &Rib, igp: usize, prefix: &str) -> Option<Told> {
    let best = rib.candidates(V4, p(prefix));
    let best = best.first()?;
    engine().for_igp(
        igp,
        best.peer,
        (V4, p(prefix)),
        best.attrs,
        RovState::Disabled,
    )
}

#[test]
fn metrics_are_those_that_filters_set() {
    let rib = rib(&[]);
    let first = |prefix: &str| told(&rib, 0, prefix).map(|t| (t.type_2, t.metric, t.tag));
    // None set: the second type, 10000.
    assert_eq!(first("10.0.0.0/24"), Some((true, 10_000, 0)));
    assert_eq!(first("10.0.1.0/24"), Some((false, 33, 0)));
    assert_eq!(first("10.0.2.0/24"), Some((true, 44, 9)));
    // Both: it is one more, as by the BIRD that this was compared with.
    assert_eq!(first("10.0.3.0/24"), Some((true, 45, 0)));
    // RFC 2328 §A.4.5 has 24 bits for it.
    assert_eq!(first("10.0.4.0/24"), Some((false, 0x00ff_ffff, 0)));
    // What the filter does not take.
    assert_eq!(first("10.0.5.0/24"), None);
    assert!(told(&rib, 1, "10.0.5.0/24").is_some());
}

const FOUND: OfOspf = OfOspf {
    kind: 0,
    cost: 20,
    external: 0,
    tag: 0,
    router: Ipv4Addr::new(192, 0, 2, 9),
};

#[test]
fn what_ospf_has_found_goes_through_its_filters() {
    let external = OfOspf {
        kind: 3,
        external: 60,
        tag: 0x4d,
        ..FOUND
    };
    let far = OfOspf { cost: 60, ..FOUND };
    // `device1` and `own` come before the two.
    let rib = rib(&[
        (2, "10.9.0.0/24", FOUND),
        (2, "10.9.1.0/24", external),
        (2, "10.9.2.0/24", far),
        (3, "10.9.3.0/24", far),
    ]);
    let line = |prefix: &str| {
        let all = rib.candidates(V4, p(prefix));
        let r = all.first()?;
        assert_eq!(LocalSource::of(r.peer), Some(LocalSource::Learned));
        let extra = r.attrs.extra().unwrap();
        assert_eq!(r.attrs.forward(), Forward::NextHop);
        Some((bird::igp_line(extra, extra.preference?)?, r.attrs.med()))
    };
    let first = line("10.9.0.0/24").unwrap();
    assert_eq!(first, (" I (150/20) [192.0.2.9]".to_owned(), None));
    let second = line("10.9.1.0/24").unwrap();
    assert_eq!(
        second,
        (" E2 (150/20/60) [4d] [192.0.2.9]".to_owned(), Some(60))
    );
    assert_eq!(line("10.9.2.0/24"), None);
    // The other protocol has another filter, and another preference.
    let third = line("10.9.3.0/24").unwrap();
    assert_eq!(third, (" I (77/60) [192.0.2.9]".to_owned(), None));
    // Nobody is told of his own routes, but of those of the other.
    assert_eq!(told(&rib, 1, "10.9.3.0/24"), None);
    let of_other = told(&rib, 1, "10.9.1.0/24").unwrap();
    assert_eq!((of_other.metric, of_other.tag), (61, 0x4d));
}

#[test]
fn commands_show_what_ospf_says_of_a_route() {
    let extra = Extra {
        own: OfOspf {
            kind: 2,
            tag: 1,
            ..FOUND
        }
        .kept(),
        ..Extra::default()
    };
    assert_eq!(bird::igp_source(&extra), "OSPF-E1");
    let shown = bird::shown(&extra, &|_| None);
    let shown: Vec<(&str, &str)> = shown.iter().map(|(n, v)| (&**n, &**v)).collect();
    let all = [
        ("ospf_metric1", "20"),
        ("ospf_tag", "0x00000001"),
        ("ospf_router_id", "192.0.2.9"),
    ];
    assert_eq!(shown, all);
}

/// A filter that asks where a route goes is told of each, whatever it was told before.
#[test]
fn filters_see_where_a_route_goes() {
    let text = CONFIG.replace(
        "export where source = RTS_STATIC && net != 10.0.5.0/24;",
        "export where ifname ~ \"dum*\" || gw = 10.1.0.2;",
    );
    let config = bgpfc_config::parse_str("test", &text).unwrap_or_else(|e| panic!("{e}"));
    let engine = Engine::new(&config).unwrap();
    assert!(engine.asks_ways());
    assert!(!self::engine().asks_ways());
    let rib = rib(&[]);
    let to = p("10.0.0.0/24");
    let best = rib.candidates(V4, to);
    let best = best.first().unwrap();
    let tells = |router: Option<&str>, interface| {
        engine.goes(router.map(|r| r.parse().unwrap()), interface);
        let told = engine.for_igp(0, best.peer, (V4, to), best.attrs, RovState::Disabled);
        told.is_some()
    };
    assert!(tells(None, Some("dummy0")));
    assert!(!tells(None, Some("eth0")));
    assert!(tells(Some("10.1.0.2"), Some("eth0")));
    assert!(!tells(Some("10.1.0.3"), Some("eth0")));
    assert!(!tells(None, None));
}
