//! What the filters of a configuration in BIRD's language make of routes for RIP, and of those
//! that RIP has found ([`Policies::for_igp`], [`Policies::import`]).

use std::net::IpAddr;

use bgpfc_policy::{Engine, OfRip, bird};
use bgpfc_rib::igp::Told;
use bgpfc_rib::{Extra, Policies, Rib, RovState, local::Learned};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn};

const CONFIG: &str = "
router id 192.0.2.1;
protocol device { }
protocol rip one {
  ipv4 { import filter { if source != RTS_RIP || rip_metric > 9 then reject;
      if rip_tag = 7 then { rip_metric = rip_metric + 5; rip_tag = 0; } accept; };
    export filter { if net = 10.9.1.0/24 then rip_metric = 12; accept; }; };
  interface \"a\";
}
protocol rip two { ipv4 { export where proto = \"two\"; }; interface \"b\"; }
protocol ospf v2 three { ipv4 { export all; }; area 0 { interface \"c\"; }; }
";

const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn engine() -> Engine {
    let config = bgpfc_config::parse_str("test", CONFIG).unwrap_or_else(|e| panic!("{e}"));
    Engine::new(&config).unwrap()
}

fn found(metric: u32, tag: u32) -> OfRip {
    OfRip {
        metric,
        tag,
        from: None,
    }
}

fn rib(routes: &[(u16, &str, OfRip)]) -> Rib {
    let mut rib = Rib::with_policies(Asn(64_512), Box::new(engine()));
    for (source, prefix, of) in routes {
        let route = Learned {
            ways: vec![(Some("10.1.0.2".parse().unwrap()), 2, 1)],
            cost: of.metric,
            rank: of.metric,
            own: of.kept(),
        };
        let now = std::time::Instant::now();
        let route = vec![(p(prefix), Some(route))];
        rib.learn(*source, route, now, &mut Vec::new());
    }
    rib
}

/// What the protocol in the place `igp` tells of the best route to `prefix`; those of OSPF come
/// first.
fn told(rib: &Rib, igp: usize, prefix: &str) -> Option<Told> {
    let best = rib.candidates(V4, p(prefix));
    let best = best.first()?;
    let of = (V4, p(prefix));
    engine().for_igp(igp, best.peer, of, best.attrs, RovState::Disabled)
}

/// The best route to `prefix`: which protocol it is of, and its line.
fn line(rib: &Rib, prefix: &str) -> Option<(u16, String)> {
    let all = rib.candidates(V4, p(prefix));
    let extra = all.first()?.attrs.extra()?;
    Some((extra.source?, bird::igp_line(extra, extra.preference?)?))
}

#[test]
fn what_rip_has_found_goes_through_its_filters() {
    // `device1` comes before them.
    let rib = rib(&[
        (1, "10.9.0.0/24", found(2, 0)),
        (1, "10.9.1.0/24", found(3, 0x4d)),
        (1, "10.9.2.0/24", found(10, 0)),
        (2, "10.9.2.0/24", found(10, 0)),
        // Of two that are preferred alike the nearer one is used, as the filters have them.
        (1, "10.9.3.0/24", found(2, 7)),
        (2, "10.9.3.0/24", found(6, 0)),
        (1, "10.9.4.0/24", found(3, 0)),
        (2, "10.9.4.0/24", found(3, 0)),
    ]);
    let is = |source, line: &str| Some((source, line.to_owned()));
    assert_eq!(line(&rib, "10.9.0.0/24"), is(1, " (120/2)"));
    assert_eq!(line(&rib, "10.9.1.0/24"), is(1, " (120/3) [004d]"));
    assert_eq!(line(&rib, "10.9.2.0/24"), is(2, " (120/10)"));
    assert_eq!(line(&rib, "10.9.3.0/24"), is(2, " (120/6)"));
    assert_eq!(line(&rib, "10.9.4.0/24"), is(1, " (120/3)"));

    let of = |igp, prefix: &str| {
        let told = told(&rib, igp, prefix)?;
        Some((told.metric, told.tag, told.is_its_own))
    };
    // RIP tells of its own routes, if its filter says so, and OSPF of those of RIP.
    assert_eq!(of(1, "10.9.0.0/24"), Some((2, 0, true)));
    assert_eq!(of(1, "10.9.1.0/24"), Some((12, 0x4d, true)));
    assert_eq!(of(1, "10.9.3.0/24"), Some((6, 0, false)));
    assert_eq!(of(2, "10.9.0.0/24"), None);
    assert_eq!(of(2, "10.9.3.0/24"), Some((6, 0, true)));
    assert_eq!(of(0, "10.9.0.0/24"), Some((10_000, 0, false)));
}

#[test]
fn commands_show_what_rip_says_of_a_route() {
    let from: IpAddr = "10.1.0.2".parse().unwrap();
    let extra = Extra {
        own: OfRip {
            from: Some(from),
            ..found(2, 0x4d)
        }
        .kept(),
        ..Extra::default()
    };
    assert_eq!(bird::igp_source(&extra), "RIP");
    assert_eq!(bird::told_by(&extra), Some(from));
    let shown = bird::shown(&extra, &|_| None);
    let shown: Vec<(&str, &str)> = shown.iter().map(|(n, v)| (&**n, &**v)).collect();
    let all = [
        ("from", "10.1.0.2"),
        ("rip_metric", "2"),
        ("rip_tag", "004d"),
    ];
    assert_eq!(shown, all);
}
