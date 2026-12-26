//! What the filters of a configuration in BIRD's language make of routes for Babel, and of those
//! that Babel has found, which it tells others of only as its export filter says
//! ([`Policies::for_igp`], [`Policies::import`]).

use bgpfc_policy::{Engine, OfBabel, OfOspf, bird};
use bgpfc_rib::igp::Told;
use bgpfc_rib::{Extra, Forward, Policies, Rib, RovState, local::Learned};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn};

const CONFIG: &str = "
router id 192.0.2.1;
protocol device { }
protocol ospf v2 { ipv4 { export all; }; area 0 { interface \"a\"; }; }
protocol babel {
  ipv4 {
    import filter { if babel_metric > 900 then reject;
      if from = fe80::9 then preference = 160;
      if ifname = \"eth7\" then accept; accept; };
    export filter { if source = RTS_OSPF then { babel_metric = 77; accept; }
      if net = 10.0.3.0/24 then reject;
      if net = 10.0.4.0/24 then babel_metric = 70000;
      if source = RTS_BABEL then { babel_metric = babel_metric + 5; accept; } accept; };
  };
  ipv6 { export in 2001:db8::/32 all; };
}
protocol babel other { ipv4 { export where defined(babel_router_id); }; }
";
const OSPF: u16 = 1;
const BABEL: u16 = 2;
const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn engine() -> Engine {
    let config = bgpfc_config::parse_str("test", CONFIG).unwrap_or_else(|e| panic!("{e}"));
    Engine::new(&config).unwrap()
}

fn babel(metric: u16, from: &str) -> Learned {
    let of = OfBabel {
        metric,
        router: 0x0001_0203_c000_0209,
        seqno: 7,
        from: from.parse().unwrap(),
    };
    Learned {
        ways: vec![(Some("10.1.0.2".parse().unwrap()), 2, 1)],
        cost: metric.into(),
        rank: metric.into(),
        own: OfBabel::kept(Some(&of)),
    }
}

fn ospf() -> Learned {
    let of = OfOspf {
        kind: 0,
        cost: 20,
        external: 0,
        tag: 0,
        router: [192, 0, 2, 9].into(),
    };
    Learned {
        ways: vec![(Some("10.1.0.3".parse().unwrap()), 2, 1)],
        cost: 20,
        rank: 0,
        own: of.kept(),
    }
}

/// None any longer.
fn nothing() -> Learned {
    Learned {
        ways: Vec::new(),
        cost: 0,
        rank: 0,
        own: OfBabel::kept(None),
    }
}

fn rib(found: Vec<(u16, &str, Learned)>) -> Rib {
    let mut rib = Rib::with_policies(Asn(64_512), Box::new(engine()));
    let now = std::time::Instant::now();
    for (source, prefix, route) in found {
        let routes = vec![(p(prefix), Some(route))];
        rib.learn(source, routes, now, &mut Vec::new());
    }
    rib
}

/// What the protocol in the place `igp` tells of the best route to `prefix`: OSPF, Babel and the
/// other one.
fn told(rib: &Rib, igp: usize, prefix: &str) -> Option<Told> {
    let prefix = p(prefix);
    let family = prefix.family();
    let best = rib.candidates(family, prefix);
    let best = best.first()?;
    engine().for_igp(
        igp,
        best.peer,
        (family, prefix),
        best.attrs,
        RovState::Disabled,
    )
}

fn lines(rib: &Rib, prefix: &str) -> Vec<String> {
    let all = rib.candidates(V4, p(prefix));
    let line = |extra: &Extra| bird::igp_line(extra, extra.preference.unwrap()).unwrap();
    all.iter().map(|r| line(r.attrs.extra().unwrap())).collect()
}

const BABEL_LINE: &str = "(130/96) [00:01:02:03:c0:00:02:09]";

/// The preference of the channel decides between two protocols, or what a filter makes of it.
#[test]
fn routes_of_babel_come_after_those_of_ospf() {
    let rib = rib(vec![
        (BABEL, "10.0.0.0/24", babel(96, "fe80::2")),
        (OSPF, "10.0.0.0/24", ospf()),
        (BABEL, "10.0.1.0/24", babel(96, "fe80::9")),
        (OSPF, "10.0.1.0/24", ospf()),
        (BABEL, "10.0.2.0/24", babel(901, "fe80::2")),
        (BABEL, "10.0.3.0/24", nothing()),
        (OSPF, "10.0.3.0/24", ospf()),
    ]);
    let ospf = " I (150/20) [192.0.2.9]";
    assert_eq!(
        lines(&rib, "10.0.0.0/24"),
        [ospf, &format!(" {BABEL_LINE}")]
    );
    let first = BABEL_LINE.replace("130", "160");
    assert_eq!(lines(&rib, "10.0.1.0/24"), [&format!(" {first}"), ospf]);
    assert_eq!(lines(&rib, "10.0.2.0/24"), [""; 0]);
    // One that leads nowhere is the last of all.
    let nowhere = " (1/65535) [00:00:00:00:00:00:00:00]";
    assert_eq!(lines(&rib, "10.0.3.0/24"), [ospf, nowhere]);
}

#[test]
fn babel_tells_of_its_own_routes_as_its_filter_says() {
    let rib = rib(vec![
        (BABEL, "10.0.0.0/24", babel(96, "fe80::2")),
        (OSPF, "10.0.1.0/24", ospf()),
        (BABEL, "10.0.3.0/24", babel(96, "fe80::2")),
        (BABEL, "10.0.4.0/24", babel(96, "fe80::2")),
        (BABEL, "10.0.5.0/24", nothing()),
        (BABEL, "2001:db8::/48", babel(96, "fe80::2")),
        (BABEL, "2001:db9::/48", babel(96, "fe80::2")),
    ]);
    let of = Some((0x0001_0203_c000_0209, 7));
    let first = |prefix: &str| told(&rib, 1, prefix).map(|t| (t.metric, t.of));
    assert_eq!(first("10.0.0.0/24"), Some((101, of)));
    // One of another protocol is its own from now on.
    assert_eq!(first("10.0.1.0/24"), Some((77, None)));
    assert_eq!(first("10.0.3.0/24"), None);
    // More than there is room for is as far as nothing is.
    assert_eq!(first("10.0.4.0/24"), Some((0xffff, of)));
    // "Reject our own unreachable routes": others are told that it is gone.
    assert_eq!(first("10.0.5.0/24"), None);
    assert_eq!(first("2001:db8::/48"), Some((96, of)));
    assert_eq!(first("2001:db9::/48"), None);
    // OSPF is told of them like of any others, and another Babel as well: there it is the source.
    assert_eq!(told(&rib, 0, "10.0.0.0/24").unwrap().metric, 10_000);
    assert_eq!(
        told(&rib, 2, "10.0.0.0/24").map(|t| (t.metric, t.of)),
        Some((96, None))
    );
    assert_eq!(told(&rib, 2, "10.0.1.0/24"), None);
    assert_eq!(told(&rib, 2, "2001:db8::/48"), None);
}

#[test]
fn commands_show_what_babel_says_of_a_route() {
    let rib = rib(vec![
        (BABEL, "10.0.0.0/24", babel(96, "fe80::2")),
        (BABEL, "10.0.1.0/24", nothing()),
    ]);
    let one = |prefix: &str| {
        let all = rib.candidates(V4, p(prefix));
        let r = &all.first().unwrap();
        let extra = r.attrs.extra().unwrap();
        assert_eq!(bird::igp_source(extra), "Babel");
        let from = bird::told_by(extra).map(|a| a.to_string());
        (r.attrs.forward(), from, bird::shown(extra, &|_| None))
    };
    let named = |n: &str, v: &str| (n.to_owned(), v.to_owned());
    let all = vec![
        named("from", "fe80::2"),
        named("babel_metric", "96"),
        named("babel_router_id", "00:01:02:03:c0:00:02:09"),
    ];
    let from = Some("fe80::2".to_owned());
    assert_eq!(one("10.0.0.0/24"), (Forward::NextHop, from, all));
    assert_eq!(one("10.0.1.0/24"), (Forward::Discard, None, Vec::new()));
}
