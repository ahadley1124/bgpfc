//! What the filters of a configuration in BIRD's language have hosts told of in router
//! advertisements ([`Policies::for_igp`]).

use bgpfc_policy::{Engine, OfRip, bird};
use bgpfc_rib::igp::Told;
use bgpfc_rib::{Policies, Rib, RovState, local::Learned};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn};

const CONFIG: &str = "
router id 192.0.2.1;
protocol device { }
protocol rip ng found { interface \"a\"; ipv6 { import filter {
  if net = 2001:db8:a::/48 then radv_preference = RA_PREF_LOW;
  if net = 2001:db8:b::/48 then radv_preference = RA_PREF_MEDIUM;
  if net = 2001:db8:c::/48 then radv_preference = RA_PREF_HIGH;
  accept; }; }; }
protocol radv all { propagate routes; trigger ::/0;
  ipv6 { export filter {
    if net = 2001:db8:1::/48 then { radv_preference = RA_PREF_HIGH; radv_lifetime = 60; }
    if net = 2001:db8:2::/48 then radv_preference = RA_PREF_LOW;
    if net = 2001:db8:3::/48 then radv_preference = RA_PREF_MEDIUM;
    if net = 2001:db8:4::/48 then radv_lifetime = 0;
    if net = 2001:db8:9::/48 then reject;
    accept; }; };
}
protocol radv one { ipv6 { export all; }; trigger 2001:db8:9::/48; }
protocol radv none { trigger 2001:db8:1::/48; interface \"b\"; }
";

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn engine() -> Engine {
    let config = bgpfc_config::parse_str("test", CONFIG).unwrap_or_else(|e| panic!("{e}"));
    Engine::new(&config).unwrap()
}

/// Have RIP find a route to `prefix`.
fn learn(rib: &mut Rib, prefix: &str) {
    let of = OfRip {
        metric: 2,
        tag: 0,
        from: None,
    };
    let route = Learned {
        ways: vec![(Some("fe80::2".parse().unwrap()), 2, 1)],
        cost: 2,
        rank: 2,
        own: of.kept(),
    };
    let now = std::time::Instant::now();
    let route = vec![(p(prefix), Some(route))];
    rib.learn(1, route, now, &mut Vec::new());
}

#[test]
fn filters_say_how_hosts_are_told() {
    let (mut rib, engine) = (
        Rib::with_policies(Asn(64_512), Box::new(engine())),
        engine(),
    );
    let told = |igp: usize, prefix: &str, rib: &mut Rib| {
        learn(rib, prefix);
        let best = rib.candidates(AddressFamily::IPV6_UNICAST, p(prefix));
        let best = best.first()?;
        let of = (AddressFamily::IPV6_UNICAST, p(prefix));
        engine.for_igp(igp, best.peer, of, best.attrs, RovState::Disabled)
    };
    // The one of RIP is the first.
    let mut of = |igp, prefix: &str| {
        let Told {
            type_2,
            is_its_own,
            metric,
            tag,
            via,
            of: router,
        } = told(igp, prefix, &mut rib)?;
        assert!(!is_its_own && via.is_none() && router.is_none());
        Some((metric, type_2.then_some(tag)))
    };
    assert_eq!(of(1, "2001:db8:1::/48"), Some((2, Some(60))));
    assert_eq!(of(1, "2001:db8:2::/48"), Some((4, None)));
    assert_eq!(of(1, "2001:db8:3::/48"), Some((1, None)));
    assert_eq!(of(1, "2001:db8:4::/48"), Some((0, Some(0))));
    assert_eq!(of(1, "2001:db8:5::/48"), Some((0, None)));
    assert_eq!(of(1, "2001:db8:9::/48"), None);
    assert_eq!(of(1, "::/0"), Some((0, None)));
    // Without `propagate routes` there is the trigger alone.
    assert_eq!(of(2, "2001:db8:9::/48"), Some((0, None)));
    assert_eq!(of(2, "2001:db8:1::/48"), None);
    assert_eq!(of(3, "2001:db8:1::/48"), None);
}

#[test]
fn commands_show_preferences_by_name() {
    let mut rib = Rib::with_policies(Asn(64_512), Box::new(engine()));
    for (prefix, name) in [
        ("2001:db8:a::/48", "low"),
        ("2001:db8:b::/48", "medium"),
        ("2001:db8:c::/48", "high"),
    ] {
        learn(&mut rib, prefix);
        let all = rib.candidates(AddressFamily::IPV6_UNICAST, p(prefix));
        let extra = all.first().unwrap().attrs.extra().unwrap();
        let shown = bird::shown(extra, &|_| None);
        let found = shown.iter().find(|(n, _)| n == "radv_preference");
        assert_eq!(found.map(|(_, v)| &**v), Some(name));
    }
}
