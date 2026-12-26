//! What the filters of a configuration in BIRD's language see of a route of our own.

use bgpfc_policy::Engine;
use bgpfc_rib::{OriginSaid, Origination, Rib};
use bgpfc_wire::attribute::Origin;
use bgpfc_wire::types::{AddressFamily, Asn};

/// What `of` finds in the best route to the first network of a file.
fn best<T>(text: &str, of: impl Fn(&bgpfc_rib::AttrSet) -> T) -> Option<T> {
    let text = format!("router id 192.0.2.1; {text}");
    let config = bgpfc_config::parse_str("test", &text).unwrap_or_else(|e| panic!("{e}"));
    let engine = Engine::new(&config).unwrap();
    let mut rib = Rib::with_policies(Asn(64_512), Box::new(engine));
    let all = &config.originate.as_ref().unwrap().networks;
    let one = |n: &bgpfc_config::ast::Network| {
        let network = bgpfc_rib::Network {
            discard: true,
            source: n.source,
            ..bgpfc_rib::Network::default()
        };
        (n.prefix, network)
    };
    let own = Origination {
        networks: all[..1].iter().map(one).collect(),
        further: (1..)
            .zip(&all[1..])
            .map(|(i, n)| ((n.prefix, i), one(n).1))
            .collect(),
        ..Origination::default()
    };
    rib.set_origination(own, std::time::Instant::now(), &mut Vec::new());
    let routes = rib.candidates(AddressFamily::IPV4_UNICAST, all[0].prefix);
    Some(of(routes.first()?.attrs))
}

/// The origin of the one route of a static protocol with `filter`, and who says so.
fn origin(filter: &str) -> Option<(Origin, OriginSaid)> {
    let text = format!(
        "protocol static own {{ ipv4 {{ import filter {{ {filter} }}; }}; \
         route 10.0.0.0/24 blackhole; }}"
    );
    best(&text, |a| (a.origin(), a.marks().origin))
}

/// A static route has no `bgp_origin` until a filter gives it one, and is sent with IGP all the
/// same.
#[test]
fn a_static_route_has_no_origin_of_its_own() {
    let nobody = Some((Origin::Igp, OriginSaid::Nobody));
    let somebody = |origin| Some((origin, OriginSaid::Somebody));
    assert_eq!(origin("accept;"), nobody);
    let reject = "if bgp_origin = ORIGIN_IGP then reject; accept;";
    assert_eq!(origin(reject), nobody);
    assert_eq!(
        origin("if defined(bgp_origin) then reject; accept;"),
        nobody
    );
    let igp = "bgp_origin = ORIGIN_IGP;";
    assert_eq!(origin(&format!("{igp} accept;")), somebody(Origin::Igp));
    assert_eq!(origin(&format!("{igp} {reject}")), None);
    let egp = origin("bgp_origin = ORIGIN_EGP; accept;");
    assert_eq!(egp, somebody(Origin::Egp));
}

/// What stands in the braces of a static route is said after the `preference` of its channel, and
/// before the filter, however many protocols there are.
#[test]
fn a_static_route_may_have_a_preference_of_its_own() {
    let a = "protocol static a { ipv4 { preference 210; };
        route 10.0.0.0/24 blackhole { preference = 90; bgp_med = 1; }; }";
    let of = |more: &str| {
        let text = format!("{a} {more}");
        best(&text, |a| (a.extra().unwrap().preference, a.med()))
    };
    assert_eq!(of(""), Some((Some(90), Some(1))));
    let b = "protocol static b { ipv4; route 10.0.0.0/24 blackhole { bgp_med = 2; }; }";
    assert_eq!(of(b), Some((Some(200), Some(2))));
    let c = "protocol static c { ipv4 { preference 9; import filter { bgp_med = bgp_med + 1;
        accept; }; }; route 10.0.0.0/24 blackhole { preference = 300; bgp_med = 5; }; }";
    assert_eq!(of(&format!("{b} {c}")), Some((Some(300), Some(6))));
}
