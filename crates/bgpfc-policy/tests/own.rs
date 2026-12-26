//! What the filters of a configuration in BIRD's language see of a route of our own.

use bgpfc_policy::Engine;
use bgpfc_rib::{OriginSaid, Origination, Rib};
use bgpfc_wire::attribute::Origin;
use bgpfc_wire::types::{AddressFamily, Asn};

/// The origin of the one route of a static protocol with `filter`, and who says so.
fn origin(filter: &str) -> Option<(Origin, OriginSaid)> {
    let text = format!(
        "router id 192.0.2.1; protocol static own {{ ipv4 {{ import filter {{ {filter} }}; }}; \
         route 10.0.0.0/24 blackhole; }}"
    );
    let config = bgpfc_config::parse_str("test", &text).unwrap_or_else(|e| panic!("{e}"));
    let engine = Engine::new(&config).unwrap();
    let mut rib = Rib::with_policies(Asn(64_512), Box::new(engine));
    let network = &config.originate.as_ref().unwrap().networks[0];
    let own = bgpfc_rib::Network {
        discard: true,
        source: network.source,
        ..bgpfc_rib::Network::default()
    };
    let own = Origination {
        networks: [(network.prefix, own)].into(),
        ..Origination::default()
    };
    rib.set_origination(own, std::time::Instant::now(), &mut Vec::new());
    let routes = rib.candidates(AddressFamily::IPV4_UNICAST, network.prefix);
    let a = &routes.first()?.attrs;
    Some((a.origin(), a.marks().origin))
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
