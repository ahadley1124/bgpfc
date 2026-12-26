//! What the filters of a configuration in BIRD's language see of a route of our own.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bgpfc_policy::Engine;
use bgpfc_rib::local::Way;
use bgpfc_rib::nexthop::{KernelChange, KernelRoute, KernelTable, KernelUpdate, Via};
use bgpfc_rib::{
    AttrSet, Network, OriginSaid, Origination, PeerInfo, Policies, Rib, RovState, SessionOptions,
    ValidationSource, Verdict, VrpSet,
};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::Origin;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::PeerKind;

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

/// The neighbor of `asn` at 192.0.2.9; we are 192.0.2.1 of AS 65000.
fn neighbor(asn: u32) -> PeerInfo {
    let v4 = AddressFamily::IPV4_UNICAST;
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: IpAddr::from([192, 0, 2, 9]),
        local_addr: IpAddr::from([192, 0, 2, 1]),
        remote_as: Asn(asn),
        router_id: RouterId::new(9).unwrap(),
        kind: if asn == 65_000 {
            PeerKind::Internal
        } else {
            PeerKind::External
        },
        families: vec![v4],
        receive_families: vec![v4],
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
        options: SessionOptions::default(),
    }
}

/// Attributes with `path`.
fn attrs(path: AsPath) -> Arc<AttrSet> {
    let mut rib = Rib::new(Asn(65_000));
    let prefix = "10.0.0.0/8".parse().unwrap();
    let own = Origination {
        networks: [(prefix, Network::default())].into(),
        ..Origination::default()
    };
    rib.set_origination(own, Instant::now(), &mut Vec::new());
    let mut attrs = rib.candidates(AddressFamily::IPV4_UNICAST, prefix)[0]
        .attrs
        .unpack();
    attrs.as_path = path;
    attrs.into()
}

/// The next hop and the `LOCAL_PREF` that a static route which goes `way` has for a neighbor in
/// our AS with `options` in its block and `channel` in its channel, as export policy leaves it.
fn sent(way: Way, given: (&str, &str)) -> (IpAddr, Option<u32>) {
    sent_to(65_000, way, given)
}

/// [`sent`], to a neighbor in the AS `asn`.
fn sent_to(asn: u32, way: Way, (options, channel): (&str, &str)) -> (IpAddr, Option<u32>) {
    let text = format!(
        "router id 192.0.2.1; protocol static {{ ipv4; route 10.0.0.0/24 blackhole; }}
         protocol bgp a {{ local 192.0.2.1 as 65000; neighbor 192.0.2.9 as {asn}; {options}
           ipv4 {{ import all; export all; {channel} }}; }}"
    );
    let config = bgpfc_config::parse_str("test", &text).unwrap_or_else(|e| panic!("{e}"));
    let engine = Engine::new(&config).unwrap();
    let mut rib = Rib::with_policies(Asn(65_000), Box::new(engine));
    let (now, out) = (Instant::now(), &mut Vec::new());
    let connected = KernelRoute {
        is_shared: false,
        prefix: "192.0.2.0/24".parse().unwrap(),
        metric: 0,
        via: Via::Unicast {
            gateway: None,
            oif: 2,
            onlink: false,
            labels: bgpfc_wire::encap::Stack::default(),
        },
        protocol: 2,
    };
    let kernel = KernelUpdate::Changes(vec![KernelChange::Route(connected)]);
    rib.kernel_table(KernelTable::Own, kernel, now, out);
    let v4 = AddressFamily::IPV4_UNICAST;
    let peer = neighbor(asn);
    rib.peer_up(peer.clone(), now, out);
    let network = &config.originate.as_ref().unwrap().networks[0];
    let own = Network {
        way: Some(way),
        source: network.source,
        ..Network::default()
    };
    let own = Origination {
        networks: [(network.prefix, own)].into(),
        ..Origination::default()
    };
    rib.set_origination(own, now, out);
    let (_, a) = rib.adj_rib_out(peer.addr, v4).next().unwrap();
    (a.next_hop_addr(), a.local_pref())
}

/// A neighbor is told of the one router that a static route goes to, else of our address, which
/// `next hop address` says; and of the preference that is the default of its block.
#[test]
fn neighbors_are_told_where_a_static_route_goes() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let to = |s: &str| Way::Gateway(ip(s));
    let both = || Way::Several(vec![(to("192.0.2.7"), 1), (to("192.0.2.8"), 1)]);
    let (ours, given) = (ip("192.0.2.1"), "next hop address 192.0.2.77;");
    assert_eq!(sent(to("192.0.2.7"), ("", "")).0, ip("192.0.2.7"));
    assert_eq!(sent(to("192.0.2.7"), ("", given)).0, ip("192.0.2.7"));
    assert_eq!(sent(both(), ("", "")).0, ours);
    assert_eq!(sent(both(), ("", "next hop keep;")).0, ours);
    assert_eq!(sent(both(), ("", given)).0, ip("192.0.2.77"));
    // One of another AS that is not known to be on the link of the router is told of us.
    assert_eq!(sent_to(65_009, to("192.0.2.7"), ("", "")).0, ours);
    let far = sent_to(65_009, to("192.0.2.7"), ("rs client;", given));
    assert_eq!(far.0, ip("192.0.2.77"));
    let own = "next hop self; next hop address 192.0.2.77;";
    assert_eq!(sent(to("192.0.2.7"), ("", own)).0, ip("192.0.2.77"));
    assert_eq!(sent(both(), ("", "")).1, None);
    let preferred = ("default bgp_local_pref 150;", "");
    assert_eq!(sent(both(), preferred).1, Some(150));
}

/// A route without a path is of AS 0 to `roa_check`, as in BIRD: valid under no ROA.
#[test]
fn a_route_without_a_path_is_of_no_as() {
    use RovState::{Invalid, NotFound, Valid};
    let text = "router id 192.0.2.1; roa4 table r;
        protocol static { roa4 { table r; }; route 10.0.0.0/8 max 24 as 65000; }
        protocol bgp a { local as 65000; neighbor 192.0.2.9 as 65000; ipv4 {
          import filter { bgp_med = 1; if roa_check(r) = ROA_INVALID then bgp_med = 2;
            if roa_check(r, net, bgp_path.last) = ROA_VALID then bgp_med = 3; accept; };
          export none; }; }";
    let config = bgpfc_config::parse_str("test", text).unwrap_or_else(|e| panic!("{e}"));
    let engine = Engine::new(&config).unwrap();
    let vrps: VrpSet = config.rpki.own.iter().copied().collect();
    let source: Arc<dyn ValidationSource> = Arc::new(vrps);
    engine.checks_with(&source);
    let peer = neighbor(65_000);
    let seen = |path: &[u32], state| {
        let path: Vec<Asn> = path.iter().map(|n| Asn(*n)).collect();
        let attrs = attrs(AsPath::sequence(&path));
        let v4 = AddressFamily::IPV4_UNICAST;
        let i = engine.import(&peer, v4, "10.0.0.0/24".parse().unwrap(), &attrs, state);
        let Verdict::Modified(a) = i.verdict else {
            panic!("{i:?}")
        };
        a.med
    };
    assert_eq!(
        [Valid, Invalid, NotFound].map(|s| seen(&[], s)),
        [Some(2), Some(2), Some(1)]
    );
    let of = [Valid, Invalid, NotFound].map(|s| seen(&[65_001], s));
    assert_eq!(of, [Some(3), Some(2), Some(1)]);
}

/// Each loop over the path doubles it, or adds a community for each AS and so on: such a filter
/// fails, and the route is rejected, long before the numbers are more than a set of attributes
/// counts. BIRD goes on, and has a route that it cannot send.
#[test]
fn a_filter_makes_no_attributes_without_end() {
    let path = |loops: usize| {
        let double = "for int a in bgp_path do bgp_path.prepend(a); ".repeat(loops);
        let text = format!(
            "protocol static own {{ ipv4 {{ import filter {{ bgp_path.prepend(65001); {double}
             accept; }}; }}; route 10.0.0.0/24 blackhole; }}"
        );
        best(&text, |a| a.as_path().asns().count())
    };
    assert_eq!(path(0), Some(1));
    assert_eq!(path(10), Some(1024));
    assert_eq!(path(20), None);
    // Each of the lists is short enough, and all together are not.
    let lists = "int n = 0; bgp_path.prepend(65001);
        for int a in bgp_path do bgp_path.prepend(a);";
    let more = "for int a in bgp_path do { n = n + 1;
        bgp_large_community.add((n, 1, 1)); bgp_ext_community.add((rt, 1, n)); }";
    let text = |loops: usize| {
        let double = "for int a in bgp_path do bgp_path.prepend(a); ".repeat(loops);
        format!(
            "protocol static own {{ ipv4 {{ import filter {{ {lists} {double} {more} accept; }};
             }}; route 10.0.0.0/24 blackhole; }}"
        )
    };
    let count = |a: &bgpfc_rib::AttrSet| a.large_communities().count();
    assert_eq!(best(&text(3), count), Some(16));
    assert_eq!(best(&text(13), count), None);
}
