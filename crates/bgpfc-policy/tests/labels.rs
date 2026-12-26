//! What the filters of a configuration in BIRD's language see and set of labels, and of
//! destinations that are no IP prefixes. The outcomes are those of BIRD 3.4.1.

use std::net::IpAddr;

use bgpfc_policy::Engine;
use bgpfc_policy::bird::labels;
use bgpfc_rib::fec::{LabelPolicy, Labeling};
use bgpfc_rib::{AttrSet, LocalSource, Network, Origination, Policies, Rib, RovState, Verdict};
use bgpfc_wire::types::{AddressFamily, Asn};

/// A file with a static route to `net` that goes through `filter`.
fn file(net: &str, filter: &str) -> String {
    let kind = net.split(' ').next().unwrap();
    let (channel, to) = match kind {
        "evpn" => ("evpn", "blackhole"),
        "flow4" => ("flow4", ""),
        "flow6" => ("flow6", ""),
        _ if net.contains(':') => ("vpn4", "blackhole"),
        _ => ("ipv4", "blackhole"),
    };
    let labels = if to.is_empty() {
        ""
    } else {
        "mpls { label policy aggregate; };"
    };
    format!(
        "router id 192.0.2.1; vpn4 table vpns; mpls table labels; mpls domain d;
         evpn table e; flow4 table f4; flow6 table f6;
         protocol static own {{
           {channel} {{ import filter {{ {filter} }}; }}; {labels}
           route {net} {to};
         }}"
    )
}

/// What `of` finds in the route of that file, if the filter accepts it.
fn imported<T>(net: &str, filter: &str, of: impl Fn(&AttrSet) -> T) -> Option<T> {
    let text = file(net, filter);
    let config = bgpfc_config::parse_str("test", &text).unwrap_or_else(|e| panic!("{e}"));
    let mut rib = Rib::with_policies(Asn(64_512), Box::new(Engine::new(&config).unwrap()));
    let network = |n: &bgpfc_config::ast::Network| Network {
        discard: true,
        source: n.source,
        ..Network::default()
    };
    let networks = config.originate.iter().flat_map(|o| &o.networks);
    let objects = config.bird.iter().flat_map(|b| &b.objects);
    let own = Origination {
        networks: networks.map(|n| (n.prefix, network(n))).collect(),
        objects: objects
            .map(|(family, key, n)| (*family, key.clone(), network(n)))
            .collect(),
        ..Origination::default()
    };
    let now = std::time::Instant::now();
    rib.set_origination(own, now, &mut Vec::new());
    let mut found = rib.own_routes();
    found.next().map(|(_, r, _)| of(r.attrs))
}

fn labeling(filter: &str) -> Option<Labeling> {
    imported("10.0.0.0/8", filter, |a| {
        a.extra().map_or_else(Labeling::default, |e| e.label)
    })
}

#[test]
fn filters_say_how_a_route_comes_by_its_label() {
    let by = |policy| Labeling {
        policy: Some(policy),
        ..Labeling::default()
    };
    // What the channel says holds before the filter.
    assert_eq!(labeling("accept;"), Some(by(LabelPolicy::Aggregate)));
    let is_so = "if mpls_policy = MPLS_POLICY_AGGREGATE then accept; reject;";
    assert_eq!(labeling(is_so), Some(by(LabelPolicy::Aggregate)));
    assert_eq!(
        labeling("if defined(mpls_label) then accept; reject;"),
        None
    );
    let set = "mpls_policy = MPLS_POLICY_STATIC; mpls_label = 100; mpls_class = 7; \
               if mpls_label + mpls_class = 107 then accept; reject;";
    let expected = Labeling {
        policy: Some(LabelPolicy::Static),
        label: Some(100),
        class: Some(7),
    };
    assert_eq!(labeling(set), Some(expected));
    let shown = [
        ("mpls_policy", "<type 35>".to_owned()),
        ("mpls_class", "7".to_owned()),
        ("mpls_label", "100".to_owned()),
    ];
    assert_eq!(labels::shown(expected), shown);
    let none = "mpls_policy = MPLS_POLICY_NONE; accept;";
    assert_eq!(labeling(none), Some(by(LabelPolicy::None)));
    let unset = "unset(mpls_policy); mpls_label = 9; unset(mpls_label); accept;";
    assert_eq!(labeling(unset), Some(Labeling::default()));
}

#[test]
fn filters_see_the_destination_of_a_vpn() {
    let net = "65000:1 10.0.0.0/8";
    let takes = |filter: &str| {
        let text = format!("if {filter} then accept; reject;");
        imported(net, &text, |_| ()).is_some()
    };
    for yes in [
        "net.type = NET_VPN4",
        "net.len = 8",
        "net.ip = 10.0.0.0",
        "net.rd = 65000:1",
        "net = 65000:1 10.0.0.0/8",
    ] {
        assert!(takes(yes), "{yes}");
    }
    assert!(!takes("net.rd = 65000:2"));
    assert!(!takes("net.type = NET_IP4"));
}

#[test]
fn filters_see_and_change_routes_of_an_ethernet_vpn() {
    let mac = "evpn mac 65000:1 7 02:00:00:00:00:0a 10.1.1.1";
    let takes = |net: &str, filter: &str| {
        let text = format!("if {filter} then accept; reject;");
        imported(net, &text, |_| ()).is_some()
    };
    for yes in [
        "net.type = NET_EVPN",
        "net.evpn_type = NET_EVPN_MAC",
        "net.evpn_tag = 7",
        "net.mac = 02:00:00:00:00:0a",
        "net.rd = 65000:1",
        "net.ip = 10.1.1.1",
    ] {
        assert!(takes(mac, yes), "{yes}");
    }
    assert!(!takes(mac, "net.evpn_type = NET_EVPN_IMET"));
    // RFC 7432 §7.2: a MAC address has its segment beside it.
    let segment = |net: &str, filter: &str| {
        let of = |a: &AttrSet| labels::segment(a.nlri_rest()).filter(|_| net == mac);
        imported(net, filter, of).flatten()
    };
    let set = "evpn_esi = hex:00:01:02:03:04:05:06:07:08:09;";
    let own = Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(segment(mac, &format!("{set} accept;")), own);
    let reads =
        format!("{set} if evpn_esi = hex:00:01:02:03:04:05:06:07:08:09 then accept; reject;");
    assert_eq!(segment(mac, &reads), own);
    assert_eq!(
        segment(mac, &format!("{set} unset(evpn_esi); accept;")),
        None
    );
    // One that is too short makes the filter fail, and nothing else has one.
    assert_eq!(imported(mac, "evpn_esi = hex:00:01; accept;", |_| ()), None);
    let other = "evpn imet 65000:1 7 192.0.2.1";
    let none = format!("{set} if defined(evpn_esi) then reject; accept;");
    assert_eq!(imported(other, &none, |a| a.nlri_rest().len()), Some(0));
}

#[test]
fn filters_see_what_a_flow_specification_matches() {
    let takes = |net: &str, filter: &str| {
        let text = format!("if {filter} then accept; reject;");
        imported(net, &text, |_| ()).is_some()
    };
    let flow = "flow4 { dst 10.0.0.0/8; src 192.0.2.0/24; proto 6; dport 80; }";
    for yes in [
        "net.type = NET_FLOW4",
        "net.dst = 10.0.0.0/8",
        "net.src = 192.0.2.0/24",
        "net.dst.len = 8",
    ] {
        assert!(takes(flow, yes), "{yes}");
    }
    assert!(!takes(flow, "net.dst = 11.0.0.0/8"));
    let v6 = "flow6 { dst 2001:db8::/32; next header 17; }";
    assert!(takes(v6, "net.type = NET_FLOW6 && net.dst = 2001:db8::/32"));
}

#[test]
fn an_l3vpn_protocol_has_a_filter_each_way() {
    let text = "router id 192.0.2.1; ipv4 table red; vpn4 table vpns; mpls table labels;
        mpls domain d;
        protocol static { ipv4 { table red; }; route 10.0.0.0/8 blackhole; }
        protocol l3vpn one {
          ipv4 { table red; export filter { if net.len > 8 then reject; bgp_med = 5; accept; }; };
          vpn4 { export where net.rd = 65000:2; };
          mpls; rd 65000:1; route target (rt, 65000, 1);
        }";
    let config = bgpfc_config::parse_str("test", text).unwrap_or_else(|e| panic!("{e}"));
    let bird = config.bird.as_ref().unwrap();
    let engine = Engine::new(&config).unwrap();
    let nobody: IpAddr = LocalSource::Originated.addr();
    let next_hop = bgpfc_wire::mp::NextHop::Ipv4("192.0.2.9".parse().unwrap());
    let update = bgpfc_wire::update::UpdateMessage::default();
    let attrs = bgpfc_rib::PathAttrs::from_update(&update, next_hop);
    let attrs = std::sync::Arc::<AttrSet>::from(attrs);
    let of = |family| {
        let one = bird.crossings.iter().find(|c| c.export.family == family);
        one.unwrap().source
    };
    let asks = |family: AddressFamily, prefix: &str| {
        let to = (family, prefix.parse().unwrap());
        engine.crosses(of(family), nobody, to, &attrs, RovState::NotFound)
    };
    let v4 = AddressFamily::IPV4_UNICAST;
    assert_eq!(asks(v4, "10.0.0.0/16"), Verdict::Reject);
    let Verdict::Modified(a) = asks(v4, "10.0.0.0/8") else {
        panic!("not changed")
    };
    assert_eq!(a.med, Some(5));
    // Where one of a VPN leads is said apart.
    let vpn = AddressFamily::IPV4_VPN;
    for (rd, takes) in [(1, false), (2, true)] {
        let rd = bgpfc_wire::vpn::RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, rd]);
        let key = bgpfc_wire::vpn::labeled_key(Some(rd), "10.0.0.0/8".parse().unwrap());
        engine.names(vpn, &key);
        assert_eq!(asks(vpn, "10.0.0.0/8") != Verdict::Reject, takes);
    }
    // A protocol that has no such channel takes nothing.
    let to = (vpn, "10.0.0.0/8".parse().unwrap());
    let nothing = engine.crosses(99, nobody, to, &attrs, RovState::NotFound);
    assert_eq!(nothing, Verdict::Reject);
}
