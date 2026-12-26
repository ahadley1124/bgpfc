//! The RIB of a VRF, part of a VPN (`edge.rs`): what goes out as the VPN's, and what comes in
//! from it, from one such RIB to another.

use bgpfc_wire::community::ExtendedCommunity;
use bgpfc_wire::encap::{Encap, Stack};
use bgpfc_wire::nlri::Nlri;
use bgpfc_wire::vpn::{Label, labeled_key};

use super::nexthop::{connected, table};
use super::*;
use crate::edge::{Edge, Service, Vrf};
use crate::nexthop::{KernelRoute, KernelTable, KernelUpdate, Via};

const VPN4: AddressFamily = AddressFamily::IPV4_VPN;
const VPN6: AddressFamily = AddressFamily::IPV6_VPN;

fn vrf(rd: &str, import: &str, export: &str, service: Service, next_hop: &str) -> Vrf {
    Vrf {
        rd: rd.parse().unwrap(),
        import: vec![import.parse().unwrap()],
        export: vec![export.parse().unwrap()],
        service,
        next_hop: Some(ip(next_hop)),
    }
}

fn label(n: u32) -> Service {
    Service::Label(Label::new(n).unwrap())
}

/// The other router of the VPN, as a VRF's RIB is told of it.
fn core(n: u32) -> PeerInfo {
    let mut info = peer(&format!("10.0.0.{n}"), LOCAL_AS.0, n);
    info.families = vec![VPN4, VPN6, AddressFamily::ROUTE_TARGET];
    info.receive_families = info.families.clone();
    info.options.edge = Edge::Vpn;
    info.extended_next_hop = vec![VPN4];
    info
}

/// A RIB of `vrf`, with a neighbor in the VPN and a customer's router at 10.1.0.2, which is on
/// a network of the VRF's; the routers of the VPN are behind 192.168.0.1.
fn rib(vrf: Vrf) -> (Rib, PeerInfo, PeerInfo) {
    let mut rib = Rib::new(LOCAL_AS);
    rib.set_vrf(vrf);
    outputs(|out| rib.kernel(table(&[connected("10.1.0.0/24", 2)]), now(), out));
    let behind = |prefix: &str, labels: &[u32]| KernelRoute {
        is_shared: false,
        prefix: p(prefix),
        metric: 20,
        via: Via::Unicast {
            gateway: Some(ip("192.168.0.1")),
            oif: 9,
            onlink: false,
            labels: Stack::new(
                &(labels.iter())
                    .map(|l| Label::new(*l).unwrap())
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
        },
        protocol: 188,
    };
    let main = table(&[
        behind("10.9.0.1/32", &[]),
        behind("10.9.0.2/32", &[17]),
        behind("2001:db8:5::/48", &[]),
    ]);
    outputs(|out| rib.kernel_table(KernelTable::Core, main, now(), out));
    let (core, ce) = (core(3), peer("10.1.0.2", 65_001, 7));
    let out = outputs(|out| {
        rib.peer_up(core.clone(), now(), out);
        rib.peer_up(ce.clone(), now(), out);
    });
    // Which routes it takes (RFC 4684 §3).
    let asked = decode_sent(sends(&out, core.addr)[0], &core);
    assert_eq!(asked.len(), 2);
    let who = &asked[0].mp_reach.as_ref().unwrap().objects.all;
    assert_eq!(who.len(), 1);
    assert_eq!(
        asked[1].end_of_rib_family(),
        Some(AddressFamily::ROUTE_TARGET)
    );
    (rib, core, ce)
}

fn decoded(message: UpdateMessage) -> DecodedUpdate {
    DecodedUpdate {
        message,
        ..DecodedUpdate::default()
    }
}

/// What `out` has the FIB do: `PREFIX via GATEWAY label 17/100`, or `PREFIX -`.
pub(super) fn installed(out: &[Output]) -> Vec<String> {
    let one = |c: &FibChange| match &c.next_hop {
        Some(Hops::One(h)) => format!(
            "{} via {} {}{}",
            c.prefix,
            h.gateway,
            h.encap,
            if h.onlink { " onlink" } else { "" }
        ),
        Some(Hops::Several(_)) => format!("{} several", c.prefix),
        None => format!("{} -", c.prefix),
    };
    fib(out).iter().map(one).collect()
}

#[test]
fn routes_go_from_vrf_to_vrf_with_their_label() {
    let (mut one, core, ce) = rib(vrf(
        "65000:1",
        "65000:10",
        "65000:20",
        label(100),
        "10.9.0.1",
    ));
    let (mut two, from, ce2) = rib(vrf(
        "65000:2",
        "65000:20",
        "65000:10",
        label(200),
        "10.9.0.2",
    ));
    let mut a = attrs(&[65_001], "10.1.0.2");
    // What the customer says of targets counts for nothing.
    a.ext_communities = Box::new([
        "65000:99"
            .parse::<bgpfc_wire::vpn::RouteTarget>()
            .unwrap()
            .0,
        ExtendedCommunity([0, 3, 0, 1, 0, 0, 0, 2]),
    ]);
    let out = outputs(|out| one.update(ce.addr, &announce(&["192.0.2.0/24"], &a), now(), out));
    assert_eq!(installed(&out), ["192.0.2.0/24 via 10.1.0.2 "]);
    let sent = decode_sent(sends(&out, core.addr)[0], &core).remove(0);
    let reach = sent.mp_reach.clone().unwrap();
    assert_eq!(
        (reach.family, reach.next_hop),
        (VPN4, NextHop::Ipv4("10.9.0.1".parse().unwrap()))
    );
    let want = Nlri {
        key: labeled_key(Some("65000:1".parse().unwrap()), p("192.0.2.0/24")),
        rest: Label::new(100).unwrap().octets().into(),
    };
    assert_eq!(reach.objects.all, [want]);
    let got = sent.attributes.iter().find_map(|a| match a {
        PathAttribute::ExtendedCommunities(all) => Some(all.clone()),
        _ => None,
    });
    let target = "65000:20"
        .parse::<bgpfc_wire::vpn::RouteTarget>()
        .unwrap()
        .0;
    assert_eq!(
        got.unwrap(),
        [target, ExtendedCommunity([0, 3, 0, 1, 0, 0, 0, 2])]
    );

    // Into the other VRF: found in the main table, and sent to the customer, not back.
    let out = outputs(|out| two.update(from.addr, &decoded(sent.clone()), now(), out));
    assert_eq!(
        installed(&out),
        ["192.0.2.0/24 via 192.168.0.1 label 100 onlink"]
    );
    assert_eq!(sends(&out, from.addr).len(), 0);
    let to_ce = decode_sent(sends(&out, ce2.addr)[0], &ce2).remove(0);
    assert_eq!(to_ce.nlri, [p("192.0.2.0/24")]);
    let left = to_ce.attributes.iter().find_map(|a| match a {
        PathAttribute::ExtendedCommunities(all) => Some(all.len()),
        _ => None,
    });
    assert_eq!(left, Some(1), "no targets");

    // And away.
    let out = outputs(|out| one.update(ce.addr, &withdraw(&["192.0.2.0/24"]), now(), out));
    let gone = decode_sent(sends(&out, core.addr)[0], &core).remove(0);
    assert_eq!(gone.mp_unreach.as_ref().unwrap().family, VPN4);
    let out = outputs(|out| two.update(from.addr, &decoded(gone), now(), out));
    assert_eq!(installed(&out), ["192.0.2.0/24 -"]);
}

/// `prefixes` of the VPN with `rd`, as another router sends them.
fn vpn(rd: &str, prefix: &str, rt: &str, next_hop: &str, label: u32) -> DecodedUpdate {
    let mut a = attrs(&[65_009], next_hop);
    a.local_pref = Some(100);
    a.ext_communities = Box::new([rt.parse::<bgpfc_wire::vpn::RouteTarget>().unwrap().0]);
    let family = if prefix.contains(':') { VPN6 } else { VPN4 };
    let mut m = a.to_update(family, Vec::new());
    m.mp_reach.as_mut().unwrap().objects = vec![Nlri {
        key: labeled_key(Some(rd.parse().unwrap()), p(prefix)),
        rest: Label::new(label).unwrap().octets().into(),
    }]
    .into();
    decoded(m)
}

#[test]
fn each_distinguisher_is_a_path_and_targets_let_it_in() {
    let (mut rib, core, _) = rib(vrf(
        "65000:2",
        "65000:20",
        "65000:10",
        label(200),
        "10.9.0.9",
    ));
    let mut send =
        |u: DecodedUpdate| installed(&outputs(|out| rib.update(core.addr, &u, now(), out)));
    let to = "192.0.2.0/24";
    assert_eq!(
        send(vpn("65000:1", to, "65000:21", "10.9.0.1", 100)),
        [""; 0]
    );
    // The kernel's route there has a label of its own, which goes around.
    assert_eq!(
        send(vpn("65000:3", to, "65000:20", "10.9.0.2", 300)),
        ["192.0.2.0/24 via 192.168.0.1 label 17/300 onlink"]
    );
    assert_eq!(
        send(vpn("65000:1", to, "65000:20", "10.9.0.1", 100)),
        [""; 0],
        "as good"
    );
    // Another label is another way.
    assert_eq!(
        send(vpn("65000:3", to, "65000:20", "10.9.0.2", 301)),
        ["192.0.2.0/24 via 192.168.0.1 label 17/301 onlink"]
    );
    // For somebody else from now on: the other is left.
    assert_eq!(
        send(vpn("65000:3", to, "65000:21", "10.9.0.2", 301)),
        ["192.0.2.0/24 via 192.168.0.1 label 100 onlink"]
    );
    // A label that names no VRF, and a next hop that nothing leads to.
    assert_eq!(
        send(vpn("65000:1", to, "65000:20", "10.9.0.1", 3)),
        ["192.0.2.0/24 -"]
    );
    assert_eq!(
        send(vpn("65000:1", to, "65000:20", "10.1.0.7", 100)),
        [""; 0]
    );
    // RFC 4659 §3.2.1.2: IPv6 with the next hop an IPv4 address.
    assert_eq!(
        send(vpn(
            "65000:1",
            "2001:db8:1::/48",
            "65000:20",
            "::ffff:10.9.0.1",
            100
        )),
        ["2001:db8:1::/48 via 192.168.0.1 label 100 onlink"]
    );
    rib.check_next_hops();
}

#[test]
fn over_srv6_the_sid_is_what_has_to_be_reached() {
    let sid = |s: &str| Service::Sid(s.parse().unwrap());
    let (mut one, core, ce) = rib(vrf(
        "65000:1",
        "65000:10",
        "65000:10",
        sid("2001:db8:5:100::"),
        "2001:db8:5::1",
    ));
    let (mut two, ..) = rib(vrf(
        "65000:2",
        "65000:10",
        "65000:10",
        sid("2001:db8:6:100::"),
        "2001:db8:6::1",
    ));
    let a = attrs(&[65_001], "10.1.0.2");
    let out = outputs(|out| one.update(ce.addr, &announce(&["192.0.2.0/24"], &a), now(), out));
    let sent = decode_sent(sends(&out, core.addr)[0], &core).remove(0);
    let out = outputs(|out| two.update(core.addr, &decoded(sent), now(), out));
    assert_eq!(
        installed(&out),
        ["192.0.2.0/24 via 192.168.0.1 sid 2001:db8:5:100:: onlink"]
    );
    // The way to the SID goes: so does the route, and what the customer was told.
    let gone = KernelUpdate::Changes(vec![crate::nexthop::KernelChange::Gone {
        prefix: p("2001:db8:5::/48"),
        metric: 20,
    }]);
    let out = outputs(|out| two.kernel_table(KernelTable::Core, gone, now(), out));
    assert_eq!(installed(&out), ["192.0.2.0/24 -"]);
    assert_eq!(sends(&out, ce.addr).len(), 1);
    two.check_next_hops();
}

#[test]
fn a_sid_that_is_none_is_told_of() {
    let sid = Service::Sid("2001:db8:6:100::".parse().unwrap());
    let (mut rib, core, _) = rib(vrf("65000:2", "65000:20", "65000:10", sid, "2001:db8:6::1"));
    let mut u = vpn("65000:1", "192.0.2.0/24", "65000:20", "2001:db8:5::1", 3);
    u.message.attributes.push(PathAttribute::Unknown {
        flags: 0xc0,
        code: bgpfc_wire::tunnel::PREFIX_SID,
        value: vec![5, 0, 9],
    });
    let out = outputs(|out| rib.update(core.addr, &u, now(), out));
    let [Output::BadTunnels { family, routes, .. }] = &out[..] else {
        panic!("{out:?}")
    };
    assert_eq!((*family, *routes), (VPN4, 1));
    assert_eq!(rib.routes(V4, p("192.0.2.0/24")).len(), 0);
}

#[test]
fn a_plain_route_goes_by_the_labels_of_the_way_there() {
    let mut rib = Rib::new(LOCAL_AS);
    let mut to = connected("10.9.0.0/24", 9);
    let seventeen = Stack::new(&[Label::new(17).unwrap()]).unwrap();
    to.via = Via::Unicast {
        gateway: Some(ip("192.168.0.1")),
        oif: 9,
        onlink: false,
        labels: seventeen,
    };
    outputs(|out| rib.kernel(table(&[to]), now(), out));
    let info = peer("10.0.0.3", LOCAL_AS.0, 3);
    outputs(|out| rib.peer_up(info.clone(), now(), out));
    let a = attrs(&[65_001], "10.9.0.1");
    let out = outputs(|out| rib.update(info.addr, &announce(&["192.0.2.0/24"], &a), now(), out));
    let Some(Hops::One(hop)) = &fib(&out)[0].next_hop else {
        panic!("{out:?}")
    };
    assert_eq!(hop.encap, Encap::Mpls(seventeen));
}
