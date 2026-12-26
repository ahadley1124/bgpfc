//! Labels that the routes of some protocols get, as in BIRD (`fec.rs`), and routes between the
//! tables of VRFs and that of the VPNs (`crossing.rs`).

use bgpfc_wire::community::ExtendedCommunity;
use bgpfc_wire::encap::Encap;
use bgpfc_wire::nlri::Nlri;
use bgpfc_wire::vpn::{RouteDistinguisher, labeled_key};

use super::labels::{label, labeled, ours, route, told};
use super::nexthop::{connected, table, via};
use super::*;
use crate::Forward;
use crate::crossing::{Crossed, Crossing, Into, Targets};
use crate::fec::{LabelPolicy, Labeler, Labeling};
use crate::local::{Network, Origination};
use crate::nexthop::{KernelChange, KernelUpdate};
use crate::peer::ServiceNextHop;

const VPN: AddressFamily = AddressFamily::IPV4_VPN;
const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

/// Has labels given by its policy to all routes that come in, and accepts everything.
#[derive(Clone, Copy)]
struct Labels(LabelPolicy);

impl Policies for Labels {
    fn import(
        &self,
        _: &PeerInfo,
        family: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> Imported {
        if family == AddressFamily::LABELS {
            return Verdict::Accept.into();
        }
        let mut a = attrs.unpack();
        let extra = a.extra.get_or_insert_default();
        extra.label.policy.get_or_insert(self.0);
        Verdict::Modified(Box::new(a)).into()
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Verdict {
        Verdict::Accept
    }

    fn as_in_bird(&self) -> bool {
        true
    }
}

fn labeler(source: u16, neighbor: Option<&str>, first: u32) -> Labeler {
    Labeler {
        name: format!("p{source}"),
        source,
        neighbor: neighbor.map(|n| Prefix::host(ip(n))),
        range: (first, first + 100),
        fixed: (16, 1000),
        vrf: None,
        announces: true,
    }
}

fn in_bird(mut info: PeerInfo) -> PeerInfo {
    info.options.services = ServiceNextHop::Ours;
    info
}

/// A neighbor with the routes of VPNs.
fn in_vpn(addr: &str, remote_as: u32, id: u32) -> PeerInfo {
    let mut info = in_bird(peer(addr, remote_as, id));
    info.families = vec![VPN];
    info.receive_families = vec![VPN];
    info
}

const RD: RouteDistinguisher = RouteDistinguisher([0, 0, 0xfd, 0xe9, 0, 0, 0, 1]);

fn target(n: u8) -> ExtendedCommunity {
    ExtendedCommunity([0, 2, 0xfd, 0xe9, 0, 0, 0, n])
}

/// `prefix` of a VPN with label `n` through `next_hop`, for the target `rt`.
fn vpn_route(prefix: &str, n: u32, next_hop: &str, rt: u8) -> DecodedUpdate {
    let mut a = attrs(&[65_001], next_hop);
    a.ext_communities = [target(rt)].into();
    let mut m = a.to_update(VPN, Vec::new());
    m.mp_reach.as_mut().unwrap().objects = vec![Nlri {
        key: labeled_key(Some(RD), p(prefix)),
        rest: label(n).octets().into(),
    }]
    .into();
    DecodedUpdate {
        message: m,
        ..DecodedUpdate::default()
    }
}

fn no_vpn_route(prefix: &str) -> DecodedUpdate {
    let mut m = UpdateMessage::end_of_rib(VPN);
    m.mp_unreach.as_mut().unwrap().objects = vec![Nlri {
        key: labeled_key(Some(RD), p(prefix)),
        rest: Box::default(),
    }]
    .into();
    DecodedUpdate {
        message: m,
        ..DecodedUpdate::default()
    }
}

/// A RIB with labels by `policy` for the neighbors, whose networks and those of `kernel` it has.
fn rib(policy: LabelPolicy, peers: &[&PeerInfo], labelers: Vec<Labeler>) -> Rib {
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(Labels(policy)));
    rib.set_labelers(labelers, Instant::now(), &mut Vec::new());
    let kernel = table(&[
        connected("10.0.0.0/24", 2),
        via("10.9.0.0/24", "10.0.0.9", 2, 10),
    ]);
    outputs(|out| rib.kernel(kernel, now(), out));
    for info in peers {
        outputs(|out| rib.peer_up((*info).clone(), now(), out));
    }
    rib
}

#[test]
fn a_route_goes_out_with_the_label_it_got() {
    let from = in_bird(labeled("10.0.0.1", 65_001, 1));
    let to = in_bird(labeled("10.0.0.2", 65_002, 2));
    let own = vec![labeler(1, Some("10.0.0.1"), 1000)];
    let mut rib = rib(LabelPolicy::Prefix, &[&from, &to], own);
    let mut send = |u: DecodedUpdate| outputs(|out| rib.update(from.addr, &u, now(), out));
    let out = send(route("192.0.2.0/24", 100, "10.0.0.1", &[65_001]));
    assert_eq!(ours(&out), ["1000 to 10.0.0.1 label 100"]);
    assert_eq!(told(&out, &to), ["192.0.2.0/24 label 1000 via 10.0.0.254"]);
    let out = send(route("198.51.100.0/24", 100, "10.0.0.1", &[65_001]));
    assert_eq!(
        told(&out, &to),
        ["198.51.100.0/24 label 1001 via 10.0.0.254"]
    );
    // With another label from there it is the same here, and the neighbor hears nothing.
    let out = send(route("192.0.2.0/24", 101, "10.0.0.1", &[65_001]));
    assert_eq!(ours(&out), ["1000 to 10.0.0.1 label 101"]);
    assert_eq!(told(&out, &to), [""; 0]);
    assert_eq!(rib.labels_given((1000, 1100)), (2, Some(1001)));
    let labels: Vec<u32> = rib.label_routes().map(|(l, _)| l.to_u32()).collect();
    assert_eq!(labels, [1000, 1001]);
    // Its labels go with the neighbor.
    let out = outputs(|out| rib.peer_down(from.addr, now(), out));
    assert_eq!(ours(&out), ["1000 -", "1001 -"]);
    assert_eq!(rib.labels_given((1000, 1100)), (0, None));
}

#[test]
fn a_neighbor_that_has_no_labels_of_ours_is_told_of_none() {
    // Those of `ipv4 mpls` without `mpls`.
    let from = in_bird(labeled("10.0.0.1", 65_001, 1));
    let to = in_bird(labeled("10.0.0.2", 65_002, 2));
    let mut rib = rib(LabelPolicy::Prefix, &[&from, &to], Vec::new());
    let send = route("192.0.2.0/24", 100, "10.0.0.1", &[65_001]);
    let out = outputs(|out| rib.update(from.addr, &send, now(), out));
    assert_eq!(told(&out, &to), ["192.0.2.0/24 label 3 via 10.0.0.254"]);
    // An internal one gets the next hop with the label from there.
    let inside = in_bird(labeled("10.0.0.3", LOCAL_AS.0, 3));
    let out = outputs(|out| rib.peer_up(inside.clone(), now(), out));
    assert_eq!(told(&out, &inside), ["192.0.2.0/24 label 100 via 10.0.0.1"]);
}

#[test]
fn a_route_of_a_vpn_counts_without_a_way_to_its_next_hop() {
    let a = in_vpn("10.0.0.1", LOCAL_AS.0, 1);
    let b = in_vpn("10.0.0.2", LOCAL_AS.0, 2);
    let to = in_vpn("10.0.0.3", 65_003, 3);
    let own = vec![
        labeler(1, Some("10.0.0.1"), 1000),
        labeler(2, Some("10.0.0.2"), 2000),
    ];
    let mut rib = rib(LabelPolicy::Aggregate, &[&a, &b, &to], own);
    let far = vpn_route("192.0.2.0/24", 100, "203.0.113.1", 1);
    let out = outputs(|out| rib.update(a.addr, &far, now(), out));
    // There is a label, and nothing that the kernel could do with it.
    assert_eq!(ours(&out), [""; 0]);
    let named = "65001:1:192.0.2.0/24";
    assert_eq!(
        told(&out, &to),
        [format!("{named} label 1000 via 10.0.0.254")]
    );
    // One with a way goes before it.
    let near = vpn_route("192.0.2.0/24", 200, "10.9.0.1", 1);
    let out = outputs(|out| rib.update(b.addr, &near, now(), out));
    assert_eq!(ours(&out), ["2000 to 10.0.0.9 label 200"]);
    assert_eq!(
        told(&out, &to),
        [format!("{named} label 2000 via 10.0.0.254")]
    );
    // Until that has one too, and is from the lower router.
    let change = KernelUpdate::Changes(vec![KernelChange::Route(via(
        "203.0.113.0/24",
        "10.0.0.8",
        2,
        10,
    ))]);
    let out = outputs(|out| rib.kernel(change, now(), out));
    assert_eq!(ours(&out), ["1000 to 10.0.0.8 label 100"]);
    assert_eq!(
        told(&out, &to),
        [format!("{named} label 1000 via 10.0.0.254")]
    );
    rib.check_next_hops();
    rib.check_counts();
}

/// What there is of routes on their way: `PREFIX SOURCE HOP targets N`, or `PREFIX -`.
fn crossed(out: &[Output]) -> Vec<Crossed> {
    let one = |o: &Output| match o {
        Output::Crossed(c) => Some((**c).clone()),
        _ => None,
    };
    out.iter().filter_map(one).collect()
}

/// The RIB of a VRF that `ce` is in, and that of the VPNs with the neighbor `pe`.
fn vrf_and_vpns(ce: &PeerInfo, pe: &PeerInfo) -> (Rib, Rib) {
    let mut vrf = rib(LabelPolicy::None, &[ce], Vec::new());
    let mut vpns = rib(
        LabelPolicy::Prefix,
        &[pe],
        vec![labeler(7, None, 1000), labeler(8, Some("10.0.0.1"), 2000)],
    );
    let out_of = Into::Vpn {
        rd: RD,
        export: vec![target(1)],
        vrf: None,
    };
    let into = Into::Vrf {
        import: Targets::Within(vec![(
            u64::from_be_bytes(target(1).0),
            u64::from_be_bytes(target(2).0),
        )]),
    };
    let one = |family, into| Crossing {
        name: "p7".into(),
        source: 7,
        family,
        into,
    };
    vrf.set_crossings(vec![one(V4, out_of)], &mut Vec::new());
    vpns.set_crossings(vec![one(VPN, into)], &mut Vec::new());
    (vrf, vpns)
}

#[test]
fn a_route_of_a_vrf_becomes_one_of_the_vpns() {
    let ce = in_bird(peer("10.0.0.5", 65_005, 5));
    let pe = in_vpn("10.0.0.1", LOCAL_AS.0, 1);
    let (mut vrf, mut vpns) = vrf_and_vpns(&ce, &pe);
    let mut a = attrs(&[65_005], "10.0.0.5");
    a.ext_communities = [target(9), ExtendedCommunity([0x40, 4, 0, 0, 0, 0, 0, 0])].into();
    let news = announce(&["192.0.2.0/24"], &a);
    let out = outputs(|out| vrf.update(ce.addr, &news, now(), out));
    let on = crossed(&out);
    assert_eq!(on.len(), 1);
    assert_eq!((&*on[0].through, on[0].family, on[0].rd), ("p7", VPN, RD));
    // RFC 4364 §4.3.1: with the targets of the VRF, and none that the customer gave it.
    let there = on[0].route.as_ref().unwrap();
    assert_eq!(there.ext_communities.len(), 2);
    assert!(there.ext_communities.contains(&target(1)));
    assert_eq!(there.extra.as_ref().unwrap().from, Some(ce.addr));
    let out = outputs(|out| vpns.take_crossed(on.clone(), now(), out));
    // Its label leads to the customer's router, whom an internal neighbor may go to itself.
    assert_eq!(ours(&out), ["1000 to 10.0.0.5 "]);
    assert_eq!(told(&out, &pe).len(), 1);
    // It does not come back.
    assert_eq!(crossed(&out), []);
    let gone = withdraw(&["192.0.2.0/24"]);
    let out = outputs(|out| vrf.update(ce.addr, &gone, now(), out));
    let on = crossed(&out);
    assert_eq!(on[0].route, None);
    let out = outputs(|out| vpns.take_crossed(on, now(), out));
    assert_eq!(ours(&out), ["1000 -"]);
    assert_eq!(told(&out, &pe), ["65001:1:192.0.2.0/24 -"]);
}

#[test]
fn a_vrf_takes_the_routes_with_its_targets() {
    let ce = in_bird(peer("10.0.0.5", 65_005, 5));
    let pe = in_vpn("10.0.0.1", LOCAL_AS.0, 1);
    let (mut vrf, mut vpns) = vrf_and_vpns(&ce, &pe);
    let mut send = |u: DecodedUpdate| crossed(&outputs(|out| vpns.update(pe.addr, &u, now(), out)));
    assert_eq!(send(vpn_route("192.0.2.0/24", 300, "10.9.0.1", 3)), []);
    let on = send(vpn_route("192.0.2.0/24", 300, "10.9.0.1", 2));
    assert_eq!((on[0].family, on[0].to), (V4, p("192.0.2.0/24")));
    // It has its way with it, which the table of the VRF knows nothing of.
    let out = outputs(|out| vrf.take_crossed(on, now(), out));
    let hop = fib(&out)[0].next_hop.as_ref().unwrap().first();
    assert_eq!(hop.gateway, ip("10.0.0.9"));
    assert_eq!(hop.encap, Encap::read(&label(300).octets()));
    // The customer hears of it from us.
    let to_ce = sends(&out, ce.addr)
        .into_iter()
        .flat_map(|m| decode_sent(m, &ce))
        .collect::<Vec<_>>();
    assert_eq!(to_ce[0].next_hop(), Some("10.0.0.254".parse().unwrap()));
    // No longer for the VRF: that is news once.
    let on = send(vpn_route("192.0.2.0/24", 300, "10.9.0.1", 3));
    assert_eq!(on[0].route, None);
    let out = outputs(|out| vrf.take_crossed(on, now(), out));
    assert_eq!(fib(&out)[0].next_hop, None);
    assert_eq!(send(no_vpn_route("192.0.2.0/24")), []);
    // Without a way to it there, there is none here, and who asks is told.
    let on = send(vpn_route("198.51.100.0/24", 300, "203.0.113.1", 1));
    let out = outputs(|out| vrf.take_crossed(on, now(), out));
    let hop = fib(&out)[0].next_hop.as_ref().unwrap().first();
    assert_eq!(hop, Hop::UNREACHABLE);
}

#[test]
fn routes_cross_anew_with_other_rules() {
    let ce = in_bird(peer("10.0.0.5", 65_005, 5));
    let pe = in_vpn("10.0.0.1", LOCAL_AS.0, 1);
    let (_, mut vpns) = vrf_and_vpns(&ce, &pe);
    for (prefix, rt) in [("192.0.2.0/24", 1), ("198.51.100.0/24", 3)] {
        outputs(|out| vpns.update(pe.addr, &vpn_route(prefix, 300, "10.9.0.1", rt), now(), out));
    }
    let mut set = |source, import| {
        let into = Into::Vrf { import };
        let one = Crossing {
            name: format!("p{source}").into(),
            source,
            family: VPN,
            into,
        };
        let out = outputs(|out| vpns.set_crossings(vec![one], out));
        let all = crossed(&out).into_iter();
        let mut all: Vec<_> = all
            .map(|c| (c.through.to_string(), c.to.to_string(), c.route.is_some()))
            .collect();
        all.sort();
        all
    };
    let (a, b) = ("192.0.2.0/24".to_owned(), "198.51.100.0/24".to_owned());
    let all = [
        ("p7".to_owned(), a.clone(), true),
        ("p7".to_owned(), b.clone(), true),
    ];
    assert_eq!(set(7, Targets::All), all);
    // One that is called something else is another.
    let moved = set(8, Targets::Within(Vec::new()));
    assert_eq!(
        moved,
        [("p7".to_owned(), a, false), ("p7".to_owned(), b, false)]
    );
}

#[test]
fn a_label_leads_into_the_vrf_for_a_route_that_names_no_router() {
    let mut vpns = Rib::with_policies(LOCAL_AS, Box::new(Labels(LabelPolicy::Vrf)));
    let own = Labeler {
        vrf: Some("red".into()),
        ..labeler(7, None, 1000)
    };
    vpns.set_labelers(vec![own], Instant::now(), &mut Vec::new());
    let mut kernel = table(&[connected("10.0.0.0/24", 2)]);
    if let KernelUpdate::Table { links, .. } = &mut kernel {
        links.push((9, "red".into()));
    }
    outputs(|out| vpns.kernel(kernel, now(), out));
    let mut a = attrs(&[], "0.0.0.0");
    a.marks.forward = Forward::Discard;
    a.extra.get_or_insert_default().source = Some(7);
    a.extra.get_or_insert_default().label = Labeling::default();
    let c = |to: &str| Crossed {
        through: "p7".into(),
        family: VPN,
        to: p(to),
        rd: RD,
        route: Some(Box::new(a.clone())),
    };
    let all = vec![c("192.0.2.0/24"), c("198.51.100.0/24")];
    let out = outputs(|out| vpns.take_crossed(all, now(), out));
    let labels: Vec<_> = out
        .iter()
        .filter_map(|o| match o {
            Output::Label { label, hop } => Some((label.to_u32(), hop.unwrap())),
            _ => None,
        })
        .collect();
    assert_eq!(labels.len(), 1, "one for all");
    assert!(labels[0].1.is_link());
    assert_eq!((labels[0].0, labels[0].1.oif), (1000, Some(9)));
}

#[test]
fn a_static_route_may_be_to_anything_and_have_labels() {
    use crate::local::Way;
    use bgpfc_wire::encap::Stack;
    let mut rib = rib(LabelPolicy::None, &[], Vec::new());
    let way = |hop: &str, n| {
        let labels = Stack::new(&[label(n)]).unwrap();
        Some(Way::Labeled(Box::new(Way::Gateway(ip(hop))), labels))
    };
    let network = |way| Network {
        way,
        source: Some(3),
        ..Network::default()
    };
    let vpn = labeled_key(Some(RD), p("192.0.2.0/24"));
    let config = Origination {
        networks: [(p("10.7.0.0/24"), network(way("10.0.0.7", 70)))].into(),
        objects: vec![
            (
                AddressFamily::LABELS,
                100u32.to_be_bytes().into(),
                network(way("10.0.0.7", 71)),
            ),
            (VPN, vpn.clone(), network(way("10.0.0.7", 72))),
            (VPN, vpn, network(way("10.0.0.6", 73))),
        ],
        ..Origination::default()
    };
    let out = outputs(|out| rib.set_origination(config, now(), out));
    assert_eq!(ours(&out), ["100 to 10.0.0.7 label 71"]);
    let hop = fib(&out)[0].next_hop.as_ref().unwrap().first();
    assert_eq!(hop.encap, Encap::read(&label(70).octets()));
    let vpns: Vec<_> = rib.loc_rib(VPN).map(|(p, _)| rib.names().show(p)).collect();
    assert_eq!(vpns, ["65001:1:192.0.2.0/24"]);
    assert_eq!(rib.own_routes().count(), 4);
    // What resolves through it goes there with its label too.
    let from = in_bird(peer("10.0.0.5", 65_005, 5));
    outputs(|out| rib.peer_up(from.clone(), now(), out));
    let news = announce(&["203.0.113.0/24"], &attrs(&[65_005], "10.7.0.1"));
    let out = outputs(|out| rib.update(from.addr, &news, now(), out));
    let hop = fib(&out)[0].next_hop.as_ref().unwrap().first();
    assert_eq!(
        (hop.gateway, hop.encap),
        (ip("10.0.0.7"), Encap::read(&label(70).octets()))
    );
    let out = outputs(|out| rib.set_origination(Origination::default(), now(), out));
    assert_eq!(ours(&out), ["100 -"]);
}

#[test]
fn nothing_crosses_while_route_selection_is_deferred() {
    let ce = in_bird(peer("10.0.0.5", 65_005, 5));
    let pe = in_vpn("10.0.0.1", LOCAL_AS.0, 1);
    let (mut vrf, _) = vrf_and_vpns(&ce, &pe);
    let t0 = now();
    vrf.defer_selection(&crate::Deferral {
        waiting: vec![(ce.addr, vec![V4])],
        until: t0 + std::time::Duration::from_secs(120),
    });
    let news = announce(&["192.0.2.0/24"], &attrs(&[65_005], "10.0.0.5"));
    let out = outputs(|out| vrf.update(ce.addr, &news, t0, out));
    assert_eq!(crossed(&out), []);
    // RFC 4724 §4.1: the End-of-RIB marker ends that.
    let out = outputs(|out| vrf.end_of_rib(ce.addr, V4, t0, out));
    let on = crossed(&out);
    assert_eq!((on.len(), on[0].to), (1, p("192.0.2.0/24")));
}

#[test]
fn labels_stay_while_protocols_come_and_go() {
    let from = in_bird(labeled("10.0.0.1", 65_001, 1));
    let to = in_bird(labeled("10.0.0.2", 65_002, 2));
    let own = labeler(1, Some("10.0.0.1"), 1000);
    let mut rib = rib(LabelPolicy::Prefix, &[&from, &to], vec![own.clone()]);
    let send = |rib: &mut Rib, prefix: &str| {
        let u = route(prefix, 100, "10.0.0.1", &[65_001]);
        outputs(|out| rib.update(from.addr, &u, now(), out))
    };
    send(&mut rib, "192.0.2.0/24");
    // It stands elsewhere in the file, after another.
    let moved = Labeler { source: 4, ..own };
    let other = labeler(3, Some("10.0.0.2"), 3000);
    let out = outputs(|out| rib.set_labelers(vec![other.clone(), moved.clone()], now(), out));
    assert_eq!(told(&out, &to), [""; 0]);
    assert_eq!(rib.labels_given((1000, 1100)), (1, Some(1000)));
    let out = send(&mut rib, "198.51.100.0/24");
    assert_eq!(ours(&out), ["1001 to 10.0.0.1 label 100"]);
    // With another range a route has a label out of that once it comes anew.
    let moved = Labeler {
        range: (2000, 2100),
        ..moved
    };
    outputs(|out| rib.set_labelers(vec![other, moved], now(), out));
    let out = send(&mut rib, "192.0.2.0/24");
    assert_eq!(ours(&out), ["1000 -", "2000 to 10.0.0.1 label 100"]);
    // One that is gone gives none, and takes back what it gave.
    outputs(|out| rib.set_labelers(Vec::new(), now(), out));
    let out = outputs(|out| rib.peer_down(from.addr, now(), out));
    assert_eq!(rib.labels_given((1000, 2100)), (0, None));
    assert!(rib.label_routes().next().is_none(), "{:?}", ours(&out));
    rib.check_next_hops();
    rib.check_counts();
}

/// A neighbor may have labels for IP routes and routes of VPNs in one session.
#[test]
fn routes_of_vpns_come_beside_those_with_labels() {
    let mut from = in_bird(labeled("10.0.0.1", 65_001, 1));
    from.families.push(VPN);
    from.receive_families.push(VPN);
    let to = in_vpn("10.0.0.2", 65_002, 2);
    let mut rib = rib(LabelPolicy::None, &[&from, &to], Vec::new());
    let news = vpn_route("192.0.2.0/24", 100, "10.0.0.1", 1);
    let out = outputs(|out| rib.update(from.addr, &news, now(), out));
    let named = "65001:1:192.0.2.0/24";
    assert_eq!(told(&out, &to), [format!("{named} label 3 via 10.0.0.254")]);
    let news = route("192.0.2.0/24", 100, "10.0.0.1", &[65_001]);
    outputs(|out| rib.update(from.addr, &news, now(), out));
    let counts = |rib: &Rib, family| rib.routes(family, p("192.0.2.0/24")).len();
    assert_eq!(counts(&rib, V4), 1);
    rib.check_counts();
}

const EVPN: AddressFamily = AddressFamily::EVPN;

/// A MAC address of an Ethernet VPN with the label 500, and the tunnel of RFC 9012 §4.1.
fn mac_route(next_hop: &str) -> DecodedUpdate {
    let mac = bgpfc_wire::evpn::Route::Mac {
        tag: 0,
        mac: [2, 0, 0, 0, 0, 1],
        ip: None,
    };
    let mut a = attrs(&[65_001], next_hop);
    a.ext_communities = [VXLAN].into();
    let mut m = a.to_update(EVPN, Vec::new());
    m.mp_reach.as_mut().unwrap().objects = vec![Nlri {
        key: bgpfc_wire::evpn::key(RD, &mac),
        rest: [&[0; 10][..], &[0, 1, 244]].concat().into(),
    }]
    .into();
    DecodedUpdate {
        message: m,
        ..DecodedUpdate::default()
    }
}

/// The Encapsulation extended community with VXLAN.
const VXLAN: ExtendedCommunity = ExtendedCommunity([3, 0x0c, 0, 0, 0, 0, 0, 8]);

/// The label behind the segment, the next hop, and whether the tunnel is said, of the one route
/// of an Ethernet VPN that `to` is told.
fn told_of_mac(out: &[Output], to: &PeerInfo) -> (u32, String, bool) {
    let all = sends(out, to.addr);
    let sent = all.iter().flat_map(|m| decode_sent(m, to));
    let mut its = sent.filter_map(|m| {
        let says = m.attribute(16).is_some_and(|a| match a {
            PathAttribute::ExtendedCommunities(all) => all.contains(&VXLAN),
            _ => false,
        });
        let reach = m.mp_reach?;
        let rest = &reach.objects.all.first()?.rest;
        let label = u32::from_be_bytes([0, rest[10], rest[11], rest[12]]);
        let NextHop::Ipv4(next_hop) = reach.next_hop else {
            panic!("{reach:?}")
        };
        Some((label, next_hop.to_string(), says))
    });
    its.next().unwrap()
}

#[test]
fn a_route_of_an_ethernet_vpn_has_no_label_of_another_with_our_next_hop() {
    let with_evpn = |addr: &str, asn: u32, id: u32| {
        let mut info = in_bird(peer(addr, asn, id));
        info.families = vec![EVPN];
        info.receive_families = vec![EVPN];
        info
    };
    let from = with_evpn("10.0.0.1", 65_001, 1);
    let outside = with_evpn("10.0.0.2", 65_002, 2);
    let inside = with_evpn("10.0.0.3", LOCAL_AS.0, 3);
    let mut rib = rib(LabelPolicy::None, &[&from, &outside, &inside], Vec::new());
    let out = outputs(|out| rib.update(from.addr, &mac_route("10.0.0.1"), now(), out));
    // NOTE(interop): as BIRD has them, but for the tunnel: RFC 9012 §11 has that filtered from
    // what a neighbor of another AS sends, and kept from it.
    let ours = outside.local_addr.to_string();
    assert_eq!(told_of_mac(&out, &outside), (3, ours, false));
    let theirs = "10.0.0.1".to_owned();
    assert_eq!(told_of_mac(&out, &inside), (500, theirs, false));
}

#[test]
fn rules_that_nothing_matches_go_on_with_a_file_of_birds() {
    let flow = AddressFamily::IPV4_FLOW;
    let with_flow = |addr: &str, asn: u32, id: u32| {
        let mut info = in_bird(peer(addr, asn, id));
        info.families = vec![flow];
        info.receive_families = vec![flow];
        info.options.flow_validation = crate::FlowValidation::Off;
        info
    };
    let from = with_flow("10.0.0.1", 65_001, 1);
    let to = with_flow("10.0.0.2", 65_002, 2);
    // Port 80 of ICMP.
    let mut m = attrs(&[65_001], "10.0.0.1").to_update(flow, Vec::new());
    m.mp_reach.as_mut().unwrap().objects = vec![Nlri {
        key: [3, 0x81, 1, 5, 0x81, 80].into(),
        rest: Box::default(),
    }]
    .into();
    let update = DecodedUpdate {
        message: m,
        ..DecodedUpdate::default()
    };
    let mut as_bird = rib(LabelPolicy::None, &[&from, &to], Vec::new());
    let out = outputs(|out| as_bird.update(from.addr, &update, now(), out));
    assert_eq!(sends(&out, to.addr).len(), 1);
    // RFC 8955 §4.2 has them kept back otherwise.
    let mut own = Rib::new(LOCAL_AS);
    for info in [&from, &to] {
        outputs(|out| own.peer_up(info.clone(), now(), out));
    }
    let out = outputs(|out| own.update(from.addr, &update, now(), out));
    assert_eq!(sends(&out, to.addr).len(), 0);
}
