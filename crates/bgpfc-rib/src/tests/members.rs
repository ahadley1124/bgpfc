//! Routes of VPNs: labels that are no part of the destination, and Route
//! Target membership (RFC 4684, `members.rs`).

use std::collections::BTreeSet;

use bgpfc_wire::nlri::Nlri;
use bgpfc_wire::vpn::{Label, RouteTarget, labeled_key, target_key};

use super::*;

const VPN: AddressFamily = AddressFamily::IPV4_VPN;
const TARGETS: AddressFamily = AddressFamily::ROUTE_TARGET;
const US: u32 = 99;

/// PE `n`, a client of ours, or another reflector of the AS.
fn pe(n: u32, client: bool) -> PeerInfo {
    let mut info = peer(&format!("10.0.0.{n}"), LOCAL_AS.0, n);
    info.families = vec![VPN, TARGETS];
    info.receive_families = vec![VPN, TARGETS];
    info.reflector = Some(Reflector {
        cluster_id: ClusterId(US),
        router_id: RouterId::new(US).unwrap(),
        client,
        client_to_client: true,
    });
    info
}

fn target(s: &str) -> RouteTarget {
    s.parse().unwrap()
}

fn with(family: AddressFamily, a: &PathAttrs, objects: Vec<Nlri>) -> DecodedUpdate {
    let mut message = a.to_update(family, Vec::new());
    message.mp_reach.as_mut().unwrap().objects = objects.into();
    DecodedUpdate {
        message,
        ..DecodedUpdate::default()
    }
}

fn without(family: AddressFamily, objects: Vec<Nlri>) -> DecodedUpdate {
    let mut message = UpdateMessage::end_of_rib(family);
    message.mp_unreach.as_mut().unwrap().objects = objects.into();
    DecodedUpdate {
        message,
        ..DecodedUpdate::default()
    }
}

fn inside(n: u32) -> PathAttrs {
    let mut a = attrs(&[], &format!("10.0.0.{n}"));
    a.local_pref = Some(100);
    a
}

fn route(prefix: &str, label: u32) -> Nlri {
    let rd = "65000:1".parse().unwrap();
    Nlri {
        key: labeled_key(Some(rd), p(prefix)),
        rest: Label::new(label).unwrap().octets().into(),
    }
}

/// A route of a VPN from PE `n`.
fn vpn(n: u32, prefix: &str, label: u32, rt: &str) -> DecodedUpdate {
    let mut a = inside(n);
    a.ext_communities = Box::new([target(rt).0]);
    with(VPN, &a, vec![route(prefix, label)])
}

fn member(n: u32, rt: &str) -> DecodedUpdate {
    let key = target_key(LOCAL_AS.0, target(rt));
    let rest = Box::default();
    with(TARGETS, &inside(n), vec![Nlri { key, rest }])
}

/// What `to` was told: the prefixes that it now has, or no longer, with labels.
fn told(out: &[Output], to: &PeerInfo) -> Vec<String> {
    let codec = bgpfc_wire::nlri::Codec::of(VPN).unwrap();
    let mut all = Vec::new();
    for m in (sends(out, to.addr).iter()).flat_map(|m| decode_sent(m, to)) {
        for n in m
            .mp_unreach
            .iter()
            .filter(|u| u.family == VPN)
            .flat_map(|u| &u.objects.all)
        {
            all.push(format!("-{}", codec.prefix(&n.key).unwrap()));
        }
        for n in m
            .mp_reach
            .iter()
            .filter(|r| r.family == VPN)
            .flat_map(|r| &r.objects.all)
        {
            let (prefix, details) = (codec.prefix(&n.key).unwrap(), codec.details(n));
            all.push(format!("{prefix} {details}"));
        }
    }
    all
}

fn up(peers: &[&PeerInfo]) -> Rib {
    let mut rib = Rib::new(LOCAL_AS);
    rib.set_router_id(RouterId::new(US).unwrap());
    for info in peers {
        outputs(|o| rib.peer_up((*info).clone(), now(), o));
    }
    rib
}

#[test]
fn a_label_belongs_to_the_route() {
    let mut a = pe(1, true);
    let mut b = pe(2, true);
    for info in [&mut a, &mut b] {
        info.families = vec![VPN];
        info.receive_families = vec![VPN];
    }
    let mut rib = up(&[&a, &b]);
    // One UPDATE with two labels, which go on as two.
    let mut update = vpn(1, "192.0.2.0/24", 100, "65000:1");
    let reach = update.message.mp_reach.as_mut().unwrap();
    let all = vec![
        route("192.0.2.0/24", 100),
        route("198.51.100.0/24", 100),
        route("203.0.113.0/24", 200),
    ];
    reach.objects = all.into();
    let out = outputs(|o| rib.update(a.addr, &update, now(), o));
    let expected = [
        "192.0.2.0/24 label 100",
        "198.51.100.0/24 label 100",
        "203.0.113.0/24 label 200",
    ];
    assert_eq!(told(&out, &b), expected);
    // The next hop is left alone, and so is the label (RFC 8277 §3.2.1).
    let sent = decode_sent(sends(&out, b.addr)[0], &b);
    let next_hop = sent[0].mp_reach.as_ref().unwrap().next_hop;
    assert_eq!(next_hop.to_string(), "10.0.0.1");
    // Another label is another route to the same destination (§2.5).
    let update = vpn(1, "192.0.2.0/24", 101, "65000:1");
    let out = outputs(|o| rib.update(a.addr, &update, now(), o));
    assert_eq!(told(&out, &b), ["192.0.2.0/24 label 101"]);
    assert_eq!(rib.loc_rib(VPN).count(), 3);
    // Policy asks for its prefix.
    let names: Vec<Prefix> = rib
        .loc_rib(VPN)
        .map(|(o, _)| rib.names().subject(o))
        .collect();
    assert!(names.contains(&p("192.0.2.0/24")));
    let gone = without(VPN, vec![route("192.0.2.0/24", 0)]);
    let out = outputs(|o| rib.update(a.addr, &gone, now(), o));
    assert_eq!(told(&out, &b), ["-192.0.2.0/24"]);
}

#[test]
fn a_peer_gets_the_routes_of_its_vpns() {
    let (a, b) = (pe(1, true), pe(2, true));
    let mut rib = up(&[&a, &b]);
    let mut at = now();
    let mut say = |rib: &mut Rib, from: &PeerInfo, update: &DecodedUpdate| {
        at += Duration::from_secs(1);
        outputs(|o| rib.update(from.addr, update, at, o))
    };
    say(&mut rib, &a, &vpn(1, "192.0.2.0/24", 100, "65000:1"));
    say(&mut rib, &a, &vpn(1, "198.51.100.0/24", 101, "65000:2"));
    // §6: nothing before b has said what it wants.
    let out = say(&mut rib, &b, &member(2, "65000:1"));
    assert_eq!(told(&out, &b), [""; 0]);
    let out = outputs(|o| rib.end_of_rib(b.addr, TARGETS, now(), o));
    assert_eq!(told(&out, &b), ["192.0.2.0/24 label 100"]);
    // One more VPN, and one less.
    let out = say(&mut rib, &b, &member(2, "65000:2"));
    assert_eq!(told(&out, &b), ["198.51.100.0/24 label 101"]);
    let key = target_key(LOCAL_AS.0, target("65000:1"));
    let rest = Box::default();
    let out = say(&mut rib, &b, &without(TARGETS, vec![Nlri { key, rest }]));
    assert_eq!(told(&out, &b), ["-192.0.2.0/24"]);
    // A route that changes its VPN.
    let out = say(&mut rib, &a, &vpn(1, "198.51.100.0/24", 101, "65000:3"));
    assert_eq!(told(&out, &b), ["-198.51.100.0/24"]);
    // The default is all of them (§4).
    let all = Nlri {
        key: Box::new([0]),
        rest: Box::default(),
    };
    let out = say(&mut rib, &b, &with(TARGETS, &inside(2), vec![all]));
    let mut told = told(&out, &b);
    told.sort();
    assert_eq!(
        told,
        ["192.0.2.0/24 label 100", "198.51.100.0/24 label 101"]
    );
}

#[test]
fn a_peer_that_says_nothing_is_waited_for_a_minute() {
    let (a, b) = (pe(1, true), pe(2, true));
    let start = now();
    let mut rib = Rib::new(LOCAL_AS);
    for info in [&a, &b] {
        outputs(|o| rib.peer_up(info.clone(), start, o));
    }
    outputs(|o| rib.update(a.addr, &vpn(1, "192.0.2.0/24", 100, "65000:1"), start, o));
    outputs(|o| rib.update(b.addr, &member(2, "65000:1"), start, o));
    let after = |s| start + Duration::from_secs(s);
    assert_eq!(rib.next_deadline(), Some(after(60)));
    let out = outputs(|o| rib.flush(after(59), o));
    assert_eq!(told(&out, &b), [""; 0]);
    let out = outputs(|o| rib.flush(after(60), o));
    assert_eq!(told(&out, &b), ["192.0.2.0/24 label 100"]);
}

#[test]
fn a_reflector_says_what_its_clients_want() {
    // RFC 4684 §3.2: two clients of ours with one VPN, and another reflector
    // whose client has it too.
    let (a, b, other) = (pe(3, true), pe(4, true), pe(1, false));
    let mut rib = up(&[&a, &b, &other]);
    let member_of = |out: &[Output], to: &PeerInfo| -> Vec<(Option<RouterId>, String)> {
        (sends(out, to.addr).iter())
            .flat_map(|m| decode_sent(m, to))
            .filter_map(|m| {
                let reach = m.mp_reach.as_ref().filter(|r| r.family == TARGETS)?;
                let originator = m.attributes.iter().find_map(|a| match a {
                    PathAttribute::OriginatorId(id) => Some(*id),
                    _ => None,
                });
                Some((originator, reach.next_hop.to_string()))
            })
            .collect()
    };
    // i: a client is told of its own, from us.
    let out = outputs(|o| rib.update(a.addr, &member(3, "65000:1"), now(), o));
    let from_us = (RouterId::new(US), "10.0.0.254".to_owned());
    for client in [&a, &b] {
        assert_eq!(member_of(&out, client), std::slice::from_ref(&from_us));
    }
    assert_eq!(
        member_of(&out, &other),
        [(RouterId::new(3), "10.0.0.3".to_owned())]
    );
    // ii: the other reflector goes on hearing of our client, though the route
    // from there would be chosen, for its lower BGP Identifier.
    let out = outputs(|o| rib.update(other.addr, &member(1, "65000:1"), now(), o));
    assert_eq!(member_of(&out, &other), []);
    let best: BTreeSet<IpAddr> = rib.loc_rib(TARGETS).map(|(_, r)| r.peer).collect();
    assert_eq!(best, BTreeSet::from([a.addr]));
}

#[test]
fn tunnels_are_for_our_segment_routing_domain() {
    use bgpfc_wire::attribute::flags;
    use bgpfc_wire::community::ExtendedCommunity;
    use bgpfc_wire::tunnel;

    use crate::SrDomain;
    use crate::attrs::UnknownAttribute;

    const POLICY: AddressFamily = AddressFamily::IPV4_SR_POLICY;
    let mut peers = [
        peer("10.0.0.1", LOCAL_AS.0, 1),
        peer("10.0.0.2", 65_002, 2),
        peer("10.0.0.3", 65_003, 3),
    ];
    for (info, inside) in peers.iter_mut().zip([true, true, false]) {
        info.families = vec![V4, POLICY];
        info.receive_families = vec![V4, POLICY];
        if inside {
            info.options.sr_domain = SrDomain::Inside;
        }
    }
    let [from, partner, stranger] = &peers;
    let mut rib = up(&[from, partner, stranger]);
    let unknown = |code, value: &[u8]| UnknownAttribute {
        flags: flags::OPTIONAL | flags::TRANSITIVE,
        code,
        value: value.to_vec(),
    };
    // VXLAN to the next hop, and a label index (RFC 9012 §3.1, RFC 8669 §3.1).
    let vxlan = [0, 8, 0, 8, 6, 6, 0, 0, 0, 0, 0, 0];
    let index = [1, 0, 7, 0, 0, 0, 0, 0, 0, 100];
    let mut a = inside(1);
    a.ext_communities = Box::new([ExtendedCommunity([3, 0x0c, 0, 0, 0, 0, 0, 8])]);
    a.unknown = Box::new([
        unknown(tunnel::TUNNEL_ENCAPSULATION, &vxlan),
        unknown(tunnel::PREFIX_SID, &index),
    ]);
    let says = |out: &[Output], to: &PeerInfo| -> usize {
        let sent = decode_sent(sends(out, to.addr)[0], to);
        let tells = |a: &&PathAttribute| match a {
            PathAttribute::Unknown { .. } => true,
            PathAttribute::ExtendedCommunities(all) => !all.is_empty(),
            _ => false,
        };
        sent[0].attributes.iter().filter(tells).count()
    };
    let out = outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
    assert_eq!((says(&out, partner), says(&out, stranger)), (3, 0));
    // What a stranger says of tunnels is not heard, malformed or not.
    let mut theirs = attrs(&[65_003], "10.0.0.3");
    theirs.unknown = Box::new([unknown(tunnel::TUNNEL_ENCAPSULATION, &[1])]);
    let update = announce(&["198.51.100.0/24"], &theirs);
    let out = outputs(|o| rib.update(stranger.addr, &update, now(), o));
    assert_eq!(says(&out, partner), 0);
    // Malformed from within, the routes are withdrawn (RFC 9012 §13).
    a.unknown = Box::new([unknown(tunnel::TUNNEL_ENCAPSULATION, &vxlan[..9])]);
    let out = outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
    let bad = |family| Output::BadTunnels {
        peer: from.addr,
        family,
        routes: 1,
    };
    assert_eq!(out[0], bad(V4));
    assert_eq!(rib.loc_rib(V4).count(), 1);

    // RFC 9830 §4.2.1, §4.2.3: an SR Policy goes to no stranger, and needs a
    // Route Target with an address.
    let nlri = || Nlri {
        key: Box::new([96, 0, 0, 0, 1, 0, 0, 0, 100, 192, 0, 2, 9]),
        rest: Box::default(),
    };
    let mut a = inside(1);
    a.unknown = Box::new([unknown(
        tunnel::TUNNEL_ENCAPSULATION,
        &[0, 15, 0, 8, 12, 6, 0, 0, 0, 0, 0, 200],
    )]);
    let update = with(POLICY, &a, vec![nlri()]);
    let out = outputs(|o| rib.update(from.addr, &update, now(), o));
    assert_eq!(out, [bad(POLICY)]);
    a.ext_communities = Box::new([target("192.0.2.9:0").0]);
    let update = with(POLICY, &a, vec![nlri()]);
    let out = outputs(|o| rib.update(from.addr, &update, now(), o));
    assert_eq!(sends(&out, partner.addr).len(), 1);
    assert_eq!(sends(&out, stranger.addr).len(), 0);
}
