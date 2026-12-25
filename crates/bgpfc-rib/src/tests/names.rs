//! Routes to destinations that are no IP prefixes (`names.rs`): kept, chosen
//! and handed on like any others, and never for forwarding.

use std::collections::BTreeSet;

use bgpfc_wire::attribute::flags;
use bgpfc_wire::link_state;
use bgpfc_wire::nlri::Nlri;

use super::*;
use crate::attrs::UnknownAttribute;

const LS: AddressFamily = AddressFamily::LINK_STATE;

fn ls_peer(n: u32, remote_as: u32) -> PeerInfo {
    let mut info = peer(&format!("10.0.0.{n}"), remote_as, n);
    info.families = vec![V4, LS];
    info.receive_families = vec![V4, LS];
    info
}

/// The NLRI of node `n`, of a type nobody knows: it is octets to us.
fn node(n: u32) -> Nlri {
    let octets = [&[0, 99, 0, 4][..], &n.to_be_bytes()].concat();
    Nlri {
        key: octets.into(),
        rest: Box::default(),
    }
}

fn nodes(family_of: &PathAttrs, all: impl IntoIterator<Item = u32>) -> DecodedUpdate {
    let mut message = family_of.to_update(LS, Vec::new());
    let objects: Vec<Nlri> = all.into_iter().map(node).collect();
    message.mp_reach.as_mut().unwrap().objects = objects.into();
    DecodedUpdate {
        message,
        ..DecodedUpdate::default()
    }
}

fn gone(all: impl IntoIterator<Item = u32>) -> DecodedUpdate {
    let mut message = UpdateMessage::end_of_rib(LS);
    let objects: Vec<Nlri> = all.into_iter().map(node).collect();
    message.mp_unreach.as_mut().unwrap().objects = objects.into();
    DecodedUpdate {
        message,
        ..DecodedUpdate::default()
    }
}

/// What `to` has after `out`, which had `has`.
fn told(has: &mut BTreeSet<Box<[u8]>>, out: &[Output], to: &PeerInfo) {
    for m in sends(out, to.addr)
        .into_iter()
        .flat_map(|m| decode_sent(m, to))
    {
        for n in m.mp_unreach.iter().flat_map(|u| &u.objects.all) {
            assert!(has.remove(&n.key), "withdrawn and never sent");
        }
        for n in m.mp_reach.iter().flat_map(|r| &r.objects.all) {
            has.insert(n.key.clone());
        }
    }
}

#[test]
fn a_route_to_an_object_is_chosen_and_handed_on() {
    let mut rib = Rib::new(LOCAL_AS);
    let mut customer = ls_peer(3, 65_003);
    // RFC 9234 §5 is about unicast routes: a customer gets no attribute.
    customer.role = Some(Role::Customer);
    let (one, two, inside) = (
        ls_peer(1, 65_001),
        ls_peer(2, 65_002),
        ls_peer(4, LOCAL_AS.0),
    );
    for info in [&one, &two, &inside, &customer] {
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    let mut a = attrs(&[65_001], "192.0.2.77");
    a.unknown = Box::new([UnknownAttribute {
        flags: flags::OPTIONAL,
        code: link_state::ATTRIBUTE,
        value: vec![4, 2, 0, 1, b'x'],
    }]);
    let out = outputs(|o| rib.update(one.addr, &nodes(&a, [7]), now(), o));
    assert_eq!(fib(&out), []);
    let sent = |to: &PeerInfo| decode_sent(sends(&out, to.addr)[0], to).remove(0);
    let m = sent(&customer);
    let reach = m.mp_reach.as_ref().unwrap();
    assert_eq!((reach.family, &reach.objects.all[..]), (LS, &[node(7)][..]));
    // Our address on an external session, as it came on an internal one.
    assert_eq!(reach.next_hop.to_string(), "10.0.0.254");
    let within = sent(&inside);
    let next_hop = within.mp_reach.as_ref().unwrap().next_hop;
    assert_eq!(next_hop.to_string(), "192.0.2.77");
    // RFC 4271 §5: the Partial bit is for transitive attributes.
    let kept = PathAttribute::Unknown {
        flags: flags::OPTIONAL,
        code: link_state::ATTRIBUTE,
        value: vec![4, 2, 0, 1, b'x'],
    };
    assert!(m.attributes.contains(&kept), "{:?}", m.attributes);
    let otc = |a: &PathAttribute| matches!(a, PathAttribute::OnlyToCustomer(_));
    assert!(!m.attributes.iter().any(otc));

    // The shorter path wins, and the other route takes over when it goes.
    let longer = attrs(&[65_002, 9], "192.0.2.78");
    let out = outputs(|o| rib.update(two.addr, &nodes(&longer, [7]), now(), o));
    assert_eq!(out, []);
    let (found, best) = rib.loc_rib(LS).next().unwrap();
    assert_eq!((best.peer, best.rov), (one.addr, RovState::Disabled));
    assert_eq!(rib.names().show(found), "type-99 00000007");
    assert_eq!(rib.names().find(LS, &node(7).key), Some(found));
    let out = outputs(|o| rib.update(one.addr, &gone([7]), now(), o));
    assert_eq!(sends(&out, inside.addr).len(), 1);
    assert_eq!(rib.loc_rib(LS).next().unwrap().1.peer, two.addr);
    outputs(|o| rib.peer_down(two.addr, now(), o));
    assert_eq!(rib.loc_rib(LS).count(), 0);
}

#[test]
fn the_link_state_attribute_is_for_link_state_routes() {
    // RFC 9552 §5.3.
    let mut rib = Rib::new(LOCAL_AS);
    let from = ls_peer(1, 65_001);
    outputs(|o| rib.peer_up(from.clone(), now(), o));
    let mut a = attrs(&[65_001], "10.0.0.1");
    a.unknown = Box::new([UnknownAttribute {
        flags: flags::OPTIONAL,
        code: link_state::ATTRIBUTE,
        value: Vec::new(),
    }]);
    outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
    assert_eq!(rib.loc_rib(V4).next().unwrap().1.attrs.unknown(), []);
}

#[test]
fn a_topology_too_large_for_the_neighbor_goes_without_its_attribute() {
    // RFC 9552 §5.3: the NLRI still go, so that the loss is seen.
    let mut rib = Rib::new(LOCAL_AS);
    let (mut from, to) = (ls_peer(1, 65_001), ls_peer(2, 65_002));
    from.extended_messages = true;
    let mut large = ls_peer(3, 65_003);
    large.extended_messages = true;
    for info in [&from, &to, &large] {
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    let mut a = attrs(&[65_001], "10.0.0.1");
    a.unknown = Box::new([UnknownAttribute {
        flags: flags::OPTIONAL,
        code: link_state::ATTRIBUTE,
        value: [&[4, 1, 0x20, 0][..], &[7; 0x2000]].concat(),
    }]);
    let out = outputs(|o| rib.update(from.addr, &nodes(&a, [1, 2]), now(), o));
    for (info, whole) in [(&to, false), (&large, true)] {
        let sent = decode_sent(sends(&out, info.addr)[0], info);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].mp_reach.as_ref().unwrap().objects.all.len(), 2);
        let has = |a: &PathAttribute| matches!(a, PathAttribute::Unknown { .. });
        assert_eq!(sent[0].attributes.iter().any(has), whole);
    }
}

#[test]
fn numbers_are_used_again_and_nobody_is_told_the_wrong_name() {
    const ROUND: u32 = 700;
    let mut rib = Rib::new(LOCAL_AS);
    let (from, at_once, mut paced) = (ls_peer(1, 65_001), ls_peer(2, 65_002), ls_peer(3, 65_003));
    paced.advertisement_interval = Duration::from_secs(30);
    for info in [&from, &at_once, &paced] {
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    let start = now();
    let (mut first, mut second) = (BTreeSet::new(), BTreeSet::new());
    let mut most = 0;
    for round in 0..12u32 {
        // Each round takes back half of the one before, and changes the rest,
        // which the paced neighbor is told later.
        let at = start + Duration::from_secs(u64::from(round) * 7);
        let of = |round: u32| round * ROUND..(round + 1) * ROUND;
        let mut all = Vec::new();
        if let Some(last) = round.checked_sub(1) {
            let (keep, take): (Vec<u32>, Vec<u32>) = of(last).partition(|n| n % 2 == 0);
            let mut again = attrs(&[65_001], "192.0.2.77");
            again.med = Some(round);
            all.push(nodes(&again, keep));
            all.push(gone(take));
        }
        if let Some(older) = round.checked_sub(2) {
            all.push(gone(of(older).filter(|n| n % 2 == 0)));
        }
        all.push(nodes(&attrs(&[65_001], "192.0.2.77"), of(round)));
        for update in &all {
            let out = outputs(|o| rib.update(from.addr, update, at, o));
            told(&mut first, &out, &at_once);
            told(&mut second, &out, &paced);
        }
        let out = outputs(|o| rib.flush(at, o));
        told(&mut second, &out, &paced);
        most = most.max(rib.names().len());
    }
    let out = outputs(|o| rib.flush(start + Duration::from_secs(500), o));
    told(&mut second, &out, &paced);
    let have: BTreeSet<Box<[u8]>> = (rib.loc_rib(LS))
        .map(|(p, _)| rib.names().key(p).unwrap().1.into())
        .collect();
    assert_eq!(have.len(), 1050);
    assert_eq!(first, have);
    assert_eq!(second, have);
    // 8400 were named in all.
    assert!(most < 4000, "{most}");
}
