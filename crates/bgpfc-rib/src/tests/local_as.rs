//! A neighbor that knows us by another AS of ours (RFC 7705 §3.3).

use super::*;
use crate::{LocalAs, SessionOptions};

/// The AS the neighbors here know us by; ours is [`LOCAL_AS`].
const OLD: u32 = 64_510;

fn known_by(mut info: PeerInfo, prepend_inbound: bool, replace: bool) -> PeerInfo {
    info.options = SessionOptions {
        local_as: Some(LocalAs {
            asn: Asn(OLD),
            prepend_inbound,
            replace,
        }),
        ..SessionOptions::default()
    };
    info.advertisement_interval = Duration::ZERO;
    info
}

fn path(asns: &[u32]) -> Vec<Asn> {
    asns.iter().copied().map(Asn).collect()
}

/// RFC 7705 §3, Figures 3 and 4: CE-B (64496) knows us by our old AS, CE-A
/// (64499) by the one we are in; an internal peer sees the path as it is
/// here.
#[test]
fn the_paths_of_the_four_combinations() {
    let new = LOCAL_AS.0;
    for (prepend, replace, here, to_ce_b) in [
        (true, false, vec![OLD, 64_496], vec![OLD, new, 64_499]),
        (false, false, vec![64_496], vec![OLD, new, 64_499]),
        (true, true, vec![OLD, 64_496], vec![OLD, 64_499]),
        (false, true, vec![64_496], vec![OLD, 64_499]),
    ] {
        let mut rib = Rib::new(LOCAL_AS);
        let mut ce_a = peer("10.0.0.1", 64_499, 1);
        ce_a.advertisement_interval = Duration::ZERO;
        let ce_b = known_by(peer("10.0.0.2", 64_496, 2), prepend, replace);
        let mut inner = peer("10.0.0.3", new, 3);
        inner.kind = PeerKind::Internal;
        inner.advertisement_interval = Duration::ZERO;
        for p in [&ce_a, &ce_b, &inner] {
            outputs(|o| rib.peer_up(p.clone(), now(), o));
        }
        let (from_a, from_b) = ("192.0.2.0/24", "198.51.100.0/24");
        let a = attrs(&[64_499], "10.0.0.1");
        let out = outputs(|o| rib.update(ce_a.addr, &announce(&[from_a], &a), now(), o));
        assert_eq!(sent_for(&out, &ce_b, p(from_a)), [Some(path(&to_ce_b))]);
        let b = attrs(&[64_496], "10.0.0.2");
        let out = outputs(|o| rib.update(ce_b.addr, &announce(&[from_b], &b), now(), o));
        let mut to_ce_a = vec![new];
        to_ce_a.extend(&here);
        assert_eq!(sent_for(&out, &ce_a, p(from_b)), [Some(path(&to_ce_a))]);
        assert_eq!(sent_for(&out, &inner, p(from_b)), [Some(path(&here))]);
    }
}

#[test]
fn a_path_through_either_of_our_ases_is_a_loop() {
    let mut rib = Rib::new(LOCAL_AS);
    let ce_b = known_by(peer("10.0.0.2", 64_496, 2), true, true);
    let other = peer("10.0.0.1", 64_499, 1);
    outputs(|o| rib.peer_up(ce_b.clone(), now(), o));
    outputs(|o| rib.peer_up(other.clone(), now(), o));
    let mut kept = |from: &PeerInfo, through: u32| {
        let a = attrs(&[from.remote_as.0, through], &from.addr.to_string());
        outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
        rib.peer_stats(from.addr).unwrap().received[0].1
    };
    assert_eq!(kept(&ce_b, OLD), 0);
    assert_eq!(kept(&ce_b, LOCAL_AS.0), 0);
    assert_eq!(kept(&ce_b, 7), 1);
    // To the others the old AS is one like any: routers may still be in it.
    assert_eq!(kept(&other, OLD), 1);
}

/// RFC 4271 §9.1.2.2 c): the AS that import put in front of two neighbors'
/// paths does not make them neighbors of one AS.
#[test]
fn med_is_not_compared_across_the_neighbors_of_the_old_as() {
    let mut rib = Rib::new(LOCAL_AS);
    let one = known_by(peer("10.0.0.1", 64_496, 1), true, true);
    let two = known_by(peer("10.0.0.2", 64_497, 2), true, true);
    for (from, med) in [(&one, 200), (&two, 100)] {
        outputs(|o| rib.peer_up(from.clone(), now(), o));
        let mut a = attrs(&[from.remote_as.0], &from.addr.to_string());
        a.med = Some(med);
        outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
    }
    // The lower router ID decides, not the MED.
    let best = &rib.candidates(V4, p("192.0.2.0/24"))[0];
    assert_eq!(
        best.attrs.as_path(),
        AsPath::sequence(&path(&[OLD, 64_496]))
    );
}

/// RFC 9234 §5: the attribute names the AS the neighbor has its session
/// with, which is what it is compared to there.
#[test]
fn otc_names_the_as_the_neighbor_knows() {
    let mut customer = known_by(peer("10.0.0.2", 64_496, 2), true, true);
    assert_eq!(crate::otc::egress(LOCAL_AS.into(), None, &customer), None);
    customer.role = Some(Role::Provider);
    let otc = crate::otc::egress(LOCAL_AS.into(), None, &customer);
    assert_eq!(otc, Some(Asn(OLD)));
}
