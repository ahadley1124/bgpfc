//! When each route last changed.

use super::add_path::{add_path_peer, announce_paths};
use super::*;

const NET: &str = "192.0.2.0/24";

fn at(rib: &Rib, from: &PeerInfo, path: Option<u32>, start: Instant) -> Option<u64> {
    let of = (from.addr, path.map(bgpfc_wire::types::PathId));
    let changed = rib.changed_at(V4, p(NET), of)?;
    // Right to a sixteenth of a second.
    let since = changed.duration_since(start) + Duration::from_millis(63);
    Some(since.as_secs())
}

#[test]
fn a_route_has_the_time_of_its_last_change_and_not_of_the_last_update() {
    let (a, b) = (peer("10.0.0.1", 65_001, 1), peer("10.0.0.2", 65_002, 2));
    let t = now();
    let after = |secs| t + Duration::from_secs(secs);
    let mut rib = Rib::new(LOCAL_AS);
    for info in [&a, &b] {
        outputs(|o| rib.peer_up(info.clone(), t, o));
    }
    let route = |last: &str| announce(&[NET], &attrs(&[65_001], last));
    outputs(|o| rib.update(a.addr, &route("10.0.0.1"), after(1), o));
    assert_eq!(at(&rib, &a, None, t), None, "nobody wants to know");
    // From here on, with those that are there.
    rib.set_times(true, after(2));
    assert_eq!(at(&rib, &a, None, t), Some(2));
    outputs(|o| rib.update(a.addr, &route("10.0.0.1"), after(5), o));
    assert_eq!(at(&rib, &a, None, t), Some(2), "the same again");
    outputs(|o| rib.update(a.addr, &route("10.0.0.9"), after(7), o));
    assert_eq!(at(&rib, &a, None, t), Some(7));
    // Of each route its own.
    let other = announce(&[NET], &attrs(&[65_002], "10.0.0.2"));
    outputs(|o| rib.update(b.addr, &other, after(9), o));
    assert_eq!(at(&rib, &a, None, t), Some(7));
    assert_eq!(at(&rib, &b, None, t), Some(9));
    outputs(|o| rib.update(a.addr, &withdraw(&[NET]), after(11), o));
    assert_eq!(at(&rib, &a, None, t), None);
    // One that has the place of a neighbor that went has none of its times.
    outputs(|o| rib.peer_down(b.addr, after(12), o));
    outputs(|o| rib.peer_up(b.clone(), after(13), o));
    assert_eq!(at(&rib, &b, None, t), None);
    outputs(|o| rib.update(b.addr, &other, after(14), o));
    assert_eq!(at(&rib, &b, None, t), Some(14));
    rib.set_times(false, after(15));
    assert_eq!(at(&rib, &b, None, t), None);
}

#[test]
fn a_route_that_policy_changes_after_a_reload_has_changed() {
    let a = peer("10.0.0.1", 65_001, 1);
    let t = now();
    let after = |secs| t + Duration::from_secs(secs);
    let mut rib = Rib::new(LOCAL_AS);
    rib.set_times(true, t);
    outputs(|o| rib.peer_up(a.clone(), t, o));
    let route = announce(&[NET], &attrs(&[65_001], "10.0.0.1"));
    outputs(|o| rib.update(a.addr, &route, after(1), o));
    outputs(|o| {
        rib.set_policies(Box::new(crate::AcceptAll), &[], after(3), o);
        rib.reimport(&[a.addr], after(3), o);
    });
    assert_eq!(at(&rib, &a, None, t), Some(1), "as it was");
    outputs(|o| {
        let policy = SetMed {
            import: Med::Set(5),
            export: Med::Keep,
        };
        rib.set_policies(Box::new(policy), &[], after(5), o);
        rib.reimport(&[a.addr], after(5), o);
    });
    assert_eq!(at(&rib, &a, None, t), Some(5));
}

#[test]
fn each_path_of_a_neighbor_has_its_own() {
    let a = add_path_peer("10.0.0.1", 65_001, 1);
    let t = now();
    let after = |secs| t + Duration::from_secs(secs);
    let mut rib = Rib::new(LOCAL_AS);
    rib.set_times(true, t);
    outputs(|o| rib.peer_up(a.clone(), t, o));
    for id in 0..3 {
        let u = announce_paths(&[(NET, id)], &attrs(&[65_001], "10.0.0.1"));
        outputs(|o| rib.update(a.addr, &u, after(u64::from(id) + 1), o));
    }
    for id in 0..3 {
        assert_eq!(at(&rib, &a, Some(id), t), Some(u64::from(id) + 1));
    }
    outputs(|o| rib.peer_down(a.addr, after(9), o));
    assert!(rib.has_times());
}

#[test]
fn a_route_kept_back_and_used_again_as_it_was_has_not_changed() {
    let (a, b) = (peer("10.0.0.1", 65_001, 1), peer("10.0.0.2", 65_002, 2));
    let t = now();
    let after = |secs| t + Duration::from_secs(secs);
    let mut rib = Rib::new(LOCAL_AS);
    rib.set_times(true, t);
    for info in [&a, &b] {
        outputs(|o| rib.peer_up(info.clone(), t, o));
    }
    for (n, info) in [(1, &a), (2, &b)] {
        let hop = info.addr.to_string();
        let route = announce(&[NET], &attrs(&[info.remote_as.0], &hop));
        outputs(|o| rib.update(info.addr, &route, after(n), o));
    }
    // The kernel's table is known now, and no way to either next hop is in it.
    let nothing = crate::KernelUpdate::Table {
        faults: Vec::new(),
        routes: Vec::new(),
        links: Vec::new(),
        addresses: Vec::new(),
        link_locals: Vec::new(),
        networks: Vec::new(),
    };
    outputs(|o| rib.kernel(nothing, after(5), o));
    assert_eq!(at(&rib, &a, None, t), Some(1));
    assert_eq!(at(&rib, &b, None, t), Some(2));
}
