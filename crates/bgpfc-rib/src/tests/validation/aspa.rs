//! ASPA path verification in the RIB (issues #78 to #80,
//! draft-ietf-sidrops-aspa-verification-29): the verdict each route gets,
//! by the Role its session has, what each mode makes of it, and how it
//! follows the records.

use bgpfc_rpki::{Aspa, AspaSet, PathDirection, ValidationData, ValidationSource};
use bgpfc_wire::role::Role;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::enforcement::sent;
use super::*;
use crate::AspaRejudged;

/// The records: AS1 names AS2 as its only provider, and AS2 names AS3.
fn records(list: &[(u32, &[u32])]) -> ValidationData {
    let mut set = AspaSet::default();
    for (customer, providers) in list {
        let providers = providers.iter().copied().map(Asn).collect();
        set.insert(Aspa::new(Asn(*customer), providers).unwrap());
    }
    ValidationData {
        keys: Arc::default(),
        vrps: Arc::default(),
        aspas: Some(Arc::new(set)),
    }
}

/// `data` in place of data with the same VRPs and other records.
fn only_records(data: ValidationData) -> ValidationChange {
    ValidationChange {
        keys: false,
        source: Arc::new(data),
        affected: AffectedPrefixes::none(),
        aspa: true,
    }
}

/// Two external peers, to which our Role is `roles`, in a RIB with `mode`
/// and `data`.
fn rib(mode: AspaMode, roles: [Option<Role>; 2], data: ValidationData) -> (Rib, [PeerInfo; 2]) {
    let mut rib = Rib::new(LOCAL_AS);
    outputs(|o| rib.set_aspa(mode, now(), o));
    outputs(|o| rib.validation_changed(only_records(data), now(), o));
    let mut peers = [peer("10.0.0.1", 65_001, 1), peer("10.0.0.2", 65_002, 2)];
    for (info, role) in peers.iter_mut().zip(roles) {
        info.role = role;
        outputs(|o| rib.peer_up(info.clone(), now(), o));
    }
    (rib, peers)
}

/// `from`'s route to 192.0.2.0/24 with the path `path`.
fn send(rib: &mut Rib, from: &PeerInfo, path: &[u32]) -> Vec<Output> {
    let a = attrs(path, &from.addr.to_string());
    outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o))
}

/// Each peer's route to 192.0.2.0/24: its verdict and why it is held.
fn verdicts(rib: &Rib) -> Vec<(IpAddr, AspaState, Option<Held>)> {
    rib.routes(V4, p("192.0.2.0/24"))
        .iter()
        .map(|r| (r.peer, r.aspa, r.held))
        .collect()
}

/// A route leak: our customer AS65001 passes on what its provider AS2, or
/// another provider of its, sent it. Its record names AS65002 alone.
const LEAK: &[u32] = &[65_001, 2, 1];

/// The record that shows it.
fn leak_records() -> ValidationData {
    records(&[(1, &[2]), (2, &[7])])
}

#[test]
fn the_role_of_the_session_says_which_way_the_path_must_run() {
    // From a customer the whole path must climb: AS2 names AS7, not
    // AS65001, as its provider, so AS2 did not send the route up. From a
    // provider the path may come down that hop, so nothing is wrong with
    // it: AS65001 has no record, hence Unknown at worst.
    for (role, verdict) in [
        (Some(Role::Provider), AspaState::Invalid),
        (Some(Role::Peer), AspaState::Invalid),
        (Some(Role::Customer), AspaState::Valid),
        // Not configured: no telling which procedure applies.
        (None, AspaState::Disabled),
    ] {
        let (mut rib, [e1, _]) = rib(AspaMode::Monitor, [role, None], leak_records());
        send(&mut rib, &e1, LEAK);
        assert_eq!(verdicts(&rib), [(e1.addr, verdict, None)], "{role:?}");
    }
}

#[test]
fn off_verifies_nothing_and_no_records_is_not_no_record() {
    let role = [Some(Role::Provider), None];
    let (mut off, [e1, _]) = rib(AspaMode::Off, role, leak_records());
    send(&mut off, &e1, LEAK);
    assert_eq!(verdicts(&off)[0].1, AspaState::Disabled);
    // A cache with no record: every path is Unknown, and used.
    let (mut empty, [e1, _]) = rib(AspaMode::DropInvalid, role, records(&[]));
    send(&mut empty, &e1, LEAK);
    assert_eq!(verdicts(&empty), [(e1.addr, AspaState::Unknown, None)]);
    // A cache that sends none (RTR before version 2).
    let (mut none, [e1, _]) = rib(AspaMode::DropInvalid, role, ValidationData::default());
    send(&mut none, &e1, LEAK);
    assert_eq!(verdicts(&none), [(e1.addr, AspaState::Disabled, None)]);
}

#[test]
fn deprefer_invalid_uses_a_leak_only_where_there_is_no_other_route() {
    // The leak has the shorter path, and would have the higher LOCAL_PREF
    // of a customer's route.
    let roles = [Some(Role::Provider), None];
    let (mut rib, [e1, e2]) = rib(AspaMode::DepreferInvalid, roles, leak_records());
    send(&mut rib, &e1, LEAK);
    let best = |rib: &Rib| rib.loc_rib(V4).next().unwrap().1.peer;
    assert_eq!(best(&rib), e1.addr, "alone, it is used");
    send(&mut rib, &e2, &[65_002, 9, 9, 2, 1]);
    assert_eq!(best(&rib), e2.addr);
    // A new record of AS2 clears AS65001, with no UPDATE.
    let out = outputs(|o| {
        let data = records(&[(1, &[2]), (2, &[7, 65_001])]);
        rib.validation_changed(only_records(data), now(), o);
    });
    assert_eq!(best(&rib), e1.addr);
    let r = report(&out).unwrap();
    assert_eq!(r.aspa, [(AspaState::Invalid, AspaState::Valid, 1)]);
    assert_eq!((r.changes.len(), r.destinations, r.best_changed), (0, 1, 1));
    assert_eq!(r.transitions, []);
}

#[test]
fn drop_invalid_holds_a_leak_until_the_records_change() {
    let roles = [Some(Role::Provider), None];
    let (mut rib, [e1, e2]) = rib(AspaMode::DropInvalid, roles, leak_records());
    let out = send(&mut rib, &e1, LEAK);
    assert_eq!(
        verdicts(&rib),
        [(e1.addr, AspaState::Invalid, Some(Held::Aspa))]
    );
    assert_eq!(sent(&out, &e2), (vec![], vec![]));
    assert_eq!(enforcement::counted(&rib, e1.addr), (1, 1));
    // The record of AS2 is withdrawn: Unknown, so the route is used again.
    let out = outputs(|o| {
        rib.validation_changed(only_records(records(&[(1, &[2])])), now(), o);
    });
    assert_eq!(verdicts(&rib), [(e1.addr, AspaState::Unknown, None)]);
    assert_eq!(sent(&out, &e2).0, [p("192.0.2.0/24")]);
    let r = report(&out).unwrap();
    assert_eq!((r.held, r.released), (0, 1));
    assert_eq!(enforcement::counted(&rib, e1.addr), (1, 0));
    // The same records again change nothing.
    let again = only_records(records(&[(1, &[2])]));
    assert_eq!(outputs(|o| rib.validation_changed(again, now(), o)), []);
}

#[test]
fn a_change_of_mode_verifies_every_path_and_judges_every_route() {
    let roles = [Some(Role::Provider), None];
    let (mut rib, [e1, e2]) = rib(AspaMode::Off, roles, leak_records());
    send(&mut rib, &e1, LEAK);
    let mut set = |mode| {
        let mut out = outputs(|o| rib.set_aspa(mode, now(), o));
        assert_eq!(rib.aspa(), mode);
        let Output::Aspa(r) = out.remove(0) else {
            panic!("{out:?}");
        };
        (r, sent(&out, &e2), verdicts(&rib)[0].2)
    };
    let nothing = (vec![], vec![]);
    let (r, wire, held) = set(AspaMode::Monitor);
    assert_eq!(
        r,
        AspaRejudged {
            from: AspaMode::Off,
            to: AspaMode::Monitor,
            routes: 1,
            changes: vec![(AspaState::Disabled, AspaState::Invalid, 1)],
            held: 0,
            released: 0,
            best_changed: 0,
        }
    );
    assert_eq!((wire, held), (nothing, None));
    let (r, wire, held) = set(AspaMode::DropInvalid);
    assert_eq!((r.changes.len(), r.held, r.best_changed), (0, 1, 1));
    assert_eq!(wire.1, [p("192.0.2.0/24")]);
    assert_eq!(held, Some(Held::Aspa));
    let (r, wire, held) = set(AspaMode::Off);
    assert_eq!(r.changes, [(AspaState::Invalid, AspaState::Disabled, 1)]);
    assert_eq!(r.released, 1);
    assert_eq!(wire.0, [p("192.0.2.0/24")]);
    assert_eq!(held, None);
    // The current mode again is no change.
    assert_eq!(outputs(|o| rib.set_aspa(AspaMode::Off, now(), o)), []);
}

/// Counts the paths it verifies.
struct Counting(Arc<AtomicUsize>);

impl ValidationSource for Counting {
    fn rov(&self, _: Prefix, _: RouteOrigin) -> RovState {
        RovState::NotFound
    }
    fn aspa(&self, _: bgpfc_wire::as_path::PathRef<'_>, _: PathDirection) -> AspaState {
        self.0.fetch_add(1, Ordering::Relaxed);
        AspaState::Unknown
    }
}

#[test]
fn a_walk_verifies_each_path_once_however_many_routes_share_it() {
    // Issue #80: "Verification cost scales with distinct AS_PATHs rather
    // than route count".
    let count = Arc::new(AtomicUsize::new(0));
    let roles = [Some(Role::Provider), Some(Role::Customer)];
    let (mut rib, [e1, e2]) = rib(AspaMode::Monitor, roles, records(&[]));
    let change = || ValidationChange {
        keys: false,
        source: Arc::new(Counting(Arc::clone(&count))),
        affected: AffectedPrefixes::none(),
        aspa: true,
    };
    outputs(|o| rib.validation_changed(change(), now(), o));
    let prefixes: Vec<String> = (0..100).map(|i| format!("198.51.{i}.0/24")).collect();
    let prefixes: Vec<&str> = prefixes.iter().map(String::as_str).collect();
    let made = |rib: &mut Rib, f: &mut dyn FnMut(&mut Rib)| {
        count.store(0, Ordering::Relaxed);
        f(rib);
        count.load(Ordering::Relaxed)
    };
    // One UPDATE is one path; two directions are two questions.
    for info in [&e1, &e2] {
        let a = attrs(&[info.remote_as.0, 7], &info.addr.to_string());
        let n = made(&mut rib, &mut |rib| {
            outputs(|o| rib.update(info.addr, &announce(&prefixes, &a), now(), o));
        });
        assert_eq!(n, 1);
    }
    let n = made(&mut rib, &mut |rib| {
        outputs(|o| rib.validation_changed(change(), now(), o));
    });
    assert_eq!(n, 2, "200 routes, two sets of attributes");
    // A change of the VRPs alone asks nothing of the paths.
    let n = made(&mut rib, &mut |rib| {
        let vrps = ValidationChange {
            affected: AffectedPrefixes::All,
            aspa: false,
            ..change()
        };
        outputs(|o| rib.validation_changed(vrps, now(), o));
    });
    assert_eq!(n, 0);
}

/// draft-ietf-sidrops-aspa-verification-29 §5.1: a path that "has a mismatched neighbor ASN"
/// "is evaluated as Invalid" where nothing else turns it away. Not a route server's.
#[test]
fn a_path_of_another_as_is_invalid() {
    let sent = |role, path: &[u32]| {
        let data = records(&[(1, &[65_001, 65_002])]);
        let mut rib = Rib::new(LOCAL_AS);
        outputs(|o| rib.set_aspa(AspaMode::Monitor, now(), o));
        outputs(|o| rib.validation_changed(only_records(records(&[])), now(), o));
        let mut e1 = peer("10.0.0.1", 65_001, 1);
        e1.role = Some(role);
        e1.options.any_first_as = true;
        outputs(|o| rib.peer_up(e1.clone(), now(), o));
        send(&mut rib, &e1, path);
        let first = verdicts(&rib)[0].1;
        // And when the records change.
        outputs(|o| rib.validation_changed(only_records(data), now(), o));
        (first, verdicts(&rib)[0].1)
    };
    let (invalid, unknown) = (AspaState::Invalid, AspaState::Unknown);
    let valid = AspaState::Valid;
    assert_eq!(sent(Role::Provider, &[65_001, 1]), (unknown, valid));
    assert_eq!(sent(Role::Provider, &[65_002, 1]), (invalid, invalid));
    assert_eq!(sent(Role::Provider, &[]), (invalid, invalid));
    assert_eq!(
        sent(Role::RouteServerClient, &[65_002, 1]),
        (unknown, valid)
    );
}

/// Two neighbors with the same attributes: what one gets is not the other's.
#[test]
fn a_verdict_shared_by_two_neighbors_heeds_the_as_of_each() {
    let mut rib = Rib::new(LOCAL_AS);
    outputs(|o| rib.set_aspa(AspaMode::Monitor, now(), o));
    outputs(|o| rib.validation_changed(only_records(records(&[])), now(), o));
    let peers = [peer("10.0.0.1", 65_001, 1), peer("10.0.0.2", 65_002, 2)].map(|mut p| {
        p.role = Some(Role::Provider);
        p.options.any_first_as = true;
        outputs(|o| rib.peer_up(p.clone(), now(), o));
        let a = attrs(&[65_002, 1], "10.0.0.9");
        outputs(|o| rib.update(p.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
        p.addr
    });
    let data = records(&[(1, &[65_002])]);
    outputs(|o| rib.validation_changed(only_records(data), now(), o));
    let mut found = verdicts(&rib);
    found.sort_by_key(|(peer, ..)| *peer);
    let expected = [AspaState::Invalid, AspaState::Valid];
    let expected: Vec<_> = peers
        .into_iter()
        .zip(expected)
        .map(|(p, v)| (p, v, None))
        .collect();
    assert_eq!(found, expected);
}
