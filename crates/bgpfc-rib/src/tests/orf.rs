//! Outbound route filters (RFC 5291): what waits for them, and when they act.
//! `tests/sent.rs` has the property that what a peer was sent is right after
//! any of them.

use bgpfc_wire::orf::{Change, FilterMessage, PrefixEntry, When};

use super::*;
use crate::{Cleared, Filtered};

const NETS: [&str; 3] = ["10.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24"];

fn add(sequence: u32, permit: bool, prefix: &str) -> Change {
    Change::Add(PrefixEntry {
        sequence,
        permit,
        prefix: p(prefix),
        min: 0,
        max: 0,
    })
}

fn message(when: When, changes: &[Change]) -> FilterMessage {
    FilterMessage {
        family: V4,
        when,
        changes: Some(changes.to_vec()),
    }
}

/// A peer with the routes, and one that may send filters of two entries.
fn lab() -> (Rib, PeerInfo) {
    let mut rib = Rib::new(LOCAL_AS);
    let from = peer("10.0.0.1", 65_001, 1);
    let a = attrs(&[65_001], "10.0.0.1");
    outputs(|o| {
        rib.peer_up(from.clone(), now(), o);
        rib.update(from.addr, &announce(&NETS, &a), now(), o);
    });
    let mut to = peer("10.0.0.2", 65_002, 2);
    to.filters = vec![(V4, 2)];
    to.advertisement_interval = Duration::ZERO;
    (rib, to)
}

/// The prefixes announced to `to` in `out`, and those withdrawn.
fn told(out: &[Output], to: &PeerInfo) -> (Vec<Prefix>, Vec<Prefix>) {
    let all: Vec<UpdateMessage> = (sends(out, to.addr).into_iter())
        .flat_map(|m| decode_sent(m, to))
        .collect();
    let sorted = |mut v: Vec<Prefix>| {
        v.sort();
        v
    };
    (
        sorted(all.iter().flat_map(|m| m.nlri.clone()).collect()),
        sorted(all.iter().flat_map(|m| m.withdrawn.clone()).collect()),
    )
}

#[test]
fn a_peer_with_filters_is_heard_before_it_is_sent_routes() {
    // RFC 5291 §6: "SHOULD NOT advertise to the peer any routes with that
    // AFI/SAFI prior to receiving" a ROUTE-REFRESH: without filters, or with
    // IMMEDIATE.
    let nets: Vec<Prefix> = NETS.iter().map(|n| p(n)).collect();
    let none = (vec![], vec![]);
    let (mut rib, to) = lab();
    let out = outputs(|o| rib.peer_up(to.clone(), now(), o));
    assert_eq!(told(&out, &to), none);
    // Nor what changes meanwhile.
    let a = attrs(&[65_001, 7], "10.0.0.1");
    let out = outputs(|o| rib.update(ip("10.0.0.1"), &announce(&NETS[..1], &a), now(), o));
    assert_eq!(told(&out, &to), none);
    let deferred = message(When::Defer, &[add(1, true, NETS[1])]);
    let out = outputs(|o| {
        let done = rib.filter(to.addr, &deferred, now(), o).unwrap();
        assert_eq!((done.entries, done.cleared), (1, None));
    });
    assert_eq!(told(&out, &to), none);
    let out = outputs(|o| rib.refresh(to.addr, V4, now(), o));
    assert_eq!(told(&out, &to), (nets[1..2].to_vec(), vec![]));

    // One that says nothing is not waited for without end.
    let (mut rib, to) = lab();
    outputs(|o| rib.peer_up(to.clone(), now(), o));
    let due = rib.next_deadline().unwrap();
    let out = outputs(|o| rib.flush(due, o));
    assert_eq!(told(&out, &to), (nets, vec![]));
    assert_eq!(rib.next_deadline(), None);
}

#[test]
fn a_filter_acts_when_it_says_and_on_what_it_changes() {
    let (mut rib, to) = lab();
    outputs(|o| rib.peer_up(to.clone(), now(), o));
    let mut say = |when, changes: &[Change]| {
        let mut done = None;
        let out = outputs(|o| {
            done = rib.filter(to.addr, &message(when, changes), now(), o);
        });
        (told(&out, &to), done.unwrap())
    };
    let (sent, _) = say(
        When::Immediate,
        &[add(1, true, NETS[0]), add(2, true, NETS[1])],
    );
    assert_eq!(sent, (vec![p(NETS[0]), p(NETS[1])], vec![]));
    let (sent, _) = say(When::Immediate, &[add(1, true, NETS[2])]);
    assert_eq!(sent, (vec![p(NETS[2])], vec![p(NETS[0])]));
    // The same once more changes nothing.
    let (sent, _) = say(When::Immediate, &[add(1, true, NETS[2])]);
    assert_eq!(sent, (vec![], vec![]));
    let (sent, _) = say(When::Defer, &[Change::RemoveAll, add(5, false, NETS[1])]);
    assert_eq!(sent, (vec![], vec![]));
    // A third entry is one too many: no filter, so every route.
    let (sent, done) = say(
        When::Immediate,
        &[add(6, true, NETS[1]), add(7, true, NETS[1])],
    );
    assert_eq!(sent, (vec![p(NETS[0])], vec![]));
    let cleared = Some(Cleared::TooMany);
    assert_eq!(
        done,
        Filtered {
            entries: 0,
            cleared
        }
    );
}

#[test]
fn filters_nobody_agreed_on_are_ignored() {
    let (mut rib, mut to) = lab();
    to.filters = Vec::new();
    let out = outputs(|o| rib.peer_up(to.clone(), now(), o));
    assert_eq!(told(&out, &to).0.len(), 3);
    let deny = message(When::Immediate, &[add(1, false, NETS[0])]);
    let out = outputs(|o| assert_eq!(rib.filter(to.addr, &deny, now(), o), None));
    assert_eq!(out, []);
}
