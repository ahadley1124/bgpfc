//! Demand circuits (RFC 2091).

use std::time::Duration;

use super::net::{Net, network};
use crate::config::Talk;
use crate::packet::{UPDATE_ACKNOWLEDGE, UPDATE_REQUEST, UPDATE_RESPONSE};
use crate::{Event, Kind};

const MINUTE: Duration = Duration::from_mins(1);
const SECOND: Duration = Duration::from_secs(1);

fn circuit(kind: Kind) -> Net {
    let mut n = Net::new(kind);
    n.like.demand = true;
    (1..=2).for_each(|r| n.add_router(r));
    n.add_link(12, &[(1, 1), (2, 1)]);
    n.add_link(1, &[(1, 1)]);
    n.add_link(2, &[(2, 1)]);
    n
}

/// "there is no RIP communication in steady-state network", and what changes is told at once.
#[test]
fn nothing_is_said_while_nothing_changes() {
    for kind in [Kind::Rip, Kind::Ng] {
        let mut n = circuit(kind);
        n.run(MINUTE);
        n.check();
        n.sent.retain(|p| p.1 == 12);
        assert_ne!(n.sent, []);
        n.sent.clear();
        n.run(60 * MINUTE);
        n.sent.retain(|p| p.1 == 12);
        assert_eq!(n.sent, []);
        n.check();

        n.cut(1, true, true);
        n.run(6 * SECOND);
        assert_eq!(n.found(2).get(&network(kind, 1)), None);
        n.check();
    }
}

/// What is lost is sent again until it is acknowledged, a packet at a time.
#[test]
fn a_table_arrives_whole_over_a_bad_line() {
    let mut n = Net::new(Kind::Rip);
    n.like.demand = true;
    n.loss = Some(3);
    (1..=2).for_each(|r| n.add_router(r));
    for i in 0..=255 {
        n.own(1, super::net(&format!("10.0.{i}.0/24")), Some(1));
    }
    n.add_link(12, &[(1, 1), (2, 1)]);
    n.run(3 * MINUTE);
    assert_eq!(n.found(2).len(), 257);
    let of_1 = n
        .sent
        .iter()
        .filter(|p| p.0 == 1 && p.2[0] == UPDATE_RESPONSE);
    let flushes: Vec<bool> = of_1.clone().map(|p| p.2[5] == 1).collect();
    let numbers: Vec<u16> = of_1.map(|p| u16::from_be_bytes([p.2[6], p.2[7]])).collect();
    assert!(numbers.windows(2).all(|w| w[1] == w[0] + 1));
    assert!(flushes[0] && !flushes[flushes.len() - 1]);
    assert!(n.sent.iter().any(|p| p.2[0] == UPDATE_ACKNOWLEDGE));
}

/// RFC 2091 §4.2: an update with the flag is sent with an empty table as well, or a request is
/// repeated for ever.
#[test]
fn a_request_is_answered_without_any_routes() {
    let mut n = Net::new(Kind::Rip);
    n.like.demand = true;
    n.add_router(1);
    n.add_router(2);
    n.links.insert(
        12,
        super::net::Link {
            ends: vec![(1, 1), (2, 1)],
            up: true,
            is_noticed: true,
        },
    );
    for r in 1..=2 {
        let config = n.interface(r, 12, 1);
        n.with(r, |rip, now, out| rip.interface_up(config, now, out));
    }
    n.run(10 * SECOND);
    let asked = n.sent.iter().filter(|p| p.2[0] == UPDATE_REQUEST).count();
    assert!(asked <= 4, "{asked}");
    let empty = |p: &(usize, u32, Vec<u8>)| p.2[0] == UPDATE_RESPONSE && p.2.len() == 8;
    assert!(n.sent.iter().any(empty));
}

/// RFC 2091 §6.1: a neighbor that starts anew has its old routes time out.
#[test]
fn routes_of_before_a_restart_time_out() {
    let mut n = circuit(Kind::Rip);
    let away = super::net("10.9.0.0/16");
    n.own(1, away, Some(1));
    n.run(MINUTE);
    assert_eq!(n.found(2)[&away], 2);
    // Without a word.
    n.routers.remove(&1);
    n.add_router(1);
    n.run(2 * MINUTE);
    assert_eq!(n.found(2)[&away], 2);
    n.run(2 * MINUTE);
    assert_eq!(n.found(2).get(&away), None);
    n.check();
    // And with one: its last packet has the flag, and no routes.
    n.sent.clear();
    n.with(1, crate::Rip::stop);
    let last = n.sent.iter().rfind(|p| p.1 == 12).unwrap();
    assert_eq!(
        (last.2[0], last.2[5], last.2.len()),
        (UPDATE_RESPONSE, 1, 8)
    );
    n.run(4 * MINUTE);
    assert_eq!(n.found(2).get(&network(Kind::Rip, 1)), None);
}

/// RFC 2091 §6.2: that a route is gone is not forgotten before the other side has heard it.
#[test]
fn a_loss_waits_for_a_line_that_is_dead() {
    let mut n = circuit(Kind::Rip);
    let away = super::net("10.9.0.0/16");
    n.own(1, away, Some(1));
    n.run(MINUTE);
    n.cut(12, true, false);
    n.own(1, away, None);
    n.run(10 * MINUTE);
    assert_eq!(n.found(2)[&away], 2);
    n.cut(12, false, false);
    n.run(10 * SECOND);
    assert_eq!(n.found(2).get(&away), None);
    n.run(5 * MINUTE);
    assert_eq!(n.routers[&1].table.len(), 3);
}

/// One side alone with a demand circuit is told so.
#[test]
fn both_sides_have_to_have_it() {
    let mut n = circuit(Kind::Rip);
    n.run(MINUTE);
    let mut other = n.interface(2, 12, 1);
    other.demand = false;
    n.with(2, |r, now, out| r.interface_up(other, now, out));
    n.events.clear();
    n.run(MINUTE);
    let of = |r| {
        let drops = |(who, e): &(usize, Event)| {
            *who == r
                && matches!(
                    e,
                    Event::Dropped {
                        why: crate::Drop::Demand,
                        ..
                    }
                )
        };
        n.events.iter().any(drops)
    };
    assert!(of(1) && of(2));
}

/// Going from speaking to listening has the other side forget, and back tells it again.
#[test]
fn an_interface_that_only_listens_takes_back_what_it_said() {
    let mut n = circuit(Kind::Rip);
    n.run(MINUTE);
    for talk in [Talk::Listens, Talk::Both] {
        let mut config = n.interface(1, 12, 1);
        config.talk = talk;
        n.with(1, |r, now, out| r.interface_up(config, now, out));
        n.run(4 * MINUTE);
        let far = n.found(2).get(&network(Kind::Rip, 1)).copied();
        assert_eq!(far, (talk == Talk::Both).then_some(2));
        assert_eq!(n.found(1)[&network(Kind::Rip, 2)], 2);
    }
}
