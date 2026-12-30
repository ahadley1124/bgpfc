use super::*;
use crate::packet::{Diag, Flags};
use std::assert_matches;
use std::num::NonZeroU8;
use std::time::Duration;

const SECOND: Duration = Duration::from_secs(1);

fn path(remote: &str, multihop: bool) -> Path {
    Path {
        local: "192.0.2.1".parse().unwrap(),
        remote: remote.parse().unwrap(),
        multihop,
    }
}

fn params() -> Params {
    let interval = NonZeroU32::new(300_000).unwrap();
    Params {
        min_tx: interval,
        min_rx: interval,
        multiplier: NonZeroU8::new(3).unwrap(),
        idle_tx: 0,
        passive: false,
        auth: None,
    }
}

/// Discriminators from 1 up: the upper half of each number asked for.
fn counter() -> impl FnMut() -> u64 {
    let mut n = 0u64;
    move || {
        n += 1;
        n << 32
    }
}

fn packet(state: State, your_discr: u32) -> Vec<u8> {
    Packet {
        diag: Diag::None,
        state,
        flags: Flags::default(),
        multiplier: NonZeroU8::new(3).unwrap(),
        my_discr: NonZeroU32::new(99).unwrap(),
        your_discr: NonZeroU32::new(your_discr),
        desired_min_tx: 1_000_000,
        required_min_rx: 300_000,
        required_min_echo_rx: 0,
    }
    .encode()
}

fn arrive(t: &mut Table, path: Path, ttl: u8, payload: &[u8], now: Instant) -> Vec<Output> {
    let arrival = Arrival {
        path,
        ttl: Some(ttl),
        payload,
    };
    t.receive(arrival, now).unwrap()
}

/// The discriminator the session on `path` sends.
fn discr(out: &[Output], path: Path) -> u32 {
    out.iter()
        .find_map(|o| match o {
            Output::Send(p, b) if *p == path => Some(Packet::decode(b).unwrap().0.my_discr.get()),
            _ => None,
        })
        .unwrap()
}

#[test]
fn a_packet_finds_its_session() {
    let now = Instant::now();
    let mut t = Table::default();
    let mut random = counter();
    let (a, b) = (path("192.0.2.2", false), path("192.0.2.2", true));
    t.watch(a, params(), &mut random, now);
    t.watch(b, params(), &mut random, now);
    let first = t.expire(now);
    assert_eq!(first.len(), 2);
    let (da, db) = (discr(&first, a), discr(&first, b));
    assert_ne!(da, db);

    // By the addresses and the port while ours is not known (§6.8.6).
    let state = |t: &Table, p| t.report(p).unwrap().state;
    assert_eq!(
        arrive(&mut t, a, 255, &packet(State::Down, 0), now).len(),
        2
    );
    assert_eq!((state(&t, a), state(&t, b)), (State::Init, State::Down));
    // By the discriminator alone when it is, wherever it came from.
    let elsewhere = path("198.51.100.1", true);
    let out = arrive(&mut t, elsewhere, 9, &packet(State::Init, db), now);
    assert_matches!(out[0], Output::Changed(at, change) if at == b && change.to == State::Up);
    assert_matches!(&out[1], Output::Send(at, _) if *at == b);
    assert!(t.is_up(b));
    // No session.
    assert_eq!(
        arrive(&mut t, elsewhere, 255, &packet(State::Down, 0), now),
        []
    );
    assert_eq!(arrive(&mut t, a, 255, &packet(State::Init, 77), now), []);
    // No BFD.
    let arrival = Arrival {
        path: a,
        ttl: Some(255),
        payload: &[0; 24],
    };
    assert_eq!(t.receive(arrival, now), Err(DecodeError::Version(0)));
}

/// RFC 5881 §5, and no way around it by the multihop port.
#[test]
fn a_single_hop_packet_has_a_ttl_of_255() {
    let now = Instant::now();
    let mut t = Table::default();
    let single = path("192.0.2.2", false);
    t.watch(single, params(), counter(), now);
    let d = discr(&t.expire(now), single);
    let as_multihop = path("192.0.2.2", true);
    for (p, ttl) in [
        (single, Some(254)),
        (as_multihop, Some(254)),
        (single, None),
    ] {
        let payload = &packet(State::Init, d);
        let arrival = Arrival {
            path: p,
            ttl,
            payload,
        };
        assert_eq!(t.receive(arrival, now), Ok(vec![]));
        assert_eq!(t.report(single).unwrap().state, State::Down);
    }
    assert_eq!(
        arrive(&mut t, single, 255, &packet(State::Init, d), now).len(),
        2
    );
}

/// §6.8.16: `AdminDown` for a Detection Time, then nothing.
#[test]
fn a_session_taken_down_says_so_before_it_goes() {
    let now = Instant::now();
    let mut t = Table::default();
    let p = path("192.0.2.2", false);
    t.watch(p, params(), counter(), now);
    let d = discr(&t.expire(now), p);
    arrive(&mut t, p, 255, &packet(State::Init, d), now);
    let out = t.unwatch(p, now);
    let [Output::Send(_, b)] = &out[..] else {
        panic!("{out:?}")
    };
    let sent = Packet::decode(b).unwrap().0;
    assert_eq!(
        (sent.state, sent.diag),
        (State::AdminDown, Diag::AdministrativelyDown)
    );
    assert_eq!((t.report(p), t.paths().count(), t.has(p)), (None, 0, true));
    assert_eq!(t.unwatch(p, now), []);
    let mut packets = 0;
    while let Some(at) = t.deadline() {
        assert!(at <= now + 3 * SECOND);
        packets += t.expire(at).len();
    }
    assert!((2..=4).contains(&packets), "{packets}");
    assert!(!t.has(p));
    assert_eq!((t.forgotten(), t.forgotten()), (vec![p], vec![]));
}

/// A neighbor that is configured again meanwhile gets a session of its own,
/// and one that is only configured differently keeps its session.
#[test]
fn watching_again_keeps_a_session_and_replaces_one_that_ends() {
    let now = Instant::now();
    let mut t = Table::default();
    let mut random = counter();
    let p = path("192.0.2.2", false);
    t.watch(p, params(), &mut random, now);
    let d = discr(&t.expire(now), p);
    arrive(&mut t, p, 255, &packet(State::Init, d), now);
    let slower = Params {
        multiplier: NonZeroU8::new(5).unwrap(),
        ..params()
    };
    t.watch(p, slower.clone(), &mut random, now);
    assert!(t.is_up(p));
    assert_eq!(discr(&t.expire(now + SECOND), p), d);
    t.unwatch(p, now);
    t.watch(p, slower, &mut random, now);
    assert_eq!(t.paths().collect::<Vec<_>>(), [p]);
    assert_ne!(discr(&t.expire(now), p), d);
    assert_eq!(t.deadlines.len(), 1);
}

/// Zero and a number in use are no discriminators.
#[test]
fn discriminators_are_unique_and_not_zero() {
    let now = Instant::now();
    let mut t = Table::default();
    let mut numbers = [0, 1 << 32, 9, 1 << 32, 0, 2 << 32, 9].into_iter();
    let (a, b) = (path("192.0.2.2", false), path("192.0.2.3", false));
    t.watch(a, params(), || numbers.next().unwrap(), now);
    t.watch(b, params(), || numbers.next().unwrap(), now);
    let out = t.expire(now);
    assert_eq!((discr(&out, a), discr(&out, b)), (1, 2));
}
