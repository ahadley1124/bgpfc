use super::*;
use crate::auth::{Key, Method};
use proptest::prelude::*;

const MS: Duration = Duration::from_millis(1);

fn params(ms: u32, multiplier: u8) -> Params {
    let interval = NonZeroU32::new(ms * 1000).unwrap();
    Params {
        min_tx: interval,
        min_rx: interval,
        multiplier: NonZeroU8::new(multiplier).unwrap(),
        idle_tx: 0,
        passive: false,
        auth: None,
    }
}

fn session(now: Instant) -> Session {
    Session::new(params(300, 3), NonZeroU32::new(1).unwrap(), 42, now)
}

/// A packet of the neighbor, discriminator 2, which knows ours: 3 times
/// 300 ms while Up and a second otherwise.
fn from(state: State) -> Packet {
    let tx = if state == State::Up { 300_000 } else { SLOW };
    Packet {
        diag: Diag::None,
        state,
        flags: Flags::default(),
        multiplier: NonZeroU8::new(3).unwrap(),
        my_discr: NonZeroU32::new(2).unwrap(),
        your_discr: NonZeroU32::new(1),
        desired_min_tx: tx,
        required_min_rx: 300_000,
        required_min_echo_rx: 0,
    }
}

/// Give `s` the packet; what it sends at once, and its change.
fn give(s: &mut Session, p: Packet, now: Instant) -> (Option<Packet>, Option<Change>) {
    let octets = p.encode();
    let (send, change) = s.receive(&p, &octets, None, now).unwrap_or_default();
    (send.map(|b| Packet::decode(&b).unwrap().0), change)
}

/// The same, whatever comes of it.
fn feed(s: &mut Session, p: Packet, now: Instant) {
    let _ = give(s, p, now);
}

fn sent(out: (Option<Vec<u8>>, Option<Change>)) -> (Option<Packet>, Option<Change>) {
    (out.0.map(|b| Packet::decode(&b).unwrap().0), out.1)
}

/// `s` in `state`.
fn in_state(state: State, now: Instant) -> Session {
    let mut s = session(now);
    match state {
        State::Down => {}
        State::Init => feed(&mut s, from(State::Down), now),
        State::Up => feed(&mut s, from(State::Init), now),
        State::AdminDown => drop(s.disable(now)),
    }
    assert_eq!(s.state, state);
    s
}

/// The whole table of §6.8.6, by our state and the neighbor's.
#[test]
fn every_state_meets_every_state_of_the_neighbor() {
    use State::{AdminDown, Down, Init, Up};
    let t = Instant::now();
    for (ours, theirs, then) in [
        (Down, AdminDown, Down),
        (Down, Down, Init),
        (Down, Init, Up),
        (Down, Up, Down),
        (Init, AdminDown, Down),
        (Init, Down, Init),
        (Init, Init, Up),
        (Init, Up, Up),
        (Up, AdminDown, Down),
        (Up, Down, Down),
        (Up, Init, Up),
        (Up, Up, Up),
        (AdminDown, AdminDown, AdminDown),
        (AdminDown, Down, AdminDown),
        (AdminDown, Init, AdminDown),
        (AdminDown, Up, AdminDown),
    ] {
        let mut s = in_state(ours, t);
        let (reply, change) = give(&mut s, from(theirs), t);
        assert_eq!(s.state, then, "{ours} meets {theirs}");
        // A change goes out at once (§6.8.7).
        assert_eq!(change.is_some(), ours != then);
        assert_eq!(reply.map(|p| p.state), change.map(|c| c.to));
        if then == Down && ours != Down {
            assert_eq!(s.diag, Diag::NeighborSignaledDown);
        }
        // RFC 5882 §4.2: only the neighbor's Down is a failure of the path.
        let failure = change.is_some_and(|c| c.is_failure());
        assert_eq!(failure, (ours, theirs) == (Up, Down), "{ours} {theirs}");
        assert_eq!(s.failures, u64::from(failure));
    }
}

/// §6.8.1 and §6.8.3: what the first packet says.
#[test]
fn a_new_session_says_down_once_a_second() {
    let t = Instant::now();
    let mut s = session(t);
    assert_eq!(s.deadline(), Some(t));
    let p = sent(s.expire(t)).0.unwrap();
    assert_eq!(
        (p.state, p.diag, p.your_discr),
        (State::Down, Diag::None, None)
    );
    assert_eq!((p.desired_min_tx, p.required_min_rx), (SLOW, 300_000));
    assert_eq!((p.flags, p.required_min_echo_rx), (Flags::default(), 0));
    let next = s.deadline().unwrap() - t;
    assert!((750 * MS..=1000 * MS).contains(&next), "{next:?}");
    // Nobody answers: it stays Down, with nothing to report.
    let mut now = t;
    for _ in 0..20 {
        now = s.deadline().unwrap();
        let (p, change) = sent(s.expire(now));
        assert_eq!((p.unwrap().state, change), (State::Down, None));
    }
    assert!(now - t >= 15 * Duration::from_secs(1));
}

/// §6.8.4: Detect Mult of the neighbor times the larger of our Required Min
/// RX and its Desired Min TX.
#[test]
fn a_silent_neighbor_fails_the_session_after_the_detection_time() {
    let t = Instant::now();
    let mut s = in_state(State::Up, t);
    feed(
        &mut s,
        Packet {
            flags: Flags::FINAL,
            ..from(State::Up)
        },
        t,
    );
    assert_eq!(s.detection_time(), Some(900 * MS));
    let slower = Packet {
        desired_min_tx: 500_000,
        multiplier: NonZeroU8::new(4).unwrap(),
        ..from(State::Up)
    };
    feed(&mut s, slower, t);
    assert_eq!(s.detection_time(), Some(2000 * MS));
    while s.deadline().unwrap() < t + 2000 * MS {
        let now = s.deadline().unwrap();
        assert_eq!(s.expire(now).1, None);
    }
    assert_eq!(s.expire(t + 1999 * MS).1, None);
    let (p, change) = sent(s.expire(t + 2000 * MS));
    let change = change.unwrap();
    assert!(change.is_failure());
    assert_eq!(change.diag, Diag::DetectionTimeExpired);
    let p = p.unwrap();
    assert_eq!((p.state, p.diag), (State::Down, Diag::DetectionTimeExpired));
    // §6.8.1: the discriminator is forgotten; §6.8.3: once a second again.
    assert_eq!((p.your_discr, p.desired_min_tx), (None, SLOW));
}

/// §6.8.3: the way from a second to the interval configured, with a Poll
/// Sequence for it.
#[test]
fn coming_up_changes_the_interval_with_a_poll() {
    let t = Instant::now();
    let mut s = session(t);
    let (p, _) = give(&mut s, from(State::Down), t);
    assert_eq!(p.unwrap().desired_min_tx, SLOW);
    let (p, change) = give(&mut s, from(State::Init), t);
    assert_eq!(change.unwrap().to, State::Up);
    let p = p.unwrap();
    assert_eq!((p.desired_min_tx, p.flags), (300_000, Flags::POLL));
    // Shorter, so used at once.
    assert_eq!(s.tx_interval(), 300 * MS);
    let next = s.deadline().unwrap();
    assert!(next <= t + 300 * MS);
    assert_eq!(sent(s.expire(next)).0.unwrap().flags, Flags::POLL);
    feed(
        &mut s,
        Packet {
            flags: Flags::FINAL,
            ..from(State::Up)
        },
        next,
    );
    let after = s.deadline().unwrap();
    assert_eq!(sent(s.expire(after)).0.unwrap().flags, Flags::default());
}

fn settled(now: Instant) -> Session {
    let mut s = in_state(State::Up, now);
    feed(
        &mut s,
        Packet {
            flags: Flags::FINAL,
            ..from(State::Up)
        },
        now,
    );
    assert_eq!(s.poll, Poll::Idle);
    s
}

/// §6.1, §6.8.7: who has the passive role says nothing before the neighbor does, nor after it has
/// lost it.
#[test]
fn the_passive_role_waits_for_a_packet() {
    let t = Instant::now();
    let passive = Params {
        passive: true,
        ..params(300, 3)
    };
    let mut s = Session::new(passive.clone(), NonZeroU32::new(1).unwrap(), 1, t);
    assert_eq!(s.deadline(), None);
    assert_eq!(s.report().tx_interval, Duration::ZERO);
    assert_eq!(s.disable(t), None);
    let mut s = Session::new(passive.clone(), NonZeroU32::new(1).unwrap(), 1, t);
    let (reply, _) = give(&mut s, from(State::Down), t);
    assert_eq!(reply.unwrap().state, State::Init);
    feed(&mut s, from(State::Init), t);
    assert_eq!(s.state, State::Up);
    assert!(s.deadline().is_some());
    let mut change = None;
    for _ in 0..20 {
        let Some(at) = s.deadline() else { break };
        let (packet, now) = s.expire(at);
        assert!(now.is_none() || packet.is_none());
        change = change.or(now);
    }
    assert!(change.is_some_and(|c| c.is_failure()));
    assert_eq!(s.deadline(), None);
    // Another role by a reload.
    s.change(params(300, 3), t);
    assert!(s.deadline().is_some());
}

/// §6.8.3: a session that is not Up sends once in a second at the most, or less often if it is
/// told to.
#[test]
fn a_session_that_is_not_up_has_an_interval_of_its_own() {
    let t = Instant::now();
    for (idle_tx, says) in [(0, 1_000_000), (300_000, 1_000_000), (3_000_000, 3_000_000)] {
        let with = Params {
            idle_tx,
            ..params(300, 3)
        };
        let mut s = Session::new(with, NonZeroU32::new(1).unwrap(), 1, t);
        let p = sent(s.expire(t)).0.unwrap();
        assert_eq!(p.desired_min_tx, says);
        assert_eq!(s.tx_interval(), Duration::from_micros(says.into()));
        feed(&mut s, from(State::Down), t);
        let (reply, _) = give(&mut s, from(State::Init), t);
        assert_eq!(reply.unwrap().desired_min_tx, 300_000);
    }
}

/// §6.8.3: a longer interval waits for the answer to the Poll, as does a
/// shorter Detection Time.
#[test]
fn the_neighbor_agrees_before_a_change_that_could_fail_the_session() {
    let t = Instant::now();
    let mut s = settled(t);
    let changed = Params {
        min_tx: NonZeroU32::new(1_000_000).unwrap(),
        min_rx: NonZeroU32::new(100_000).unwrap(),
        ..params(300, 3)
    };
    s.change(changed, t);
    assert_eq!(s.tx_interval(), 300 * MS);
    let fast = Packet {
        desired_min_tx: 100_000,
        ..from(State::Up)
    };
    feed(&mut s, fast, t);
    assert_eq!(s.detection_time(), Some(900 * MS));
    let p = sent(s.expire(s.deadline().unwrap())).0.unwrap();
    assert_eq!(
        (p.desired_min_tx, p.required_min_rx, p.flags),
        (1_000_000, 100_000, Flags::POLL)
    );
    feed(
        &mut s,
        Packet {
            flags: Flags::FINAL,
            ..fast
        },
        t,
    );
    assert_eq!(s.tx_interval(), 1000 * MS);
    assert_eq!(s.detection_time(), Some(300 * MS));

    // The other way round both are safe, and at once.
    let mut s = settled(t);
    let changed = Params {
        min_tx: NonZeroU32::new(100_000).unwrap(),
        min_rx: NonZeroU32::new(500_000).unwrap(),
        ..params(300, 3)
    };
    s.change(changed, t);
    // The neighbor takes no more than one in 300 ms.
    assert_eq!((s.tx_in_use, s.tx_interval()), (100_000, 300 * MS));
    assert_eq!(s.detection_time(), Some(1500 * MS));
}

/// §6.8.3: an F bit after a second change may answer the first Poll, so
/// another Poll follows, once a packet without the F bit has come.
#[test]
fn a_change_during_a_poll_has_a_poll_of_its_own() {
    let t = Instant::now();
    let mut s = settled(t);
    s.change(params(400, 3), t);
    s.change(params(500, 3), t);
    let last = Packet {
        flags: Flags::FINAL,
        ..from(State::Up)
    };
    feed(&mut s, last, t);
    assert_eq!((s.poll, s.tx_interval()), (Poll::Next, 300 * MS));
    feed(&mut s, last, t);
    assert_eq!(s.poll, Poll::Next);
    feed(&mut s, from(State::Up), t);
    assert_eq!(s.poll, Poll::Active);
    feed(&mut s, last, t);
    assert_eq!((s.poll, s.tx_interval()), (Poll::Idle, 500 * MS));
}

/// §6.8.7: the answer has the F bit and not the P bit, whatever the timers
/// say.
#[test]
fn a_poll_is_answered_at_once() {
    let t = Instant::now();
    let mut s = settled(t);
    s.change(params(500, 3), t);
    let (p, change) = give(
        &mut s,
        Packet {
            flags: Flags::POLL,
            ..from(State::Up)
        },
        t,
    );
    assert_eq!((p.unwrap().flags, change), (Flags::FINAL, None));
    assert_eq!(s.poll, Poll::Active, "ours goes on");
    // Also one that wants no periodic packets.
    let p = Packet {
        flags: Flags::POLL,
        required_min_rx: 0,
        ..from(State::Up)
    };
    assert!(give(&mut s, p, t).0.is_some());
    assert_eq!(s.next, None);
}

/// §6.8.7: silence for a neighbor in Demand mode and for one that asks for
/// no packets.
#[test]
fn a_neighbor_can_ask_for_no_periodic_packets() {
    let t = Instant::now();
    let mut s = settled(t);
    let demand = Packet {
        flags: Flags::DEMAND,
        ..from(State::Up)
    };
    feed(&mut s, demand, t);
    assert_eq!(s.next, None);
    // A Poll of ours is sent all the same.
    s.change(params(500, 3), t);
    assert!(s.next.is_some());
    // It is heard only while both are Up.
    let mut s = in_state(State::Init, t);
    let p = Packet {
        flags: Flags::DEMAND,
        ..from(State::Down)
    };
    feed(&mut s, p, t);
    assert!(s.next.is_some());
}

/// RFC 5880 §6.8.18.
#[test]
fn a_neighbor_that_asked_for_silence_and_is_gone_is_sent_to_again() {
    let now = Instant::now();
    let mut s = in_state(State::Down, now);
    // AdminDown leaves the session Down, so that its end is no change.
    let p = Packet {
        required_min_rx: 0,
        ..from(State::AdminDown)
    };
    feed(&mut s, p, now);
    assert_eq!(s.next, None);
    let silent_until = s.deadline().unwrap();
    let (packet, change) = sent(s.expire(silent_until));
    assert_eq!(change, None);
    let next = packet.map_or_else(|| s.deadline(), |_| Some(silent_until));
    assert!(next.unwrap() <= silent_until + Duration::from_secs(1));
}

/// §6.8.3: "the local system MUST honor the new interval immediately".
#[test]
fn a_neighbor_that_takes_more_gets_more_at_once() {
    let t = Instant::now();
    let mut s = settled(t);
    feed(
        &mut s,
        Packet {
            required_min_rx: 5_000_000,
            ..from(State::Up)
        },
        t,
    );
    assert!(s.deadline().unwrap() > t + 800 * MS);
    s.expire(t);
    let later = t + 800 * MS;
    feed(&mut s, from(State::Up), later);
    assert!(s.next.unwrap() <= later, "overdue");
}

/// §6.8.7: 0 to 25% off, and at least 10% with a multiplier of 1.
#[test]
fn intervals_are_jittered() {
    let t = Instant::now();
    for (multiplier, most) in [(3, 300), (1, 270)] {
        let mut s = settled(t);
        s.params.multiplier = NonZeroU8::new(multiplier).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..500 {
            s.packet(false, t);
            let wait = s.next.unwrap() - t;
            assert!((225 * MS..=most * MS).contains(&wait), "{wait:?}");
            seen.insert(wait);
        }
        assert!(seen.len() > 10, "{}", seen.len());
        assert_eq!(seen.first(), Some(&(225 * MS)));
        assert_eq!(seen.last(), Some(&(most * MS)));
    }
}

fn signed(meticulous: bool) -> Params {
    Params {
        auth: Some(Auth {
            method: Method::Sha1,
            meticulous,
            keys: vec![Key::new(Method::Sha1, 1, b"k").unwrap()],
        }),
        ..params(300, 3)
    }
}

fn give_signed(s: &mut Session, auth: &Auth, state: State, sequence: u32, now: Instant) -> bool {
    let b = auth.sign(&from(state), sequence, 0).unwrap();
    let (p, section) = Packet::decode(&b).unwrap();
    let before = s.remote.heard;
    drop(s.receive(&p, &b, section, now));
    s.remote.heard == Some(now) && before != Some(now)
}

#[test]
fn authentication_is_all_or_nothing_and_never_replayed() {
    let t = Instant::now();
    let auth = signed(true).auth.unwrap();
    let discr = NonZeroU32::new(1).unwrap();
    let at = |n: u32| t + n * MS;
    // §6.8.6: signed packets for a session without, and the reverse.
    let mut s = session(t);
    assert!(!give_signed(&mut s, &auth, State::Down, 5, at(1)));
    let mut s = Session::new(signed(true), discr, 1, t);
    feed(&mut s, from(State::Down), t);
    assert_eq!((s.state, s.remote.heard), (State::Down, None));

    assert!(
        give_signed(&mut s, &auth, State::Down, 1000, at(1)),
        "any number first"
    );
    assert!(
        !give_signed(&mut s, &auth, State::Down, 1000, at(2)),
        "replayed"
    );
    assert!(!give_signed(&mut s, &auth, State::Down, 999, at(3)));
    assert!(give_signed(&mut s, &auth, State::Down, 1009, at(4)));
    assert!(!give_signed(&mut s, &auth, State::Down, 1019, at(5)));
    // §6.8.1: any number again after two Detection Times of silence, here
    // of 3 s: the neighbor may have restarted.
    assert!(!give_signed(&mut s, &auth, State::Down, 7, at(6003)));
    assert!(give_signed(&mut s, &auth, State::Down, 7, at(6004)));

    // Keyed SHA1 takes the same number again.
    let auth = signed(false).auth.unwrap();
    let mut s = Session::new(signed(false), discr, 1, t);
    assert!(give_signed(&mut s, &auth, State::Down, 5, at(1)));
    assert!(give_signed(&mut s, &auth, State::Down, 5, at(2)));
    assert!(!give_signed(&mut s, &auth, State::Down, 4, at(3)));
}

/// §6.7.4: Meticulous numbers every packet, the other what changes.
#[test]
fn sequence_numbers_go_up() {
    let t = Instant::now();
    for meticulous in [true, false] {
        let mut s = Session::new(signed(meticulous), NonZeroU32::new(1).unwrap(), 1, t);
        let number = |b: &[u8]| u32::from_be_bytes(b[28..32].try_into().unwrap());
        let first = number(&s.packet(false, t));
        let second = number(&s.packet(false, t));
        assert_eq!(second.wrapping_sub(first), u32::from(meticulous));
        let third = number(&s.disable(t).unwrap());
        assert_eq!(third.wrapping_sub(second), 1);
    }
}

/// Two sessions over a path that delivers what `delivers` lets through.
struct Pair {
    ends: [Session; 2],
    now: Instant,
    failures: u32,
}

impl Pair {
    fn new(a: Params, b: Params, seed: u64) -> Pair {
        let now = Instant::now();
        let one = Session::new(a, NonZeroU32::new(1).unwrap(), seed, now);
        let two = Session::new(b, NonZeroU32::new(2).unwrap(), !seed, now);
        Pair {
            ends: [one, two],
            now,
            failures: 0,
        }
    }

    fn deliver(&mut self, to: usize, octets: &[u8], delivers: &mut dyn FnMut() -> bool) {
        let mut wire = vec![(to, octets.to_vec())];
        while let Some((to, b)) = wire.pop() {
            if !delivers() {
                continue;
            }
            let (p, section) = Packet::decode(&b).unwrap();
            let out = self.ends[to].receive(&p, &b, section, self.now);
            let (reply, change) = out.unwrap_or_default();
            self.failures += u32::from(change.is_some_and(|c| c.is_failure()));
            wire.extend(reply.map(|r| (1 - to, r)));
        }
    }

    fn run(&mut self, time: Duration, mut delivers: impl FnMut() -> bool) {
        let end = self.now + time;
        loop {
            let next = self.ends.iter().filter_map(Session::deadline).min();
            let Some(at) = next.filter(|at| *at <= end) else {
                break;
            };
            self.now = self.now.max(at);
            for i in 0..2 {
                let (send, change) = self.ends[i].expire(self.now);
                self.failures += u32::from(change.is_some_and(|c| c.is_failure()));
                if let Some(b) = send {
                    self.deliver(1 - i, &b, &mut delivers);
                }
            }
        }
        self.now = end;
    }

    fn up(&self) -> bool {
        self.ends.iter().all(|s| s.state == State::Up)
    }
}

fn any_params() -> impl Strategy<Value = Params> {
    (50u32..2000, 50u32..2000, 1u8..6).prop_map(|(tx, rx, mult)| Params {
        min_tx: NonZeroU32::new(tx * 1000).unwrap(),
        min_rx: NonZeroU32::new(rx * 1000).unwrap(),
        ..params(300, mult)
    })
}

proptest! {
    #![proptest_config(crate::proptest_config(200))]

    /// Whatever the two ask for, they come up, stay up on a good path
    /// through changes of the parameters, notice a bad one within the
    /// Detection Time, and come up again after it.
    #[test]
    fn two_sessions_follow_the_path(
        a in any_params(), b in any_params(), c in any_params(), seed: u64, auth in 0u8..3,
    ) {
        let auth = match auth { 0 => None, n => signed(n == 1).auth };
        let with = |p: Params| Params { auth: auth.clone(), ..p };
        let mut pair = Pair::new(with(a), with(b), seed);
        pair.run(Duration::from_secs(5), || true);
        prop_assert!(pair.up());
        pair.run(Duration::from_secs(20), || true);
        let now = pair.now;
        pair.ends[0].change(with(c), now);
        pair.run(Duration::from_secs(20), || true);
        prop_assert!(pair.up());
        prop_assert_eq!(pair.failures, 0);
        prop_assert!(pair.ends.iter().all(|s| s.poll == Poll::Idle));

        let longest = pair.ends.iter().filter_map(Session::detection_time).max().unwrap();
        pair.run(longest, || false);
        prop_assert!(!pair.ends.iter().any(|s| s.state == State::Up));
        prop_assert_eq!(pair.failures, 2);
        pair.run(Duration::from_secs(30), || true);
        prop_assert!(pair.up());
    }

    /// A path that loses packets at random never wedges a session.
    #[test]
    fn sessions_recover_from_loss(seed: u64, loss in 1u32..60) {
        let mut pair = Pair::new(params(50, 3), signed(true), seed);
        pair.ends[0].params.auth = signed(true).auth;
        let mut rng = Xorshift::new(seed);
        pair.run(Duration::from_secs(60), || rng.between(1, 100) > loss);
        pair.run(Duration::from_secs(30), || true);
        prop_assert!(pair.up());
    }

    #[test]
    fn no_packet_panics_a_session(
        packets in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..60), 1..20),
        wait in 0u32..5000,
    ) {
        let mut now = Instant::now();
        let mut s = Session::new(signed(true), NonZeroU32::new(1).unwrap(), 3, now);
        let mut open = session(now);
        for mut b in packets {
            // Most of them past the header's checks.
            if b.len() >= 24 { b[0] = 0x20; b[1] &= 0xfe; b[3] = u8::try_from(b.len()).unwrap(); }
            now += wait * MS;
            if let Ok((p, section)) = Packet::decode(&b) {
                drop(s.receive(&p, &b, section, now));
                drop(open.receive(&p, &b, section, now));
            }
            drop(s.expire(now));
            drop(open.expire(now));
        }
    }
}
