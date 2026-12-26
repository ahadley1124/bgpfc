//! RFC 8967: codes, counters and challenges.

use std::fmt::Write as _;
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use bgpfc_crypto::{Hash, Mac};

use super::{interface, link_local, rid};
use crate::auth::{Auth, Ends, Key, preparse};
use crate::config::{ALL_ROUTERS, PORT};
use crate::engine::Drop;
use crate::packet::{Tlv, split};
use crate::{Babel, Config, Event, InterfaceConfig, Output};

fn key(secret: &str) -> Key {
    Key {
        mac: Mac::Hmac(Hash::Sha256),
        secret: secret.into(),
    }
}

fn auth(keys: &[Key]) -> Auth {
    Auth {
        keys: keys.to_vec(),
        permissive: false,
    }
}

fn hex(octets: &[u8]) -> String {
    let mut out = String::new();
    for o in octets {
        let _ = write!(out, "{o:02x}");
    }
    out
}

/// §4.1, against codes that another implementation made.
#[test]
fn codes_are_of_the_packet_and_who_it_is_between() {
    let short = Key {
        mac: Mac::Blake2s128,
        secret: "a secret".into(),
    };
    let auth = auth(&[key("a secret"), short]);
    let ends = Ends {
        from: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        from_port: PORT,
        to: ALL_ROUTERS,
        to_port: PORT,
    };
    let mut packet = vec![42, 2, 0, 4, 3, 2, 0, 1];
    let before = packet.len();
    auth.sign(&mut packet, (42, &[0xaa, 0xbb]), &ends);
    assert!(packet.len() <= before + auth.overhead());
    assert_eq!(
        hex(&packet),
        "2a02000c0302000111060000002aaabb\
         1020693648bed81ae8cb3de06b88aad9b63a411c7a0af9718736528d82eec5d0e0c5\
         101035fe8a9637c1999ac3c839a6bbfab421"
    );
    let parts = split(&packet).unwrap();
    assert!(auth.passes(&parts, &ends));
    assert_eq!(
        preparse(parts.body, false).counter,
        Some((42, &[0xaa, 0xbb][..]))
    );
    // One of the keys is enough.
    for own in &auth.keys {
        let one = super::auth::auth(std::slice::from_ref(own));
        assert!(one.passes(&parts, &ends));
    }
    assert!(!super::auth::auth(&[key("another")]).passes(&parts, &ends));
    for other in [
        Ends {
            from: Ipv6Addr::LOCALHOST,
            ..ends
        },
        Ends {
            to: ends.from,
            ..ends
        },
        Ends {
            from_port: 1,
            ..ends
        },
        Ends { to_port: 1, ..ends },
    ] {
        assert!(!auth.passes(&parts, &other));
    }
    // Every octet of it counts, but for the types and lengths of what comes after it.
    let one = super::auth::auth(&auth.keys[..1]);
    for at in 4..16 + 2 + 32 {
        let mut wrong = packet[..16 + 2 + 32].to_vec();
        wrong[at] ^= 1;
        let parts = split(&wrong).unwrap();
        assert!(!one.passes(&parts, &ends), "{at}");
    }
    // None at all, and one that is in the body.
    assert!(!auth.passes(&split(&packet[..16]).unwrap(), &ends));
    let mut inside = packet.clone();
    inside[3] = u8::try_from(packet.len() - 4).unwrap();
    assert!(!auth.passes(&split(&inside).unwrap(), &ends));
}

/// Two routers on a link, of whose packets each gets those that it is given.
struct Two {
    all: [Babel; 2],
    now: Instant,
    events: Vec<Event>,
}

fn router(n: u16, now: Instant) -> Babel {
    let config = Config {
        router: rid(n),
        ipv4: true,
        ipv6: true,
        hold: Duration::from_secs(64),
    };
    let mut state = u64::from(n);
    let random = move |octets: &mut [u8]| {
        for o in octets {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            *o = state.to_be_bytes()[0];
        }
    };
    Babel::new(config, now, Box::new(random))
}

type Packet = (Ipv6Addr, Vec<u8>);

fn packets(out: Vec<Output>, events: &mut Vec<Event>) -> Vec<Packet> {
    let mut all = Vec::new();
    for o in out {
        match o {
            Output::Send { to, packet, .. } => all.push((to, packet)),
            Output::Event(e) => events.push(e),
            Output::Route(..) => {}
        }
    }
    all
}

impl Two {
    fn new() -> Two {
        let now = Instant::now();
        Two {
            all: [router(1, now), router(2, now)],
            now,
            events: Vec::new(),
        }
    }

    fn up(&mut self, n: usize, auth: Option<Auth>) -> Vec<Packet> {
        let config = InterfaceConfig {
            auth,
            ..interface(u16::try_from(n).unwrap() + 1, 1)
        };
        let mut out = Vec::new();
        self.all[n].interface_up(config, self.now, &mut out);
        packets(out, &mut self.events)
    }

    /// Give `n` what the other has sent, and give back what it answers.
    fn give(&mut self, n: usize, all: &[Packet]) -> Vec<Packet> {
        let mut out = Vec::new();
        for (to, packet) in all {
            let ends = Ends {
                from: link_local(2 - u16::try_from(n).unwrap(), 1),
                from_port: PORT,
                to: *to,
                to_port: PORT,
            };
            self.all[n].receive(1, ends, packet, (self.now, self.now), &mut out);
        }
        packets(out, &mut self.events)
    }

    fn tick(&mut self, n: usize) -> Vec<Packet> {
        let mut out = Vec::new();
        while self.all[n].deadline().is_some_and(|at| at <= self.now) {
            self.all[n].tick(self.now, &mut out);
        }
        packets(out, &mut self.events)
    }

    fn drops(&mut self) -> Vec<Drop> {
        let all = std::mem::take(&mut self.events).into_iter();
        all.filter_map(|e| match e {
            Event::Dropped { why, .. } => Some(why),
            Event::Neighbor { .. } => None,
        })
        .collect()
    }

    /// Hand on everything until nothing more is said.
    fn talk(&mut self, first: Vec<Packet>) {
        let (mut to, mut all) = (1, first);
        for _ in 0..20 {
            all = self.give(to, &all);
            to = 1 - to;
        }
        assert_eq!(all, []);
    }

    fn is_heard(&self, n: usize) -> bool {
        self.all[n]
            .neighbors()
            .any(|n| n.is_authentic && n.hellos() > 0)
    }
}

fn has(packets: &[Packet], is_it: impl Fn(&Tlv) -> bool) -> bool {
    let bodies = packets.iter().map(|(_, p)| split(p).unwrap().body.to_vec());
    bodies
        .flat_map(|b| {
            let seen = preparse(&b, true);
            let challenge = seen.challenge.map(|c| Tlv::ChallengeRequest(c.to_vec()));
            let replies = seen.replies.iter().map(|r| Tlv::ChallengeReply(r.to_vec()));
            challenge.into_iter().chain(replies).collect::<Vec<_>>()
        })
        .any(|t| is_it(&t))
}

fn is_challenge(t: &Tlv) -> bool {
    matches!(t, Tlv::ChallengeRequest(_))
}

/// §4.3: who is new is challenged, once in a while, and then heard; what was sent before is not
/// taken again.
#[test]
fn neighbors_are_challenged_first() {
    let mut two = Two::new();
    let auth = Some(auth(&[key("k")]));
    let first = two.up(0, auth.clone());
    assert_eq!(first.len(), 1);
    let _ = two.up(1, auth);
    let answers = two.give(1, &first);
    assert!(has(&answers, is_challenge));
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].0, link_local(1, 1), "to it alone");
    assert!(!two.is_heard(1), "its Hello does not count");
    // §4.3.1.1: not again at once, "one Challenge Request every 300 ms".
    assert_eq!(two.give(1, &first), []);
    two.now += Duration::from_millis(300);
    let again = two.give(1, &first);
    assert!(has(&again, is_challenge));
    // The one before does not count any longer: the nonce is another. It is answered all the
    // same, and as the first does not know who asks it asks back.
    let replies = two.give(0, &answers);
    assert!(has(&replies, |t| matches!(t, Tlv::ChallengeReply(_))));
    assert!(has(&replies, is_challenge));
    let more = two.give(1, &replies);
    assert!(!two.is_heard(1));
    two.now += Duration::from_millis(300);
    two.talk_from(1, more);
    two.now += Duration::from_millis(300);
    // The challenge in it is answered, though it comes late.
    let replies = two.give(0, &again);
    two.talk(replies);
    assert_eq!(two.drops(), [Drop::Replayed]);

    // From now on whatever is said is heard.
    for _ in 0..3 {
        two.now += Duration::from_secs(4);
        for n in 0..2 {
            let said = two.tick(n);
            assert_ne!(said, []);
            two.talk_from(n, said);
        }
    }
    assert!(two.is_heard(0) && two.is_heard(1));
    // Sent again by somebody: nothing happens, and nobody is asked.
    two.now += Duration::from_secs(4);
    let said = two.tick(0);
    let _ = two.give(1, &said);
    assert_eq!(two.drops(), []);
    assert_eq!(two.give(1, &said), []);
    assert_eq!(two.drops(), vec![Drop::Replayed; said.len()]);
    // Nor by one that has another key, or none.
    let mut other = said.clone();
    other[0].1.truncate(split(&said[0].1).unwrap().signed.len());
    assert_eq!(two.give(1, &other), []);
    assert_eq!(two.drops(), [Drop::Code]);
}

impl Two {
    fn talk_from(&mut self, n: usize, said: Vec<Packet>) {
        if n == 0 {
            self.talk(said);
        } else {
            let back = self.give(0, &said);
            self.talk(back);
        }
    }
}

/// §5: keys are added to all routers first, and the old ones taken away then; and before that
/// what is not signed is let in.
#[test]
fn keys_are_changed_while_it_runs() {
    let mut two = Two::new();
    let permissive = Auth {
        keys: vec![key("old")],
        permissive: true,
    };
    let _ = two.up(0, Some(permissive.clone()));
    // Who signs nothing is heard, and does not mind what the other has after its packets.
    let plain = two.up(1, None);
    let said = two.give(0, &plain);
    assert!(
        two.all[0]
            .neighbors()
            .any(|n| n.hellos() > 0 && !n.is_authentic)
    );
    let _ = two.give(1, &said);
    assert_eq!(two.drops(), []);

    let steps: [[&[&str]; 2]; 4] = [
        [&["old"], &["old"]],
        [&["old", "new"], &["old"]],
        [&["old", "new"], &["new"]],
        [&["new"], &["new"]],
    ];
    for step in steps {
        for (n, keys) in step.iter().enumerate() {
            let keys: Vec<Key> = keys.iter().map(|k| key(k)).collect();
            let _ = two.up(n, Some(auth(&keys)));
        }
        for _ in 0..4 {
            two.now += Duration::from_secs(4);
            for n in 0..2 {
                let said = two.tick(n);
                two.talk_from(n, said);
            }
        }
        assert_eq!(two.drops(), [], "{step:?}");
        assert!(two.is_heard(0) && two.is_heard(1), "{step:?}");
    }
    let _ = two.up(1, Some(auth(&[key("another")])));
    two.now += Duration::from_secs(4);
    let said = two.tick(1);
    assert_eq!(two.give(0, &said), []);
    assert_eq!(two.drops(), vec![Drop::Code; said.len()]);
}

/// §4.2: a counter that is used up begins anew with another index, which is asked for.
#[test]
fn a_counter_that_runs_out_has_another_index() {
    let mut two = Two::new();
    let auth = Some(auth(&[key("k")]));
    let _ = two.up(0, auth);
    two.all[0].interfaces[0].counter = u32::MAX;
    let index = two.all[0].interfaces[0].index;
    two.now += Duration::from_secs(4);
    let said = two.tick(0);
    let counter = |p: &Packet| {
        let body = split(&p.1).unwrap().body.to_vec();
        let seen = preparse(&body, false).counter.unwrap();
        (seen.0, seen.1.to_vec())
    };
    assert_eq!(counter(&said[0]), (u32::MAX, index.to_vec()));
    assert_ne!(two.all[0].interfaces[0].index, index);
    two.now += Duration::from_secs(4);
    let next = counter(&two.tick(0)[0]);
    assert_eq!(next.0 & !3, 0);
    assert_ne!(next.1, index);
}
