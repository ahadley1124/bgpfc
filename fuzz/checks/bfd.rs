//! What arrives on the BFD ports must never make the decoder or a session
//! panic. A packet the decoder accepts encodes and decodes back to itself,
//! and whatever a table with two sessions, one of them authenticated, is
//! fed, it sends only packets the decoder accepts, has at most a second to
//! its next packet or failure, and reaches Up through Init or Down only.
//!
//! The input is a list of steps: an octet that says how much time passes
//! (its low six bits, times 20 ms) and in its top bits which session the
//! packet arrives for and whether it is given that session's
//! discriminator, an octet with the length, and as much of a packet.
//!
//! Shared by the fuzz target of this name and by the test that replays
//! `fuzz/seeds` (AGENTS.md §5).

use std::net::IpAddr;
use std::num::{NonZeroU8, NonZeroU32};
use std::time::{Duration, Instant};

use bgpfc_bfd::{Arrival, Auth, Key, Method, Output, Packet, Params, Path, State, TTL, Table};

fn path(multihop: bool) -> Path {
    Path {
        local: IpAddr::from([192, 0, 2, 1]),
        remote: IpAddr::from([192, 0, 2, 2]),
        multihop,
    }
}

fn params(auth: Option<Auth>) -> Params {
    let interval = NonZeroU32::new(50_000).expect("not zero");
    Params {
        min_tx: interval,
        min_rx: interval,
        multiplier: NonZeroU8::new(3).expect("not zero"),
        idle_tx: 0,
        passive: false,
        auth,
    }
}

/// See to what the table put out, and note the discriminators it sends.
fn watch_output(out: &[Output], discr: &mut [Option<NonZeroU32>; 2]) {
    for o in out {
        match o {
            Output::Send(path, octets) => {
                let (packet, _) = Packet::decode(octets).expect("a packet of ours decodes");
                discr[usize::from(path.multihop)] = Some(packet.my_discr);
            }
            Output::NoKey(_) => panic!("the key is for ever"),
            Output::Changed(_, change) => {
                assert_ne!(change.from, change.to);
                let _ = (change.is_failure(), change.diag.to_string());
            }
        }
    }
}

/// Check the properties above for one input.
pub(crate) fn check(data: &[u8]) {
    if let Ok((packet, None)) = Packet::decode(data) {
        let again = packet.encode();
        assert_eq!(Packet::decode(&again), Ok((packet, None)));
    }

    let mut now = Instant::now();
    let mut table = Table::default();
    let mut seed = 0u64;
    let mut random = || {
        seed += 0x1_0000_0001;
        seed
    };
    let auth = Auth {
        method: Method::Sha1,
        meticulous: true,
        keys: vec![Key::new(Method::Sha1, 1, b"key").expect("short enough")],
    };
    table.watch(path(false), params(None), &mut random, now);
    table.watch(path(true), params(Some(auth)), &mut random, now);
    let mut discr = [None; 2];

    let mut rest = data;
    while let [control, len, tail @ ..] = rest {
        let (octets, tail) = tail.split_at(tail.len().min(usize::from(*len)));
        rest = tail;
        let until = now + Duration::from_millis(20 * u64::from(control & 0x3f));
        while let Some(at) = table.deadline().filter(|at| *at <= until) {
            now = now.max(at);
            let out = table.expire(now);
            watch_output(&out, &mut discr);
        }
        now = until;
        let to = path(control & 0x40 != 0);
        let mut octets = octets.to_vec();
        if let (true, Some(ours), Some(field)) = (
            control & 0x80 != 0,
            discr[usize::from(to.multihop)],
            octets.get_mut(8..12),
        ) {
            field.copy_from_slice(&ours.get().to_be_bytes());
        }
        let was_up = table.is_up(to);
        let arrival = Arrival {
            path: to,
            ttl: Some(TTL),
            payload: &octets,
        };
        if let Ok(out) = table.receive(arrival, now) {
            watch_output(&out, &mut discr);
            let up = |o: &Output| matches!(o, Output::Changed(_, c) if c.to == State::Up);
            assert!(was_up || !table.is_up(to) || out.iter().any(up));
        }
        let next = table.deadline().expect("the authenticated session sends");
        assert!(next <= now + Duration::from_secs(1));
    }
}
