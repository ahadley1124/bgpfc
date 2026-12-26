//! What arrives on a link must never make a RIP process panic, whatever its kind and whatever
//! state it is in. Every packet that it sends in answer can be read and is authentic, and it
//! knows when it has something to do next.
//!
//! The input is an octet that says which kind, version and authentication, and whether the link
//! is a demand circuit, and then steps: an octet for how much time passes (in seconds), one for
//! the kind of packet, one with the length, and as much of it. Kind 0 is a whole packet; 1 and 2
//! are the entries of a request and of a response, and 3 is the update header and the entries of
//! the same over a demand circuit; 4 is what the table has for a destination, as its last octet,
//! metric and tag, and 5 that it has nothing for it.
//!
//! Shared by the fuzz target of this name and by the test that replays `fuzz/seeds` (AGENTS.md
//! §5).

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use bgpfc_crypto::Hash;
use bgpfc_rip::config::{Address, Checks};
use bgpfc_rip::packet::Header;
use bgpfc_rip::{
    Arrived, Auth, Config, Horizon, How, InterfaceConfig, Kind, Output, Rip, Secret, Talk, Times,
    Told,
};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::reader::Reader;

fn ip(a: &str) -> IpAddr {
    a.parse().expect("an address")
}

fn auth(which: u8) -> Auth {
    let secret = Secret {
        id: 1,
        how: How::Hmac(Hash::Sha1),
        octets: b"secret".to_vec(),
        signs: 0..u64::MAX,
        accepted: 0..u64::MAX,
    };
    match which & 3 {
        2 => Auth::Password(vec![secret]),
        3 => Auth::Digest(vec![secret]),
        _ => Auth::None,
    }
}

fn interface(kind: Kind, which: u8) -> InterfaceConfig {
    let (ours, network) = match kind {
        Kind::Rip => (ip("192.0.2.1"), 24),
        Kind::Ng => (ip("fe80::1"), 64),
    };
    InterfaceConfig {
        index: 1,
        name: String::new(),
        is_up: true,
        source: ours,
        addresses: vec![Address {
            ours,
            network: Prefix::new(ours, network).expect("a prefix"),
        }],
        to: SocketAddr::new(kind.group(), kind.port()),
        version: if kind == Kind::Rip && which & 2 == 0 {
            2
        } else {
            1
        },
        metric: 1,
        weight: 1,
        talk: Talk::Both,
        horizon: Horizon::Poison,
        demand: which & 4 != 0,
        checks: Checks {
            version: false,
            zeros: which & 8 != 0,
            ttl: false,
        },
        times: Times::default(),
        room: 504,
        auth: if kind == Kind::Rip {
            auth(which >> 4)
        } else {
            Auth::None
        },
    }
}

/// Look at what the process put out.
fn watch(kind: Kind, auth: &Auth, wall: u64, out: &mut Vec<Output>) {
    for o in out.drain(..) {
        if let Output::Send { packet, .. } = o {
            assert!(packet.len() <= 504);
            let header = Header::read(&mut Reader::new(&packet)).expect("a header");
            let len = match kind {
                Kind::Rip => {
                    (auth.verify(&packet, header.size(), wall))
                        .expect("authentic")
                        .len
                }
                Kind::Ng => packet.len(),
            };
            assert_eq!((len - header.size()) % 20, 0);
        }
    }
}

/// The packet that a step stands for.
fn packet(config: &InterfaceConfig, kind: u8, step: &[u8]) -> Vec<u8> {
    if kind == 0 {
        return step.to_vec();
    }
    let command = if kind == 3 { 10 } else { kind };
    let mut packet = vec![command, config.version, 0, 0];
    let step = if kind == 3 {
        let (head, rest) = step.split_at(step.len().min(4));
        packet.extend_from_slice(head);
        packet.resize(8, 0);
        rest
    } else {
        step
    };
    let at = packet.len();
    packet.resize(at + config.auth.head(), 0);
    packet.extend_from_slice(step);
    config.auth.sign(&mut packet, at, 1, 1);
    packet
}

pub(crate) fn check(data: &[u8]) {
    let Some((which, mut rest)) = data.split_first() else {
        return;
    };
    let kind = if which & 1 == 0 { Kind::Rip } else { Kind::Ng };
    let config = Config {
        kind,
        infinity: 16,
        most_hops: 16,
    };
    let start = Instant::now();
    let mut now = start;
    let mut rip = Rip::new(config, now, 1000, 1);
    let interface = interface(kind, *which);
    let auth = interface.auth.clone();
    let mut out = Vec::new();
    rip.interface_up(interface.clone(), now, &mut out);
    let from = match kind {
        Kind::Rip => SocketAddr::new(ip("192.0.2.2"), 520),
        Kind::Ng => SocketAddr::new(ip("fe80::2"), 521),
    };
    while let [time, step, len, more @ ..] = rest {
        let (octets, after) = more.split_at(usize::from(*len).min(more.len()));
        rest = after;
        let end = now + Duration::from_secs((*time).into());
        while let Some(at) = rip.deadline().filter(|at| *at <= end) {
            assert!(at >= start);
            now = now.max(at);
            rip.tick(now, &mut out);
            watch(kind, &auth, 1000, &mut out);
        }
        now = end;
        if let (4 | 5, [last, metric, tag, ..]) = (step, octets) {
            let prefix = match kind {
                Kind::Rip => Prefix::host([10, 0, 0, *last].into()),
                Kind::Ng => Prefix::host([0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(*last)].into()),
            };
            let told = Told {
                metric: (*metric).into(),
                tag: u32::from(*tag) << 9,
                is_ours: tag & 1 == 1,
                via: Some((Some(from.ip()), 1)),
            };
            rip.tell(prefix, (*step == 4).then_some(told), now, &mut out);
        } else {
            let octets = packet(&interface, *step, octets);
            let arrived = Arrived {
                from,
                ttl: None,
                is_cut: false,
                octets: &octets,
            };
            rip.receive(1, &arrived, now, &mut out);
        }
        watch(kind, &auth, 1000, &mut out);
        // What it has can be shown, and a route leads somewhere.
        for prefix in rip.prefixes() {
            let route = rip.route(&prefix);
            assert!(route.is_none_or(|r| !r.hops.is_empty() && r.metric < 16));
        }
        let routes: u32 = rip.neighbors(1).map(|n| n.routes).sum();
        assert_eq!(
            usize::try_from(routes).expect("few"),
            rip.prefixes().count()
        );
        assert!(rip.deadline().is_some() || interface.demand);
    }
}
