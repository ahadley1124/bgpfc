//! What of packets is refused, and what of the entries of others.

use std::net::SocketAddr;
use std::time::Instant;

use proptest::prelude::*;

use super::{ip, net, usual};
use crate::config::{Address, Checks, Config, InterfaceConfig};
use crate::packet::{AF_INET, Entry, EntryNg, Header, RESPONSE};
use crate::{Arrived, Drop, Event, Kind, Output, Rip};

struct One {
    rip: Rip,
    kind: Kind,
    now: Instant,
}

impl One {
    fn new(kind: Kind, checks: Checks) -> One {
        let now = Instant::now();
        let config = Config {
            kind,
            infinity: 16,
            most_hops: 16,
        };
        let networks: &[(&str, &str)] = match kind {
            Kind::Rip => &[("10.1.0.1", "10.1.0.0/24"), ("10.7.0.1", "10.7.0.2/32")],
            Kind::Ng => &[("fe80::1", "fe80::/64"), ("2001:db8::1", "2001:db8::/64")],
        };
        let address = |(ours, network): &(&str, &str)| Address {
            ours: ip(ours),
            network: net(network),
        };
        let interface = InterfaceConfig {
            index: 3,
            source: ip(networks[0].0),
            addresses: networks.iter().map(address).collect(),
            checks,
            ..usual(kind)
        };
        let mut rip = Rip::new(config, now, 1000, 1);
        rip.interface_up(interface, now, &mut Vec::new());
        One { rip, kind, now }
    }

    fn take(&mut self, from: SocketAddr, ttl: u8, octets: &[u8]) -> Vec<Event> {
        let arrived = Arrived {
            from,
            ttl: Some(ttl),
            is_cut: false,
            octets,
        };
        let mut out = Vec::new();
        self.rip.receive(3, &arrived, self.now, &mut out);
        let events = out.into_iter().filter_map(|o| match o {
            Output::Event(e) => Some(e),
            _ => None,
        });
        events.collect()
    }

    fn neighbor(&self) -> SocketAddr {
        let from = if self.kind == Kind::Rip {
            "10.1.0.2"
        } else {
            "fe80::2"
        };
        SocketAddr::new(ip(from), self.kind.port())
    }

    /// Why the neighbor's `octets` are dropped.
    fn why(&mut self, from: SocketAddr, ttl: u8, octets: &[u8]) -> Option<Drop> {
        self.take(from, ttl, octets).iter().find_map(|e| match e {
            Event::Dropped { why, .. } => Some(*why),
            _ => None,
        })
    }
}

const ALL: Checks = Checks {
    version: true,
    zeros: true,
    ttl: true,
};

fn update(version: u8, entries: &[Entry]) -> Vec<u8> {
    let mut out = Vec::new();
    let header = Header {
        command: RESPONSE,
        version,
        update: None,
    };
    header.write(&mut out);
    for e in entries {
        e.write(&mut out);
    }
    out
}

const ROUTE: Entry = Entry {
    family: AF_INET,
    tag: 0,
    address: std::net::Ipv4Addr::new(10, 9, 0, 0),
    mask: std::net::Ipv4Addr::new(255, 255, 0, 0),
    next_hop: std::net::Ipv4Addr::UNSPECIFIED,
    metric: 1,
};

/// RFC 2453 §3.9.2, RFC 2080 §2.4.2.
#[test]
fn packets_from_anywhere_else_are_dropped() {
    let at = |a: &str, port| SocketAddr::new(ip(a), port);
    let mut one = One::new(Kind::Rip, ALL);
    let octets = update(2, &[ROUTE]);
    for (from, ttl, why) in [
        (at("10.1.1.2", 520), 255, Some(Drop::NotNeighbor)),
        (at("10.1.0.0", 520), 255, Some(Drop::NotNeighbor)),
        (at("10.1.0.255", 520), 255, Some(Drop::NotNeighbor)),
        (at("127.0.0.1", 520), 255, Some(Drop::NotNeighbor)),
        (at("10.1.0.2", 520), 254, Some(Drop::Ttl(254))),
        (at("10.1.0.2", 521), 255, Some(Drop::Port(521))),
        // Our own, without a word.
        (at("10.1.0.1", 520), 255, None),
        (at("10.7.0.1", 520), 255, None),
    ] {
        assert_eq!(one.why(from, ttl, &octets), why, "{from}");
        assert_eq!(one.rip.neighbors(3).count(), 0);
        assert_eq!(one.rip.route(&net("10.9.0.0/16")), None);
    }
    // The other end of a link, whose address is in no network of ours.
    assert_eq!(one.why(at("10.7.0.2", 520), 255, &octets), None);
    assert!(one.rip.route(&net("10.9.0.0/16")).is_some());

    let mut one = One::new(Kind::Ng, ALL);
    let octets = [2, 1, 0, 0];
    for (from, ttl, why) in [
        (at("2001:db8::2", 521), 255, Some(Drop::Source)),
        (at("fe80::2", 521), 1, Some(Drop::Ttl(1))),
        (at("fe80::1", 521), 255, None),
        (at("fe80::2", 521), 255, None),
    ] {
        assert_eq!(one.why(from, ttl, &octets), why, "{from}");
    }
    assert_eq!(one.rip.neighbors(3).count(), 1);
}

#[test]
fn packets_that_are_none_are_dropped() {
    let mut one = One::new(Kind::Rip, ALL);
    let from = one.neighbor();
    let whole = update(2, &[ROUTE]);
    for (octets, why) in [
        (&whole[..3], "too short"),
        (&whole[..23], "invalid length (23)"),
        (&[2, 0, 0, 0][..], "wrong version (0)"),
        (&[2, 1, 0, 0][..], "wrong version (1)"),
        (&[3, 2, 0, 0][..], "unknown command (3)"),
        (
            &[11, 2, 0, 0, 1, 0, 0, 0][..],
            "demand circuit mode mismatch",
        ),
        (&[10, 2, 0, 0, 3, 0, 0, 0][..], "wrong update header (3)"),
    ] {
        let found = one.why(from, 255, octets).map(|w| w.to_string());
        assert_eq!(found.as_deref(), Some(why), "{octets:?}");
    }
}

/// RFC 2453 §3.9.2: "If any check fails, ignore that entry and proceed to the next."
#[test]
fn entries_that_say_nothing_are_ignored_alone() {
    let mut one = One::new(Kind::Rip, ALL);
    let from = one.neighbor();
    let a = |a: &str| a.parse().unwrap();
    let entries = [
        Entry {
            address: a("127.0.0.0"),
            ..ROUTE
        },
        Entry {
            address: a("224.1.0.0"),
            ..ROUTE
        },
        Entry {
            mask: a("255.0.255.0"),
            ..ROUTE
        },
        Entry {
            metric: 17,
            ..ROUTE
        },
        Entry { family: 3, ..ROUTE },
        Entry {
            address: a("10.10.3.4"),
            next_hop: a("10.1.0.9"),
            metric: 14,
            ..ROUTE
        },
        // Not on the link, and we ourselves.
        Entry {
            address: a("10.11.0.0"),
            next_hop: a("10.2.0.9"),
            ..ROUTE
        },
        Entry {
            address: a("10.12.0.0"),
            next_hop: a("10.1.0.1"),
            ..ROUTE
        },
        Entry {
            address: a("10.13.0.0"),
            metric: 15,
            ..ROUTE
        },
    ];
    let events = one.take(from, 255, &update(2, &entries));
    let why: Vec<&str> = (events.iter())
        .filter_map(|e| match e {
            Event::Ignored { why, .. } => Some(*why),
            _ => None,
        })
        .collect();
    let expected = [
        "invalid prefix",
        "invalid prefix",
        "invalid prefix length",
        "invalid metric",
    ];
    assert_eq!(why, expected);
    let gateway = |p: &str| {
        one.rip
            .route(&net(p))
            .map(|r| (r.hops[0].gateway, r.metric))
    };
    assert_eq!(gateway("10.10.0.0/16"), Some((ip("10.1.0.9"), 15)));
    assert_eq!(gateway("10.11.0.0/16"), Some((ip("10.1.0.2"), 2)));
    assert_eq!(gateway("10.12.0.0/16"), Some((ip("10.1.0.2"), 2)));
    // One more hop is too many.
    assert_eq!(gateway("10.13.0.0/16"), None);
}

/// RFC 1058 §3.4.2: what has to be zero in version 1 is, or the entry is ignored.
#[test]
fn version_1_has_no_masks() {
    for zeros in [true, false] {
        let mut one = One::new(
            Kind::Rip,
            Checks {
                version: false,
                zeros,
                ttl: false,
            },
        );
        let from = one.neighbor();
        let plain = Entry {
            address: "10.0.0.0".parse().unwrap(),
            mask: "0.0.0.0".parse().unwrap(),
            ..ROUTE
        };
        let host = Entry {
            address: "10.3.0.0".parse().unwrap(),
            ..plain
        };
        let masked = Entry {
            address: "192.0.2.0".parse().unwrap(),
            ..ROUTE
        };
        one.take(from, 1, &update(1, &[plain, host, masked]));
        let has = |p: &str| one.rip.route(&net(p)).is_some();
        assert!(has("10.0.0.0/8") && has("10.3.0.0/32"));
        assert_eq!(has("192.0.2.0/24"), !zeros);
    }
}

/// RFC 2080 §2.1.1.
#[test]
fn a_next_hop_of_ripng_is_for_those_after_it() {
    let mut one = One::new(Kind::Ng, ALL);
    let from = one.neighbor();
    let entry = |address: &str, len, metric| EntryNg {
        address: address.parse().unwrap(),
        tag: 0,
        len,
        metric,
    };
    let mut octets = vec![2, 1, 0, 0];
    for e in [
        entry("2001:db8:1::", 48, 1),
        entry("fe80::9", 0, 0xff),
        entry("2001:db8:2::", 48, 1),
        entry("2001:db8:3::", 129, 1),
        entry("fe80::", 10, 1),
        entry("2001:db8:4::", 48, 1),
        entry("2001:db8::9", 0, 0xff),
        entry("2001:db8:5::", 48, 1),
    ] {
        e.write(&mut octets);
    }
    let events = one.take(from, 255, &octets);
    assert_eq!(events.len(), 3, "{events:?}");
    let gateway = |p: &str| one.rip.route(&net(p)).map(|r| r.hops[0].gateway);
    let (neighbor, other) = (Some(ip("fe80::2")), Some(ip("fe80::9")));
    assert_eq!(gateway("2001:db8:1::/48"), neighbor);
    assert_eq!(gateway("2001:db8:2::/48"), other);
    assert_eq!(gateway("2001:db8:4::/48"), other);
    assert_eq!(gateway("2001:db8:5::/48"), neighbor);
}

/// RFC 4822 §2.2, §2.3.2: a number lower than one before is refused, but for 0 from a neighbor
/// that nothing is known from; and each key has numbers of its own.
#[test]
fn a_packet_from_before_is_refused() {
    let secret = |id| crate::Secret {
        id,
        how: crate::How::Hmac(bgpfc_crypto::Hash::Sha256),
        octets: vec![id; 9],
        signs: 0..u64::MAX,
        accepted: 0..u64::MAX,
    };
    let mut one = One::new(Kind::Rip, ALL);
    let from = one.neighbor();
    let mut config = one.rip.interfaces().next().unwrap().config.clone();
    config.auth = crate::Auth::Digest(vec![secret(1), secret(2)]);
    one.rip.interface_up(config, one.now, &mut Vec::new());
    let mut send = |id, number, metric| {
        let mut octets = update(2, &[]);
        octets.resize(24, 0);
        Entry { metric, ..ROUTE }.write(&mut octets);
        crate::Auth::Digest(vec![secret(id)]).sign(&mut octets, 4, number, 1);
        one.why(from, 255, &octets)
    };
    let refused = Some(Drop::Refused(crate::Refused::Sequence));
    for (id, number, metric, why) in [
        (1, 100, 1, None),
        (1, 100, 1, None),
        (1, 99, 1, refused),
        (1, 0, 1, refused),
        (2, 7, 1, None),
        (2, 6, 1, refused),
        // Its only route goes.
        (1, 101, 16, None),
        (1, 99, 1, refused),
        (1, 0, 1, None),
        (1, 1, 1, None),
    ] {
        assert_eq!(send(id, number, metric), why, "{id} {number}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: if cfg!(miri) { 8 } else { 512 }, failure_persistence: None, ..ProptestConfig::default() })]

    /// Nothing that arrives makes it panic.
    #[test]
    fn any_octets_are_taken(
        is_ng in any::<bool>(),
        packets in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..70), 0..5),
        command in 0u8..12,
    ) {
        let kind = if is_ng { Kind::Ng } else { Kind::Rip };
        let mut one = One::new(kind, Checks { version: false, zeros: false, ttl: false });
        let from = one.neighbor();
        for mut p in packets {
            if let Some(first) = p.first_mut() {
                *first = command;
            }
            one.take(from, 255, &p);
        }
    }
}
