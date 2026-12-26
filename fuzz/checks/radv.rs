//! What arrives on a link must never make the sender of router advertisements panic. What it
//! sends can be read, is no longer than a link takes and is not sent more often than RFC 4861
//! §6.2.6 allows.
//!
//! The input is an octet that says how the interface is set, and then steps: an octet for how
//! much time passes (in half seconds), one for the kind, one with the length, and as much of it.
//! Kind 0 is a whole packet, 1 what follows the head of a solicitation, 2 one from nobody; 3 and
//! 4 are a route that is there and one that is gone, by its last octet, and 5 a change of the
//! trigger. What is a packet is read as an advertisement as well.
//!
//! Shared by the fuzz target of this name and by the test that replays `fuzz/seeds` (AGENTS.md
//! §5).

use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use bgpfc_radv::config::Settings;
use bgpfc_radv::engine::{ALL_NODES, Told};
use bgpfc_radv::{Advertisement, Arrived, Config, InterfaceConfig, Output, Preference, Radv};
use bgpfc_wire::prefix::Prefix;

fn ip(a: &str) -> Ipv6Addr {
    a.parse().expect("an address")
}

/// Look at what is sent at `now`, the last of which went to all at `last`.
fn watch(now: Instant, last: &mut Option<Instant>, out: &mut Vec<Output>) {
    for o in out.drain(..) {
        let Output::Send { to, packet, .. } = o else {
            continue;
        };
        assert!(packet.len() <= 1024 && packet.len() % 8 == 0);
        let read = Advertisement::decode(&packet).expect("an advertisement");
        assert_eq!(read.encode(), packet);
        if to == ALL_NODES {
            let is_early = last.is_some_and(|at| now - at < Duration::from_secs(3));
            assert!(!is_early, "too soon");
            *last = Some(now);
        }
    }
}

pub(crate) fn check(data: &[u8]) {
    let Some((which, mut rest)) = data.split_first() else {
        return;
    };
    let mut now = Instant::now();
    let mut radv = Radv::new(Config::default(), which & 1 == 0, 1);
    let settings = Settings {
        unicast: which & 2 != 0,
        interval: if which & 4 == 0 { (200, 600) } else { (3, 4) },
        route_linger: u32::from(which >> 3),
        ..Settings::default()
    };
    let interface = InterfaceConfig {
        index: 1,
        name: String::new(),
        has_carrier: true,
        source: ip("fe80::1"),
        networks: vec![Prefix::new(ip("2001:db8::").into(), 64).expect("a prefix")],
        settings,
    };
    radv.interface_up(interface, now);
    let (mut out, mut last) = (Vec::new(), None);
    while let [time, step, len, more @ ..] = rest {
        let (octets, after) = more.split_at(usize::from(*len).min(more.len()));
        rest = after;
        let end = now + Duration::from_millis(u64::from(*time) * 500);
        while let Some(at) = radv.deadline().filter(|at| *at <= end) {
            now = now.max(at);
            radv.tick(now, &mut out);
            watch(now, &mut last, &mut out);
        }
        now = end;
        let from = if *step == 2 { "::" } else { "fe80::2" };
        match (step, octets) {
            (3 | 4, [host, n, ..]) => {
                let prefix = Prefix::host(Ipv6Addr::from(u128::from(*host)).into());
                let told = Told {
                    preference: (n & 1 == 0).then_some(Preference::High),
                    lifetime: (n & 2 == 0).then_some((*n).into()),
                };
                radv.tell(prefix, (*step == 3).then_some(told), now, &mut out);
            }
            (5, _) => radv.set_active(octets.is_empty(), now, &mut out),
            _ => {
                let mut packet = Vec::new();
                if *step != 0 {
                    packet.extend_from_slice(&[133, 0, 0, 0, 0, 0, 0, 0]);
                }
                packet.extend_from_slice(octets);
                if let Ok(read) = Advertisement::decode(&packet) {
                    let again = Advertisement::decode(&read.encode()).expect("written");
                    assert_eq!(again.encode(), read.encode());
                }
                let arrived = Arrived {
                    from: ip(from),
                    hop_limit: Some(255),
                    octets: &packet,
                };
                radv.receive(1, &arrived, now, &mut out);
            }
        }
        watch(now, &mut last, &mut out);
        assert!(radv.deadline().is_some());
    }
}
