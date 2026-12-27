//! Packets as in the figures of the RFCs, and when they go out.

use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use proptest::prelude::*;

use bgpfc_wire::prefix::Prefix;

use crate::config::{Options, Settings};
use crate::engine::{ALL_NODES, Told};
use crate::packet::{Flags, is_solicitation};
use crate::{
    Advertisement, Arrived, Config, Domain, Event, InterfaceConfig, Interval, Lifetime, Opt,
    Output, Own, Preference, PrefixInfo, Radv,
};

fn ip(a: &str) -> Ipv6Addr {
    a.parse().unwrap()
}

fn net(p: &str) -> Prefix {
    p.parse().unwrap()
}

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    let octet = |d: &[u8]| u8::from_str_radix(str::from_utf8(d).unwrap(), 16).unwrap();
    digits.chunks(2).map(octet).collect()
}

const HOST: &str = "fe80::99";
/// RFC 4861 §4.1, with the sender's Ethernet address.
const SOLICITED: &str = "85 00 0000 00000000  01 01 020000000099";

/// RFC 4861 §4.2 and §4.6.2, §4.6.4; RFC 4191 §2.2 and §2.3; RFC 8106 §5.1 and §5.2.
#[test]
fn an_advertisement_is_as_in_the_figures() {
    let octets = hex("86 00 0000  40 c8 0708  00000bb8 000003e8 \
         05 01 0000 000005dc \
         03 04 40 c0 00015180 00003840 00000000 20010db8000100000000000000000000 \
         19 05 0000 00000708 20010db8000000000000000000000053 20010db8000000000000000000000054 \
         1f 04 0000 00000708 07 6578616d706c65 03 636f6d 00 03 6c6162 00 000000 000000 \
         18 01 00 18 00000000 \
         18 02 30 00 0000003c 20010db8000a0000 \
         18 03 80 08 ffffffff 20010db8000a00000000000000000001 \
         fd 01 010203040500");
    let options = vec![
        Opt::Mtu(1500),
        Opt::Prefix {
            prefix: net("2001:db8:1::/64"),
            flags: Flags {
                on_link: true,
                autonomous: true,
                delegated: false,
            },
            valid: 86_400,
            preferred: 14_400,
        },
        Opt::Servers {
            lifetime: 1800,
            servers: vec![ip("2001:db8::53"), ip("2001:db8::54")],
        },
        Opt::Domains {
            lifetime: 1800,
            domains: vec![
                Domain::new("example.com").unwrap(),
                Domain::new("lab").unwrap(),
            ],
        },
        Opt::Route {
            prefix: net("::/0"),
            preference: Preference::Low,
            lifetime: 0,
        },
        Opt::Route {
            prefix: net("2001:db8:a::/48"),
            preference: Preference::Medium,
            lifetime: 60,
        },
        Opt::Route {
            prefix: net("2001:db8:a::1/128"),
            preference: Preference::High,
            lifetime: u32::MAX,
        },
        Opt::Other(253, vec![1, 2, 3, 4, 5, 0]),
    ];
    let a = Advertisement {
        hop_limit: 64,
        managed: true,
        other: true,
        preference: Preference::High,
        lifetime: 1800,
        reachable: 3000,
        retransmit: 1000,
        options,
    };
    assert_eq!(a.encode(), octets);
    assert_eq!(Advertisement::decode(&octets), Ok(a.clone()));
    // RFC 4191 §2.2: one that is no default router is not preferred either.
    let none = Advertisement { lifetime: 0, ..a }.encode();
    assert_eq!(none[5], 0xc0);
}

#[test]
fn domains_are_labels() {
    assert_eq!(Domain::new("a.bc").unwrap().as_bytes(), b"\x01a\x02bc\0");
    assert_eq!(Domain::new("a.bc").unwrap().to_string(), "a.bc");
    for bad in ["", ".", "a..b", "a.", &"x".repeat(64), &"ab.".repeat(90)] {
        assert_eq!(Domain::new(bad), None, "{bad}");
    }
}

/// RFC 4861 §6.1.1.
#[test]
fn solicitations_that_are_none_are_not_heard() {
    let from = ip(HOST);
    let is = |text: &str, from| is_solicitation(&hex(text), from);
    assert!(is(SOLICITED, from));
    assert!(is("85 00 0000 12345678", Ipv6Addr::UNSPECIFIED));
    // An option that means nothing here.
    assert!(is(
        "85 00 0000 00000000 63 01 000000000000",
        Ipv6Addr::UNSPECIFIED
    ));
    for (bad, from) in [
        // A link-layer address of nobody.
        (SOLICITED, Ipv6Addr::UNSPECIFIED),
        ("85 01 0000 00000000", from),
        ("85 00 0000 000000", from),
        ("86 00 0000 00000000", from),
        ("85 00 0000 00000000 01 00 020000000099", from),
        ("85 00 0000 00000000 01 02 020000000099", from),
        ("85 00 0000 00000000 01", from),
    ] {
        assert!(!is(bad, from), "{bad}");
    }
}

/// A process on one interface, with a clock.
struct One {
    radv: Radv,
    start: Instant,
    now: Instant,
    /// When something was sent, in milliseconds, to whom, and what.
    sent: Vec<(u128, Ipv6Addr, Advertisement)>,
    events: Vec<Event>,
}

fn interface(settings: Settings) -> InterfaceConfig {
    InterfaceConfig {
        index: 3,
        name: "eth0".to_owned(),
        has_carrier: true,
        source: ip("fe80::1"),
        networks: vec![net("2001:db8:1::/64")],
        settings,
    }
}

impl One {
    fn new(config: Config, active: bool, settings: Settings) -> One {
        let now = Instant::now();
        let mut one = One {
            radv: Radv::new(config, active, 7),
            start: now,
            now,
            sent: Vec::new(),
            events: Vec::new(),
        };
        one.with(|r, now, _| r.interface_up(interface(settings), now));
        one
    }

    fn with(&mut self, what: impl FnOnce(&mut Radv, Instant, &mut Vec<Output>)) {
        let mut out = Vec::new();
        what(&mut self.radv, self.now, &mut out);
        for o in out {
            match o {
                Output::Send {
                    interface: 3,
                    to,
                    packet,
                } => {
                    let at = (self.now - self.start).as_millis();
                    let packet = Advertisement::decode(&packet).unwrap();
                    self.sent.push((at, to, packet));
                }
                Output::Send { interface, .. } => panic!("on {interface}"),
                Output::Event(e) => self.events.push(e),
            }
        }
    }

    fn run(&mut self, seconds: u64) {
        let end = self.now + Duration::from_secs(seconds);
        while let Some(at) = self.radv.deadline().filter(|at| *at <= end) {
            self.now = self.now.max(at);
            self.with(Radv::tick);
        }
        self.now = end;
    }

    fn solicit(&mut self, from: &str) {
        let octets = hex(SOLICITED);
        self.with(|r, now, out| {
            let arrived = Arrived {
                from: ip(from),
                hop_limit: Some(255),
                octets: &octets,
            };
            r.receive(3, &arrived, now, out);
        });
    }

    fn last(&self) -> &Advertisement {
        &self.sent.last().unwrap().2
    }

    /// The valid and preferred lifetimes of each prefix of the last one.
    fn prefixes(&self) -> Vec<(String, u32, u32)> {
        let options = self.last().options.iter();
        let one = |o: &Opt| match o {
            Opt::Prefix {
                prefix,
                valid,
                preferred,
                ..
            } => Some((prefix.to_string(), *valid, *preferred)),
            _ => None,
        };
        options.filter_map(one).collect()
    }

    /// The lifetime and the preference of each route.
    fn routes(&self) -> Vec<(String, u32, Preference)> {
        let options = self.last().options.iter();
        let one = |o: &Opt| match o {
            Opt::Route {
                prefix,
                preference,
                lifetime,
            } => Some((prefix.to_string(), *lifetime, *preference)),
            _ => None,
        };
        options.filter_map(one).collect()
    }
}

/// RFC 4861 §6.2.4: three soon after each other, and then at random between the two intervals.
#[test]
fn advertisements_go_out_at_random() {
    let mut one = One::new(Config::default(), true, Settings::default());
    one.run(24 * 3600);
    let times: Vec<u128> = one.sent.iter().map(|s| s.0).collect();
    let between: Vec<u128> = times.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(times[0], 0);
    assert_eq!(between[..3], [16_000; 3]);
    let later = &between[3..];
    assert!(later.iter().all(|t| (200_000..=600_000).contains(t)));
    assert!(later.iter().any(|t| *t < 300_000) && later.iter().any(|t| *t > 500_000));
    assert!(one.sent.iter().all(|s| s.1 == ALL_NODES));
    let first = &one.sent[0].2;
    assert_eq!((first.lifetime, first.hop_limit), (1800, 64));
    let prefix = ("2001:db8:1::/64".to_owned(), 86_400, 14_400);
    assert_eq!(one.prefixes(), [prefix]);
}

/// RFC 4861 §6.2.6: an answer comes within half a second, and one to all not less than three
/// seconds after the last.
#[test]
fn who_asks_is_answered_soon_and_not_too_often() {
    let mut one = One::new(Config::default(), true, Settings::default());
    one.run(100);
    let before = one.sent.len();
    for _ in 0..50 {
        one.solicit(HOST);
    }
    one.run(1);
    assert_eq!(one.sent.len(), before + 1);
    let (at, to, _) = one.sent[before];
    assert!((100_000..=100_500).contains(&at) && to == ALL_NODES);
    one.solicit(HOST);
    one.run(10);
    let again = one.sent[before + 1].0 - at;
    assert!((3000..=3500).contains(&again), "{again}");
    // What has passed a router is not from the link.
    let count = one.sent.len();
    one.with(|r, now, out| {
        let octets = hex(SOLICITED);
        let arrived = Arrived {
            from: ip(HOST),
            hop_limit: Some(254),
            octets: &octets,
        };
        r.receive(3, &arrived, now, out);
    });
    one.run(5);
    assert_eq!(one.sent.len(), count);

    // Alone, each who asks, but for one without an address.
    let settings = Settings {
        unicast: true,
        ..Settings::default()
    };
    let mut one = One::new(Config::default(), true, settings);
    one.run(100);
    let before = one.sent.len();
    one.solicit(HOST);
    one.solicit(HOST);
    one.solicit("fe80::98");
    one.run(1);
    let to: Vec<Ipv6Addr> = one.sent[before..].iter().map(|s| s.1).collect();
    assert_eq!(to.len(), 2);
    assert!(to.contains(&ip(HOST)) && to.contains(&ip("fe80::98")));
}

/// RFC 4861 §6.2.5: whoever stops says that it is no router any more.
#[test]
fn a_router_that_goes_says_so() {
    let mut one = One::new(Config::default(), true, Settings::default());
    one.with(|r, now, out| r.tell(net("2001:db8:a::/48"), Some(Told::default()), now, out));
    one.run(100);
    assert_eq!(one.last().lifetime, 1800);
    one.with(Radv::stop);
    assert_eq!(one.last().lifetime, 0);
    assert_eq!(one.routes()[0].1, 0);
    // The prefixes are those of the link, and others may be routers there.
    assert_eq!(one.prefixes()[0].1, 86_400);
    assert_eq!(one.radv.deadline(), None);

    // And without forwarding it is none either.
    let mut one = One::new(Config::default(), true, Settings::default());
    one.run(1);
    one.with(|r, now, out| r.set_forwarding(false, now, out));
    one.run(10);
    assert_eq!(one.last().lifetime, 0);
    one.with(|r, now, out| r.set_forwarding(true, now, out));
    one.run(10);
    assert_eq!(one.last().lifetime, 1800);
    assert_eq!(one.events, [Event::Forwards(false), Event::Forwards(true)]);
}

/// What depends on the trigger is 0 without it.
#[test]
fn a_trigger_turns_lifetimes_on_and_off() {
    let holds = |seconds, while_active| Lifetime {
        seconds,
        while_active,
    };
    let of_link = PrefixInfo {
        preferred: holds(100, true),
        valid: holds(200, false),
        ..PrefixInfo::usual(net("2001:db8::/32"))
    };
    let config = Config {
        prefixes: vec![of_link],
        ..Config::default()
    };
    let settings = Settings {
        route_lifetime: holds(50, true),
        ..Settings::default()
    };
    let mut one = One::new(config, false, settings);
    one.with(|r, now, out| r.tell(net("2001:db8:a::/48"), Some(Told::default()), now, out));
    one.run(5);
    let state = |one: &One| {
        let (_, valid, preferred) = one.prefixes()[0].clone();
        (one.last().lifetime, valid, preferred, one.routes()[0].1)
    };
    assert_eq!(state(&one), (0, 200, 0, 0));
    one.with(|r, now, out| r.set_active(true, now, out));
    one.run(5);
    assert_eq!(state(&one), (1800, 200, 100, 50));
    one.with(|r, now, out| r.set_active(false, now, out));
    one.run(5);
    assert_eq!(state(&one), (0, 200, 0, 0));
    assert_eq!(one.events, [Event::Active(true), Event::Active(false)]);
}

/// A prefix or a route that is gone is told of with a lifetime of 0 for a while.
#[test]
fn what_is_gone_lingers() {
    let settings = Settings {
        interval: (4, 6),
        prefix_linger: 60,
        route_linger: 30,
        route_preference: Preference::High,
        ..Settings::default()
    };
    let mut one = One::new(Config::default(), true, settings.clone());
    let route = net("2001:db8:a::/48");
    let told = Told {
        preference: Some(Preference::Low),
        lifetime: Some(77),
    };
    one.with(|r, now, out| r.tell(net("2001:db8:b::/48"), Some(Told::default()), now, out));
    one.with(|r, now, out| r.tell(route, Some(told), now, out));
    one.run(10);
    let both = [
        ("2001:db8:a::/48".to_owned(), 77, Preference::Low),
        ("2001:db8:b::/48".to_owned(), 1800, Preference::High),
    ];
    assert_eq!(one.routes(), both);
    let mut other = interface(settings);
    other.networks = vec![net("2001:db8:2::/64")];
    one.with(|r, now, _| r.interface_up(other, now));
    one.with(|r, now, out| r.tell(route, None, now, out));
    one.run(20);
    assert_eq!(one.routes()[0].1, 0);
    let prefixes = one.prefixes();
    assert_eq!(prefixes[0], ("2001:db8:1::/64".to_owned(), 0, 0));
    assert_eq!(prefixes[1].0, "2001:db8:2::/64");
    one.run(25);
    assert_eq!((one.routes().len(), one.prefixes().len()), (1, 2));
    one.run(30);
    assert_eq!((one.routes().len(), one.prefixes().len()), (1, 1));
}

/// RFC 4861 §6.2.7: another router that says something else is told of, once.
#[test]
fn routers_that_do_not_agree_are_told_of() {
    let mut one = One::new(Config::default(), true, Settings::default());
    one.run(1);
    let same = one.last().clone();
    let open = Advertisement {
        hop_limit: 0,
        reachable: 5,
        options: vec![Opt::Mtu(1400)],
        ..same.clone()
    };
    let mut shorter = same.clone();
    if let Some(Opt::Prefix { preferred, .. }) = shorter.options.first_mut() {
        *preferred = 7;
    }
    let other = Advertisement {
        managed: true,
        ..same.clone()
    };
    let hop_limit = Advertisement {
        hop_limit: 63,
        ..same.clone()
    };
    let mut hear = |a: &Advertisement, from: &str| {
        let octets = a.encode();
        one.with(|r, now, out| {
            let arrived = Arrived {
                from: ip(from),
                hop_limit: Some(255),
                octets: &octets,
            };
            r.receive(3, &arrived, now, out);
        });
        std::mem::take(&mut one.events)
    };
    let differs = |what| [Event::Differs(3, ip(HOST), what)];
    // What either leaves open is no other thing, and we are no other router.
    assert_eq!(hear(&same, HOST), []);
    assert_eq!(hear(&open, HOST), []);
    assert_eq!(hear(&other, "fe80::1"), []);
    assert_eq!(hear(&other, "2001:db8::9"), []);
    assert_eq!(hear(&other, HOST), differs("managed"));
    assert_eq!(hear(&other, HOST), []);
    assert_eq!(hear(&shorter, HOST), differs("lifetimes of a prefix"));
    assert_eq!(hear(&hop_limit, HOST), differs("current hop limit"));
    assert_eq!(hear(&same, HOST), []);
    assert_eq!(hear(&other, HOST), differs("managed"));
}

/// Name servers and domains that hold alike share an option, and those of an interface come after
/// those for all or stand in their place.
#[test]
fn options_are_put_together() {
    let server = |a: &str, i| (ip(a), i);
    let domain = |d: &str, i| (Domain::new(d).unwrap(), i);
    let options = Options {
        servers: vec![
            server("2001:db8::1", Interval::default()),
            server("2001:db8::2", Interval::default()),
            server("2001:db8::3", Interval::Seconds(9)),
        ],
        domains: vec![domain("a.example", Interval::default())],
        custom: vec![(200, vec![1; 7])],
    };
    let config = Config {
        options: options.clone(),
        ..Config::default()
    };
    let own = Options {
        servers: vec![server("2001:db8::4", Interval::Times(2))],
        domains: vec![domain("b.example", Interval::Seconds(5))],
        custom: Vec::new(),
    };
    for domains in [false, true] {
        let settings = Settings {
            mtu: 1400,
            options: own.clone(),
            own: Own {
                domains,
                ..Own::default()
            },
            ..Settings::default()
        };
        let mut one = One::new(config.clone(), true, settings);
        one.run(1);
        let all = &one.last().options;
        assert_eq!(all[0], Opt::Mtu(1400));
        let servers = |o: &Opt| match o {
            Opt::Servers { lifetime, servers } => Some((*lifetime, servers.len())),
            _ => None,
        };
        let servers: Vec<_> = all.iter().filter_map(servers).collect();
        assert_eq!(servers, [(1800, 2), (9, 1), (1200, 1)]);
        let names = |o: &Opt| match o {
            Opt::Domains { domains, .. } => Some(domains[0].to_string()),
            _ => None,
        };
        let names: Vec<_> = all.iter().filter_map(names).collect();
        let expected: &[&str] = if domains {
            &["b.example"]
        } else {
            &["a.example", "b.example"]
        };
        assert_eq!(names, expected);
        // Filled up with zeros.
        let custom = vec![1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
        assert!(all.contains(&Opt::Other(200, custom)));
    }
}

#[test]
fn what_there_is_no_room_for_is_said() {
    let mut one = One::new(Config::default(), true, Settings::default());
    one.with(|r, now, out| {
        for i in 0..100 {
            let prefix = net(&format!("2001:db8:{i}::/48"));
            r.tell(prefix, Some(Told::default()), now, out);
        }
    });
    one.run(1);
    assert_eq!(one.events, [Event::Routes(18), Event::Full(3)]);
    let size = one.last().encode().len();
    assert!((1000..=1024).contains(&size), "{size}");
}

proptest! {
    #![proptest_config(ProptestConfig { cases: if cfg!(miri) { 16 } else { 1024 }, failure_persistence: None, ..ProptestConfig::default() })]

    /// Nothing that arrives makes it panic, and what can be read is written the same.
    #[test]
    fn any_octets_are_taken(mut octets in proptest::collection::vec(any::<u8>(), 0..120)) {
        for first in [133, 134] {
            if let Some(o) = octets.first_mut() {
                *o = first;
            }
            if let Some(code) = octets.get_mut(1) {
                *code = 0;
            }
            let _ = is_solicitation(&octets, Ipv6Addr::UNSPECIFIED);
            if let Ok(a) = Advertisement::decode(&octets) {
                prop_assert_eq!(Advertisement::decode(&a.encode()).map(|b| b.encode()), Ok(a.encode()));
            }
        }
    }
}
