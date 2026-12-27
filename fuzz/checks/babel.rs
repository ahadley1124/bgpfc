//! What arrives on a link must never make a Babel process panic, whatever state it is in. Every
//! packet that it sends can be read whole and is no longer than it may be, no route that is gone
//! is used (RFC 8966 §3.6), and it always has something to do next, at the latest the next Hello.
//!
//! The input is an octet that says whether packets are authenticated (1), whether what does not
//! pass is let in (2), whether the link is a wireless one (4) and whether others are told of what
//! is found (8), and then steps: an octet for how much time passes (times 100 ms), one for what
//! comes, one with a length, and as much of it. What comes is by its lower half: 0 a whole
//! packet, 1 the TLVs of one, whose header and, if there has to be one, whose code are filled
//! in, and 2 a prefix that others are told of, as an octet for its length, one for the metric
//! and the address, of 4 or 16 octets, or no longer if there is no address. The upper half is who
//! sends it, of 16 neighbors.
//!
//! Shared by the fuzz target of this name and by the test that replays
//! `fuzz/seeds` (AGENTS.md §5).

use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use bgpfc_babel::auth::{Auth, EVER, Ends, Key};
use bgpfc_babel::config::{ALL_ROUTERS, PORT};
use bgpfc_babel::packet::{HEADER, read, split};
use bgpfc_babel::{
    Babel, Config, Found, INFINITY, InterfaceConfig, LinkKind, Output, RouterId, Rtt, Told,
};
use bgpfc_crypto::{Hash, Mac};
use bgpfc_wire::prefix::Prefix;

const MOST: usize = 512;
const SECRET: &[u8] = b"secret";

fn host(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n)
}

fn interface(which: u8) -> InterfaceConfig {
    let key = Key {
        mac: Mac::Hmac(Hash::Sha256),
        secret: SECRET.to_vec(),
        signs: EVER,
        accepted: EVER,
    };
    InterfaceConfig {
        index: 1,
        name: String::new(),
        source: host(0xffff),
        up: true,
        kind: if which & 4 == 0 {
            LinkKind::Wired(12)
        } else {
            LinkKind::Wireless
        },
        rxcost: 96,
        hello: Duration::from_secs(4),
        update: Duration::from_secs(16),
        port: PORT,
        next_hop_v4: Some([192, 0, 2, 1].into()),
        next_hop_v6: host(0xffff),
        prefer_v6: false,
        extended: true,
        most: MOST,
        rtt: Rtt {
            send: true,
            min: Duration::from_millis(10),
            max: Duration::from_millis(120),
            cost: 96,
            decay: 42,
        },
        auth: (which & 1 != 0).then_some(Auth {
            keys: vec![key],
            permissive: which & 2 != 0,
        }),
    }
}

/// The packet with the TLVs `body`, and its code.
fn sealed(body: &[u8], ends: &Ends, signs: bool) -> Vec<u8> {
    let mut packet = vec![
        42,
        2,
        0,
        u8::try_from(body.len()).expect("at most 255 octets"),
    ];
    packet.extend_from_slice(body);
    if signs {
        let mut head = ends.from.octets().to_vec();
        head.extend(ends.from_port.to_be_bytes());
        head.extend(ends.to.octets());
        head.extend(ends.to_port.to_be_bytes());
        let code = Hash::Sha256.hmac(SECRET, &[&head, &packet]);
        packet.extend([16, 32]);
        packet.extend_from_slice(code.as_bytes());
    }
    packet
}

/// What a step tells others of.
fn told(step: &[u8]) -> Option<(Prefix, Option<Told>)> {
    let [len, metric, addr @ ..] = step else {
        return None;
    };
    let (addr, there): (IpAddr, bool) = if let Ok(a) = <[u8; 4]>::try_from(addr) {
        (a.into(), true)
    } else if let Ok(a) = <[u8; 16]>::try_from(addr) {
        (a.into(), true)
    } else {
        ([10, 0, 0, 0].into(), false)
    };
    let told = Told {
        metric: u16::from(*metric) << 8,
        of: (metric % 2 == 1).then_some((RouterId(7), 1)),
    };
    Some((Prefix::new(addr, *len)?, there.then_some(told)))
}

pub(crate) fn check(data: &[u8]) {
    let Some((which, mut rest)) = data.split_first() else {
        return;
    };
    let config = Config {
        router: RouterId(1),
        ipv4: true,
        ipv6: true,
        hold: Duration::from_secs(64),
    };
    let mut now = Instant::now();
    let mut n = 0u8;
    let random = move |octets: &mut [u8]| {
        for o in octets {
            n = n.wrapping_add(1);
            *o = n;
        }
    };
    let mut babel = Babel::new(config, now, Box::new(random));
    let interface = interface(*which);
    let signs = interface.auth.is_some();
    let mut out = Vec::new();
    babel.interface_up(interface, now, &mut out);
    loop {
        for o in out.drain(..) {
            match o {
                Output::Send { packet, .. } => {
                    assert!(packet.len() <= MOST, "{}", packet.len());
                    let parts = split(&packet).expect("a packet");
                    assert_eq!(parts.signed.len(), HEADER + parts.body.len());
                    assert_eq!(read(parts.body, host(0xffff)).malformed, None);
                    assert_eq!(parts.trailer.is_empty(), !signs);
                }
                Output::Route(prefix, found) if which & 8 != 0 => {
                    let told = match found {
                        Some(Found::Route(r)) => Some(Told {
                            metric: r.metric,
                            of: Some((r.router, r.seqno)),
                        }),
                        _ => None,
                    };
                    babel.tell(prefix, told, now);
                }
                Output::Route(..) | Output::Event(_) => {}
            }
        }
        let used = babel.routes(now).filter(|r| r.is_selected);
        for r in used {
            assert!(r.metric < INFINITY, "{r:?}");
        }
        let next = babel.deadline().expect("a hello to come");
        assert!(next <= now + Duration::from_secs(4), "nothing to do");
        let _ = babel.known().count() + babel.prefixes().count();
        for n in babel.neighbors() {
            assert!(n.cost > 0 && n.hellos() <= 16);
        }

        let [time, what, len, more @ ..] = rest else {
            return;
        };
        let (step, after) = more.split_at(usize::from(*len).min(more.len()));
        rest = after;
        let end = now + Duration::from_millis(100) * u32::from(*time);
        while let Some(at) = babel.deadline().filter(|at| *at <= end) {
            now = now.max(at);
            babel.tick(now, &mut out);
        }
        now = end;
        let ends = Ends {
            from: host(u16::from(what >> 4)),
            from_port: PORT,
            to: if what & 8 == 0 {
                ALL_ROUTERS
            } else {
                host(0xffff)
            },
            to_port: PORT,
        };
        match what & 7 {
            0 => babel.receive(1, ends, step, (now, now), &mut out),
            1 => babel.receive(1, ends, &sealed(step, &ends, signs), (now, now), &mut out),
            _ => {
                if let Some((prefix, told)) = told(step) {
                    babel.tell(prefix, told, now);
                }
            }
        }
    }
}
