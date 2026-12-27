//! What bgpfcd and the `bgpfc-igpd` that it has started for the `ospf`, `rip` and `babel`
//! protocols of a file in BIRD's language say to each other (`docs/bird.md`): a line of text
//! for each thing, over a pair of sockets. The routes come to bgpfcd, whose table is the one that there is, and
//! what these protocols are to tell of others goes back.
//!
//! ```
//! use bgpfc_control::igp::{Path, Said};
//!
//! let line = "route ospf1 10.0.0.0/8 E2 20 10000 7 192.0.2.1 10.1.1.2%3 %4";
//! let Ok(Said::Route { path: Some(path), .. }) = line.parse() else { panic!() };
//! assert_eq!((path.cost, path.hops.len()), (20, 2));
//! ```

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use bgpfc_wire::prefix::Prefix;

/// What kind of a path a route is, those of OSPF with the best first (RFC 2328 §11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Within an area of ours.
    Intra,
    /// To another area.
    Inter,
    /// To outside, with a metric of the first type.
    External1,
    /// And of the second.
    External2,
    /// A route of RIP.
    Rip,
}

const KINDS: [(Kind, &str); 5] = [
    (Kind::Intra, "I"),
    (Kind::Inter, "IA"),
    (Kind::External1, "E1"),
    (Kind::External2, "E2"),
    (Kind::Rip, "R"),
];

/// One way that a route goes: the neighbor, if it is to none of our own networks, and the
/// number of the interface.
pub type Way = (Option<IpAddr>, u32);

/// A route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    /// What kind of a path it is.
    pub kind: Kind,
    /// What it costs inside, with a metric of the first type; the metric of RIP.
    pub cost: u32,
    /// A metric of the second type.
    pub external: u32,
    /// The tag of a route from outside.
    pub tag: u32,
    /// The router that tells of it, by its ID in OSPF and by its address in RIP; unspecified
    /// if several do.
    pub router: IpAddr,
    /// Where it goes, each with its share of the traffic.
    pub hops: Vec<(Way, u16)>,
}

/// What Babel has found for a prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BabelPath {
    /// This route.
    Route(BabelRoute),
    /// None any longer: packets for it are to go nowhere for a while.
    Unreachable,
}

/// A route of Babel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BabelRoute {
    /// How far it is.
    pub metric: u16,
    /// The router that it is from.
    pub router: u64,
    /// Its sequence number there.
    pub seqno: u16,
    /// The neighbor that tells of it.
    pub from: Ipv6Addr,
    /// The next hop.
    pub gateway: IpAddr,
    /// The number of the interface to it.
    pub interface: u32,
}

/// What a protocol tells others of a route. For router advertisements `metric` is 0, or 1, 2 or 4
/// for a preference that is medium, high or low, and `type_2` says whether `tag` is a lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Told {
    /// Whether the metric is of OSPF's second type.
    pub type_2: bool,
    /// Whether the route is one that it has found itself.
    pub is_its_own: bool,
    /// The metric.
    pub metric: u32,
    /// The tag.
    pub tag: u32,
    /// Where the route goes itself, if it is to a neighbor.
    pub via: Option<Way>,
    /// Of a route that Babel has found itself: the router that it is from and its sequence
    /// number there.
    pub of: Option<(u64, u16)>,
}

/// What `bgpfc-igpd` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    /// A protocol has this route now, or none.
    Route {
        /// The name of the protocol.
        protocol: String,
        /// The destination.
        prefix: Prefix,
        /// The route.
        path: Option<Path>,
    },
    /// A protocol of Babel has this now. That it has nothing is said as with OSPF.
    Babel {
        /// The name of the protocol.
        protocol: String,
        /// The destination.
        prefix: Prefix,
        /// What it has.
        path: BabelPath,
    },
    /// Whether a protocol has a neighbor that knows all that it does.
    Neighbors {
        /// The name of the protocol.
        protocol: String,
        /// Whether there is one.
        any: bool,
    },
    /// The neighbors of a protocol that BFD is to watch: all there are now, each with our
    /// address on the link.
    Watched {
        /// The name of the protocol.
        protocol: String,
        /// Ours, its, and the number of the interface.
        sessions: Vec<(IpAddr, IpAddr, u32)>,
    },
    /// Everything that there was to say of the routes at the start, or after another
    /// configuration, has been said.
    Done,
}

/// What bgpfcd says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    /// Tell others of a route, or no longer.
    Tell {
        /// The name of the protocol that is to.
        protocol: String,
        /// The destination.
        prefix: Prefix,
        /// With what.
        told: Option<Told>,
    },
    /// The way to a neighbor has failed, as BFD says: this one, over the interface with this
    /// number.
    Lost {
        /// The name of the protocol that it is a neighbor of.
        protocol: String,
        /// Its address.
        neighbor: IpAddr,
        /// The interface.
        interface: u32,
    },
    /// Run what the file of this name has, with this router ID, of the protocols with these
    /// names: whatever the file says, commands may have switched some on or off.
    Configure(Ipv4Addr, Vec<String>, String),
    /// Run what ran before that again.
    Undo,
}

/// What a line has that cannot be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unread(String);

impl fmt::Display for Unread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a line that cannot be read: {}", self.0)
    }
}

impl std::error::Error for Unread {}

fn write_way(f: &mut fmt::Formatter<'_>, (gateway, interface): &Way) -> fmt::Result {
    f.write_str(" ")?;
    if let Some(gateway) = gateway {
        write!(f, "{gateway}")?;
    }
    write!(f, "%{interface}")
}

impl fmt::Display for Said {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Said::Route {
                protocol,
                prefix,
                path: None,
            } => write!(f, "gone {protocol} {prefix}"),
            Said::Route {
                protocol,
                prefix,
                path: Some(p),
            } => {
                let kind = KINDS.iter().find(|k| k.0 == p.kind).map_or("", |k| k.1);
                write!(
                    f,
                    "route {protocol} {prefix} {kind} {} {} {} {}",
                    p.cost, p.external, p.tag, p.router
                )?;
                p.hops.iter().try_for_each(|(way, weight)| {
                    write_way(f, way)?;
                    // One is what most have.
                    if *weight == 1 {
                        return Ok(());
                    }
                    write!(f, "*{weight}")
                })
            }
            Said::Babel {
                protocol,
                prefix,
                path: BabelPath::Unreachable,
            } => write!(f, "unreachable {protocol} {prefix}"),
            Said::Babel {
                protocol,
                prefix,
                path: BabelPath::Route(r),
            } => {
                write!(
                    f,
                    "babel {protocol} {prefix} {} {:x} {} {}",
                    r.metric, r.router, r.seqno, r.from
                )?;
                write_way(f, &(Some(r.gateway), r.interface))
            }
            Said::Neighbors { protocol, any } => {
                write!(
                    f,
                    "neighbors {protocol} {}",
                    if *any { "yes" } else { "no" }
                )
            }
            Said::Watched { protocol, sessions } => {
                write!(f, "watch {protocol}")?;
                let one = |(ours, its, on): &(IpAddr, IpAddr, u32)| write!(f, " {ours}-{its}%{on}");
                sessions.iter().try_for_each(one)
            }
            Said::Done => f.write_str("done"),
        }
    }
}

impl fmt::Display for Asked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Asked::Tell {
                protocol,
                prefix,
                told: None,
            } => write!(f, "forget {protocol} {prefix}"),
            Asked::Tell {
                protocol,
                prefix,
                told: Some(t),
            } => {
                let kind = match t {
                    Told {
                        is_its_own: true, ..
                    } => "own",
                    Told { type_2: true, .. } => "2",
                    _ => "1",
                };
                write!(f, "tell {protocol} {prefix} {kind} {} {}", t.metric, t.tag)?;
                if let Some((router, seqno)) = t.of {
                    write!(f, " {router:x}/{seqno}")?;
                }
                t.via.iter().try_for_each(|way| write_way(f, way))
            }
            Asked::Configure(router, names, file) => {
                write!(f, "configure {router} {} {file}", names.join(","))
            }
            Asked::Lost {
                protocol,
                neighbor,
                interface,
            } => write!(f, "lost {protocol} {neighbor}%{interface}"),
            Asked::Undo => f.write_str("undo"),
        }
    }
}

/// The words of a line.
struct Words<'a>(&'a str, std::str::Split<'a, char>);

impl<'a> Words<'a> {
    fn of(line: &'a str) -> Words<'a> {
        Words(line, line.split(' '))
    }

    fn unread(&self) -> Unread {
        Unread(self.0.to_owned())
    }

    fn word(&mut self) -> Result<&'a str, Unread> {
        self.1.next().ok_or_else(|| Unread(self.0.to_owned()))
    }

    fn read<T: FromStr>(&mut self) -> Result<T, Unread> {
        let word = self.word()?;
        word.parse().map_err(|_| self.unread())
    }

    /// The router and the sequence number of a route of Babel, if they come next.
    fn source(&mut self) -> Result<Option<(u64, u16)>, Unread> {
        let next = self.1.clone().next().and_then(|w| w.split_once('/'));
        let Some((router, seqno)) = next else {
            return Ok(None);
        };
        self.word()?;
        let router = u64::from_str_radix(router, 16).ok();
        let of = router.zip(seqno.parse().ok());
        of.map(Some).ok_or_else(|| self.unread())
    }

    /// The next way, if there is one.
    fn way(&mut self) -> Result<Option<Way>, Unread> {
        match self.1.next() {
            None => Ok(None),
            Some(way) => self.a_way(way).map(Some),
        }
    }

    fn a_way(&self, way: &str) -> Result<Way, Unread> {
        let (gateway, interface) = way.split_once('%').ok_or_else(|| self.unread())?;
        let gateway = match gateway {
            "" => None,
            a => Some(a.parse().map_err(|_| self.unread())?),
        };
        let interface = interface.parse().map_err(|_| self.unread())?;
        Ok((gateway, interface))
    }

    /// The next way with its weight, if there is one.
    fn weighted(&mut self) -> Result<Option<(Way, u16)>, Unread> {
        let Some(word) = self.1.next() else {
            return Ok(None);
        };
        let (way, weight) = word.split_once('*').unwrap_or((word, "1"));
        let weight = weight.parse().map_err(|_| self.unread())?;
        Ok(Some((self.a_way(way)?, weight)))
    }

    fn end<T>(mut self, what: T) -> Result<T, Unread> {
        match self.1.next() {
            None => Ok(what),
            Some(_) => Err(self.unread()),
        }
    }
}

impl FromStr for Said {
    type Err = Unread;

    fn from_str(line: &str) -> Result<Said, Unread> {
        let mut words = Words::of(line);
        match words.word()? {
            "done" => words.end(Said::Done),
            "neighbors" => {
                let protocol = words.word()?.to_owned();
                let any = words.word()? == "yes";
                words.end(Said::Neighbors { protocol, any })
            }
            "watch" => {
                let protocol = words.word()?.to_owned();
                let mut sessions = Vec::new();
                while let Some(word) = words.1.next() {
                    let (ours, rest) = word.split_once('-').ok_or_else(|| words.unread())?;
                    let (its, on) = rest.split_once('%').ok_or_else(|| words.unread())?;
                    let session = (ours.parse().ok())
                        .zip(its.parse().ok())
                        .zip(on.parse().ok());
                    let ((ours, its), on) = session.ok_or_else(|| words.unread())?;
                    sessions.push((ours, its, on));
                }
                Ok(Said::Watched { protocol, sessions })
            }
            "unreachable" => {
                let gone = Said::Babel {
                    protocol: words.word()?.to_owned(),
                    prefix: words.read()?,
                    path: BabelPath::Unreachable,
                };
                words.end(gone)
            }
            "babel" => {
                let protocol = words.word()?.to_owned();
                let prefix = words.read()?;
                let (metric, router) = (words.read()?, words.word()?);
                let router = u64::from_str_radix(router, 16).map_err(|_| words.unread())?;
                let (seqno, from) = (words.read()?, words.read()?);
                let Some((Some(gateway), interface)) = words.way()? else {
                    return Err(words.unread());
                };
                words.end(Said::Babel {
                    protocol,
                    prefix,
                    path: BabelPath::Route(BabelRoute {
                        metric,
                        router,
                        seqno,
                        from,
                        gateway,
                        interface,
                    }),
                })
            }
            "gone" => {
                let gone = Said::Route {
                    protocol: words.word()?.to_owned(),
                    prefix: words.read()?,
                    path: None,
                };
                words.end(gone)
            }
            "route" => {
                let protocol = words.word()?.to_owned();
                let prefix = words.read()?;
                let kind = words.word()?;
                let kind = KINDS.iter().find(|k| k.1 == kind);
                let mut path = Path {
                    kind: kind.ok_or_else(|| words.unread())?.0,
                    cost: words.read()?,
                    external: words.read()?,
                    tag: words.read()?,
                    router: words.read()?,
                    hops: Vec::new(),
                };
                while let Some(way) = words.weighted()? {
                    path.hops.push(way);
                }
                Ok(Said::Route {
                    protocol,
                    prefix,
                    path: Some(path),
                })
            }
            _ => Err(words.unread()),
        }
    }
}

impl FromStr for Asked {
    type Err = Unread;

    fn from_str(line: &str) -> Result<Asked, Unread> {
        let mut words = Words::of(line);
        let what = words.word()?;
        if what == "configure" {
            let router = words.read()?;
            let names = words.word()?.split(',').map(str::to_owned).collect();
            let file: Vec<&str> = words.1.collect();
            return Ok(Asked::Configure(router, names, file.join(" ")));
        }
        if what == "undo" {
            return words.end(Asked::Undo);
        }
        let protocol = words.word()?.to_owned();
        if what == "lost" {
            let Some((Some(neighbor), interface)) = words.way()? else {
                return Err(words.unread());
            };
            return words.end(Asked::Lost {
                protocol,
                neighbor,
                interface,
            });
        }
        let prefix = words.read()?;
        let told = match what {
            "forget" => None,
            "tell" => {
                let kind = words.word()?;
                Some(Told {
                    type_2: kind == "2",
                    is_its_own: kind == "own",
                    metric: words.read()?,
                    tag: words.read()?,
                    of: words.source()?,
                    via: words.way()?,
                })
            }
            _ => return Err(words.unread()),
        };
        words.end(Asked::Tell {
            protocol,
            prefix,
            told,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_said_is_read_again() {
        let path = Path {
            kind: Kind::External1,
            cost: 30,
            external: 0,
            tag: 5,
            router: Ipv4Addr::new(192, 0, 2, 1).into(),
            hops: vec![((Some("fe80::1".parse().unwrap()), 3), 1), ((None, 4), 7)],
        };
        let rip = Path {
            kind: Kind::Rip,
            router: "fe80::1".parse().unwrap(),
            ..path.clone()
        };
        let route = |path| Said::Route {
            protocol: "o".to_owned(),
            prefix: "2001:db8::/32".parse().unwrap(),
            path,
        };
        let neighbors = Said::Neighbors {
            protocol: "o".to_owned(),
            any: true,
        };
        let watched = |sessions| Said::Watched {
            protocol: "o".to_owned(),
            sessions,
        };
        let session = |ours: &str, its: &str| (ours.parse().unwrap(), its.parse().unwrap(), 3);
        let babel = |path| Said::Babel {
            protocol: "b".to_owned(),
            prefix: "10.0.0.0/8".parse().unwrap(),
            path,
        };
        let found = BabelPath::Route(BabelRoute {
            metric: 96,
            router: 0xc000_0201,
            seqno: 7,
            from: "fe80::2".parse().unwrap(),
            gateway: "10.0.0.2".parse().unwrap(),
            interface: 3,
        });
        let two = vec![
            session("10.0.0.1", "10.0.0.2"),
            session("fe80::1", "fe80::2"),
        ];
        for said in [
            route(Some(path)),
            route(Some(rip)),
            route(None),
            babel(found),
            babel(BabelPath::Unreachable),
            neighbors,
            watched(two),
            watched(Vec::new()),
            Said::Done,
        ] {
            assert_eq!(said.to_string().parse(), Ok(said));
        }
        let tell = |told| Asked::Tell {
            protocol: "o".to_owned(),
            prefix: "0.0.0.0/0".parse().unwrap(),
            told,
        };
        let told = Told {
            type_2: true,
            is_its_own: false,
            metric: 10_000,
            tag: 0,
            via: Some((Some("10.0.0.1".parse().unwrap()), 7)),
            of: None,
        };
        let of = Told {
            of: Some((0xc000_0201, 65_535)),
            ..told
        };
        let file = "/etc/a name/bird.conf".to_owned();
        let own = Told {
            type_2: false,
            is_its_own: true,
            ..told
        };
        let names = vec!["o".to_owned(), "r-2".to_owned()];
        let configure = Asked::Configure(Ipv4Addr::new(1, 2, 3, 4), names, file);
        let lost = Asked::Lost {
            protocol: "o".to_owned(),
            neighbor: "fe80::2".parse().unwrap(),
            interface: 3,
        };
        for asked in [
            tell(Some(told)),
            tell(Some(own)),
            tell(Some(of)),
            tell(None),
            lost,
            configure,
            Asked::Undo,
        ] {
            assert_eq!(asked.to_string().parse(), Ok(asked));
        }
    }

    #[test]
    fn what_is_no_line_is_refused() {
        for line in [
            "",
            "done now",
            "route",
            "route o 10.0.0.0/8 X 1 2 3 4.4.4.4",
            "route o 10.0.0.0/8 I 1 2 3 4.4.4.4 10.0.0.1",
            "route o 10.0.0.0/8 I 1 2 3 4.4.4.4 x%1",
            "route o 10.0.0.0/8 I 1 2 3 4.4.4.4 %1*x",
            "gone o 10.0.0.0/8 x",
            "babel b 10.0.0.0/8 1 xyz 3 fe80::1 fe80::1%3",
            "babel b 10.0.0.0/8 1 2 3 fe80::1 %3",
            "babel b 10.0.0.0/8 1 2 3 10.0.0.1 fe80::1%3",
            "unreachable b 10.0.0.0/8 1",
            "watch o 10.0.0.1",
            "watch o 10.0.0.1-10.0.0.2",
            "watch o 10.0.0.1-x%3",
        ] {
            assert!(line.parse::<Said>().is_err(), "{line}");
        }
        for line in [
            "",
            "tell o 10.0.0.0/8 2 1",
            "forget o x",
            "tell o 10.0.0.0/8 2 1 0 12/x",
            "tell o 10.0.0.0/8 2 1 0 12/70000",
            "say o 10.0.0.0/8",
            "lost o",
            "lost o %3",
        ] {
            assert!(line.parse::<Asked>().is_err(), "{line}");
        }
    }
}
