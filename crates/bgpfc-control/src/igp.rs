//! What bgpfcd and the `bgpfc-igpd` that it has started for the `ospf` protocols of a file in
//! BIRD's language say to each other (`docs/bird.md`): a line of text for each thing, over a
//! pair of sockets. The routes come to bgpfcd, whose table is the one that there is, and what
//! OSPF is to tell of others goes back.
//!
//! ```
//! use bgpfc_control::igp::{Path, Said};
//!
//! let line = "route ospf1 10.0.0.0/8 E2 20 10000 7 192.0.2.1 10.1.1.2%3 %4";
//! let Ok(Said::Route { path: Some(path), .. }) = line.parse() else { panic!() };
//! assert_eq!((path.cost, path.hops.len()), (20, 2));
//! ```

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use bgpfc_wire::prefix::Prefix;

/// What kind of a path a route of OSPF is, the best first (RFC 2328 §11).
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
}

const KINDS: [(Kind, &str); 4] = [
    (Kind::Intra, "I"),
    (Kind::Inter, "IA"),
    (Kind::External1, "E1"),
    (Kind::External2, "E2"),
];

/// One way that a route goes: the neighbor, if it is to none of our own networks, and the
/// number of the interface.
pub type Way = (Option<IpAddr>, u32);

/// A route of OSPF.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    /// What kind of a path it is.
    pub kind: Kind,
    /// What it costs inside, with a metric of the first type.
    pub cost: u32,
    /// A metric of the second type.
    pub external: u32,
    /// The tag of a route from outside.
    pub tag: u32,
    /// The router that tells of it.
    pub router: Ipv4Addr,
    /// Where it goes.
    pub hops: Vec<Way>,
}

/// What OSPF tells others of a route that is not its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Told {
    /// Whether the metric is of the second type.
    pub type_2: bool,
    /// The metric.
    pub metric: u32,
    /// The tag.
    pub tag: u32,
    /// Where the route goes itself, if it is to a neighbor.
    pub via: Option<Way>,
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
    /// Whether a protocol has a neighbor that knows all that it does.
    Neighbors {
        /// The name of the protocol.
        protocol: String,
        /// Whether there is one.
        any: bool,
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
    /// Run the file of this name, with this router ID.
    Configure(Ipv4Addr, String),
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
                p.hops.iter().try_for_each(|way| write_way(f, way))
            }
            Said::Neighbors { protocol, any } => {
                write!(
                    f,
                    "neighbors {protocol} {}",
                    if *any { "yes" } else { "no" }
                )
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
                let kind = if t.type_2 { 2 } else { 1 };
                write!(f, "tell {protocol} {prefix} {kind} {} {}", t.metric, t.tag)?;
                t.via.iter().try_for_each(|way| write_way(f, way))
            }
            Asked::Configure(router, file) => write!(f, "configure {router} {file}"),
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

    /// The next way, if there is one.
    fn way(&mut self) -> Result<Option<Way>, Unread> {
        let Some(way) = self.1.next() else {
            return Ok(None);
        };
        let (gateway, interface) = way.split_once('%').ok_or_else(|| self.unread())?;
        let gateway = match gateway {
            "" => None,
            a => Some(a.parse().map_err(|_| self.unread())?),
        };
        let interface = interface.parse().map_err(|_| self.unread())?;
        Ok(Some((gateway, interface)))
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
                while let Some(way) = words.way()? {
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
            let file: Vec<&str> = words.1.collect();
            return Ok(Asked::Configure(router, file.join(" ")));
        }
        if what == "undo" {
            return words.end(Asked::Undo);
        }
        let protocol = words.word()?.to_owned();
        let prefix = words.read()?;
        let told = match what {
            "forget" => None,
            "tell" => Some(Told {
                type_2: words.read::<u8>()? == 2,
                metric: words.read()?,
                tag: words.read()?,
                via: words.way()?,
            }),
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
            router: Ipv4Addr::new(192, 0, 2, 1),
            hops: vec![(Some("fe80::1".parse().unwrap()), 3), (None, 4)],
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
        for said in [route(Some(path)), route(None), neighbors, Said::Done] {
            assert_eq!(said.to_string().parse(), Ok(said));
        }
        let tell = |told| Asked::Tell {
            protocol: "o".to_owned(),
            prefix: "0.0.0.0/0".parse().unwrap(),
            told,
        };
        let told = Told {
            type_2: true,
            metric: 10_000,
            tag: 0,
            via: Some((Some("10.0.0.1".parse().unwrap()), 7)),
        };
        let file = "/etc/a name/bird.conf".to_owned();
        let configure = Asked::Configure(Ipv4Addr::new(1, 2, 3, 4), file);
        for asked in [tell(Some(told)), tell(None), configure, Asked::Undo] {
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
            "gone o 10.0.0.0/8 x",
        ] {
            assert!(line.parse::<Said>().is_err(), "{line}");
        }
        for line in [
            "",
            "tell o 10.0.0.0/8 2 1",
            "forget o x",
            "say o 10.0.0.0/8",
        ] {
            assert!(line.parse::<Asked>().is_err(), "{line}");
        }
    }
}
