//! A configuration in BIRD's language as it stands: what is in the file, option by
//! option, with nothing said yet of whether it can be run ([`super::lower`]).
//!
//! After the chapters "Configuration" and "Protocols" of the manual of BIRD 3.4.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use bgpfc_filter::parse::{Read, Symbol};
use bgpfc_filter::{At, Filter, Net, Parser, Token, Value};
use bgpfc_wire::prefix::Prefix;

use super::babel::Babel;
use super::bgp::Bgp;
use super::labels::{Domain, L3vpn, OfLabels};
use super::ospf::Ospf;
use super::others::{Bfd, Bmp, Direct, Kernel, Mrt, Pipe, Rpki, Static};
use super::radv::Radv;
use super::rip::Rip;
use super::{Interface, TimeFormat, Times};
use crate::ast::{Dumps, MOST_THREADS};

/// What is said to be so more than once, and what of it counts, is as in the file: the last.
#[derive(Clone, Debug, Default)]
pub(super) struct File {
    /// `router id`.
    pub(super) router_id: Option<u32>,
    /// `router id from`.
    pub(super) router_id_from: Option<(At, Vec<Interface>)>,
    pub(super) times: Times,
    /// `hostname`.
    pub(super) hostname: Option<Arc<str>>,
    /// `graceful restart wait`, in seconds.
    pub(super) restart_wait: Option<u32>,
    /// `log`.
    pub(super) logs: Vec<Log>,
    /// `debug protocols` and so on: whether any asks for more than nothing.
    pub(super) debug: bool,
    /// `mrtdump "file"`, and `mrtdump protocols`.
    pub(super) mrtdump: Option<(At, Arc<str>)>,
    /// Those of the protocols whose messages are to be dumped by default.
    pub(super) mrtdump_all: Dumps,
    /// `threads`, of the file or of a group of them: the most that one says.
    pub(super) threads: Option<std::num::NonZeroU16>,
    /// The tables, by name, with their kind.
    pub(super) tables: Vec<Table>,
    /// Those that there are, in the order in which BIRD comes to have them: `master4` and
    /// `master6` once something is about routes of their kind.
    pub(super) created: Vec<Arc<str>>,
    /// `mpls domain`.
    pub(super) domains: Vec<Domain>,
    /// The protocols, templates among them.
    pub(super) protocols: Vec<Protocol>,
    /// `cli "path" { ... }`.
    pub(super) sockets: Vec<(Arc<str>, bool)>,
    /// What stands there and does nothing here, with why.
    pub(super) notes: Vec<(At, String)>,
}

/// `log`.
#[derive(Clone, Debug)]
pub(super) struct Log {
    pub(super) at: At,
    /// Where to.
    pub(super) to: LogTo,
    /// The classes, by name; empty for all.
    pub(super) classes: Vec<String>,
}

/// Where a log goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum LogTo {
    Stderr,
    /// Under this name.
    Syslog(Arc<str>),
    /// With how many octets it may have, and what it is renamed to then.
    File(Arc<str>, Option<(u32, Arc<str>)>),
    /// A file of a fixed size, written over from the beginning again.
    Fixed(Arc<str>),
    Udp,
}

/// A routing table.
#[derive(Clone, Debug)]
pub(super) struct Table {
    pub(super) name: Arc<str>,
    /// The number of its kind among the names of `NET_...`.
    pub(super) kind: u8,
}

/// `protocol` or `template`.
#[derive(Clone, Debug)]
pub(super) struct Protocol {
    pub(super) at: At,
    pub(super) name: Arc<str>,
    pub(super) is_template: bool,
    pub(super) disabled: bool,
    pub(super) description: Option<Arc<str>>,
    /// `hostname`, in the place of the one of the file.
    pub(super) hostname: Option<Arc<str>>,
    pub(super) router_id: Option<u32>,
    pub(super) vrf: Option<Arc<str>>,
    /// `mrtdump`, if it is said.
    pub(super) mrtdump: Option<Dumps>,
    pub(super) channels: Vec<Channel>,
    pub(super) kind: Kind,
}

/// What of it depends on the protocol.
#[derive(Clone, Debug)]
pub(super) enum Kind {
    Bgp(Box<Bgp>),
    Static(Static),
    Kernel(Kernel),
    Device,
    Direct(Direct),
    Rpki(Rpki),
    Bfd(Bfd),
    Mrt(Mrt),
    Bmp(Bmp),
    Pipe(Pipe),
    Ospf(Box<Ospf>),
    L3vpn(L3vpn),
    Rip(Rip),
    Radv(Box<Radv>),
    Babel(Babel),
}

impl Kind {
    /// What a protocol without a name is called, before its number.
    fn word(&self) -> &'static str {
        match self {
            Kind::Bgp(_) => "bgp",
            Kind::Static(_) => "static",
            Kind::Kernel(_) => "kernel",
            Kind::Device => "device",
            Kind::Direct(_) => "direct",
            Kind::Rpki(_) => "rpki",
            Kind::Bfd(_) => "bfd",
            Kind::Mrt(_) => "mrt",
            Kind::Bmp(_) => "bmp",
            Kind::Pipe(_) => "pipe",
            Kind::Ospf(_) => "ospf",
            Kind::L3vpn(_) => "l3vpn",
            Kind::Rip(_) => "rip",
            Kind::Radv(_) => "radv",
            Kind::Babel(_) => "babel",
        }
    }
}

/// What a channel does with routes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Through {
    /// `all`.
    All,
    /// `none`.
    None,
    /// `filter` or `where`.
    Filter(Arc<Filter>),
}

/// `N action ...`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Limit {
    pub(super) most: u32,
    pub(super) action: LimitAction,
}

/// What happens at a limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LimitAction {
    Warn,
    Block,
    Restart,
    Disable,
}

/// A channel of a protocol.
#[derive(Clone, Debug)]
pub(super) struct Channel {
    pub(super) at: At,
    /// `ipv4`, `ipv6 mpls` and so on.
    pub(super) name: String,
    /// It is of the template alone so far.
    pub(super) inherited: bool,
    /// The table, if it is said.
    pub(super) table: Option<Arc<str>>,
    pub(super) preference: Option<u32>,
    pub(super) import: Option<Through>,
    pub(super) export: Option<Through>,
    pub(super) export_in: Option<Prefix>,
    pub(super) receive_limit: Option<Limit>,
    pub(super) import_limit: Option<Limit>,
    pub(super) export_limit: Option<Limit>,
    pub(super) keep_filtered: bool,
    pub(super) rpki_reload: bool,
    /// It has another table than the one that this is for: whether its routes come here through
    /// a `pipe`.
    pub(super) elsewhere: Option<bool>,
    /// Through how many.
    pub(super) pipes: usize,
    /// What a channel of BGP has besides.
    pub(super) bgp: super::bgp::OfChannel,
    /// And an `mpls` one.
    pub(super) labels: OfLabels,
}

/// A unit of time, and what a number of it is.
type Unit = (&'static str, fn(u64) -> Duration);

/// Reads the file.
pub(super) struct Reader<'p, 'a> {
    pub(super) p: &'p mut Parser<'a>,
    pub(super) file: File,
    /// How many protocols of each kind have got a number for a name.
    numbered: Vec<(&'static str, u32)>,
}

/// The kinds of tables and channels: the words, and their numbers among the names of
/// `NET_...`.
pub(super) const NETS: [(&str, u8); 14] = [
    ("ipv4", 1),
    ("ipv6", 2),
    ("vpn4", 3),
    ("vpn6", 4),
    ("roa4", 5),
    ("roa6", 6),
    ("flow4", 7),
    ("flow6", 8),
    ("ipv6 sadr", 9),
    ("eth", 10),
    ("mpls", 11),
    ("aspa", 12),
    ("evpn", 13),
    ("neighbor", 14),
];

/// The number of a kind of table.
pub(super) fn net(name: &str) -> Option<u8> {
    NETS.iter().find(|n| n.0 == name).map(|n| n.1)
}

/// The protocols of BIRD that there are none of here, with why.
const NOT_HERE: [(&str, &str); 5] = [
    ("aggregator", "bgpfc has no `aggregator` protocol"),
    (
        "evpn",
        "bgpfc passes EVPN routes on and has none of its own",
    ),
    (
        "bridge",
        "bgpfc has no `bridge` protocol and leaves the bridges of the kernel alone",
    ),
    ("perf", "bgpfc has no `perf` protocol"),
    ("snmp", "bgpfc has no `snmp` protocol"),
];

impl File {
    /// The tables that there are, in the order in which BIRD comes to have them, with their
    /// kinds.
    pub(super) fn created(&self) -> impl Iterator<Item = (Arc<str>, u8)> {
        self.created.iter().filter_map(|name| {
            let kind = self.tables.iter().find(|t| t.name == *name)?.kind;
            Some((Arc::clone(name), kind))
        })
    }
}

/// The tables that are there without being defined, with their kind.
const USUAL: [(&str, u8); 2] = [("master4", 1), ("master6", 2)];

impl<'p, 'a> Reader<'p, 'a> {
    pub(super) fn new(p: &'p mut Parser<'a>) -> Reader<'p, 'a> {
        let mut file = File::default();
        // They are there without being defined.
        for (name, kind) in USUAL {
            p.symbols.define(name, Symbol::Table(kind));
            file.tables.push(Table {
                name: name.into(),
                kind,
            });
        }
        Reader {
            p,
            file,
            numbered: Vec::new(),
        }
    }

    /// Whether the next words are those of `phrase`, which are then taken.
    pub(super) fn phrase(&mut self, phrase: &str) -> Read<bool> {
        let mut words = 0;
        for (i, word) in phrase.split(' ').enumerate() {
            if !matches!(self.p.words.peek_at(i)?, Token::Word(w) if w == word) {
                return Ok(false);
            }
            words += 1;
        }
        for _ in 0..words {
            self.p.words.take()?;
        }
        Ok(true)
    }

    /// The first of `phrases` that comes next.
    pub(super) fn one_of<T: Copy>(&mut self, phrases: &[(&str, T)]) -> Read<Option<T>> {
        for (phrase, meaning) in phrases {
            if self.phrase(phrase)? {
                return Ok(Some(*meaning));
            }
        }
        Ok(None)
    }

    /// A switch: on without a word.
    pub(super) fn switch(&mut self) -> Read<bool> {
        let words = [
            ("on", true),
            ("yes", true),
            ("true", true),
            ("off", false),
            ("no", false),
            ("false", false),
        ];
        if let Some(on) = self.one_of(&words)? {
            return Ok(on);
        }
        if matches!(self.p.words.peek()?, Token::Sign(";" | "}")) {
            return Ok(true);
        }
        match self.p.value()? {
            Value::Bool(b) => Ok(b),
            Value::Int(n) => Ok(n != 0),
            _ => Err(self.p.wrong("Boolean expression expected")),
        }
    }

    /// A number with `s`, `ms` or `us` after it.
    pub(super) fn time(&mut self) -> Read<Duration> {
        let n = u64::from(self.p.number()?);
        let units: [Unit; 3] = [
            ("s", Duration::from_secs),
            ("ms", Duration::from_millis),
            ("us", Duration::from_micros),
        ];
        match self.one_of(&units)? {
            Some(unit) => Ok(unit(n)),
            None => Err(self.p.words.unexpected("S or MS or US")?),
        }
    }

    /// An address.
    pub(super) fn address(&mut self) -> Read<IpAddr> {
        match self.p.value()? {
            Value::Ip(a) => Ok(a),
            _ => Err(self.p.wrong("IP address constant expected")),
        }
    }

    /// A router ID: a number or an address.
    pub(super) fn id(&mut self) -> Read<u32> {
        match self.p.value()? {
            Value::Int(n) | Value::Quad(n) => Ok(n),
            Value::Ip(IpAddr::V4(a)) => Ok(a.to_bits()),
            _ => Err(self.p.wrong("Number or IPv4 address constant expected")),
        }
    }

    /// `-"mask" prefix, ...`
    pub(super) fn interfaces(&mut self) -> Read<Vec<Interface>> {
        let mut all = Vec::new();
        loop {
            let takes = !self.p.words.sign("-")?;
            let mut one = Interface {
                takes,
                mask: None,
                prefix: None,
            };
            loop {
                match self.p.value()? {
                    Value::Text(t) if one.mask.is_none() && one.prefix.is_none() => {
                        one.mask = Some(t);
                        let more = matches!(self.p.words.peek()?, Token::Ip4(_) | Token::Ip6(_));
                        if more {
                            continue;
                        }
                    }
                    Value::Ip(a) => one.prefix = Some(Prefix::host(a)),
                    Value::Net(Net::Ip(p)) => one.prefix = Some(p),
                    _ => return Err(self.p.wrong("String or IP address/prefix expected")),
                }
                break;
            }
            all.push(one);
            if !self.p.words.sign(",")? {
                return Ok(all);
            }
        }
    }

    /// The whole file.
    pub(super) fn read(mut self) -> Read<File> {
        loop {
            match self.p.words.peek()? {
                Token::End => return Ok(self.file),
                Token::Sign(";") => {
                    self.p.words.take()?;
                }
                Token::Word(_) => self.statement()?,
                _ => return Err(self.p.words.unexpected("")?),
            }
        }
    }

    fn statement(&mut self) -> Read<()> {
        type Do<'p, 'a> = fn(&mut Reader<'p, 'a>) -> Read<()>;
        let statements: [(&str, Do<'p, 'a>); 25] = [
            ("define", |r| r.p.definition()),
            ("function", |r| r.p.function()),
            ("filter stacks", |r| {
                r.p.number()?;
                r.p.number()?;
                r.idle("the stacks of filters are as large as they need to be")
            }),
            ("filter", |r| r.p.filter()),
            ("attribute", |r| r.p.attribute()),
            ("eval", |r| r.p.term().map(|_| ())),
            ("protocol", |r| r.protocol(false)),
            ("template", |r| r.protocol(true)),
            ("router id from", |r| {
                let at = r.p.words.last().clone();
                r.file.router_id_from = Some((at, r.interfaces()?));
                r.p.words.expect(";")
            }),
            ("router id", |r| {
                r.file.router_id = Some(r.id()?);
                r.p.words.expect(";")
            }),
            ("hostname", |r| {
                r.file.hostname = Some(r.p.text()?);
                r.p.words.expect(";")
            }),
            ("graceful restart wait", |r| {
                r.file.restart_wait = Some(r.p.number()?);
                r.p.words.expect(";")
            }),
            ("log", Self::log),
            ("timeformat", Self::time_format),
            ("mrtdump protocols", |r| {
                r.file.mrtdump_all = r.dumps()?;
                r.p.words.expect(";")
            }),
            ("mrtdump", |r| {
                let at = r.p.words.last().clone();
                r.file.mrtdump = Some((at, r.p.text()?));
                r.p.words.expect(";")
            }),
            ("cli", Self::socket),
            ("thread group", Self::thread_group),
            ("threads", |r| {
                r.count_threads()?;
                Ok(())
            }),
            ("watchdog warning", |r| {
                r.time()?;
                r.idle("bgpfcd has no watchdog")
            }),
            ("watchdog timeout", |r| {
                r.time()?;
                r.idle("bgpfcd has no watchdog")
            }),
            ("debug latency limit", |r| {
                r.time()?;
                r.idle("bgpfcd does not log latency")
            }),
            ("debug", Self::debug),
            ("mpls domain", Self::domain),
            ("snmp", |r| Err(r.p.wrong("bgpfc has no SNMP"))),
        ];
        for (phrase, read) in statements {
            if self.phrase(phrase)? {
                return read(self);
            }
        }
        self.table()
    }

    /// Say that what was just read does nothing here.
    pub(super) fn note(&mut self, why: &str) {
        self.file
            .notes
            .push((self.p.words.last().clone(), why.to_owned()));
    }

    /// The same, at the end of a statement of its own.
    fn idle(&mut self, why: &str) -> Read<()> {
        self.note(why);
        self.p.words.expect(";")
    }

    /// `all`, `off` or `{ word, ... }`: whether there is any.
    pub(super) fn mask(&mut self, words: &[&str]) -> Read<bool> {
        if let Some(on) = self.one_of(&[("all", true), ("off", false)])? {
            return Ok(on);
        }
        self.p.words.expect("{")?;
        loop {
            let name = self.p.name()?;
            if !words.contains(&name.as_str()) {
                return Err(self.p.wrong(format!("syntax error, unexpected {name}")));
            }
            if self.p.words.sign("}")? {
                return Ok(true);
            }
            self.p.words.expect(",")?;
        }
    }

    /// After `mrtdump`: which of the two it is about.
    fn dumps(&mut self) -> Read<Dumps> {
        if let Some(on) = self.one_of(&[("all", true), ("off", false)])? {
            return Ok(Dumps {
                states: on,
                messages: on,
            });
        }
        let mut found = Dumps::default();
        self.p.words.expect("{")?;
        loop {
            match self.one_of(&[("states", true), ("messages", false)])? {
                Some(true) => found.states = true,
                Some(false) => found.messages = true,
                None => return Err(self.p.words.unexpected("STATES or MESSAGES")?),
            }
            if self.p.words.sign("}")? {
                return Ok(found);
            }
            self.p.words.expect(",")?;
        }
    }

    /// What `debug` may ask for.
    pub(super) const DEBUG: [&'static str; 6] = [
        "states",
        "routes",
        "filters",
        "interfaces",
        "events",
        "packets",
    ];

    fn debug(&mut self) -> Read<()> {
        if self.phrase("commands")? {
            self.p.number()?;
            return self.p.words.expect(";");
        }
        let latency = [
            "ping",
            "wakeup",
            "sockets",
            "scheduling",
            "allocator",
            "events",
            "timers",
        ];
        if self.phrase("latency")? {
            self.mask(&latency)?;
            return self.idle("bgpfcd does not log latency");
        }
        let of = [
            ("protocols", ()),
            ("channels", ()),
            ("tables", ()),
            ("show route", ()),
        ];
        if self.one_of(&of)?.is_none() {
            return Err(self.p.words.unexpected("PROTOCOLS or CHANNELS or TABLES")?);
        }
        self.file.debug |= self.mask(&Self::DEBUG)?;
        self.p.words.expect(";")
    }

    fn log(&mut self) -> Read<()> {
        let at = self.p.words.last().clone();
        let to = if self.phrase("stderr")? {
            LogTo::Stderr
        } else if self.phrase("syslog")? {
            let name = if self.phrase("name")? {
                self.p.text()?
            } else {
                "bird".into()
            };
            LogTo::Syslog(name)
        } else if self.phrase("udp")? {
            self.p.value()?;
            if self.phrase("port")? {
                self.p.number()?;
            }
            LogTo::Udp
        } else if self.phrase("fixed")? {
            let file = self.p.text()?;
            self.p.number()?;
            LogTo::Fixed(file)
        } else {
            let file = self.p.text()?;
            let mut limit = None;
            if matches!(self.p.words.peek()?, Token::Number(_)) {
                let most = self.p.number()?;
                if most < 16384 {
                    return Err(self
                        .p
                        .wrong("Log file size limit too low, must be at least 16384."));
                }
                limit = Some((most, self.p.text()?));
            }
            LogTo::File(file, limit)
        };
        let mut classes = Vec::new();
        if !self.phrase("all")? {
            self.p.words.expect("{")?;
            loop {
                let name = self.p.name()?;
                let known = [
                    "debug", "trace", "info", "remote", "warning", "error", "auth", "fatal", "bug",
                ];
                if !known.contains(&name.as_str()) {
                    return Err(self.p.wrong(format!("syntax error, unexpected {name}")));
                }
                classes.push(name);
                if self.p.words.sign("}")? {
                    break;
                }
                self.p.words.expect(",")?;
            }
        }
        self.file.logs.push(Log { at, to, classes });
        self.p.words.expect(";")
    }

    fn time_format(&mut self) -> Read<()> {
        let which = [
            ("route", 'r'),
            ("protocol", 'p'),
            ("base", 'b'),
            ("log", 'l'),
        ];
        let Some(which) = self.one_of(&which)? else {
            return Err(self
                .p
                .words
                .unexpected("ROUTE or PROTOCOL or BASE or LOG")?);
        };
        let isos = [
            ("iso short ms", (false, 3)),
            ("iso short us", (false, 6)),
            ("iso short", (false, 0)),
            ("iso long ms", (true, 3)),
            ("iso long us", (true, 6)),
            ("iso long", (true, 0)),
        ];
        let format = if let Some((long, digits)) = self.one_of(&isos)? {
            TimeFormat::Iso { long, digits }
        } else {
            let format = self.p.text()?;
            let limit = match self.p.words.peek()? {
                Token::Number(_) => Some((self.p.number()?, self.p.text()?)),
                _ => None,
            };
            TimeFormat::Own { format, limit }
        };
        let times = &mut self.file.times;
        match which {
            'r' => times.route = Some(format),
            'p' => times.protocol = Some(format),
            'b' => times.base = Some(format),
            _ => return self.idle("bgpfcd's log has times in its own way"),
        }
        self.p.words.expect(";")
    }

    fn socket(&mut self) -> Read<()> {
        let path = self.p.text()?;
        let mut restricted = false;
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                if self.phrase("restrict")? {
                    restricted = true;
                } else if self.phrase("v2 attributes")? {
                    self.note("attributes are as BIRD 3 has them");
                } else {
                    return Err(self.p.words.unexpected("RESTRICT or V2")?);
                }
                self.p.words.expect(";")?;
            }
        }
        self.file.sockets.push((path, restricted));
        self.p.words.expect(";")
    }

    /// How many threads there may be. Those of neighbors are not among them: each has one.
    fn count_threads(&mut self) -> Read<()> {
        let n = self.p.number()?;
        if n < 1 {
            return Err(self.p.wrong("Number of threads must be at least one."));
        }
        let n = u16::try_from(n).ok().and_then(std::num::NonZeroU16::new);
        let n = n.unwrap_or(MOST_THREADS).min(MOST_THREADS);
        self.file.threads = self.file.threads.max(Some(n));
        Ok(())
    }

    fn thread_group(&mut self) -> Read<()> {
        let name = self.p.name()?;
        self.p.define(&name, Symbol::Other("thread group"))?;
        self.note("bgpfcd has one group of threads, with as many as any has here");
        if !self.p.words.sign("{")? {
            return Ok(());
        }
        while !self.p.words.sign("}")? {
            let times = ["max time", "min time", "max latency", "wakeup time"].map(|t| (t, ()));
            if self.one_of(&times)?.is_some() {
                self.time()?;
            } else if self.phrase("threads")? {
                self.count_threads()?;
            } else if self.phrase("default")? {
                self.switch()?;
            } else {
                return Err(self.p.words.unexpected("an option of a thread group")?);
            }
            self.p.words.expect(";")?;
        }
        Ok(())
    }

    /// The kind of table or channel that comes next.
    pub(super) fn net_kind(&mut self) -> Read<Option<(&'static str, u8)>> {
        // `ipv6 sadr` before `ipv6`.
        for (name, kind) in NETS.iter().rev() {
            if *name == "ipv6" && self.phrase("ipv6 sadr")? {
                return Ok(Some(("ipv6 sadr", 9)));
            }
            if self.phrase(name)? {
                return Ok(Some((name, *kind)));
            }
        }
        Ok(None)
    }

    fn table(&mut self) -> Read<()> {
        let Some((_, kind)) = self.net_kind()? else {
            return Err(self.p.words.unexpected("")?);
        };
        if !self.phrase("table")? {
            return Err(self.p.words.unexpected("TABLE")?);
        }
        let name: Arc<str> = self.p.name()?.into();
        if !matches!(&*name, "master4" | "master6") {
            self.p.define(&name, Symbol::Table(kind))?;
        } else if self.p.symbols.get(&name) != Some(&Symbol::Table(kind)) {
            return Err(self
                .p
                .wrong("Incompatible type of a table that is there already"));
        }
        self.phrase("sorted")?;
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                self.table_option()?;
                self.p.words.expect(";")?;
            }
        }
        self.file.tables.retain(|t| t.name != name);
        self.created(&name);
        self.file.tables.push(Table { name, kind });
        Ok(())
    }

    /// There is a table `name` now.
    fn created(&mut self, name: &str) {
        if !self.file.created.iter().any(|t| **t == *name) {
            self.file.created.push(name.into());
        }
    }

    /// The table that is there for each kind without being defined, if it is of any use.
    fn created_for(&mut self, kind: u8) {
        if let Some((name, _)) = USUAL.iter().find(|t| t.1 == kind) {
            self.created(name);
        }
    }

    fn table_option(&mut self) -> Read<()> {
        let two_times = [
            ("export settle time", ()),
            ("route refresh export settle time", ()),
            ("digest settle time", ()),
        ];
        if self.phrase("sorted")? {
            // Which of the best routes come first is seen in no answer of bgpfcd's.
            self.switch()?;
        } else if self.phrase("debug")? {
            self.file.debug |= self.mask(&Self::DEBUG)?;
        } else if self.phrase("trie")? {
            self.switch()?;
        } else if self.phrase("gc threshold")? {
            self.p.number()?;
        } else if self.phrase("gc period")? {
            self.time()?;
        } else if self.phrase("cork threshold")? {
            self.p.number()?;
            self.p.number()?;
        } else if self.one_of(&two_times)?.is_some() {
            self.time()?;
            self.time()?;
        } else if self.phrase("thread group")? {
            self.p.name()?;
        } else {
            return Err(self.p.words.unexpected("an option of a table")?);
        }
        Ok(())
    }

    /// After `protocol` or `template`.
    fn protocol(&mut self, is_template: bool) -> Read<()> {
        let at = self.p.words.last().clone();
        let word = self.p.name()?;
        let new: Option<Kind> = match word.as_str() {
            "bgp" => Some(Kind::Bgp(Box::default())),
            "static" => Some(Kind::Static(Static::default())),
            "kernel" => Some(Kind::Kernel(Kernel::default())),
            "device" => Some(Kind::Device),
            "direct" => Some(Kind::Direct(Direct::default())),
            "rpki" => Some(Kind::Rpki(Rpki::default())),
            "bfd" => Some(Kind::Bfd(Bfd::default())),
            "mrt" => Some(Kind::Mrt(Mrt::default())),
            "bmp" => Some(Kind::Bmp(Bmp::default())),
            "pipe" => Some(Kind::Pipe(Pipe::default())),
            "babel" => Some(Kind::Babel(Babel::default())),
            "ospf" => {
                let is_v3 = self.phrase("v3")?;
                if !is_v3 {
                    self.phrase("v2")?;
                }
                Some(Kind::Ospf(Box::new(Ospf::new(is_v3))))
            }
            "l3vpn" => Some(Kind::L3vpn(L3vpn::default())),
            "radv" => Some(Kind::Radv(Box::default())),
            "rip" => Some(Kind::Rip(Rip::new(self.phrase("ng")?))),
            _ => None,
        };
        let Some(kind) = new else {
            let why = NOT_HERE.iter().find(|n| n.0 == word);
            return Err(self.p.wrong(match why {
                Some(n) => n.1.to_owned(),
                None => format!("syntax error, unexpected {word}"),
            }));
        };
        let mut from = self.phrase("from")?;
        let name = if from || matches!(self.p.words.peek()?, Token::Sign("{")) {
            None
        } else {
            Some(self.p.name()?)
        };
        from = from || self.phrase("from")?;
        let name: Arc<str> = match name {
            Some(n) => n.into(),
            None => self.free_name(kind.word()).into(),
        };
        self.p.define(
            &name,
            if is_template {
                Symbol::Template
            } else {
                Symbol::Protocol
            },
        )?;
        let mut made = Protocol {
            at,
            name: Arc::clone(&name),
            is_template,
            disabled: false,
            description: None,
            hostname: None,
            router_id: None,
            vrf: None,
            mrtdump: None,
            channels: Vec::new(),
            kind,
        };
        if from {
            let of = self.p.name()?;
            let of = self.file.protocols.iter().find(|p| *p.name == *of);
            let same = |a: &Kind, b: &Kind| std::mem::discriminant(a) == std::mem::discriminant(b);
            match of {
                Some(of) if same(&of.kind, &made.kind) => {
                    made = Protocol {
                        at: made.at,
                        name: made.name,
                        is_template,
                        ..of.clone()
                    };
                    for c in &mut made.channels {
                        c.inherited = true;
                    }
                }
                Some(_) => {
                    return Err(self
                        .p
                        .wrong("Can't copy configuration from a different protocol type"));
                }
                None => return Err(self.p.wrong("Template or protocol name expected")),
            }
        }
        self.p.words.expect("{")?;
        while !self.p.words.sign("}")? {
            if self.p.words.sign(";")? {
                continue;
            }
            self.option(&mut made)?;
        }
        self.ends(&made)?;
        self.file.protocols.push(made);
        Ok(())
    }

    /// What is to be seen to once a protocol is read.
    fn ends(&mut self, made: &Protocol) -> Read<()> {
        match &made.kind {
            Kind::Pipe(p) => self.pipe_is_whole(p)?,
            Kind::L3vpn(l) if !made.is_template => self.l3vpn_is_whole(l, &made.channels)?,
            // It looks for next hops of both kinds.
            Kind::Static(_) if !made.is_template => USUAL.iter().for_each(|t| self.created(t.0)),
            Kind::Ospf(o) if o.is_empty() && !made.is_template => {
                return Err(self.p.wrong("No configured areas in OSPF"));
            }
            _ => {}
        }
        Ok(())
    }

    fn free_name(&mut self, word: &'static str) -> String {
        let at = self.numbered.iter().position(|n| n.0 == word);
        let at = at.unwrap_or_else(|| {
            self.numbered.push((word, 0));
            self.numbered.len() - 1
        });
        loop {
            self.numbered[at].1 += 1;
            let name = format!("{word}{}", self.numbered[at].1);
            if self.p.symbols.get(&name).is_none() {
                return name;
            }
        }
    }

    /// One option of a protocol, with the semicolon after it.
    fn option(&mut self, of: &mut Protocol) -> Read<()> {
        if self.common_option(of)? {
            return self.p.words.expect(";");
        }
        // It has channels among its options.
        let Protocol { kind, channels, .. } = of;
        match kind {
            Kind::Bgp(b) => self.bgp_option(b, channels)?,
            Kind::Static(s) => self.static_option(s, channels)?,
            Kind::Kernel(k) => self.kernel_option(k, channels)?,
            Kind::Device => self.device_option()?,
            Kind::Direct(d) => self.direct_option(d, channels)?,
            Kind::Rpki(r) => self.rpki_option(r, channels)?,
            Kind::Bfd(b) => self.bfd_option(b)?,
            Kind::Mrt(m) => self.mrt_option(m)?,
            Kind::Bmp(b) => self.bmp_option(b)?,
            Kind::Pipe(p) => self.pipe_option(p)?,
            Kind::Ospf(o) => self.ospf_option(o, channels)?,
            Kind::L3vpn(l) => self.l3vpn_option(l, channels)?,
            Kind::Rip(r) => self.rip_option(r, channels)?,
            Kind::Radv(r) => self.radv_option(r, channels)?,
            Kind::Babel(b) => self.babel_option(b, channels)?,
        }
        self.p.words.expect(";")
    }

    fn common_option(&mut self, of: &mut Protocol) -> Read<bool> {
        if self.phrase("disabled")? {
            of.disabled = self.switch()?;
        } else if self.phrase("restart time")? {
            self.time()?;
            self.note("a neighbor that keeps failing waits longer each time");
        } else if self.phrase("debug")? {
            self.file.debug |= self.mask(&Self::DEBUG)?;
        } else if self.phrase("mrtdump")? {
            of.mrtdump = Some(self.dumps()?);
        } else if self.phrase("router id")? {
            of.router_id = Some(self.id()?);
        } else if self.phrase("hostname")? {
            of.hostname = Some(self.p.text()?);
        } else if self.phrase("description")? {
            of.description = Some(self.p.text()?);
        } else if self.phrase("vrf default")? {
            of.vrf = None;
        } else if self.phrase("vrf")? {
            of.vrf = Some(self.p.text()?);
        } else if self.phrase("thread group")? {
            self.p.name()?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    /// The channel of a protocol that has them for tables of any kind, if one comes next.
    pub(super) fn channel(&mut self, channels: &mut Vec<Channel>) -> Read<bool> {
        let Some((name, kind)) = self.net_kind()? else {
            return Ok(false);
        };
        self.named_channel(name, kind, channels, false)?;
        Ok(true)
    }

    /// The channel `name`, whose name was just taken.
    pub(super) fn named_channel(
        &mut self,
        name: &str,
        kind: u8,
        channels: &mut Vec<Channel>,
        is_bgp: bool,
    ) -> Read<()> {
        self.created_for(kind);
        let at = self.p.words.last().clone();
        let found = channels.iter().position(|c| c.name == name);
        if found.is_some_and(|n| !channels[n].inherited) {
            return Err(self.p.wrong(format!("Multiple {name} channels")));
        }
        let n = found.unwrap_or_else(|| {
            channels.push(Channel::new(at.clone(), name.to_owned()));
            channels.len() - 1
        });
        let c = &mut channels[n];
        c.at = at;
        c.inherited = false;
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                if self.p.words.sign(";")? {
                    continue;
                }
                let known = self.channel_option(c, kind)? || kind == 11 && self.label_option(c)?;
                if !known && (!is_bgp || !self.bgp_channel_option(c)?) {
                    return Err(self.p.words.unexpected("an option of a channel")?);
                }
                self.p.words.expect(";")?;
            }
        }
        if c.table.is_none() && !self.file.tables.iter().any(|t| t.kind == kind) {
            return Err(self.p.wrong("Routing table not specified"));
        }
        Ok(())
    }

    /// The name of a table of `kind`, or of any kind for 0.
    pub(super) fn table_name(&mut self, kind: u8) -> Read<Arc<str>> {
        let name = self.p.name()?;
        match self.p.symbols.get(&name) {
            Some(Symbol::Table(k)) if kind == 0 || *k == kind => {
                self.created(&name);
                Ok(name.into())
            }
            Some(Symbol::Table(_)) => Err(self.p.wrong("Incompatible table type")),
            _ => Err(self.p.wrong(format!("{name}: no such table"))),
        }
    }

    pub(super) fn through(&mut self) -> Read<Option<Through>> {
        Ok(Some(if self.phrase("all")? {
            Through::All
        } else if self.phrase("none")? {
            Through::None
        } else if self.phrase("filter")? {
            Through::Filter(self.p.a_filter()?)
        } else if self.phrase("where")? {
            Through::Filter(self.p.condition()?)
        } else {
            return Ok(None);
        }))
    }

    pub(super) fn expect_through(&mut self) -> Read<Through> {
        match self.through()? {
            Some(t) => Ok(t),
            None => Err(self.p.words.unexpected("FILTER or WHERE or ALL or NONE")?),
        }
    }

    pub(super) fn limit(&mut self) -> Read<Option<Limit>> {
        if self.phrase("off")? {
            return Ok(None);
        }
        let most = self.p.number()?;
        let actions = [
            ("action warn", LimitAction::Warn),
            ("action block", LimitAction::Block),
            ("action restart", LimitAction::Restart),
            ("action disable", LimitAction::Disable),
        ];
        let action = self.one_of(&actions)?.unwrap_or(LimitAction::Disable);
        // Zero is none.
        Ok((most > 0).then_some(Limit { most, action }))
    }

    fn channel_option(&mut self, c: &mut Channel, kind: u8) -> Read<bool> {
        if self.phrase("table")? {
            c.table = Some(self.table_name(kind)?);
        } else if self.phrase("import limit")? {
            c.import_limit = self.limit()?;
        } else if self.phrase("receive limit")? {
            c.receive_limit = self.limit()?;
        } else if self.phrase("export limit")? {
            c.export_limit = self.limit()?;
        } else if self.phrase("export block")? {
            self.p.number()?;
        } else if self.phrase("import keep filtered")? {
            c.keep_filtered = self.switch()?;
        } else if self.phrase("rpki reload")? {
            c.rpki_reload = self.switch()?;
        } else if self.phrase("preference")? {
            let n = self.p.number()?;
            if n > 0xffff {
                return Err(self.p.wrong(format!("Value {n} out of range (0-65535)")));
            }
            c.preference = Some(n);
        } else if self.phrase("debug")? {
            self.file.debug |= self.mask(&Self::DEBUG)?;
        } else if self.phrase("export in")? {
            let Value::Net(Net::Ip(p)) = self.p.value()? else {
                return Err(self.p.wrong("IP prefix expected"));
            };
            c.export_in = Some(p);
            c.export = Some(self.expect_through()?);
        } else if matches!(self.p.words.peek()?, Token::Word(w) if w == "import" || w == "export") {
            // `import table` and `export table` are of BGP.
            if matches!(self.p.words.peek_at(1)?, Token::Word(w) if w == "table" || w == "settle") {
                return Ok(false);
            }
            let is_import = self.phrase("import")?;
            if !is_import {
                self.p.words.take()?;
                c.export_in = None;
            }
            let through = Some(self.expect_through()?);
            if is_import {
                c.import = through;
            } else {
                c.export = through;
            }
        } else {
            return Ok(false);
        }
        Ok(true)
    }
}

impl Channel {
    fn new(at: At, name: String) -> Channel {
        Channel {
            at,
            name,
            inherited: false,
            table: None,
            preference: None,
            import: None,
            export: None,
            export_in: None,
            receive_limit: None,
            import_limit: None,
            export_limit: None,
            keep_filtered: false,
            rpki_reload: true,
            elsewhere: None,
            pipes: 0,
            bgp: super::bgp::OfChannel::default(),
            labels: OfLabels::default(),
        }
    }
}

/// Whether the interface called `name`, with `addresses`, is one of `patterns`: the first
/// clause that it fits says.
pub(super) fn takes(patterns: &[Interface], name: &str) -> bool {
    let fits =
        |i: &&Interface| (i.mask.as_ref()).is_none_or(|m| bgpfc_filter::value::glob(m, name));
    patterns.iter().find(fits).is_some_and(|i| i.takes)
}

/// `n` as a router ID.
pub(super) fn dotted(n: u32) -> Ipv4Addr {
    Ipv4Addr::from_bits(n)
}
