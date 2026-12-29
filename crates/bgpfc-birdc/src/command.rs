//! The commands, read as BIRD's grammar has them: whole words, in small letters.

use std::net::IpAddr;
use std::sync::Arc;

use bgpfc_filter::tree::Expr;
use bgpfc_filter::value::glob;
use bgpfc_filter::{Filter, Net, Parser, Symbols, Type, Value};
use bgpfc_wire::prefix::Prefix;

use crate::words::{Token, Tokens};

/// Which protocols a command is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Protocols {
    /// All of them.
    All,
    /// The one with this name.
    Named(String),
    /// Those whose names are as this pattern says.
    Like(String),
}

impl Protocols {
    /// Whether that with this name is one.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        match self {
            Protocols::All => true,
            Protocols::Named(n) => n == name,
            Protocols::Like(pattern) => glob(pattern, name),
        }
    }
}

/// What `reload` does again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Import and export.
    Both,
    /// Import alone.
    In,
    /// Export alone.
    Out,
}

/// Which of the two `reload` it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reload {
    /// `reload filters`, and `reload` of BIRD 2: filters decide again.
    Filters {
        /// `partial`: only for the prefixes in this set.
        partial: Option<Expr>,
    },
    /// `reload bgp`: the neighbor is asked for its routes, or sent ours again.
    Bgp,
}

/// The routes to which destinations `show route` shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Destination {
    /// To all.
    #[default]
    All,
    /// To this prefix.
    Net(Prefix),
    /// What packets to this prefix or address take.
    For(Prefix),
    /// To all prefixes in this one.
    In(Prefix),
    /// The ASPA records of this customer.
    Aspa(u32),
    /// To this one, which is no IP prefix.
    Other(Net),
    /// What packets to this prefix or address of a VPN take.
    ForOther(Net),
}

/// What a peer has to do with the routes that `show route` shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exports {
    /// Those that may go to it, before export policy.
    PreExport,
    /// Those that export policy lets go to it.
    Export,
    /// Those that export policy keeps from it.
    NoExport,
    /// Those that it was sent.
    Exported,
}

/// How much `show route` tells.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Stats {
    /// The routes.
    #[default]
    No,
    /// The routes and how many there are.
    Yes,
    /// Only how many.
    CountOnly,
}

/// The tables that `show route` shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Tables {
    /// The usual ones.
    #[default]
    Usual,
    /// All there are.
    All,
    /// Those with these names.
    These(Vec<String>),
}

/// `show route` with its options.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ShowRoute {
    /// To where.
    pub to: Destination,
    /// Of these tables.
    pub tables: Tables,
    /// Of the table of what the protocol was told or told, before or after policy
    /// (`import table`, `export table`).
    pub channel_table: Option<(bool, Channel)>,
    /// Those that this accepts.
    pub filter: Option<Arc<Filter>>,
    /// With all of their attributes.
    pub verbose: bool,
    /// The best to each destination.
    pub primary: bool,
    /// Those that import rejected.
    pub filtered: bool,
    /// Those that go to a peer, or do not.
    pub exports: Option<(Exports, Channel)>,
    /// Those from this protocol.
    pub protocol: Option<String>,
    /// How many.
    pub stats: Stats,
}

/// A protocol, and one of its channels if it is named: `up1` or `up1.ipv4`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    /// The protocol.
    pub protocol: String,
    /// The channel.
    pub name: Option<String>,
}

/// `show bfd sessions` with its options.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShowBfd {
    /// Of this protocol.
    pub protocol: Option<String>,
    /// With neighbors of these addresses.
    pub address: Option<Prefix>,
    /// On this interface.
    pub interface: Option<String>,
    /// Of IPv4 (`true`) or of IPv6.
    pub ipv4: Option<bool>,
    /// Over one hop (`true`) or several.
    pub direct: Option<bool>,
    /// With all there is to say of them.
    pub verbose: bool,
}

/// What `show ospf` is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ospf {
    /// The process.
    Summary,
    /// Its interfaces.
    Interfaces,
    /// Its neighbors.
    Neighbors,
    /// The routers and networks, and what each has: `state`, or without what is attached
    /// to them `topology`.
    Topology {
        /// With what is attached.
        state: bool,
        /// Those that cannot be reached too.
        all: bool,
    },
    /// The LSAs.
    Lsas(Lsas),
}

/// Where LSAs are flooded to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flooded {
    /// Everywhere.
    Global,
    /// In this area.
    Area(u32),
    /// On a link.
    Link,
}

/// Which LSAs `show ospf lsadb` shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lsas {
    /// Those that are flooded so far.
    pub flooded: Option<Flooded>,
    /// Those of this type.
    pub kind: Option<u32>,
    /// Those with this Link State ID.
    pub id: Option<u32>,
    /// Those of this router.
    pub router: Option<u32>,
    /// Those of our own.
    pub ours: bool,
}

/// `show ospf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShowOspf {
    /// What of it.
    pub what: Ospf,
    /// Of this process.
    pub name: Option<String>,
    /// On the interfaces whose name matches.
    pub interface: Option<String>,
}

/// What `show babel` is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Babel {
    /// Its interfaces.
    Interfaces,
    /// Its neighbors.
    Neighbors,
    /// The prefixes that it knows of.
    Entries,
    /// The routes to them that neighbors tell of.
    Routes,
}

impl Babel {
    /// The word for it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Babel::Interfaces => "interfaces",
            Babel::Neighbors => "neighbors",
            Babel::Entries => "entries",
            Babel::Routes => "routes",
        }
    }
}

/// `show babel`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShowBabel {
    /// What of it.
    pub what: Babel,
    /// Of the protocol with this name.
    pub name: Option<String>,
    /// On the interfaces whose name matches.
    pub interface: Option<String>,
}

/// How times are shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TimeFormat {
    /// `iso short` or `iso long`, with this many digits of a second.
    Iso {
        /// With the date.
        long: bool,
        /// 0, 3 or 6.
        digits: u8,
    },
    /// As `strftime(3)` has it; another one for times longer ago than so many seconds.
    Own {
        /// The format.
        format: String,
        /// The seconds and the other format.
        limit: Option<(u32, String)>,
    },
}

/// What of protocols is to be logged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mask {
    /// All.
    All,
    /// Nothing.
    Off,
    /// These.
    These(Vec<String>),
}

/// A command.
#[derive(Clone, Debug, PartialEq)]
pub enum Command {
    /// `show status`.
    ShowStatus,
    /// `show threads`.
    ShowThreads,
    /// `show memory`.
    ShowMemory,
    /// `show protocols`.
    ShowProtocols {
        /// Of these.
        which: Protocols,
        /// `all`: with all there is to say.
        verbose: bool,
    },
    /// `show interfaces`.
    ShowInterfaces {
        /// A line for each.
        summary: bool,
    },
    /// `show route`.
    ShowRoute(Box<ShowRoute>),
    /// `show static`, of the protocol with this name if there is one.
    ShowStatic(Option<String>),
    /// `show symbols`.
    ShowSymbols {
        /// Of this class.
        class: Option<&'static str>,
        /// This one.
        name: Option<String>,
    },
    /// `show bfd sessions`.
    ShowBfdSessions(ShowBfd),
    /// `show mpls ranges`, of the domain and the range with these names.
    ShowMplsRanges(Vec<String>),
    /// `show ospf`.
    ShowOspf(ShowOspf),
    /// `show babel`.
    ShowBabel(ShowBabel),
    /// Something of a protocol that has commands of its own.
    ShowOther {
        /// Which kind of protocol.
        kind: &'static str,
        /// What of it: `interfaces` and so on.
        what: &'static str,
        /// The one with this name.
        name: Option<String>,
        /// Of the interfaces with names like this alone.
        interface: Option<String>,
    },
    /// `disable`.
    Disable {
        /// These.
        which: Protocols,
        /// What to tell the neighbor.
        message: Option<String>,
    },
    /// `enable`.
    Enable {
        /// These.
        which: Protocols,
        /// Why.
        message: Option<String>,
    },
    /// `restart`.
    Restart {
        /// These.
        which: Protocols,
        /// What to tell the neighbor.
        message: Option<String>,
    },
    /// `reload`.
    Reload {
        /// These.
        which: Protocols,
        /// Import, export or both.
        what: Direction,
        /// What it is to do.
        how: Reload,
    },
    /// `configure`.
    Configure {
        /// From this file.
        file: Option<String>,
        /// Without looking at the routes again for changed filters.
        soft: bool,
        /// Go back after so many seconds unless it is confirmed.
        timeout: Option<u32>,
    },
    /// `configure check`.
    ConfigureCheck {
        /// This file.
        file: Option<String>,
    },
    /// `configure confirm`.
    ConfigureConfirm,
    /// `configure undo`.
    ConfigureUndo,
    /// `configure status`.
    ConfigureStatus,
    /// `down`.
    Down,
    /// `graceful restart`.
    GracefulRestart,
    /// `restrict`.
    Restrict,
    /// `echo`.
    Echo {
        /// The lines of these kinds.
        mask: Mask,
        /// The octets that may wait to be read.
        size: u32,
    },
    /// `debug`.
    Debug {
        /// Of these.
        which: Protocols,
        /// These things.
        mask: Mask,
    },
    /// `mrt dump`.
    MrtDump {
        /// This table.
        table: Option<String>,
        /// To this file.
        to: Option<String>,
        /// These routes.
        filter: Option<Arc<Filter>>,
    },
    /// `mrtdump`.
    MrtDumpLog {
        /// Of these.
        which: Protocols,
        /// These things.
        mask: Mask,
    },
    /// `timeformat`.
    TimeFormat(TimeFormat),
    /// `eval`.
    Eval(Expr),
    /// `dump`.
    Dump {
        /// What.
        what: &'static str,
        /// To this file.
        file: String,
    },
}

/// The seconds of `configure timeout` that says none.
const UNDO_AFTER: u32 = 300;

impl Command {
    /// Read a command.
    ///
    /// # Errors
    /// What is wrong with it.
    pub fn parse(line: &str) -> Result<Command, String> {
        Command::parse_with(line, &Arc::default())
    }

    /// The same, with what names stand for in the filters of a command.
    ///
    /// # Errors
    /// As [`Command::parse`].
    pub fn parse_with(line: &str, symbols: &Arc<Symbols>) -> Result<Command, String> {
        let mut t = Tokens::new(line, symbols);
        let command = command(&mut t)?;
        if t.is_empty() {
            Ok(command)
        } else {
            Err(t.unexpected())
        }
    }

    /// Whether it changes something: not allowed after `restrict`.
    #[must_use]
    pub fn is_restricted(&self) -> bool {
        matches!(
            self,
            Command::Disable { .. }
                | Command::Enable { .. }
                | Command::Restart { .. }
                | Command::Reload { .. }
                | Command::Configure { .. }
                | Command::ConfigureCheck { .. }
                | Command::ConfigureConfirm
                | Command::ConfigureUndo
                | Command::Down
                | Command::GracefulRestart
                | Command::Debug { .. }
                | Command::MrtDump { .. }
                | Command::MrtDumpLog { .. }
                | Command::Dump { .. }
        )
    }
}

/// A name, if there is one next. It may be any word that does not mean something else
/// here, or in quotes.
fn name(t: &mut Tokens) -> Option<String> {
    let n = match t.peek() {
        Some(Token::Word(n) | Token::Name(n)) => n.clone(),
        _ => return None,
    };
    t.next();
    Some(n)
}

fn need_name(t: &mut Tokens) -> Result<String, String> {
    let wrong = t.unexpected();
    name(t).ok_or(wrong)
}

fn text(t: &mut Tokens) -> Option<String> {
    let Some(Token::Text(s)) = t.peek() else {
        return None;
    };
    let s = s.clone();
    t.next();
    Some(s)
}

fn number(t: &mut Tokens) -> Option<u32> {
    let Some(Token::Number(n)) = t.peek() else {
        return None;
    };
    let n = *n;
    t.next();
    Some(n)
}

fn need_text(t: &mut Tokens) -> Result<String, String> {
    let wrong = t.unexpected();
    text(t).ok_or(wrong)
}

fn protocols(t: &mut Tokens) -> Result<Protocols, String> {
    if t.word("all") {
        return Ok(Protocols::All);
    }
    if let Some(pattern) = text(t) {
        return Ok(Protocols::Like(pattern));
    }
    need_name(t).map(Protocols::Named)
}

fn command(t: &mut Tokens) -> Result<Command, String> {
    if t.word("show") {
        return show(t);
    }
    if t.word("configure") {
        return Ok(configure(t));
    }
    if t.word("dump") {
        return dump(t);
    }
    if t.word("reload") {
        // BIRD 3 has two of it, for the filters alone and for the neighbor to send its routes
        // again; BIRD 2 one, without a word for it.
        let is_bgp = !t.word("filters") && t.word("bgp");
        let what = if t.word("in") {
            Direction::In
        } else if t.word("out") {
            Direction::Out
        } else {
            Direction::Both
        };
        let which = protocols(t)?;
        let how = if is_bgp {
            Reload::Bgp
        } else {
            let partial = t.word("partial").then(|| t.filter(Parser::term));
            let partial = partial.transpose()?;
            if (partial.as_ref()).is_some_and(|(_, of)| *of != Type::PrefixSet) {
                return Err("Partial spec must be prefix set".to_owned());
            }
            Reload::Filters {
                partial: partial.map(|(e, _)| e),
            }
        };
        return Ok(Command::Reload { which, what, how });
    }
    if t.word("disable") {
        let which = protocols(t)?;
        let message = text(t);
        return Ok(Command::Disable { which, message });
    }
    if t.word("enable") {
        let which = protocols(t)?;
        let message = text(t);
        return Ok(Command::Enable { which, message });
    }
    if t.word("restart") {
        let which = protocols(t)?;
        let message = text(t);
        return Ok(Command::Restart { which, message });
    }
    if t.word("down") {
        return Ok(Command::Down);
    }
    if t.word("graceful") {
        return if t.word("restart") {
            Ok(Command::GracefulRestart)
        } else {
            Err(t.unexpected())
        };
    }
    if t.word("restrict") {
        return Ok(Command::Restrict);
    }
    if t.word("eval") {
        return t.filter(Parser::term).map(|(e, _)| Command::Eval(e));
    }
    logging(t)
}

fn logging(t: &mut Tokens) -> Result<Command, String> {
    if t.word("echo") {
        let kinds = [
            "debug", "trace", "info", "remote", "warning", "error", "auth", "fatal", "bug",
        ];
        let mask = mask(t, &kinds)?;
        let size = number(t).unwrap_or(4096);
        return if (256..=65536).contains(&size) {
            Ok(Command::Echo { mask, size })
        } else {
            Err("Invalid log buffer size".to_owned())
        };
    }
    if t.word("debug") {
        let which = protocols(t)?;
        // One channel of it: there is one log for all.
        if t.sign(".") {
            need_name(t)?;
        }
        let kinds = [
            "states",
            "routes",
            "filters",
            "interfaces",
            "events",
            "packets",
        ];
        let mask = mask(t, &kinds)?;
        return Ok(Command::Debug { which, mask });
    }
    if t.word("mrtdump") {
        let which = protocols(t)?;
        let mask = mask(t, &["states", "messages"])?;
        return Ok(Command::MrtDumpLog { which, mask });
    }
    if t.word("mrt") {
        return if t.word("dump") {
            mrt_dump(t)
        } else {
            Err(t.unexpected())
        };
    }
    if t.word("timeformat") {
        return time_format(t).map(Command::TimeFormat);
    }
    Err(t.unexpected())
}

fn mask(t: &mut Tokens, kinds: &[&str]) -> Result<Mask, String> {
    if t.word("all") {
        return Ok(Mask::All);
    }
    if t.word("off") {
        return Ok(Mask::Off);
    }
    t.expect("{")?;
    let mut these = Vec::new();
    loop {
        let wrong = t.unexpected();
        let kind = name(t).filter(|n| kinds.contains(&n.as_str()));
        these.push(kind.ok_or(wrong)?);
        if t.sign("}") {
            return Ok(Mask::These(these));
        }
        t.expect(",")?;
    }
}

fn mrt_dump(t: &mut Tokens) -> Result<Command, String> {
    let (mut table, mut to, mut only) = (None, None, None);
    loop {
        if t.word("table") {
            table = Some(match text(t) {
                Some(pattern) => pattern,
                None => need_name(t)?,
            });
        } else if t.word("to") {
            to = Some(need_text(t)?);
        } else if let Some(f) = filter(t)? {
            only = Some(f);
        } else {
            return Ok(Command::MrtDump {
                table,
                to,
                filter: only,
            });
        }
    }
}

fn time_format(t: &mut Tokens) -> Result<TimeFormat, String> {
    if t.word("iso") {
        let long = if t.word("long") {
            true
        } else if t.word("short") {
            false
        } else {
            return Err(t.unexpected());
        };
        let digits = if t.word("ms") {
            3
        } else if t.word("us") {
            6
        } else {
            0
        };
        return Ok(TimeFormat::Iso { long, digits });
    }
    let format = need_text(t)?;
    let Some(seconds) = number(t) else {
        return Ok(TimeFormat::Own {
            format,
            limit: None,
        });
    };
    let other = need_text(t)?;
    Ok(TimeFormat::Own {
        format,
        limit: Some((seconds, other)),
    })
}

fn configure(t: &mut Tokens) -> Command {
    if t.word("check") {
        return Command::ConfigureCheck { file: text(t) };
    }
    if t.word("confirm") {
        return Command::ConfigureConfirm;
    }
    if t.word("undo") {
        return Command::ConfigureUndo;
    }
    if t.word("status") {
        return Command::ConfigureStatus;
    }
    let soft = t.word("soft");
    let file = text(t);
    let timeout = (t.word("timeout")).then(|| number(t).unwrap_or(UNDO_AFTER));
    Command::Configure {
        file,
        soft,
        timeout,
    }
}

fn dump(t: &mut Tokens) -> Result<Command, String> {
    let what = if t.word("ao") {
        t.word("keys").then_some("AO keys")
    } else if t.word("attribute") {
        t.word("stats").then_some("attribute stats")
    } else if t.word("filter") {
        t.word("all").then_some("filters")
    } else {
        [
            "resources",
            "sockets",
            "events",
            "interfaces",
            "neighbors",
            "attributes",
            "routes",
            "protocols",
            "tables",
        ]
        .into_iter()
        .find(|w| t.word(w))
    };
    let what = what.ok_or_else(|| t.unexpected())?;
    let file = need_text(t)?;
    Ok(Command::Dump { what, file })
}

fn show(t: &mut Tokens) -> Result<Command, String> {
    if t.word("status") {
        return Ok(Command::ShowStatus);
    }
    if t.word("threads") {
        t.word("all");
        return Ok(Command::ShowThreads);
    }
    if t.word("memory") {
        return Ok(Command::ShowMemory);
    }
    if t.word("protocols") {
        let verbose = t.word("all");
        let which = if t.is_empty() {
            Protocols::All
        } else {
            protocols(t)?
        };
        return Ok(Command::ShowProtocols { which, verbose });
    }
    if t.word("interfaces") {
        let summary = t.word("summary");
        return Ok(Command::ShowInterfaces { summary });
    }
    if t.word("route") {
        return route(t).map(|r| Command::ShowRoute(Box::new(r)));
    }
    if t.word("static") {
        return Ok(Command::ShowStatic(name(t)));
    }
    if t.word("symbols") {
        let (mut class, mut of) = (None, None);
        while !t.is_empty() {
            let known = ["table", "filter", "function", "protocol", "template"];
            match known.into_iter().find(|c| t.word(c)) {
                Some(c) => class = Some(c),
                None => of = Some(need_name(t)?),
            }
        }
        return Ok(Command::ShowSymbols { class, name: of });
    }
    if t.word("bfd") {
        return if t.word("sessions") {
            bfd(t).map(Command::ShowBfdSessions)
        } else {
            Err(t.unexpected())
        };
    }
    if t.word("mpls") {
        if !t.word("ranges") {
            return Err(t.unexpected());
        }
        let of = std::iter::from_fn(|| name(t)).collect();
        return Ok(Command::ShowMplsRanges(of));
    }
    other(t)
}

/// What is shown of protocols that have a command of their own each.
fn other(t: &mut Tokens) -> Result<Command, String> {
    if t.word("ospf") {
        let what = ospf(t)?;
        let name = name(t);
        let on_interfaces = matches!(what, Ospf::Interfaces | Ospf::Neighbors);
        return Ok(Command::ShowOspf(ShowOspf {
            what,
            name,
            interface: if on_interfaces { text(t) } else { None },
        }));
    }
    if t.word("babel") {
        let all = [
            Babel::Interfaces,
            Babel::Neighbors,
            Babel::Entries,
            Babel::Routes,
        ];
        let what = all.into_iter().find(|w| t.word(w.word()));
        return Ok(Command::ShowBabel(ShowBabel {
            what: what.ok_or_else(|| t.unexpected())?,
            name: name(t),
            interface: text(t),
        }));
    }
    let found = {
        let kinds: [(&str, &str, &[&str]); 2] = [
            ("rip", "RIP", &["interfaces", "neighbors"]),
            ("radv", "RAdv", &["interfaces"]),
        ];
        let mut found = None;
        for (word, kind, what) in kinds {
            if t.word(word) {
                let what = what.iter().find(|w| t.word(w));
                found = Some((kind, *what.ok_or_else(|| t.unexpected())?));
            }
        }
        found
    };
    let (kind, what) = found.ok_or_else(|| t.unexpected())?;
    Ok(Command::ShowOther {
        kind,
        what,
        name: name(t),
        interface: text(t),
    })
}

fn ospf(t: &mut Tokens) -> Result<Ospf, String> {
    if t.word("interface") {
        return Ok(Ospf::Interfaces);
    }
    if t.word("neighbors") {
        return Ok(Ospf::Neighbors);
    }
    for (word, state) in [("state", true), ("topology", false)] {
        if t.word(word) {
            let all = t.word("all");
            return Ok(Ospf::Topology { state, all });
        }
    }
    if !t.word("lsadb") {
        return Ok(Ospf::Summary);
    }
    let mut lsas = Lsas::default();
    let id = |t: &mut Tokens| match t.next() {
        Some(Token::Number(n)) => Ok(n),
        Some(Token::Ip(IpAddr::V4(a))) => Ok(a.to_bits()),
        _ => Err("Router ID expected".to_owned()),
    };
    loop {
        if t.word("area") {
            lsas.flooded = Some(Flooded::Area(id(t)?));
        } else if t.word("global") {
            lsas.flooded = Some(Flooded::Global);
        } else if t.word("link") {
            lsas.flooded = Some(Flooded::Link);
        } else if t.word("type") {
            lsas.kind = Some(id(t)?);
        } else if t.word("lsid") {
            lsas.id = Some(id(t)?);
        } else if t.word("router") {
            lsas.router = Some(id(t)?);
        } else if t.word("self") {
            lsas.ours = true;
        } else {
            return Ok(Ospf::Lsas(lsas));
        }
    }
}

fn bfd(t: &mut Tokens) -> Result<ShowBfd, String> {
    let mut b = ShowBfd::default();
    let once = |was: Option<bool>, is: bool, (a, c): (&str, &str)| match was {
        Some(other) if other != is => {
            Err(format!("Options '{a}' and '{c}' are mutually exclusive"))
        }
        _ => Ok(Some(is)),
    };
    while !t.is_empty() {
        if t.word("address") {
            b.address = Some(address(t)?);
        } else if t.word("interface") || t.word("dev") {
            b.interface = Some(need_text(t)?);
        } else if t.word("all") {
            b.verbose = true;
        } else if t.word("ipv4") {
            b.ipv4 = once(b.ipv4, true, ("ipv4", "ipv6"))?;
        } else if t.word("ipv6") {
            b.ipv4 = once(b.ipv4, false, ("ipv4", "ipv6"))?;
        } else if t.word("direct") {
            b.direct = once(b.direct, true, ("direct", "multihop"))?;
        } else if t.word("multihop") {
            b.direct = once(b.direct, false, ("direct", "multihop"))?;
        } else {
            b.protocol = Some(need_name(t)?);
        }
    }
    Ok(b)
}

/// A prefix, or an address as the prefix of it alone.
fn address(t: &mut Tokens) -> Result<Prefix, String> {
    let wrong = t.unexpected();
    match t.next() {
        Some(Token::Net(p)) => Ok(p),
        Some(Token::Ip(a)) => {
            let len = if a.is_ipv4() { 32 } else { 128 };
            Prefix::new(a, len).ok_or(wrong)
        }
        _ => Err(wrong),
    }
}

/// `where ...`, `filter { ... }` or `filter NAME`, if one is next.
fn filter(t: &mut Tokens) -> Result<Option<Arc<Filter>>, String> {
    if t.word("where") {
        let program = t.filter(Parser::condition)?;
        return Ok(Some(program));
    }
    if !t.word("filter") {
        return Ok(None);
    }
    let program = t.filter(Parser::a_filter)?;
    Ok(Some(program))
}

/// `name` or `name.channel`.
fn channel(t: &mut Tokens) -> Result<Channel, String> {
    let protocol = need_name(t)?;
    let name = if t.sign(".") {
        let mut c = need_name(t)?;
        // `ipv4-mpls`.
        while t.sign("-") {
            c = format!("{c}-{}", need_name(t)?);
        }
        Some(c)
    } else {
        None
    };
    Ok(Channel { protocol, name })
}

fn route(t: &mut Tokens) -> Result<ShowRoute, String> {
    let mut r = ShowRoute::default();
    while !t.is_empty() {
        if let Some(to) = destination(t)? {
            if r.to != Destination::All {
                return Err("Only one prefix expected".to_owned());
            }
            r.to = to;
        } else if t.word("table") {
            if t.word("all") {
                r.tables = Tables::All;
            } else {
                let name = need_name(t)?;
                match &mut r.tables {
                    Tables::These(names) => names.push(name),
                    other => *other = Tables::These(vec![name]),
                }
            }
        } else if t.word("all") {
            r.verbose = true;
        } else if t.word("primary") {
            r.primary = true;
        } else if t.word("filtered") {
            r.filtered = true;
        } else if t.word("stats") {
            r.stats = Stats::Yes;
        } else if t.word("count") {
            r.stats = Stats::CountOnly;
        } else if t.word("protocol") {
            if r.protocol.is_some() {
                return Err("Protocol specified twice".to_owned());
            }
            r.protocol = Some(need_name(t)?);
        } else if let Some(f) = filter(t)? {
            if r.filter.is_some() {
                return Err("Filter specified twice".to_owned());
            }
            r.filter = Some(f);
        } else {
            exports(t, &mut r)?;
        }
    }
    if r.filtered && (r.exports.is_some() || r.primary) {
        return Err("Incompatible show route options".to_owned());
    }
    Ok(r)
}

fn is_word(t: &Tokens, word: &str) -> bool {
    matches!(t.peek(), Some(Token::Word(w)) if w == word)
}

/// Whether a route distinguisher comes next.
fn is_of_vpn(t: &Tokens) -> bool {
    matches!(t.peek(), Some(Token::Number(_) | Token::Ip(_)))
        && matches!(t.peek_at(1), Some(Token::Sign(":")))
}

fn destination(t: &mut Tokens) -> Result<Option<Destination>, String> {
    if let Some(Token::Net(p)) = t.peek() {
        let p = *p;
        t.next();
        return Ok(Some(Destination::Net(p)));
    }
    if matches!(t.peek_at(1), Some(Token::Number(_)))
        && t.word("aspa")
        && let Some(Token::Number(n)) = t.next()
    {
        return Ok(Some(Destination::Aspa(n)));
    }
    if matches!(t.peek_at(1), Some(Token::Number(_))) && t.word("mpls") {
        let label = number(t).unwrap_or_default();
        return Ok(Some(Destination::Other(Net::Mpls(label))));
    }
    if ["evpn", "flow4", "flow6"]
        .into_iter()
        .any(|w| is_word(t, w))
    {
        let (e, _) = t.filter(Parser::term)?;
        return match e {
            Expr::Is(Value::Net(net)) => Ok(Some(Destination::Other(net))),
            _ => Err("Network expected".to_owned()),
        };
    }
    if is_of_vpn(t) {
        let net = t.filter(Parser::value)?;
        return match net {
            Value::Net(net) => Ok(Some(Destination::Other(net))),
            _ => Err("Prefix expected".to_owned()),
        };
    }
    if t.word("for") {
        if is_of_vpn(t) {
            return t
                .filter(Parser::host)
                .map(|n| Some(Destination::ForOther(n)));
        }
        return address(t).map(|p| Some(Destination::For(p)));
    }
    if t.word("in") {
        if is_of_vpn(t) {
            return Err("Only IP networks accepted for 'in' argument".to_owned());
        }
        let wrong = t.unexpected();
        return match t.next() {
            Some(Token::Net(p)) => Ok(Some(Destination::In(p))),
            _ => Err(wrong),
        };
    }
    Ok(None)
}

fn exports(t: &mut Tokens, r: &mut ShowRoute) -> Result<(), String> {
    for (word, is_import) in [("import", true), ("export", false)] {
        if matches!(t.peek_at(1), Some(Token::Word(w)) if w == "table") && t.word(word) {
            t.word("table");
            r.channel_table = Some((is_import, channel(t)?));
            return Ok(());
        }
    }
    let modes = [
        ("preexport", Exports::PreExport),
        ("export", Exports::Export),
        ("noexport", Exports::NoExport),
        ("exported", Exports::Exported),
    ];
    let mode = modes.into_iter().find(|(w, _)| t.word(w));
    let (_, mode) = mode.ok_or_else(|| t.unexpected())?;
    if r.exports.is_some() {
        return Err("Export specified twice".to_owned());
    }
    r.exports = Some((mode, channel(t)?));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    fn named(n: &str) -> Protocols {
        Protocols::Named(n.to_owned())
    }

    #[test]
    fn the_two_kinds_of_reload() {
        let p = |s: &str| Command::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"));
        assert_eq!(
            p("reload in all"),
            Command::Reload {
                which: Protocols::All,
                what: Direction::In,
                how: Reload::Filters { partial: None },
            }
        );
        assert_eq!(
            p("reload bgp out up1"),
            Command::Reload {
                which: named("up1"),
                what: Direction::Out,
                how: Reload::Bgp,
            }
        );
        let partial = p("reload filters up1 partial [192.0.2.0/24+]");
        assert_matches!(
            partial,
            Command::Reload {
                how: Reload::Filters { partial: Some(_) },
                ..
            }
        );
        for wrong in [
            "reload filters up1 partial 192.0.2.0/24",
            "reload filters up1 partial",
        ] {
            assert!(Command::parse(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn commands_are_read_with_their_options() {
        let p = |s: &str| Command::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"));
        assert_eq!(p("show status"), Command::ShowStatus);
        assert_eq!(
            p("show protocols all \"up*\""),
            Command::ShowProtocols {
                which: Protocols::Like("up*".to_owned()),
                verbose: true
            }
        );
        assert_eq!(
            p("disable up1 \"for the night\""),
            Command::Disable {
                which: named("up1"),
                message: Some("for the night".to_owned())
            }
        );
        assert_eq!(
            p("configure soft \"/etc/x.conf\" timeout"),
            Command::Configure {
                file: Some("/etc/x.conf".to_owned()),
                soft: true,
                timeout: Some(300)
            }
        );
        assert_eq!(
            p("timeformat iso long ms"),
            Command::TimeFormat(TimeFormat::Iso {
                long: true,
                digits: 3
            })
        );
        assert_eq!(
            p("show ospf lsadb area 0 type 5 lsid 10.0.0.0 self ospf1"),
            Command::ShowOspf(ShowOspf {
                what: Ospf::Lsas(Lsas {
                    flooded: Some(Flooded::Area(0)),
                    kind: Some(5),
                    id: Some(0x0a00_0000),
                    router: None,
                    ours: true,
                }),
                name: Some("ospf1".to_owned()),
                interface: None,
            })
        );
        assert_eq!(
            p("show babel neighbors babel1 \"eth*\""),
            Command::ShowBabel(ShowBabel {
                what: Babel::Neighbors,
                name: Some("babel1".to_owned()),
                interface: Some("eth*".to_owned()),
            })
        );
        assert!(Command::parse("show babel").is_err());
        assert_eq!(
            p("debug all { states, packets }"),
            Command::Debug {
                which: Protocols::All,
                mask: Mask::These(vec!["states".to_owned(), "packets".to_owned()])
            }
        );
        for all in [
            "show memory",
            "show interfaces summary",
            "show static",
            "show symbols protocol",
            "show mpls ranges",
            "show rip neighbors rip1 \"eth0\"",
            "show babel entries",
            "show bfd sessions address 10.0.0.0/8 dev \"eth0\" ipv4 direct all",
            "enable all",
            "restart \"*\"",
            "configure undo",
            "configure confirm",
            "configure status",
            "down",
            "configure check \"x\"",
            "graceful restart",
            "restrict",
            "echo all 4096",
            "echo off",
            "mrtdump all off",
            "mrt dump table master4 to \"/tmp/x\" where net.len < 9",
            "timeformat \"%T\" 86400 \"%F\"",
            "eval 1+1",
            "dump routes \"/tmp/x\"",
            "dump ao keys \"/tmp/x\"",
            "dump filter all \"/tmp/x\"",
        ] {
            p(all);
        }
    }

    #[test]
    fn the_options_of_show_route_come_in_any_order() {
        let r = |s: &str| match Command::parse(&format!("show route {s}")) {
            Ok(Command::ShowRoute(r)) => *r,
            other => panic!("{s}: {other:?}"),
        };
        let one = r("for 192.0.2.1 table master4 all primary");
        assert_eq!(one, r("primary all table master4 for 192.0.2.1"));
        assert_eq!(one.to, Destination::For("192.0.2.1/32".parse().unwrap()));
        assert!(one.verbose && one.primary);
        let w = r("where bgp_path ~ [= * 174 * =] && net.len < 20 all protocol up1 count");
        assert!(w.filter.is_some() && w.verbose);
        assert_eq!(
            (w.protocol.as_deref(), w.stats),
            (Some("up1"), Stats::CountOnly)
        );
        let e = r("export up1.ipv4 192.0.2.0/24");
        let of = |c: Option<&str>| Channel {
            protocol: "up1".to_owned(),
            name: c.map(str::to_owned),
        };
        assert_eq!(e.exports, Some((Exports::Export, of(Some("ipv4")))));
        assert_eq!(e.to, Destination::Net("192.0.2.0/24".parse().unwrap()));
        assert_eq!(
            r("import table up1.ipv4").channel_table,
            Some((true, of(Some("ipv4"))))
        );
        assert_eq!(
            r("noexport up1").exports,
            Some((Exports::NoExport, of(None)))
        );
        assert_eq!(
            r("in 10.0.0.0/8 table all").to,
            Destination::In("10.0.0.0/8".parse().unwrap())
        );
        // What is no IP prefix is shown as it is read.
        for net in [
            "mpls 100",
            "65000:1 10.0.0.0/8",
            "evpn mac 65000:1 5 00:11:22:33:44:57 *",
            "evpn imet 65000:1 100 192.0.2.1",
            "flow4 { dst 10.2.0.0/16; proto 17; }",
        ] {
            let Destination::Other(found) = r(&format!("all {net} primary")).to else {
                panic!("{net}")
            };
            assert_eq!(found.to_string(), net.trim_start_matches("mpls "));
        }
        let block = r("filter { if net.len > 8 then accept; reject; } stats").filter;
        assert!(block.is_some_and(|f| f.name.is_none()));
    }

    #[test]
    fn what_bird_refuses_is_refused() {
        for bad in [
            "",
            "show",
            "show routes",
            "show route 10.0.0.0/8 11.0.0.0/8",
            "show route filtered primary",
            "show route export up1 noexport up2",
            "show route for",
            "show route flow4 { }",
            "show route evpn mac 65000:1",
            "disable",
            "enable up1 up2",
            "show bfd sessions ipv4 ipv6",
            "reload",
            "echo all 5",
            "debug up1",
            "eval",
            "timeformat iso",
            "dump routes",
            "SHOW STATUS",
            "show status all",
        ] {
            assert!(Command::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn restricted_sessions_only_look() {
        for (line, is) in [
            ("show status", false),
            ("eval 1", false),
            ("timeformat iso long", false),
            ("disable all", true),
            ("configure", true),
            ("down", true),
        ] {
            assert_eq!(Command::parse(line).unwrap().is_restricted(), is, "{line}");
        }
    }
}
