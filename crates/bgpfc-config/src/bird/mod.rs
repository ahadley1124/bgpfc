//! Configuration files in BIRD's language (`docs/bird.md`): read as BIRD 3.4 reads them,
//! and made into the [`Config`] that bgpfcd runs.
//!
//! What a file asks for and bgpfcd does not do is an error that says so, with its place: a
//! file never runs as something else than it says. What makes no difference to routes or
//! sessions, such as how many threads there are, is a warning.
//!
//! The filters are [`bgpfc_filter`]'s; [`Settings`] has what else of such a file there is
//! no place for in bgpfcd's own language.

mod babel;
mod bgp;
mod labels;
mod lower;
mod ospf;
mod others;
mod password;
mod radv;
mod read;
mod rip;

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bgpfc_filter::value::glob;
use bgpfc_filter::{Lexer, Parser, Symbols, Token};
use bgpfc_rpki::Vrp;
use bgpfc_wire::community::ExtendedCommunity;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Afi};
use bgpfc_wire::vpn::RouteDistinguisher;

use crate::ast::{Bfd, Config, Network};
use crate::error::{ConfigError, ConfigErrors, Pos};
use crate::files::Files;

pub use bgp::For;
pub use labels::{LabelPolicy, Range};
pub use lower::SOCKET;
pub use lower::labels::object;
pub use read::Through;

/// What a file in BIRD's language has besides what [`Config`] has a place for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// What neighbors' routes go through, in either direction, by the names that
    /// [`Neighbor::import`](crate::ast::Neighbor::import) and `export` have.
    pub filterings: Vec<Filtering>,
    /// Every protocol, in the order of the file.
    pub protocols: Vec<Protocol>,
    /// What the neighbors in the ranges of some are called.
    pub numbered: Vec<Numbered>,
    /// `graceful restart wait`: how long route selection waits after a start for the neighbors
    /// that are to come back.
    pub restart_wait: Duration,
    /// The routing tables that there are, in the order in which BIRD comes to have them, with
    /// their kinds.
    pub tables: Vec<(Arc<str>, u8)>,
    /// What names stand for, for the commands.
    pub symbols: Arc<Symbols>,
    /// What goes to the kernel, by family; none of a family that no `kernel` protocol is
    /// for.
    pub kernel: Vec<ChannelFilter>,
    /// The `direct` protocols.
    pub directs: Vec<Direct>,
    /// The `ospf` protocols, which `bgpfc-igpd` runs.
    pub ospf: Vec<Igp>,
    /// The `rip` protocols, which it runs as well.
    pub rip: Vec<Igp<crate::igp::Rip>>,
    /// The `radv` protocols, likewise.
    pub radv: Vec<Igp<crate::igp::Radv>>,
    /// The `babel` protocols, likewise.
    pub babel: Vec<Babel>,
    /// What the routes of these go through on the way in, by its name among
    /// [`Settings::filterings`].
    pub igp_import: Option<String>,
    /// The protocols whose routes get labels.
    pub labelers: Vec<Labeler>,
    /// `mpls domain`.
    pub domains: Vec<LabelDomain>,
    /// What of the tables that this is for the `l3vpn` protocols take to others.
    pub crossings: Vec<Crossing>,
    /// What comes to these through them goes through this, by its name among
    /// [`Settings::filterings`].
    pub crossing_import: Option<String>,
    /// The static routes that are to no IP prefix, by the family and the octets that name them
    /// ([`bgpfc_wire::nlri::Nlri::key`]).
    pub objects: Vec<(AddressFamily, Box<[u8]>, Network)>,
    /// Where to listen for neighbors in VRFs, by the names of those.
    pub listen: Vec<(SocketAddr, Arc<str>)>,
    /// Those of all the addresses to listen at that the host need not have.
    pub free: Vec<SocketAddr>,
    /// The sockets for commands, each with whether it is for looking only. The first is
    /// [`Control::bird_socket`](crate::ast::Control::bird_socket) too.
    pub sockets: Vec<(Arc<str>, bool)>,
    /// The router ID is the lowest address of these interfaces, none being all of them.
    pub router_id_from: Option<Vec<Interface>>,
    /// What the host is called, if not as the kernel says.
    pub hostname: Option<Arc<str>>,
    /// How commands show times.
    pub times: Times,
    /// What sessions of BFD with others than neighbors of BGP run with, by interface, and at
    /// last for all others. None without a `bfd` protocol.
    pub bfd: Vec<(Vec<Interface>, Bfd)>,
    /// The sessions of BFD that the file asks for by themselves.
    pub bfd_neighbors: Vec<BfdNeighbor>,
    /// The ROAs of the `static` protocols, by their names.
    pub roas: Vec<(Arc<str>, Vec<Vrp>)>,
    /// The ASPA records of `static` protocols, likewise: each customer with its providers as
    /// they are written.
    pub aspas: Vec<(Arc<str>, Vec<Providers>)>,
    /// The families that others of its tables have the routes of in the kernel's table that the
    /// tables this is for have theirs in.
    pub not_in_kernel: Vec<Afi>,
    /// The main table of each kind that is used.
    pub main: Vec<Arc<str>>,
    /// The tables beside the main one of each kind, by name, each with a configuration of its
    /// own: of the protocols that have it or are led to it by a `pipe`, and of what goes from it
    /// to the kernel. The sessions of neighbors are those of the main configuration.
    pub planes: Vec<(Arc<str>, Config)>,
    /// With several tables of a kind, what of each neighbor concerns the ones that this is for.
    /// Empty with one of each kind, which are for everything.
    pub here: Vec<Here>,
    /// The file, for what commands switch on and off.
    pub source: Option<Source>,
}

/// `neighbor` of a `bfd` protocol: a session that no protocol asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BfdNeighbor {
    /// Who it is with.
    pub address: IpAddr,
    /// `dev`: on this interface alone.
    pub interface: Option<Arc<str>>,
    /// `local`: from this address of ours; else from the one on the network of the neighbor.
    pub local: Option<IpAddr>,
    /// `multihop`: what it runs with, which for others is by interface ([`Settings::bfd`]).
    pub far: Option<Bfd>,
}

/// What of a neighbor concerns a table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Here {
    /// The neighbor: its address, or the range that it is one of.
    pub neighbor: Prefix,
    /// The families whose channel has this table.
    pub own: Vec<AddressFamily>,
    /// Those whose routes come here from another table through a `pipe`.
    pub through: Vec<AddressFamily>,
}

/// `timeformat base`, `protocol` and `route`, where the file has them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Times {
    /// Those of bgpfcd itself.
    pub base: Option<TimeFormat>,
    /// Since when a protocol is as it is.
    pub protocol: Option<TimeFormat>,
    /// Since when a route is there.
    pub route: Option<TimeFormat>,
}

/// How a time is shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TimeFormat {
    /// `iso long` or `iso short`.
    Iso {
        /// With the date.
        long: bool,
        /// How many digits of a second.
        digits: u8,
    },
    /// As `strftime(3)` has it.
    Own {
        /// The format.
        format: Arc<str>,
        /// After so many seconds, another one.
        limit: Option<(u32, Arc<str>)>,
    },
}

/// What the neighbors in the range of a protocol are called: as this, with a number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Numbered {
    /// The protocol with the range.
    pub protocol: Arc<str>,
    /// `dynamic name`.
    pub name: Arc<str>,
    /// `dynamic name digits`: how many the number has at least.
    pub digits: usize,
}

impl Numbered {
    /// The `n`th.
    #[must_use]
    pub fn name(&self, n: u32) -> String {
        format!("{}{n:0width$}", self.name, width = self.digits)
    }

    /// Whether `name` is of one of them.
    fn has(&self, name: &str) -> bool {
        let number = name.strip_prefix(&*self.name);
        number.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    }
}

impl Settings {
    /// The protocols that `bgpfc-igpd` runs, which go by this order elsewhere: their names,
    /// their places among [`Settings::protocols`], and which routes they tell others of.
    pub fn igps(&self) -> impl Iterator<Item = AnyIgp<'_>> {
        fn all<T>(
            of: &[Igp<T>],
            name: fn(&T) -> &Option<String>,
            kind: IgpKind,
        ) -> impl Iterator<Item = AnyIgp<'_>> {
            of.iter().filter_map(move |p| {
                Some(AnyIgp {
                    name: name(&p.run).as_deref()?,
                    source: p.source,
                    export: std::slice::from_ref(&p.export),
                    kind,
                })
            })
        }
        let babel = self.babel.iter().map(|b| AnyIgp {
            name: &b.run.name,
            source: b.source,
            export: &b.export,
            kind: IgpKind::Babel,
        });
        all(&self.ospf, |o| &o.name, IgpKind::Ospf)
            .chain(all(&self.rip, |r| &r.name, IgpKind::Rip))
            .chain(all(&self.radv, |r| &r.name, IgpKind::Radv))
            .chain(babel)
    }

    /// The protocol `name`, or for a neighbor in the range of one that one.
    #[must_use]
    pub fn protocol(&self, name: &str) -> Option<&Protocol> {
        let of = |name: &str| self.protocols.iter().find(|p| *p.name == *name);
        of(name).or_else(|| of(&self.numbered.iter().find(|n| n.has(name))?.protocol))
    }

    /// Whether the protocol `name` has the table `table`, or a `pipe` is at one of its ends.
    #[must_use]
    pub fn has_table(&self, name: &str, table: &str) -> bool {
        let Some(p) = self.protocol(name) else {
            return !self.planes.iter().any(|(t, _)| **t == *table);
        };
        let mut ends = p.pipe.iter().flat_map(|p| [&p.table, &p.peer]);
        p.channels.iter().any(|c| *c.table == *table) || ends.any(|t| **t == *table)
    }

    /// The protocols in the order that commands list them in: BIRD puts them after the one
    /// before in the file, if that is there already, and starts some kinds before others.
    #[must_use]
    pub fn listed(&self) -> Vec<&Protocol> {
        let phase = |p: &Protocol| match p.kind {
            "Device" => 0,
            "Kernel" | "Pipe" | "L3VPN" => 1,
            "Static" | "Direct" | "RPKI" => 2,
            _ => 3,
        };
        let mut listed: Vec<&Protocol> = Vec::with_capacity(self.protocols.len());
        for now in 0..4 {
            // Where the one before it in the file is.
            let mut after = None;
            for p in &self.protocols {
                match phase(p).cmp(&now) {
                    Ordering::Less => {
                        after = listed.iter().position(|l| l.name == p.name);
                    }
                    Ordering::Equal => {
                        let at = after.map_or(0, |at| at + 1);
                        listed.insert(at, p);
                        after = Some(at);
                    }
                    Ordering::Greater => after = None,
                }
            }
        }
        listed
    }
}

/// A `direct` protocol, which announces the networks that interfaces have addresses in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Direct {
    /// Its place among [`Settings::protocols`].
    pub source: u16,
    /// Those that it is for.
    pub families: Vec<AddressFamily>,
    /// Of which interfaces; none is all of them.
    pub interfaces: Vec<Interface>,
    /// `check link`: only while they have a carrier.
    pub check_link: bool,
}

/// A protocol that `bgpfc-igpd` runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Igp<T = crate::igp::Ospf> {
    /// Its place among [`Settings::protocols`].
    pub source: u16,
    /// What it is told.
    pub run: T,
    /// Which routes it tells others of.
    pub export: ChannelFilter,
}

/// A protocol that gives the routes labels that come through it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Labeler {
    /// Its place among [`Settings::protocols`].
    pub source: u16,
    /// The neighbor, or the range of those, if it is `bgp`.
    pub neighbor: Option<Prefix>,
    /// The labels that it gives: the first, and the one after the last.
    pub range: (u32, u32),
    /// Those that a route may ask for.
    pub fixed: (u32, u32),
    /// `vrf`.
    pub vrf: Option<Arc<str>>,
    /// Whether the table with the routes to labels gets some for them.
    pub announces: bool,
}

/// `mpls domain`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelDomain {
    /// Its name.
    pub name: Arc<str>,
    /// Its ranges, `static` and `dynamic` first.
    pub ranges: Vec<Range>,
}

/// What an `l3vpn` protocol takes from one table to another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crossing {
    /// The place of the protocol among [`Settings::protocols`].
    pub source: u16,
    /// Of which family, and through which filter.
    pub export: ChannelFilter,
    /// Where to.
    pub into: CrossesInto,
}

/// To which table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CrossesInto {
    /// That of the VPNs.
    Vpn {
        /// `rd`.
        rd: RouteDistinguisher,
        /// `export target`.
        export: Vec<ExtendedCommunity>,
        /// `vrf`.
        vrf: Option<Arc<str>>,
    },
    /// That of a VRF.
    Vrf {
        /// `import target`: from the first to the second of each; `None` for all.
        import: Option<Vec<(u64, u64)>>,
    },
}

/// A `babel` protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Babel {
    /// Its place among [`Settings::protocols`].
    pub source: u16,
    /// What it is told.
    pub run: crate::babel::Babel,
    /// Which routes it tells others of, its own among them, for each of its channels.
    pub export: Vec<ChannelFilter>,
}

/// One of the protocols that `bgpfc-igpd` runs.
#[derive(Clone, Copy, Debug)]
pub struct AnyIgp<'a> {
    /// Its name.
    pub name: &'a str,
    /// Its place among [`Settings::protocols`].
    pub source: u16,
    /// Which routes it tells others of, by family.
    pub export: &'a [ChannelFilter],
    /// What it is.
    pub kind: IgpKind,
}

/// The kinds of those.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IgpKind {
    /// `ospf`.
    Ospf,
    /// `rip`.
    Rip,
    /// `radv`.
    Radv,
    /// `babel`.
    Babel,
}

/// A pattern of interfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    /// Without `-` before it.
    pub takes: bool,
    /// The names.
    pub mask: Option<Arc<str>>,
    /// The addresses.
    pub prefix: Option<Prefix>,
}

impl Interface {
    /// Whether the interface `name` with the address `addr` is one of `patterns`: the first
    /// that is about it says so.
    #[must_use]
    pub fn is_among(patterns: &[Interface], name: &str, addr: IpAddr) -> bool {
        let is_it = |p: &&Interface| {
            p.mask.as_ref().is_none_or(|m| glob(m, name)) && p.prefix.is_none_or(|n| n.covers(addr))
        };
        patterns.is_empty() || patterns.iter().find(is_it).is_some_and(|p| p.takes)
    }
}

/// What the routes of one or more protocols go through, by family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filtering {
    /// What it is called: the protocol that it was first of, and the direction.
    pub name: String,
    /// Each family's.
    pub channels: Vec<ChannelFilter>,
}

/// What the routes of one family go through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelFilter {
    /// The family.
    pub family: AddressFamily,
    /// The filter.
    pub through: Through,
    /// `export in`: only what is in this prefix.
    pub within: Option<Prefix>,
    /// What routes have before an import filter sees them.
    pub before: Before,
    /// What is done with the next hop on export.
    pub next_hop: NextHop,
    /// `aigp originate`: on export, a route of another protocol has for its AIGP what it costs there.
    pub originates_aigp: bool,
}

impl ChannelFilter {
    /// The one for `family` that does nothing but `through`.
    #[must_use]
    pub fn new(family: AddressFamily, through: Through) -> ChannelFilter {
        ChannelFilter {
            family,
            through,
            within: None,
            before: Before::default(),
            next_hop: NextHop::default(),
            originates_aigp: false,
        }
    }
}

/// What a route has before an import filter sees it, if not what every route has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Before {
    /// `preference`.
    pub preference: Option<u32>,
    /// `default bgp_local_pref`, for routes that come without; of an export filter, what routes
    /// of our own that have none after it go out with to a neighbor who is told of it.
    pub local_pref: Option<u32>,
    /// `label policy` of the `mpls` channel, for routes that get labels.
    pub label: Option<LabelPolicy>,
}

/// `next hop self`, `next hop keep` and `next hop address`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NextHop {
    /// Whose routes get our own address.
    pub own: For,
    /// Whose routes keep theirs where ours would be used.
    pub keep: For,
    /// What our own address is.
    pub address: Option<std::net::IpAddr>,
}

/// A protocol as commands show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Protocol {
    /// Its name.
    pub name: Arc<str>,
    /// What it is: `BGP`, `Static` and so on.
    pub kind: &'static str,
    /// `disabled`.
    pub disabled: bool,
    /// `description`.
    pub description: Option<Arc<str>>,
    /// `vrf`.
    pub vrf: Option<Arc<str>>,
    /// Its channels: each with the table, and what `show protocols all` has for its import
    /// and its export filter.
    pub channels: Vec<ShownChannel>,
    /// What a `pipe` is between.
    pub pipe: Option<ShownPipe>,
}

impl Protocol {
    /// Whether it is one that `bgpfc-igpd` runs.
    #[must_use]
    pub fn is_igp(&self) -> bool {
        matches!(self.kind, "OSPF" | "RIP" | "RAdv" | "Babel")
    }
}

/// A customer and its providers, none for one of the top.
pub type Providers = (u32, Vec<u32>);

/// A `pipe` as commands show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShownPipe {
    /// `table`.
    pub table: Arc<str>,
    /// `peer table`.
    pub peer: Arc<str>,
    /// What routes from the second to the first go through, as in [`ShownChannel::import`].
    pub import: Arc<str>,
    /// And from the first to the second.
    pub export: Arc<str>,
}

/// A channel as commands show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShownChannel {
    /// `ipv4` and so on.
    pub name: Arc<str>,
    /// Its table.
    pub table: Arc<str>,
    /// `preference`.
    pub preference: u32,
    /// `ACCEPT`, `REJECT`, the name of the filter or `(unnamed)`.
    pub import: Arc<str>,
    /// The same of the export filter.
    pub export: Arc<str>,
    /// `import table` or `import keep filtered`: how many it filtered is told.
    pub keeps: bool,
    /// `next hop address`.
    pub next_hop: Option<IpAddr>,
}

/// The word for a kind of tables, by its number in [`Settings::tables`].
#[must_use]
pub fn net_word(kind: u8) -> &'static str {
    read::NETS.iter().find(|n| n.1 == kind).map_or("", |n| n.0)
}

/// Whether `text` is in BIRD's language and not in bgpfcd's own: by the first statement
/// that only one of the two has.
#[must_use]
pub(crate) fn is_bird(text: &str) -> bool {
    // Files that others include may say what these do.
    let mut words = Lexer::new("", text.to_owned(), None);
    let mut depth = 0u32;
    let mut starts = true;
    loop {
        let first = match words.peek() {
            Ok(Token::Word(w)) if starts && depth == 0 => w.clone(),
            Ok(Token::End) => return false,
            // What is no word of BIRD's: `include` in the middle of what this looks at, or
            // the bgpfcd language, whose names have hyphens and slashes.
            Err(e) => return e.message.contains("Include"),
            _ => String::new(),
        };
        let second = words.peek_at(1).ok().cloned();
        let after = |w: &str| matches!(&second, Some(Token::Word(s)) if s == w);
        let is_name = matches!(&second, Some(Token::Word(_) | Token::Name(_)));
        match first.as_str() {
            "protocol" | "template" | "define" | "filter" | "function" | "attribute"
            | "timeformat" | "watchdog" | "roa4" | "roa6" | "aspa" | "flow4" | "flow6" | "vpn4"
            | "vpn6" | "mpls" | "ipv4" | "ipv6" | "evpn" | "eth" | "thread" | "hostname"
            | "mrtdump" | "cli" | "eval" | "debug"
                if is_name || matches!(second, Some(Token::Number(_) | Token::Text(_))) =>
            {
                return true;
            }
            "router" => return after("id"),
            "log" if !matches!(second, Some(Token::Sign("{"))) => return true,
            "graceful" => return after("restart"),
            "neighbor" | "policy" | "prefix" | "local" | "listen" | "fib" | "control" | "rpki"
            | "bmp" | "originate" | "convergence" => return false,
            _ => {}
        }
        match words.take() {
            Ok(Token::Sign("{")) => depth += 1,
            Ok(Token::Sign("}")) => {
                depth = depth.saturating_sub(1);
                starts = depth == 0;
                continue;
            }
            Ok(Token::Sign(";")) => {
                starts = true;
                continue;
            }
            Ok(Token::End) => return false,
            Err(_) => return true,
            Ok(_) => {}
        }
        starts = false;
    }
}

/// The files that `name`, which `from` includes, stands for: one, or those that a pattern
/// fits, in the order of their names.
fn included(name: &str, from: &Path) -> Result<Vec<PathBuf>, String> {
    let path = from.parent().unwrap_or(Path::new("")).join(name);
    if !name.contains(['*', '?', '[']) {
        return Ok(vec![path]);
    }
    let wrong = |e: &dyn std::fmt::Display| format!("Unable to match pattern {name}: {e}");
    let folder = path.parent().unwrap_or(Path::new("."));
    if folder.to_string_lossy().contains(['*', '?', '[']) || name.contains('[') {
        return Err(wrong(&"only `*` and `?` in the name of the file are known"));
    }
    let pattern = path.file_name().unwrap_or_default().to_string_lossy();
    let folder = if folder.as_os_str().is_empty() {
        Path::new(".")
    } else {
        folder
    };
    let mut all = Vec::new();
    for entry in std::fs::read_dir(folder).map_err(|e| wrong(&e))? {
        let entry = entry.map_err(|e| wrong(&e))?;
        let file = entry.file_name().to_string_lossy().into_owned();
        // As glob(7) has it, one with a dot first is not meant.
        if !file.starts_with('.') && bgpfc_filter::value::glob(&pattern, &file) {
            all.push(folder.join(file));
        }
    }
    all.sort();
    Ok(all)
}

/// Read a file in BIRD's language.
///
/// # Errors
/// The first thing that cannot be read, or everything that cannot be run.
pub(crate) fn parse(
    file: &str,
    text: &str,
    path: Option<&Path>,
    check: &dyn Fn(&Config) -> Vec<ConfigError>,
) -> Result<Config, ConfigErrors> {
    let mut read: Vec<(String, String)> = vec![(file.to_owned(), text.to_owned())];
    let done = {
        let mut include = |name: &str, from: &Path| {
            let mut all = Vec::new();
            for path in included(name, from)? {
                let text = std::fs::read_to_string(&path)
                    .map_err(|e| format!("Unable to open included file {}: {e}", path.display()))?;
                read.push((path.display().to_string(), text.clone()));
                all.push((path, text));
            }
            Ok(all)
        };
        let include: Option<&mut bgpfc_filter::lexer::Include<'_>> = match path {
            Some(_) => Some(&mut include),
            None => None,
        };
        let words = Lexer::new(file, text.to_owned(), include);
        let mut parser = Parser::new(words, Symbols::default());
        let done = read::Reader::new(&mut parser).read();
        done.map(|f| (f, parser.symbols))
    };
    let files = Files::of(read);
    match done {
        Ok((file, symbols)) => Source(Arc::new(Whole {
            file,
            symbols: Arc::new(symbols),
            files,
        }))
        .run(check),
        Err(e) => {
            let at = e.at.as_ref();
            let at = at.map_or(Pos { line: 1, col: 1 }, |at| place(&files, at));
            let error = ConfigError::new(at, e.message);
            Err(ConfigErrors::new(files, vec![error]))
        }
    }
}

/// Where `at` is in `files`.
fn place(files: &Files, at: &bgpfc_filter::At) -> Pos {
    let pos = Pos {
        line: at.line,
        col: at.col,
    };
    files.pos(&at.file, pos)
}

/// The file as it was read, to make a configuration of again. It is no part of what that says.
#[derive(Clone)]
pub struct Source(Arc<Whole>);

struct Whole {
    file: read::File,
    symbols: Arc<Symbols>,
    files: Files,
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Source")
    }
}

impl PartialEq for Source {
    fn eq(&self, _: &Source) -> bool {
        true
    }
}

impl Eq for Source {}

impl Source {
    /// The configuration that it is with the protocols of `switched` disabled, or not, as it says
    /// there. The main tables stay those of `running` ([`Settings::main`]) while the file has
    /// them.
    ///
    /// # Errors
    /// Why there is none.
    pub fn switched(
        &self,
        switched: &BTreeMap<Arc<str>, bool>,
        running: &[Arc<str>],
        check: &dyn Fn(&Config) -> Vec<ConfigError>,
    ) -> Result<Config, ConfigErrors> {
        let mut file = self.0.file.clone();
        for p in file.protocols.iter_mut().filter(|p| !p.is_template) {
            if let Some(disabled) = switched.get(&p.name) {
                p.disabled = *disabled;
            }
        }
        self.lowered(&file, running, check)
    }

    fn run(&self, check: &dyn Fn(&Config) -> Vec<ConfigError>) -> Result<Config, ConfigErrors> {
        self.lowered(&self.0.file, &[], check)
    }

    fn lowered(
        &self,
        file: &read::File,
        running: &[Arc<str>],
        check: &dyn Fn(&Config) -> Vec<ConfigError>,
    ) -> Result<Config, ConfigErrors> {
        let Whole { symbols, files, .. } = &*self.0;
        let pos = |at: &bgpfc_filter::At| place(files, at);
        let errors = match lower::lower(file, Arc::clone(symbols), running, &pos) {
            Ok(mut config) => {
                let mut errors = Vec::new();
                let planes = config.bird.iter().flat_map(|b| &b.planes);
                for c in std::iter::once(&config).chain(planes.map(|p| &p.1)) {
                    let more = crate::validate::validate(c).into_iter().chain(check(c));
                    let new: Vec<_> = more.filter(|e| !errors.contains(e)).collect();
                    errors.extend(new);
                }
                if errors.is_empty() {
                    config.warnings.sort_by_key(|w| w.pos);
                    if let Some(bird) = &mut config.bird {
                        bird.source = Some(self.clone());
                    }
                    return Ok(config);
                }
                errors
            }
            Err(errors) => errors,
        };
        Err(ConfigErrors::new(files.clone(), errors))
    }
}

#[cfg(test)]
mod tests;
