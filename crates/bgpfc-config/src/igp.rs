//! The configuration of the IGP daemon, `bgpfc-igpd`: a file of its own in the same
//! language (`docs/igp.md`).
//!
//! ```
//! let text = "router-id 192.0.2.1;
//!     ospf { area 0 { interface eth0 { cost 10; } interface lo; } }";
//! let config = bgpfc_config::igp::parse_str("igpd.conf", text).unwrap();
//! assert_eq!(config.ospf[0].areas[0].interfaces[0].cost, Some(10));
//! ```

use std::net::{IpAddr, Ipv4Addr};
use std::ops::Range;
use std::path::{Path, PathBuf};

use bgpfc_isis as isis;
use bgpfc_radv as radv;
use bgpfc_rip as rip;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use crate::ast::{self, FibMode, PrefixList};
use crate::babel::Babel;
use crate::bird::Interface;
use crate::error::Pos;
use crate::files::Files;
use crate::{ConfigErrors, LoadError, lower};

/// The whole file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// `router-id`.
    pub router_id: Ipv4Addr,
    /// `log { level ...; }`.
    pub log_level: bgpfc_log::Level,
    /// `netns`: the network namespace to join.
    pub netns: Option<PathBuf>,
    /// `control { socket PATH; }`.
    pub socket: Option<PathBuf>,
    /// `control { bird-socket PATH; }`: the one for BIRD's `birdc`.
    pub bird_socket: Option<PathBuf>,
    /// `fib { ... }`.
    pub fib: Fib,
    /// `prefix-list NAME { ... }`.
    pub prefix_lists: Vec<PrefixList>,
    /// `ospf [v2|v3] { ... }`.
    pub ospf: Vec<Ospf>,
    /// `isis { ... }`.
    pub isis: Option<Isis>,
    /// The `rip` protocols of a file in BIRD's language.
    pub rip: Vec<Rip>,
    /// Its `radv` protocols.
    pub radv: Vec<Radv>,
    /// `protocol babel` of BIRD's language.
    pub babel: Vec<Babel>,
}

/// What becomes of the routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fib {
    /// `mode dry-run|install`.
    pub mode: FibMode,
    /// `table`.
    pub table: u32,
    /// `metric N [plus-cost]`: the kernel's metric of the routes. A route of BGP with a
    /// lower one is used before it.
    pub metric: u32,
    /// Whether the cost of a route is added to it, for whoever goes by the metric, as
    /// `igp-cost kernel-metric` of bgpfcd does.
    pub plus_cost: bool,
}

impl Default for Fib {
    fn default() -> Fib {
        Fib {
            mode: FibMode::DryRun,
            table: 254,
            metric: 110,
            plus_cost: false,
        }
    }
}

/// `ospf`: an OSPF process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ospf {
    /// Where it is.
    pub pos: Pos,
    /// What a file in BIRD's language calls it.
    pub name: Option<String>,
    /// 2, or 3 with `v3`.
    pub version: u8,
    /// `family ipv4|ipv6`: whose routes these are; in version 3 either.
    pub afi: Afi,
    /// `instance`: the Instance ID of version 3 (RFC 5838 §2.1).
    pub instance: u8,
    /// `reference-bandwidth`, in Mbit/s: the cost of an interface without `cost` is
    /// this divided by its speed.
    pub reference_bandwidth: u32,
    /// `maximum-paths`.
    pub max_paths: u8,
    /// `merge external` of BIRD's language: whether routes from outside that several routers
    /// tell of alike are used together, as they are in our own.
    pub merge_externals: bool,
    /// `graceful restart` of BIRD's language.
    pub restart: Restart,
    /// `vpn pe` of BIRD's language.
    pub role: Role,
    /// `rfc1583compat` of BIRD's language (RFC 2328 §C.1).
    pub rfc1583: bool,
    /// `stub-router`: have others go around us (RFC 6987).
    pub stub_router: bool,
    /// `redistribute { ... }`, in order.
    pub redistribute: Vec<Redistribute>,
    /// `default-route`: tell everybody of a route to everywhere.
    pub default_route: Option<Metric>,
    /// `area ID { ... }`.
    pub areas: Vec<Area>,
}

/// What a router is to a VPN whose sites speak OSPF (RFC 4577).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Nothing.
    Plain,
    /// `vpn pe`: the provider's edge.
    ProviderEdge,
}

/// What there is of the graceful restart of RFC 3623.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restart {
    /// Nothing, as in our own language, and with `graceful restart no`.
    None,
    /// `graceful restart aware`, which is what BIRD's language has by default: we help a neighbor
    /// that starts again.
    Helps,
}

/// `isis`: the IS-IS process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Isis {
    /// Where it is.
    pub pos: Pos,
    /// `area`: one to three names of the area.
    pub areas: Vec<isis::Area>,
    /// `system-id`; of the router ID by default.
    pub system: Option<isis::SystemId>,
    /// `level 1|2|1-2`.
    pub levels: isis::Levels,
    /// `family`: whether IPv4 and IPv6 are routed.
    pub families: isis::Families,
    /// `multi-topology`: whether IPv6 has its own (RFC 5120).
    pub multi_topology: bool,
    /// `hostname`; that of the host by default.
    pub hostname: Option<String>,
    /// `reference-bandwidth`, as of [`Ospf`].
    pub reference_bandwidth: u32,
    /// `maximum-paths`.
    pub max_paths: u8,
    /// `stub-router`: have others go around us (RFC 3787 §4).
    pub stub_router: bool,
    /// `leak`: tell level 1 of what level 2 has (RFC 5302), or of that part of it that
    /// is in a prefix list.
    pub leak: Option<Option<String>>,
    /// `redistribute { ... }`, in order.
    pub redistribute: Vec<Redistribute>,
    /// `default-route`.
    pub default_route: Option<Metric>,
    /// `password-file` or `key`: of LSPs and the lists of them.
    pub auth: Auth,
    /// `interface NAME { ... }`.
    pub interfaces: Vec<IsisInterface>,
}

/// `interface NAME { ... }` of `isis`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsisInterface {
    /// Where it is.
    pub pos: Pos,
    /// Its name, as that of an [`OspfInterface`].
    pub name: String,
    /// `cost`.
    pub cost: Option<u32>,
    /// `type`.
    pub kind: Option<LinkKind>,
    /// `level`: of those of the process.
    pub levels: isis::Levels,
    /// `hello-interval`.
    pub hello: u16,
    /// `hold-multiplier`.
    pub multiplier: u16,
    /// `priority`.
    pub priority: u8,
    /// `password-file` or `key`: of hellos.
    pub auth: Auth,
}

/// `protocol rip` of BIRD's language: a RIP process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rip {
    /// Where it is.
    pub pos: Pos,
    /// How it is called.
    pub name: Option<String>,
    /// `rip`, or `rip ng`.
    pub kind: rip::Kind,
    /// `infinity`.
    pub infinity: u8,
    /// `ecmp`: how many next hops a route may have; 0 for one, with the neighbor that it is
    /// from.
    pub max_paths: u8,
    /// `interface`.
    pub interfaces: Vec<RipInterface>,
}

/// `interface` of `rip`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RipInterface {
    /// The patterns of its name.
    pub among: Vec<Interface>,
    /// `metric`.
    pub metric: u8,
    /// `ecmp weight`.
    pub weight: u16,
    /// `passive`.
    pub talk: rip::Talk,
    /// `split horizon` and `poison reverse`.
    pub horizon: rip::Horizon,
    /// `mode`; by default a broadcast for version 1 alone.
    pub mode: Option<RipMode>,
    /// `address`: where to send to in the place of the group or the broadcast address.
    pub address: Option<IpAddr>,
    /// `port`.
    pub port: u16,
    /// `version`.
    pub version: u8,
    /// `demand circuit`.
    pub demand: bool,
    /// `version only`, `check zero`, and the TTL with `ttl security`.
    pub checks: rip::config::Checks,
    /// The TTL that packets go out with: 255 with `ttl security` and `ttl security tx only`.
    pub ttl: u8,
    /// `update time` and the others.
    pub times: rip::Times,
    /// `tx class` or `tx dscp`: the octet of the IP header.
    pub tos: u8,
    /// `tx priority`.
    pub priority: u32,
    /// `rx buffer`.
    pub receives: Room,
    /// `tx length`.
    pub sends: Room,
    /// `check link`: it is not used without a carrier.
    pub needs_link: bool,
    /// `bfd`.
    pub bfd: bool,
    /// `authentication` and `password`.
    pub auth: rip::Auth,
}

/// `protocol radv` of BIRD's language: what hosts are told in router advertisements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Radv {
    /// Where it is.
    pub pos: Pos,
    /// How it is called.
    pub name: Option<String>,
    /// `trigger`: the router is one while it has this route.
    pub trigger: Option<Prefix>,
    /// `propagate routes`: hosts are told of all others that `export` lets out.
    pub propagates: bool,
    /// What is said on every interface.
    pub common: radv::Config,
    /// `interface`.
    pub interfaces: Vec<RadvInterface>,
}

/// `interface` of `radv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadvInterface {
    /// The patterns of its name.
    pub among: Vec<Interface>,
    /// What is said on it.
    pub settings: radv::config::Settings,
}

/// Whom updates are for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RipMode {
    /// Those in the group of RIP.
    Multicast,
    /// Everybody on the network.
    Broadcast,
}

/// How long packets may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Room {
    /// As the interface has it.
    Mtu,
    /// So many octets, with the headers of IP and UDP.
    Octets(u16),
}

/// The metric of a route from outside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metric {
    /// `metric`.
    pub metric: u32,
    /// `type 1|2`, of OSPF.
    pub type_2: bool,
    /// `tag`.
    pub tag: u32,
}

/// `redistribute PROTOCOL... { ... }`: the kernel's routes of these protocols.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redistribute {
    /// Where it is.
    pub pos: Pos,
    /// Their numbers (`rtm_protocol`).
    pub protocols: Vec<u8>,
    /// `prefix-list`: these of them.
    pub prefix_list: Option<String>,
    /// `maximum`: no more of them, as an IGP is not made for the routes of the
    /// Internet.
    pub maximum: u32,
    /// What they are told with.
    pub metric: Metric,
}

/// `area ID { ... }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Area {
    /// Where it is.
    pub pos: Pos,
    /// Its number.
    pub id: Ipv4Addr,
    /// `stub` or `nssa`.
    pub kind: AreaKind,
    /// `range PREFIX [not-advertise]`, and whether it is advertised.
    pub ranges: Vec<(Prefix, bool)>,
    /// `external { ... }` of BIRD's language.
    pub externals: Vec<ExternalRange>,
    /// `stubnet` of BIRD's language.
    pub stubnets: Vec<Stubnet>,
    /// `interface NAME { ... }`.
    pub interfaces: Vec<OspfInterface>,
    /// `virtual link` of BIRD's language: the other end, by its Router ID, and what there is to say
    /// of any link of two.
    pub virtual_links: Vec<(Ipv4Addr, OspfInterface)>,
}

/// `stubnet`: a network that is told of as if we were on it, or not told of though we are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stubnet {
    /// Which.
    pub prefix: Prefix,
    /// `cost`; `None` with `hidden`.
    pub cost: Option<u16>,
    /// `summary`: it stands for the networks in it.
    pub covers_all: bool,
}

/// What an area takes from outside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AreaKind {
    /// Everything.
    Normal,
    /// `stub`.
    Stub(Stub),
    /// `nssa` (RFC 3101).
    Nssa(Nssa),
}

/// What an `nssa` is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nssa {
    /// As of a `stub`.
    pub stub: Stub,
    /// The default route that goes in where the prefixes of other areas do too: in BIRD's
    /// language with `default nssa` alone.
    pub default: Option<Metric>,
    /// `translator` of BIRD's language: we always tell the others of its external routes.
    pub always_translates: bool,
    /// `translator stability`, in seconds.
    pub stability: u32,
}

impl Nssa {
    /// `TranslatorStabilityInterval` (RFC 3101 §3.1).
    pub const STABILITY: u32 = 40;
}

/// `external` of BIRD's language: prefixes from outside of a not-so-stubby area that others see as
/// one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalRange {
    /// Which.
    pub prefix: Prefix,
    /// Whether others see it at all: not with `hidden`.
    pub advertise: bool,
    /// `tag`.
    pub tag: u32,
}

/// What a `stub` or `nssa` says further.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stub {
    /// Whether the prefixes of other areas go in: not with `no-summary`.
    pub summaries: bool,
    /// `default-cost`.
    pub default_cost: u32,
}

/// Who is on a link that carries no packets to all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statics {
    /// `neighbors`, and whether each is `eligible`.
    pub neighbors: Vec<(IpAddr, bool)>,
    /// `poll`: seconds between Hellos to one of them that is silent.
    pub poll: u32,
    /// `strict nonbroadcast`: whether there is nobody else.
    pub strict: bool,
}

impl Default for Statics {
    fn default() -> Statics {
        Statics {
            neighbors: Vec::new(),
            poll: 20,
            strict: false,
        }
    }
}

/// `interface NAME { ... }` of an area.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OspfInterface {
    /// Where it is.
    pub pos: Pos,
    /// Its name; with a `*` at its end, all that begin so.
    pub name: String,
    /// Patterns in place of a name, in BIRD's language.
    pub among: Vec<Interface>,
    /// `instance` after its name in BIRD's language; that of the process by default.
    pub instance: Option<u8>,
    /// `cost`.
    pub cost: Option<u16>,
    /// `type`; by default as the kernel has it.
    pub kind: Option<LinkKind>,
    /// `hello-interval`.
    pub hello: u16,
    /// `dead-interval`; four times the other by default (RFC 2328 §C.3).
    pub dead: u32,
    /// `wait` of BIRD's language; `dead` in our own (RFC 2328 §9.1).
    pub wait: Option<u32>,
    /// `retransmit-interval`.
    pub retransmit: u16,
    /// `transmit-delay`.
    pub delay: u16,
    /// `priority`.
    pub priority: u8,
    /// `ignore-mtu`.
    pub ignore_mtu: bool,
    /// `password-file` or `key`.
    pub auth: Auth,
    /// `bfd` of BIRD's language: bgpfcd has a session of BFD with each neighbor.
    pub bfd: bool,
    /// How packets go and come.
    pub packets: Packets,
    /// What there is to say of a link of two.
    pub pair: Pair,
    /// `check link` of BIRD's language: whether without a carrier only our addresses there are
    /// told of. In our own language the interface is not there at all then.
    pub needs_link: bool,
    /// Who is there, of BIRD's language.
    pub statics: Statics,
    /// `ecmp weight`: how much of the traffic goes there where several ways are alike.
    pub weight: u16,
}

/// What BIRD's language has to say of a link of two.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pair {
    /// `ptp netmask`: whether Hellos have the length of the network's prefix; by default unless
    /// the link has no network.
    pub netmask: Option<bool>,
    /// `ptp address`: whether our address stands for our end of it.
    pub address: Option<bool>,
    /// `link lsa suppression`: whether there is no link-LSA for it.
    pub no_link_lsa: bool,
}

/// How packets of OSPF go out of an interface and come in, by the options of BIRD's language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packets {
    /// The TTL or hop limit that they go with: 255 with `ttl security`.
    pub ttl: u8,
    /// Whether one that comes with less than 255 is dropped: `ttl security`, but for `tx only`.
    pub checks_ttl: bool,
    /// `tx class` and `tx dscp`: the octet with the DSCP.
    pub tos: u8,
    /// `tx priority`: that within this host.
    pub priority: u32,
    /// `tx length`; that of the interface by default.
    pub longest: Option<u16>,
    /// `real broadcast`: to the broadcast address in the place of the groups.
    pub broadcast: bool,
}

impl Default for Packets {
    fn default() -> Packets {
        Packets {
            // RFC 2328 §A.1: "its TTL set to 1".
            ttl: 1,
            checks_ttl: false,
            // CS6 (RFC 2328 §A.1), and what the kernel has for control.
            tos: 0xc0,
            priority: 7,
            longest: None,
            broadcast: false,
        }
    }
}

/// What kind of link an interface is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkKind {
    /// `broadcast`.
    Broadcast,
    /// `point-to-point`.
    PointToPoint,
    /// `type nonbroadcast` of BIRD's language.
    NonBroadcast,
    /// `type pointomultipoint`.
    PointToMultipoint,
    /// `passive`: nobody is spoken to.
    Passive,
}

/// How packets are authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Auth {
    /// Not at all.
    None,
    /// `password-file`: for all to read (RFC 2328 §D.2, RFC 1142 §9.5).
    Password(PathBuf),
    /// The same, with passwords that stand in the file, in BIRD's language.
    Plain(Vec<Key>),
    /// `key ID { ... }`: digests; the first signs.
    Keys(Vec<Key>),
}

/// `key ID { ... }`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    /// Its number.
    pub id: u16,
    /// `algorithm`.
    pub algorithm: Algorithm,
    /// `secret-file`.
    pub secret_file: PathBuf,
    /// `secret-format hex`.
    pub hex: bool,
    /// One that stands in the file, in BIRD's language.
    pub secret: Option<ast::Key>,
    /// While it signs, in seconds since 1970: for always in our own language.
    pub signs: Range<u64>,
    /// While what it has signed is taken.
    pub accepted: Range<u64>,
}

impl Key {
    /// For always.
    pub const EVER: Range<u64> = 0..u64::MAX;
}

/// What makes the digests of a key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Algorithm {
    /// `md5`: the secret in the hash, for old routers.
    Md5,
    /// `hmac-sha-1`.
    HmacSha1,
    /// `hmac-sha-256`, unless another is given (RFC 7166 §4.3).
    #[default]
    HmacSha256,
    /// `hmac-sha-384`.
    HmacSha384,
    /// `hmac-sha-512`.
    HmacSha512,
    /// `hmac md5` of BIRD's language.
    HmacMd5,
    /// `keyed sha1` of BIRD's language, and the others: the secret in the hash, as with `md5`.
    KeyedSha1,
    /// `keyed sha256`.
    KeyedSha256,
    /// `keyed sha384`.
    KeyedSha384,
    /// `keyed sha512`.
    KeyedSha512,
}

/// Parse and check the text of a file, which `name` names in errors.
///
/// # Errors
/// Every problem found, in the order of the text.
pub fn parse_str(name: &str, text: &str) -> Result<Config, ConfigErrors> {
    parse_from(name, text, None)
}

fn parse_from(name: &str, text: &str, path: Option<&Path>) -> Result<Config, ConfigErrors> {
    let (files, statements, errors) = Files::read(name, text, path);
    if !errors.is_empty() {
        return Err(ConfigErrors::new(files, errors));
    }
    lower::lower_igp(&statements).map_err(|errors| ConfigErrors::new(files, errors))
}

impl Config {
    /// What of `config`, which is in BIRD's language, is for `bgpfc-igpd`: the routes go to
    /// bgpfcd and not to the kernel.
    #[must_use]
    pub fn of_bird(config: &ast::Config) -> Config {
        let ospf = config.bird.iter().flat_map(|b| &b.ospf);
        let rip = config.bird.iter().flat_map(|b| &b.rip);
        let radv = config.bird.iter().flat_map(|b| &b.radv);
        Config {
            router_id: config.router_id.to_u32().into(),
            log_level: config.log_level,
            netns: None,
            socket: None,
            bird_socket: None,
            fib: Fib::default(),
            prefix_lists: Vec::new(),
            ospf: ospf.map(|o| o.run.clone()).collect(),
            isis: None,
            rip: rip.map(|r| r.run.clone()).collect(),
            radv: radv.map(|r| r.run.clone()).collect(),
            babel: (config.bird.iter().flat_map(|b| &b.babel))
                .map(|b| b.run.clone())
                .collect(),
        }
    }
}

/// Read and parse a file.
///
/// # Errors
/// [`LoadError::Io`] when it cannot be read, else as [`parse_str`].
pub fn parse_file(path: &Path) -> Result<Config, LoadError> {
    let name = path.display().to_string();
    let text = std::fs::read_to_string(path).map_err(|e| LoadError::Io(name.clone(), e))?;
    parse_from(&name, &text, Some(path)).map_err(LoadError::Config)
}
