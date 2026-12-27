//! Filters of a configuration in BIRD's language ([`bgpfc_config::bird`]), run on routes.
//!
//! The attributes that filters set and that are none of BGP go with the route as
//! [`Extra`], in octets that this module alone reads and writes.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use bgpfc_config::Config;
use bgpfc_config::bird::{
    self, ChannelFilter, Direct, For, IgpKind, Interface, NextHop as NextHopRule, Settings, Through,
};
use bgpfc_filter::run::Nothing;
use bgpfc_filter::value::{constant, lc_key, path_last};
use bgpfc_filter::visit::{Act, visit};
use bgpfc_filter::{Attribute, Filter, Known, Net, Outcome, Type, Uses, Value};
use bgpfc_rib::attrs::UnknownAttribute;
use bgpfc_rib::fec::LabelPolicy;
use bgpfc_rib::igp::Told;
use bgpfc_rib::nexthop::Hop;
use bgpfc_rib::{
    AspaSet, AspaState, AttrSet, Checks, Extra, ForKernel, Forward, LocalSource, OriginSaid,
    PathAttrs, PathDirection, RouteOrigin, RovState, ValidationSource, Verdict, VrpSet,
};
use bgpfc_wire::aigp::Aigp;
use bgpfc_wire::as_path::{AsPath, PathRef};
use bgpfc_wire::attribute::{Origin, flags};
use bgpfc_wire::community::{Community, ExtendedCommunity, LargeCommunity};
use bgpfc_wire::mp::NextHop;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::scope;
use bgpfc_wire::types::{AddressFamily, Afi, Asn, ClusterId, RouterId};
use bgpfc_wire::update::PeerKind;

use crate::Route;

pub mod labels;

/// Where the numbers of the kernel's metrics start, and those of the attributes that every
/// configuration has, among those of [`Extra::own`]; the operator's own start at 0.
const KERNEL: u32 = 0x1_0000;
const KNOWN: u32 = 0x2_0000;

/// How many lines a second say that a filter went wrong.
const MOST_LINES: u64 = 10;

/// What routes go through, by family.
#[derive(Clone, Debug)]
pub(crate) struct Channels(Vec<ChannelFilter>);

impl Channels {
    pub(crate) fn new(channels: &[ChannelFilter]) -> Channels {
        Channels(channels.to_vec())
    }

    fn uses(&self, what: Uses) -> bool {
        self.0.iter().any(|c| match &c.through {
            Through::Filter(f) => f.uses.has(what),
            Through::All | Through::None => false,
        })
    }

    /// Whether a route's validation state makes a difference.
    pub(crate) fn reads_rov(&self) -> bool {
        self.uses(Uses::VALIDITY)
    }

    /// The sets of validation states that they ask for ([`Policy::states`](crate::Policy)).
    pub(crate) fn states(&self) -> Vec<Vec<RovState>> {
        if self.uses(Uses::VALIDITY) && self.uses(Uses::PRINTS) {
            // It may say what it found.
            return RovState::ALL.map(|s| vec![s]).into();
        }
        // As the filter sees them: a route that is not validated is `ROA_UNKNOWN`.
        let unknown = vec![RovState::Disabled, RovState::NotFound];
        let each = [unknown, vec![RovState::Valid], vec![RovState::Invalid]];
        let asked = each.into_iter().zip(Uses::STATES);
        asked
            .filter_map(|(set, s)| self.uses(s).then_some(set))
            .collect()
    }

    /// What they ask of the validation data itself.
    pub(crate) fn checks(&self) -> Checks {
        Checks {
            paths: self.uses(Uses::PATHS),
            origins: self.uses(Uses::ORIGINS),
        }
    }

    fn of(&self, family: AddressFamily) -> Option<&ChannelFilter> {
        self.0.iter().find(|c| c.family == family)
    }
}

/// What the names of the protocols are, for `proto`.
#[derive(Clone, Debug, Default)]
pub(crate) struct Names {
    neighbors: HashMap<IpAddr, Arc<str>>,
    /// Those of all protocols, in the order that [`Extra::source`] counts them, and of which kind
    /// each is.
    protocols: Vec<(Arc<str>, &'static str)>,
    /// Whether a filter asks for `gw` or `ifname`.
    asks_ways: bool,
    /// Those of the route at hand, as the RIB says before. It asks from one thread.
    way: Arc<Mutex<(Option<IpAddr>, String)>>,
    /// Where it leads, if that is no IP prefix, likewise.
    net: Arc<Mutex<Option<Net>>>,
    /// What the RIB validates with.
    data: Data,
}

/// What there is to validate with, for what filters ask besides the state of a route.
#[derive(Clone, Default)]
struct Data(Arc<RwLock<Option<Arc<dyn ValidationSource>>>>);

impl std::fmt::Debug for Data {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Data")
    }
}

impl Names {
    pub(crate) fn new(cfg: &Config) -> Names {
        let Some(bird) = &cfg.bird else {
            return Names::default();
        };
        let neighbors = cfg.protocol_names().into_iter();
        Names {
            neighbors: neighbors.map(|(a, n)| (a, n.into())).collect(),
            protocols: (bird.protocols.iter())
                .map(|p| (Arc::clone(&p.name), p.kind))
                .collect(),
            asks_ways: asks_ways(bird),
            way: Arc::default(),
            net: Arc::default(),
            data: Data::default(),
        }
    }

    pub(crate) fn asks_ways(&self) -> bool {
        self.asks_ways
    }

    /// See [`Policies::goes`](bgpfc_rib::Policies::goes).
    pub(crate) fn goes(&self, router: Option<IpAddr>, interface: Option<&str>) {
        let mut way = self.way.lock().unwrap_or_else(PoisonError::into_inner);
        way.0 = router;
        way.1.clear();
        way.1.push_str(interface.unwrap_or_default());
    }

    /// See [`Policies::names`](bgpfc_rib::Policies::names).
    pub(crate) fn names(&self, family: AddressFamily, key: &[u8]) {
        *self.net.lock().unwrap_or_else(PoisonError::into_inner) = labels::net(family, key);
    }

    /// The kind of the protocol that the route with `attrs` of ours is from.
    fn kind(&self, attrs: Option<&Extra>) -> Option<&'static str> {
        let at = attrs?.source?;
        self.protocols.get(usize::from(at)).map(|p| p.1)
    }

    /// See [`Policies::checks_with`](bgpfc_rib::Policies::checks_with).
    pub(crate) fn checks_with(&self, source: &Arc<dyn ValidationSource>) {
        let mut data = self.data.0.write().unwrap_or_else(PoisonError::into_inner);
        *data = Some(Arc::clone(source));
    }

    /// What `ask` finds in the data; `None` if there is none.
    fn validity<T>(&self, ask: impl FnOnce(&dyn ValidationSource) -> T) -> Option<T> {
        let data = self.data.0.read().unwrap_or_else(PoisonError::into_inner);
        data.as_deref().map(ask)
    }

    /// The name of the protocol that a route is `from`.
    fn of(&self, from: IpAddr, attrs: Option<&Extra>) -> Arc<str> {
        let own = attrs.and_then(|e| e.source);
        let own = own.and_then(|n| self.protocols.get(usize::from(n)).map(|p| &p.0));
        match own.or_else(|| self.neighbors.get(&from)) {
            Some(name) => Arc::clone(name),
            None => from.to_string().into(),
        }
    }
}

/// Whether any filter for routes asks where they go.
fn asks_ways(bird: &Settings) -> bool {
    let of_neighbors = bird.filterings.iter().flat_map(|f| &f.channels);
    let of_igps = bird.igps().flat_map(|p| p.export);
    of_neighbors.chain(&bird.kernel).chain(of_igps).any(|c| {
        let mut asks = false;
        if let Through::Filter(f) = &c.through {
            let ways = [Known::Gw, Known::Ifname].map(|k| Act::Reads(Attribute::Known(k)));
            visit(&f.body, &mut |act, _| asks |= ways.contains(&act));
        }
        asks
    })
}

/// The attributes as they are now: those that the route came with, or a copy that something
/// was changed in.
enum Now<'a> {
    Before(&'a AttrSet),
    Changed(Box<PathAttrs>),
}

/// A route as a filter sees it.
struct Seen<'a> {
    route: &'a Route<'a>,
    /// The name of the protocol that a route is from.
    names: &'a dyn Fn(IpAddr, Option<&Extra>) -> Arc<str>,
    /// What only a command knows.
    more: Option<&'a More<'a>>,
    /// Else what the RIB has said.
    way: Option<&'a Names>,
    /// The neighbor it is from, or what stands for a source of our own, and its kind.
    from: (IpAddr, PeerKind),
    now: Now<'a>,
    /// Whether the state that the RIB says is that of the path that the route has: not once a
    /// policy may have changed it.
    is_stated: bool,
    /// Whether it has set the next hop itself.
    has_next_hop: bool,
    /// What it has printed of a line.
    line: String,
}

/// The VRPs and ASPA records that there are, for filters and expressions of commands.
#[derive(Clone, Debug, Default)]
pub struct Records {
    /// The VRPs of a cache and of the configuration.
    pub vrps: Vec<Arc<VrpSet>>,
    /// The ASPA records of both.
    pub aspas: AspaSet,
}

impl Records {
    /// The state of a route to `prefix` that `asn` originates (RFC 6811 §2).
    ///
    /// Time: as [`VrpSet::validate`].
    fn state(&self, prefix: Prefix, asn: u32) -> RovState {
        let origin = RouteOrigin::As(Asn(asn));
        let better = |s: &RovState| match s {
            RovState::Valid => 2,
            RovState::Invalid => 1,
            _ => 0,
        };
        let states = self.vrps.iter().map(|v| v.validate(prefix, origin));
        states.max_by_key(better).unwrap_or(RovState::NotFound)
    }
}

/// An expression without a route may ask for them all the same.
impl bgpfc_filter::Route for Records {
    fn read(&self, a: Attribute) -> Value {
        Nothing.read(a)
    }

    fn write(&mut self, a: Attribute, value: Value) -> Result<(), String> {
        Nothing.write(a, value)
    }

    fn remove(&mut self, _: Attribute) {}

    fn path(&self) -> PathRef<'_> {
        PathRef::from_words(&[])
    }

    fn any(&self, _: Known, _: &mut dyn FnMut(u128) -> bool) -> bool {
        false
    }

    fn roa_check(&self, table: &str, of: Option<(Net, u32)>) -> Result<Value, String> {
        let Some((net, asn)) = of else {
            return Nothing.roa_check(table, of);
        };
        let state = net.prefix().map(|p| self.state(p, asn));
        Ok(origin_checked(state.unwrap_or(RovState::NotFound)))
    }

    fn aspa_check(&self, _: &str, path: &Value, upstream: bool) -> Result<Value, String> {
        Ok(path_checked(path, upstream, |p, d| {
            Some(self.aspas.verify(&p, d))
        }))
    }

    fn print(&mut self, _: &str, _: bool) {}
}

/// `state` as filters have it.
fn origin_checked(state: RovState) -> Value {
    let name = match state {
        RovState::Valid => "ROA_VALID",
        RovState::Invalid => "ROA_INVALID",
        RovState::NotFound | RovState::Disabled => "ROA_UNKNOWN",
    };
    constant(name).unwrap_or(Value::Void)
}

/// What `verdict` says of `path`, as filters have it.
fn path_checked(
    path: &Value,
    upstream: bool,
    verdict: impl FnOnce(PathRef<'_>, PathDirection) -> Option<AspaState>,
) -> Value {
    let empty = AsPath::empty();
    let path = match path {
        Value::Path(p) => p.by_ref(),
        _ => empty.by_ref(),
    };
    let direction = if upstream {
        PathDirection::Upstream
    } else {
        PathDirection::Downstream
    };
    // No records yet is the same to BIRD as a table without any.
    let found = verdict(path, direction).filter(|v| *v != AspaState::Disabled);
    let name = match found.unwrap_or_else(|| AspaSet::new().verify(&path, direction)) {
        AspaState::Valid => "ASPA_VALID",
        AspaState::Invalid => "ASPA_INVALID",
        AspaState::Unknown | AspaState::Disabled => "ASPA_UNKNOWN",
    };
    constant(name).unwrap_or(Value::Void)
}

/// What commands know of a route that policy does not.
pub struct More<'a> {
    /// The router that packets go to.
    pub gateway: Option<IpAddr>,
    /// Over which interface.
    pub interface: Option<&'a str>,
    /// The cost to the next hop.
    pub cost: u32,
    /// What to validate with.
    pub records: &'a Records,
    /// Where the route leads, if that is no IP prefix.
    pub net: Option<Net>,
    /// Of a route of ours, the kind of its protocol.
    pub kind: Option<&'static str>,
}

impl std::fmt::Debug for More<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("More")
            .field("gateway", &self.gateway)
            .field("interface", &self.interface)
            .field("cost", &self.cost)
            .finish_non_exhaustive()
    }
}

/// What a filter of a command makes of a route.
#[derive(Clone, Debug)]
pub enum Shows {
    /// It is not to be shown.
    No,
    /// It is, as it is.
    AsItIs,
    /// It is, as the filter has changed it.
    Changed(Arc<AttrSet>),
}

/// What `filter`, one of a command, makes of `route`, which is from its neighbor and whose
/// protocol has a name by `names`. One that goes wrong does not accept it.
#[must_use]
pub fn shows(
    filter: &Filter,
    route: &Route<'_>,
    names: &dyn Fn(IpAddr, Option<&Extra>) -> Arc<str>,
    more: &More<'_>,
) -> Shows {
    let mut seen = Seen {
        route,
        names,
        more: Some(more),
        way: None,
        is_stated: false,
        from: (route.neighbor, route.kind),
        now: Now::Before(route.attrs),
        has_next_hop: false,
        line: String::new(),
    };
    if !bgpfc_filter::run(filter, &mut seen).accepts {
        return Shows::No;
    }
    match seen.now {
        Now::Before(_) => Shows::AsItIs,
        Now::Changed(a) => Shows::Changed((*a).into()),
    }
}

/// Whether `filter`, one of a command, accepts a record of a table of ROAs or ASPAs: `net`,
/// from a protocol of this name and preference that has it from its file or from a cache.
#[must_use]
pub fn shows_record(
    filter: &Filter,
    net: Net,
    (protocol, preference): (&Arc<str>, u32),
    is_static: bool,
    records: &Records,
) -> bool {
    let mut seen = SeenRecord {
        net,
        protocol,
        preference,
        is_static,
        records,
        set: Vec::new(),
        line: String::new(),
    };
    bgpfc_filter::run(filter, &mut seen).accepts
}

/// A record of a table of ROAs or ASPAs as a filter sees it.
struct SeenRecord<'a> {
    net: Net,
    protocol: &'a Arc<str>,
    preference: u32,
    is_static: bool,
    records: &'a Records,
    /// What the filter has given it.
    set: Vec<(Attribute, Value)>,
    line: String,
}

impl bgpfc_filter::Route for SeenRecord<'_> {
    fn read(&self, a: Attribute) -> Value {
        if let Some((_, v)) = self.set.iter().find(|(b, _)| *b == a) {
            return v.clone();
        }
        let is = |name| constant(name).unwrap_or(Value::Void);
        match a {
            Attribute::Known(Known::Net) => Value::Net(self.net.clone()),
            Attribute::Known(Known::Proto) => Value::Text(Arc::clone(self.protocol)),
            Attribute::Known(Known::Preference) => Value::Int(self.preference),
            Attribute::Known(Known::Source) if self.is_static => is("RTS_STATIC"),
            Attribute::Known(Known::Source) => is("RTS_RPKI"),
            Attribute::Known(Known::Path) => Value::Void,
            a => Value::empty(a.of()),
        }
    }

    fn write(&mut self, a: Attribute, v: Value) -> Result<(), String> {
        self.set.retain(|(b, _)| *b != a);
        self.set.push((a, v));
        Ok(())
    }

    fn remove(&mut self, a: Attribute) {
        self.set.retain(|(b, _)| *b != a);
    }

    fn path(&self) -> PathRef<'_> {
        let set = self.set.iter().find_map(|(a, v)| match (a, v) {
            (Attribute::Known(Known::Path), Value::Path(p)) => Some(p.by_ref()),
            _ => None,
        });
        set.unwrap_or(PathRef::from_words(&[]))
    }

    fn has_path(&self) -> bool {
        let is_path = |(a, _): &(Attribute, Value)| *a == Attribute::Known(Known::Path);
        self.set.iter().any(is_path)
    }

    fn any(&self, list: Known, is: &mut dyn FnMut(u128) -> bool) -> bool {
        match self.read(Attribute::Known(list)) {
            Value::Clist(l) => l.iter().any(|n| is((*n).into())),
            Value::Eclist(l) => l.iter().any(|n| is((*n).into())),
            Value::Lclist(l) => l.iter().any(|c| is(lc_key(*c))),
            _ => false,
        }
    }

    fn roa_check(&self, _: &str, of: Option<(Net, u32)>) -> Result<Value, String> {
        let (net, asn) = of.unwrap_or_else(|| (self.net.clone(), path_last(self.path())));
        let state = net.prefix().map(|p| self.records.state(p, asn));
        Ok(origin_checked(state.unwrap_or(RovState::NotFound)))
    }

    fn aspa_check(&self, _: &str, path: &Value, upstream: bool) -> Result<Value, String> {
        Ok(path_checked(path, upstream, |path, direction| {
            Some(self.records.aspas.verify(&path, direction))
        }))
    }

    fn print(&mut self, text: &str, ends: bool) {
        said(&mut self.line, text, ends);
    }
}

/// What a filter prints: the end of a line, or more of one.
fn said(line: &mut String, text: &str, ends: bool) {
    *line += text;
    if ends {
        let line = std::mem::take(line);
        bgpfc_log::info!("filter", says = line);
    }
}

/// What OSPF has found out about a route.
#[derive(Clone, Copy, Debug)]
pub struct OfOspf {
    /// Its place in the order of RFC 2328 §11: within an area, to another, and to outside with
    /// a metric of the first and of the second type.
    pub kind: u8,
    /// What it costs, inside only for the second type.
    pub cost: u32,
    /// The metric of the second type.
    pub external: u32,
    /// Its tag, if it leads outside.
    pub tag: u32,
    /// The router that tells of it.
    pub router: std::net::Ipv4Addr,
}

/// What RIP has found out about a route.
#[derive(Clone, Copy, Debug)]
pub struct OfRip {
    /// `rip_metric`.
    pub metric: u32,
    /// `rip_tag`.
    pub tag: u32,
    /// The neighbor that tells of it, if there is one alone.
    pub from: Option<IpAddr>,
}

impl OfRip {
    /// The same as [`Extra::own`] has it, for filters and commands.
    #[must_use]
    pub fn kept(&self) -> Vec<(u32, Box<[u8]>)> {
        let mut extra = Extra::default();
        let mut set = |k: Known, v: Value| {
            extra.set(number_of(k).unwrap_or(KNOWN), encoded(&v));
        };
        set(Known::RipMetric, Value::Int(self.metric));
        set(Known::RipTag, Value::Int(self.tag));
        if let Some(from) = self.from {
            set(Known::From, Value::Ip(from));
        }
        extra.set(
            number_of(Known::Source).unwrap_or(KNOWN),
            Some([RIP].into()),
        );
        extra.own
    }
}

/// The number of RIP where those of [`OSPF`] stand.
const RIP: u8 = 4;

/// The kinds of the routes of OSPF: what `source` is for each, and how commands show it.
const OSPF: [(&str, &str); 4] = [
    ("RTS_OSPF", "I"),
    ("RTS_OSPF_IA", "IA"),
    ("RTS_OSPF_EXT1", "E1"),
    ("RTS_OSPF_EXT2", "E2"),
];

/// What [`Known::Source`] has among [`Extra::own`] for a route of Babel, where those of OSPF
/// and RIP have theirs.
const BABEL: u8 = 5;
/// The number of the sequence number of one, which filters and commands are told nothing of.
const BABEL_SEQNO: u32 = KNOWN + 0xffff;

/// What Babel has found out about a route.
#[derive(Clone, Copy, Debug)]
pub struct OfBabel {
    /// The metric.
    pub metric: u16,
    /// The router that it is from.
    pub router: u64,
    /// Its sequence number there.
    pub seqno: u16,
    /// The neighbor that tells of it.
    pub from: Ipv6Addr,
}

impl OfBabel {
    /// The same as [`Extra::own`] has it, for filters and commands; without `of` for a prefix
    /// that there is no route to any longer.
    #[must_use]
    pub fn kept(of: Option<&OfBabel>) -> Vec<(u32, Box<[u8]>)> {
        let mut extra = Extra::default();
        let mut set = |n: Option<u32>, v: Box<[u8]>| extra.set(n.unwrap_or(KNOWN), Some(v));
        set(number_of(Known::Source), [BABEL].into());
        if let Some(b) = of {
            let metric = u32::from(b.metric).to_be_bytes();
            set(number_of(Known::BabelMetric), metric.into());
            set(
                number_of(Known::BabelRouterId),
                b.router.to_be_bytes().into(),
            );
            set(number_of(Known::From), b.from.octets().into());
            set(Some(BABEL_SEQNO), b.seqno.to_be_bytes().into());
        }
        extra.own
    }
}

/// Whether `extra` is of a route of Babel.
fn is_babel(extra: &Extra) -> bool {
    number_of(Known::Source).and_then(|n| extra.get(n)) == Some(&[BABEL])
}

/// The octets that a route of Babel has for `k`.
fn babel_octets<const N: usize>(extra: &Extra, k: Known) -> Option<[u8; N]> {
    extra.get(number_of(k)?)?.first_chunk().copied()
}

/// The router that a route of Babel is from, as it is written.
fn babel_router(extra: &Extra) -> Option<String> {
    let octets: [u8; 8] = babel_octets(extra, Known::BabelRouterId)?;
    let octets = octets.map(|o| format!("{o:02x}"));
    Some(octets.join(":"))
}

/// What the line of a route of Babel has after its name.
fn babel_line(extra: &Extra, preference: u32) -> String {
    let metric = babel_octets(extra, Known::BabelMetric).map(u32::from_be_bytes);
    // RFC 8966 §3.2.4: infinity.
    let metric = metric.unwrap_or(0xffff);
    let router = babel_router(extra);
    let router = router.unwrap_or_else(|| ["00"; 8].join(":"));
    format!(" ({preference}/{metric}) [{router}]")
}

impl OfOspf {
    /// The same as [`Extra::own`] has it, for filters and commands.
    #[must_use]
    pub fn kept(&self) -> Vec<(u32, Box<[u8]>)> {
        let mut extra = Extra::default();
        let mut set = |k: Known, v: Box<[u8]>| extra.set(number_of(k).unwrap_or(KNOWN), Some(v));
        let int = |n: u32| -> Box<[u8]> { n.to_be_bytes().into() };
        set(Known::Source, [self.kind.min(3)].into());
        set(Known::OspfMetric1, int(self.cost));
        set(Known::OspfRouterId, int(self.router.to_bits()));
        if self.kind > 1 {
            set(Known::OspfTag, int(self.tag));
        }
        if self.kind > 2 {
            set(Known::OspfMetric2, int(self.external));
        }
        extra.own
    }
}

/// What `source` is of a route that another protocol has found, as commands show it.
#[must_use]
pub fn igp_source(extra: &Extra) -> &'static str {
    if is_babel(extra) {
        return "Babel";
    }
    let shown = ["OSPF", "OSPF-IA", "OSPF-E1", "OSPF-E2", "RIP"];
    igp_kind(extra).map_or(shown[0], |k| shown[usize::from(k)])
}

/// The kind of a route of OSPF, or [`RIP`].
fn igp_kind(extra: &Extra) -> Option<u8> {
    let v = extra.get(number_of(Known::Source)?)?;
    v.first().copied().filter(|k| *k <= RIP)
}

/// The same as filters have it.
fn babel_router_text(extra: &Extra) -> Value {
    babel_router(extra).map_or(Value::Void, |r| Value::Text(r.into()))
}

/// The neighbor that a route of RIP or Babel is from, if that is told.
#[must_use]
pub fn told_by(extra: &Extra) -> Option<IpAddr> {
    match decoded(Type::Ip, extra.get(number_of(Known::From)?)?) {
        Value::Ip(a) => Some(a),
        _ => None,
    }
}

/// What the line of a route that another protocol has found has after its name, if it is one:
/// as in ` E2 (150/10/10000) [4d] [192.0.2.1]`, ` (120/6) [004d]` or
/// ` (130/96) [00:00:00:00:c0:00:02:01]`.
#[must_use]
pub fn igp_line(extra: &Extra, preference: u32) -> Option<String> {
    if is_babel(extra) {
        return Some(babel_line(extra, preference));
    }
    let kind = igp_kind(extra)?;
    let int = |k: Known| {
        let v = extra.get(number_of(k)?)?;
        v.first_chunk().map(|n| u32::from_be_bytes(*n))
    };
    if kind == RIP {
        let metric = int(Known::RipMetric).map_or_else(String::new, |n| format!("/{n}"));
        let tag = int(Known::RipTag).filter(|t| *t > 0);
        let tag = tag.map_or_else(String::new, |t| format!(" [{t:04x}]"));
        return Some(format!(" ({preference}{metric}){tag}"));
    }
    let metrics = [Known::OspfMetric1, Known::OspfMetric2].into_iter();
    let metrics: Vec<String> = metrics.filter_map(int).map(|n| format!("/{n}")).collect();
    let tag = int(Known::OspfTag).filter(|t| *t > 0);
    let tag = tag.map_or_else(String::new, |t| format!(" [{t:x}]"));
    let router = int(Known::OspfRouterId).map(std::net::Ipv4Addr::from_bits);
    let router = router.map_or_else(String::new, |r| format!(" [{r}]"));
    let (kind, metrics) = (OSPF[usize::from(kind)].1, metrics.concat());
    Some(format!(" {kind} ({preference}{metrics}){tag}{router}"))
}

/// What of `extra` a command shows: each attribute by its name, which `own` has for those of
/// the operator, and its value.
#[must_use]
pub fn shown(
    extra: &Extra,
    own: &dyn Fn(u16) -> Option<(String, Attribute)>,
) -> Vec<(String, String)> {
    let source = number_of(Known::Source);
    let one = |(n, v): &(u32, Box<[u8]>)| {
        if Some(*n) == source {
            return None;
        }
        let (name, a) = match *n {
            n if n >= KNOWN => {
                let at = usize::try_from(n - KNOWN).ok()?;
                let a = Attribute::Known(bgpfc_filter::tree::KNOWN.get(at)?.0);
                (a.to_string(), a)
            }
            n if n >= KERNEL => {
                let a = Attribute::Kernel(u8::try_from(n - KERNEL).ok()?);
                (a.to_string(), a)
            }
            n => own(u16::try_from(n).ok()?)?,
        };
        let value = decoded(a.of(), v);
        let text = match (a, &value) {
            (Attribute::Known(Known::OspfTag), Value::Int(n)) => format!("0x{n:08x}"),
            (Attribute::Known(Known::RipTag), Value::Int(n)) => format!("{n:04x}"),
            // RFC 4191 §2.1.
            (Attribute::Known(Known::RadvPreference), Value::Enum(_, n)) => match n {
                1 => "high".to_owned(),
                3 => "low".to_owned(),
                _ => "medium".to_owned(),
            },
            (Attribute::Known(Known::BabelRouterId), _) => babel_router(extra)?,
            _ => bgpfc_filter::run::plain(&value),
        };
        Some((name, text))
    };
    extra.own.iter().filter_map(one).collect()
}

/// Whether `extra` of a route from the kernel's side is that of the network of an interface, of a
/// `direct` protocol: any other has the `rtm_protocol` of the kernel's route.
#[must_use]
pub fn is_direct(extra: Option<&Extra>) -> bool {
    let number = number_of(Known::KrtSource);
    extra
        .is_some_and(|e| e.source.is_some() && number.is_some_and(|number| e.get(number).is_none()))
}

impl Seen<'_> {
    fn attrs(&mut self) -> &mut PathAttrs {
        if let Now::Before(a) = self.now {
            self.now = Now::Changed(Box::new(a.unpack()));
        }
        match &mut self.now {
            Now::Changed(a) => a,
            // invariant: it was made one above.
            Now::Before(_) => unreachable!("invariant: a copy"),
        }
    }

    fn extra(&self) -> Option<&Extra> {
        match &self.now {
            Now::Before(a) => a.extra(),
            Now::Changed(a) => a.extra.as_deref(),
        }
    }

    fn source(&self) -> &'static str {
        match LocalSource::of(self.from.0) {
            None => "RTS_BGP",
            Some(LocalSource::Originated) => "RTS_STATIC",
            Some(LocalSource::Aggregated) => "RTS_AGGREGATED",
            Some(LocalSource::Crossed) => "RTS_L3VPN",
            // Of the protocol that gave the label.
            Some(LocalSource::Labeled) => {
                let known = self.way.and_then(|n| n.kind(self.extra()));
                match known.or_else(|| self.more.and_then(|m| m.kind)) {
                    Some("BGP") => "RTS_BGP",
                    Some("Static") => "RTS_STATIC",
                    _ => "RTS_L3VPN",
                }
            }
            Some(LocalSource::Redistributed) if is_direct(self.extra()) => "RTS_DEVICE",
            Some(LocalSource::Redistributed) => "RTS_INHERIT",
            Some(LocalSource::Learned) if self.extra().is_some_and(is_babel) => "RTS_BABEL",
            Some(LocalSource::Learned) => {
                let kind = self.extra().and_then(igp_kind);
                let of = |k| OSPF.get(usize::from(k)).map_or("RTS_RIP", |o| o.0);
                kind.map_or("RTS_OSPF", of)
            }
        }
    }

    /// The value of an attribute that is kept in [`Extra`].
    fn own(&self, a: Attribute) -> Value {
        let found = self.extra().zip(number(a)).and_then(|(e, n)| e.get(n));
        found.map_or_else(|| Value::empty(a.of()), |v| decoded(a.of(), v))
    }

    fn net(&self) -> Value {
        if self.route.family.is_unicast() {
            return Value::Net(Net::Ip(self.route.prefix));
        }
        // The prefix is what there is of one in it.
        let named = match (self.more, self.way) {
            (Some(more), _) => more.net.clone(),
            (None, Some(names)) => {
                let net = names.net.lock();
                net.unwrap_or_else(PoisonError::into_inner).clone()
            }
            (None, None) => None,
        };
        named.map_or(Value::Void, Value::Net)
    }

    /// Whether it is to a MAC address of an Ethernet VPN.
    fn is_mac(&self) -> bool {
        matches!(
            self.net(),
            Value::Net(Net::Evpn(_, bgpfc_wire::evpn::Route::Mac { .. }))
        )
    }

    /// The Ethernet segment of a MAC address, zeros being none; nothing else has one beside it.
    fn set_segment(&mut self, segment: [u8; 10]) {
        if self.is_mac() {
            let labels = self.attrs().nlri_rest.get(10..).unwrap_or_default();
            let rest = [&segment[..], labels].concat();
            self.attrs().nlri_rest = rest.into();
        }
    }

    fn lists(&self, list: Known) -> Value {
        macro_rules! of {
            ($a:expr, $kind:ident, $field:ident, $make:expr) => {
                match $a {
                    Now::Before(a) => a.$field().map($make).collect::<Vec<_>>(),
                    Now::Changed(a) => a.$field.iter().copied().map($make).collect(),
                }
            };
        }
        let now = &self.now;
        match list {
            Known::Community => Value::Clist(of!(now, Clist, communities, |c| c.0).into()),
            Known::ExtCommunity => {
                Value::Eclist(of!(now, Eclist, ext_communities, |c| u64::from_be_bytes(c.0)).into())
            }
            _ => Value::Lclist(of!(now, Lclist, large_communities, large).into()),
        }
    }

    fn known(&self, k: Known) -> Value {
        let is = |name| constant(name).unwrap_or(Value::Void);
        let int = |n: Option<u32>| n.map_or(Value::Void, Value::Int);
        macro_rules! now {
            ($a:ident => $before:expr, $changed:expr) => {
                match &self.now {
                    Now::Before($a) => $before,
                    Now::Changed($a) => $changed,
                }
            };
        }
        match k {
            Known::Net => self.net(),
            Known::Proto => Value::Text((self.names)(self.from.0, self.extra())),
            Known::Source => is(self.source()),
            Known::From if LocalSource::of(self.from.0).is_some() => {
                let from = self.extra().and_then(|e| e.from.or_else(|| told_by(e)));
                from.map_or(Value::Void, Value::Ip)
            }
            Known::BabelRouterId => self.extra().map_or(Value::Void, babel_router_text),
            Known::From => Value::Ip(self.from.0),
            Known::Dest => match now!(a => a.forward(), a.marks.forward) {
                Forward::Discard => {
                    let how = match now!(a => a.next_hop(), a.next_hop) {
                        NextHop::Ipv4(a) => Hop::drops(a.into()),
                        _ => None,
                    };
                    is(match how {
                        Some("unreachable") => "RTD_UNREACHABLE",
                        Some("prohibit") => "RTD_PROHIBIT",
                        _ => "RTD_BLACKHOLE",
                    })
                }
                _ => is("RTD_UNICAST"),
            },
            Known::Preference => {
                let given = self.extra().and_then(|e| e.preference);
                let ours = LocalSource::of(self.from.0).is_some();
                Value::Int(given.unwrap_or_else(|| Extra::preference_of(ours)))
            }
            Known::Origin if now!(a => a.marks().origin, a.marks.origin) == OriginSaid::Nobody => {
                Value::Void
            }
            Known::Origin => is(match now!(a => a.origin(), a.origin) {
                Origin::Igp => "ORIGIN_IGP",
                Origin::Egp => "ORIGIN_EGP",
                Origin::Incomplete => "ORIGIN_INCOMPLETE",
            }),
            Known::Path => {
                let path = now!(a => a.as_path().to_owned(), a.as_path.clone());
                Value::Path(Arc::new(path))
            }
            Known::NextHop => match now!(a => a.next_hop(), a.next_hop) {
                NextHop::None => Value::Void,
                NextHop::Ipv4(a) => Value::Ip(a.into()),
                NextHop::Ipv6 { global, .. } => Value::Ip(global.into()),
            },
            Known::Med => int(now!(a => a.med(), a.med)),
            Known::LocalPref => {
                let own = LocalSource::of(self.from.0).is_some();
                let given = now!(a => a.local_pref(), a.local_pref);
                int(given.or((!own).then_some(100)))
            }
            Known::AtomicAggregate => present(now!(a => a.atomic_aggregate(), a.atomic_aggregate)),
            Known::Aggregator => match now!(a => a.aggregator(), a.aggregator) {
                Some(g) => Value::Text(format!("{} AS{}", g.address, g.asn.0).into()),
                None => Value::Void,
            },
            Known::Community | Known::ExtCommunity | Known::LargeCommunity => self.lists(k),
            Known::Originator => {
                let r = now!(a => a.reflection(), a.reflection.as_deref());
                let id = r.and_then(|r| r.originator);
                id.map_or(Value::Void, |id| Value::Quad(id.to_u32()))
            }
            Known::ClusterList => {
                let r = now!(a => a.reflection(), a.reflection.as_deref());
                let all = r.map(|r| r.clusters.iter().map(|c| c.0).collect());
                Value::Clist(all.unwrap_or_default())
            }
            Known::Otc => int(now!(a => a.otc(), a.otc).map(|a| a.0)),
            Known::Aigp => present(now!(a => a.aigp().is_some(), a.aigp.is_some())),
            Known::Gw | Known::Ifname | Known::LocalMetric => self.way(k),
            Known::MplsLabel | Known::MplsPolicy | Known::MplsClass => {
                let of = self.extra().map(|e| e.label);
                labels::read(of.unwrap_or_default(), k)
            }
            Known::EvpnEsi => {
                let rest = match &self.now {
                    Now::Before(a) => a.nlri_rest(),
                    Now::Changed(a) => &a.nlri_rest,
                };
                let segment = labels::segment(rest).filter(|_| self.is_mac());
                segment.map_or(Value::Void, |s| Value::Bytes(s[..].into()))
            }
            Known::LabelStack => match labels::stack(self.route.attrs) {
                all if all.is_empty() => Value::Void,
                all => Value::Clist(all.into()),
            },
            _ => self.own(Attribute::Known(k)),
        }
    }

    /// Where it goes, which commands alone can tell.
    fn way(&self, k: Known) -> Value {
        let Some(more) = self.more else {
            let Some(names) = self.way else {
                return Value::Void;
            };
            let way = names.way.lock().unwrap_or_else(PoisonError::into_inner);
            // BIRD has these for none.
            return match k {
                Known::Gw => Value::Ip(way.0.unwrap_or(Ipv6Addr::UNSPECIFIED.into())),
                Known::Ifname => Value::Text(way.1.as_str().into()),
                _ => Value::Void,
            };
        };
        match k {
            Known::Gw => more.gateway.map_or(Value::Void, Value::Ip),
            Known::Ifname => Value::Text(more.interface.unwrap_or_default().into()),
            _ => Value::Int(more.cost),
        }
    }

    fn set_list(&mut self, v: &Value) {
        let a = self.attrs();
        match v {
            Value::Clist(l) => a.communities = l.iter().map(|n| Community(*n)).collect(),
            Value::Eclist(l) => {
                a.ext_communities = (l.iter())
                    .map(|n| ExtendedCommunity(n.to_be_bytes()))
                    .collect();
            }
            Value::Lclist(l) => {
                a.large_communities = (l.iter())
                    .map(|c| LargeCommunity {
                        global: c[0],
                        local1: c[1],
                        local2: c[2],
                    })
                    .collect();
            }
            _ => {}
        }
    }

    fn set_next_hop(&mut self, to: IpAddr) {
        self.has_next_hop = true;
        let is_export = self.route.egress.is_some();
        let a = self.attrs();
        a.next_hop = match to {
            IpAddr::V4(a) => NextHop::Ipv4(a),
            IpAddr::V6(global) => NextHop::Ipv6 {
                global,
                link_local: None,
            },
        };
        if is_export {
            a.marks.forward = Forward::Given;
            // Whether it is ours is for who sets it to say.
            a.marks.next_hop = false;
        } else if a.marks.forward == Forward::Kernel {
            a.marks.forward = Forward::NextHop;
        }
    }

    /// The next hop is this address of ours, with the label that the route has here.
    fn set_our_next_hop(&mut self, ours: IpAddr) {
        self.set_next_hop(ours);
        self.attrs().marks.next_hop = true;
    }

    /// Whether the route has a next hop to tell of.
    fn has_a_next_hop(&self) -> bool {
        let forward = match &self.now {
            Now::Before(a) => a.forward(),
            Now::Changed(a) => a.marks.forward,
        };
        !matches!(
            forward,
            Forward::Discard | Forward::Kernel | Forward::Nowhere
        )
    }

    /// Whether who the route goes to takes `next_hop` for it (RFC 8950 §4).
    fn takes_next_hop(&self, next_hop: IpAddr) -> bool {
        let fits = match self.route.family.afi {
            Afi::Ipv4 => next_hop.is_ipv4(),
            Afi::Ipv6 => next_hop.is_ipv6(),
            // What the routes of Ethernet VPNs are about is no address.
            Afi::Unknown(_) => true,
        };
        fits || self.route.extended_next_hop
    }

    fn set_own(&mut self, a: Attribute, v: Option<&Value>) -> Result<(), String> {
        let number = number(a).ok_or_else(|| format!("{a} can not be set"))?;
        let value = match v {
            None => None,
            Some(v) => Some(encoded(v).ok_or_else(|| format!("{a} can not be a {}", v.of()))?),
        };
        self.attrs()
            .extra
            .get_or_insert_default()
            .set(number, value);
        Ok(())
    }

    fn set_unknown(&mut self, code: u8, value: Option<&[u8]>) {
        let a = self.attrs();
        let mut all = std::mem::take(&mut a.unknown).into_vec();
        all.retain(|u| u.code != code);
        all.extend(value.map(|value| UnknownAttribute {
            flags: flags::OPTIONAL | flags::TRANSITIVE,
            code,
            value: value.to_vec(),
        }));
        a.unknown = all.into();
    }
}

/// The value of an attribute of which there is nothing to say but that it is there.
fn present(is: bool) -> Value {
    if is {
        Value::Text("".into())
    } else {
        Value::Void
    }
}

fn large(c: LargeCommunity) -> [u32; 3] {
    [c.global, c.local1, c.local2]
}

impl bgpfc_filter::Route for Seen<'_> {
    fn read(&self, a: Attribute) -> Value {
        match a {
            Attribute::Known(k) => self.known(k),
            Attribute::Bgp(code) => {
                let all = match &self.now {
                    Now::Before(a) => a.unknown(),
                    Now::Changed(a) => &a.unknown,
                };
                let found = all.iter().find(|u| u.code == code);
                found.map_or(Value::Void, |u| Value::Bytes(u.value.as_slice().into()))
            }
            Attribute::Own(..) | Attribute::Kernel(_) => self.own(a),
        }
    }

    fn write(&mut self, a: Attribute, v: Value) -> Result<(), String> {
        let Attribute::Known(k) = a else {
            if let (Attribute::Bgp(code), Value::Bytes(b)) = (a, &v) {
                self.set_unknown(code, Some(b));
                return Ok(());
            }
            return self.set_own(a, Some(&v));
        };
        match (k, &v) {
            (Known::LocalPref, Value::Int(n)) => self.attrs().local_pref = Some(*n),
            (Known::Med, Value::Int(n)) => {
                let a = self.attrs();
                a.med = Some(*n);
                // RFC 4271 §5.1.4: it is ours and no neighboring AS's.
                a.marks.med = true;
            }
            (Known::Path, Value::Path(p)) => self.attrs().as_path = AsPath::clone(p),
            (Known::Community | Known::ExtCommunity | Known::LargeCommunity, v) => {
                self.set_list(v);
            }
            (Known::Preference, Value::Int(n)) => {
                self.attrs().extra.get_or_insert_default().preference = Some(*n);
            }
            (Known::Origin, Value::Enum(_, n)) => {
                let a = self.attrs();
                a.origin = Origin::from_u8(*n).unwrap_or(Origin::Incomplete);
                a.marks.origin = OriginSaid::Somebody;
            }
            (Known::NextHop, Value::Ip(a)) => self.set_next_hop(*a),
            // It is one of those: nothing else can be asked for (`Known::Dest`).
            (Known::Dest, Value::Enum(_, 2..=4)) => self.attrs().marks.forward = Forward::Discard,
            (Known::Dest, _) => {
                return Err(
                    "Destination can be changed only to blackhole, unreachable or prohibit"
                        .to_owned(),
                );
            }
            (Known::Otc, Value::Int(n)) => self.attrs().otc = Some(Asn(*n)),
            // Routes of several protocols of RIP are compared by it, and those of Babel.
            (Known::RipMetric | Known::BabelMetric, Value::Int(n)) => {
                self.attrs().extra.get_or_insert_default().rank = *n;
                return self.set_own(a, Some(&v));
            }
            (Known::Originator, Value::Quad(n)) => {
                let id = RouterId::from(std::net::Ipv4Addr::from_bits(*n));
                self.attrs().reflection.get_or_insert_default().originator = Some(id);
            }
            (Known::ClusterList, Value::Clist(l)) => {
                let all = l.iter().map(|n| ClusterId(*n)).collect();
                self.attrs().reflection.get_or_insert_default().clusters = all;
            }
            (Known::EvpnEsi, Value::Bytes(octets)) => {
                let Ok(segment) = <[u8; 10]>::try_from(&**octets) else {
                    return Err(format!("Invalid ESI length {}", octets.len()));
                };
                self.set_segment(segment);
            }
            (Known::MplsLabel | Known::MplsPolicy | Known::MplsClass, v) => {
                let extra = self.attrs().extra.get_or_insert_default();
                labels::write(&mut extra.label, k, v);
            }
            _ => return self.set_own(a, Some(&v)),
        }
        Ok(())
    }

    fn remove(&mut self, a: Attribute) {
        let Attribute::Known(k) = a else {
            if let Attribute::Bgp(code) = a {
                self.set_unknown(code, None);
            } else {
                // invariant: what is taken away is of any type.
                let _ = self.set_own(a, None);
            }
            return;
        };
        match k {
            Known::LocalPref => self.attrs().local_pref = None,
            Known::Med => {
                let a = self.attrs();
                a.med = None;
                a.marks.med = false;
            }
            Known::Path => self.attrs().as_path = AsPath::empty(),
            Known::Community => self.attrs().communities = Box::default(),
            Known::ExtCommunity => self.attrs().ext_communities = Box::default(),
            Known::LargeCommunity => self.attrs().large_communities = Box::default(),
            Known::AtomicAggregate => self.attrs().atomic_aggregate = false,
            Known::Aggregator => self.attrs().aggregator = None,
            Known::Otc => self.attrs().otc = None,
            Known::Aigp => self.attrs().aigp = None,
            Known::Originator | Known::ClusterList => self.attrs().reflection = None,
            Known::Preference => {
                self.attrs().extra.get_or_insert_default().preference = None;
            }
            Known::EvpnEsi => self.set_segment([0; 10]),
            Known::MplsLabel | Known::MplsPolicy | Known::MplsClass => {
                let extra = self.attrs().extra.get_or_insert_default();
                labels::write(&mut extra.label, k, &Value::Void);
            }
            _ => {
                let _ = self.set_own(a, None);
            }
        }
    }

    fn path(&self) -> PathRef<'_> {
        match &self.now {
            Now::Before(a) => a.as_path(),
            Now::Changed(a) => a.as_path.by_ref(),
        }
    }

    fn any(&self, list: Known, is: &mut dyn FnMut(u128) -> bool) -> bool {
        let ext = |c: ExtendedCommunity| u128::from(u64::from_be_bytes(c.0));
        match (&self.now, list) {
            (Now::Before(a), Known::Community) => a.communities().any(|c| is(c.0.into())),
            (Now::Changed(a), Known::Community) => a.communities.iter().any(|c| is(c.0.into())),
            (Now::Before(a), Known::ExtCommunity) => a.ext_communities().any(|c| is(ext(c))),
            (Now::Changed(a), Known::ExtCommunity) => a.ext_communities.iter().any(|c| is(ext(*c))),
            (Now::Before(a), Known::LargeCommunity) => {
                a.large_communities().any(|c| is(lc_key(large(c))))
            }
            (Now::Changed(a), Known::LargeCommunity) => {
                (a.large_communities.iter()).any(|c| is(lc_key(large(*c))))
            }
            _ => false,
        }
    }

    fn roa_check(&self, _: &str, of: Option<(Net, u32)>) -> Result<Value, String> {
        let own = Net::Ip(self.route.prefix);
        let (net, asn) = of.unwrap_or_else(|| (own.clone(), path_last(self.path())));
        // The state that the RIB has given it is of its prefix and the path as it came. BIRD
        // takes a route without a path to be of AS 0, which no ROA is for, and not of our own
        // as RFC 6811 §2 has it.
        let came = path_last(self.route.attrs.as_path());
        let origin = RouteOrigin::As(Asn(asn));
        let of_none = |state| match state {
            RovState::Valid if asn == 0 => RovState::Invalid,
            state => state,
        };
        let its_own = net == own;
        let state = match (net.prefix(), self.route.egress) {
            (None, _) => RovState::NotFound,
            (_, None) if its_own && asn == came && self.is_stated => of_none(self.route.rov),
            (_, Some(e)) if its_own && asn == path_last(self.path()) => {
                of_none(e.state(self.path()))
            }
            (Some(p), Some(e)) => e.origin(p, origin),
            (Some(p), None) => match (self.more, self.way) {
                (Some(m), _) => m.records.state(p, asn),
                (None, Some(names)) => {
                    (names.validity(|d| d.rov(p, origin))).unwrap_or(RovState::NotFound)
                }
                (None, None) => RovState::NotFound,
            },
        };
        Ok(origin_checked(state))
    }

    fn aspa_check(&self, _: &str, path: &Value, upstream: bool) -> Result<Value, String> {
        Ok(path_checked(path, upstream, |path, direction| {
            match (self.route.egress, self.more, self.way) {
                (Some(e), ..) => Some(e.path(path, direction)),
                (None, Some(m), _) => Some(m.records.aspas.verify(&path, direction)),
                (None, None, Some(names)) => names.validity(|d| d.aspa(path, direction)),
                (None, None, None) => None,
            }
        }))
    }

    fn print(&mut self, text: &str, ends: bool) {
        said(&mut self.line, text, ends);
    }
}

/// The number that an attribute has among those of [`Extra::own`].
fn number(a: Attribute) -> Option<u32> {
    Some(match a {
        Attribute::Own(n, _) => n.into(),
        Attribute::Kernel(n) => KERNEL + u32::from(n),
        Attribute::Known(k) => {
            let at = bgpfc_filter::tree::KNOWN.iter().position(|e| e.0 == k)?;
            KNOWN + u32::try_from(at).ok()?
        }
        Attribute::Bgp(_) => return None,
    })
}

/// The number of the attribute `k`, for those that give our own routes one.
#[must_use]
pub fn number_of(k: Known) -> Option<u32> {
    number(Attribute::Known(k))
}

/// The octets of `v`, which [`decoded`] reads again.
fn encoded(v: &Value) -> Option<Box<[u8]>> {
    let words = |all: &mut dyn Iterator<Item = u32>| -> Vec<u8> {
        all.flat_map(u32::to_be_bytes).collect()
    };
    Some(
        match v {
            Value::Bool(b) => vec![u8::from(*b)],
            Value::Int(n) | Value::Pair(n) | Value::Quad(n) => n.to_be_bytes().to_vec(),
            Value::Rd(n) | Value::Ec(n) => n.to_be_bytes().to_vec(),
            Value::Lc(c) => words(&mut c.iter().copied()),
            Value::Mac(m) => m.to_vec(),
            Value::Enum(_, n) => vec![*n],
            Value::Text(t) => t.as_bytes().to_vec(),
            Value::Bytes(b) => b.to_vec(),
            Value::Ip(IpAddr::V4(a)) => a.octets().to_vec(),
            Value::Ip(IpAddr::V6(a)) => a.octets().to_vec(),
            Value::Path(p) => words(&mut p.words().iter().copied()),
            Value::Clist(l) => words(&mut l.iter().copied()),
            Value::Eclist(l) => l.iter().flat_map(|n| n.to_be_bytes()).collect(),
            Value::Lclist(l) => words(&mut l.iter().flatten().copied()),
            _ => return None,
        }
        .into(),
    )
}

/// What [`encoded`] has made the octets `v` of, a value of the type `of`.
fn decoded(of: Type, v: &[u8]) -> Value {
    let words = || -> Vec<u32> {
        let (all, _) = v.as_chunks::<4>();
        all.iter().map(|w| u32::from_be_bytes(*w)).collect()
    };
    let long = |b: &[u8; 8]| u64::from_be_bytes(*b);
    let int = || words().first().copied();
    let found = match of {
        Type::Bool => v.first().map(|b| Value::Bool(*b != 0)),
        Type::Int => int().map(Value::Int),
        Type::Pair => int().map(Value::Pair),
        Type::Quad => int().map(Value::Quad),
        Type::Rd => v.first_chunk().map(|b| Value::Rd(long(b))),
        Type::Ec => v.first_chunk().map(|b| Value::Ec(long(b))),
        Type::Lc => words().first_chunk().map(|c| Value::Lc(*c)),
        Type::Mac => v.first_chunk().map(|m| Value::Mac(*m)),
        Type::Enum(kind) => v.first().map(|n| Value::Enum(kind, *n)),
        Type::Text => Some(Value::Text(String::from_utf8_lossy(v).into())),
        Type::Bytes => Some(Value::Bytes(v.into())),
        Type::Ip => match v.len() {
            4 => v.first_chunk::<4>().map(|a| Value::Ip((*a).into())),
            _ => v.first_chunk::<16>().map(|a| Value::Ip((*a).into())),
        },
        Type::Path => {
            let words = words();
            Some(Value::Path(Arc::new(
                PathRef::from_words(&words).to_owned(),
            )))
        }
        Type::Clist => Some(Value::Clist(words().into())),
        Type::Eclist => Some(Value::Eclist(v.as_chunks().0.iter().map(long).collect())),
        Type::Lclist => Some(Value::Lclist(words().as_chunks().0.into())),
        _ => None,
    };
    found.unwrap_or(Value::Void)
}

/// Whether there may be a line about a filter: not without end.
fn may_say() -> bool {
    static LINES: AtomicU64 = AtomicU64::new(0);
    // The second and how many lines there were in it.
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |d| d.as_secs()) << 8;
    let last = LINES.load(Relaxed);
    let next = if last >> 8 == now >> 8 { last + 1 } else { now };
    if next & 0xff >= MOST_LINES {
        return false;
    }
    LINES.store(next, Relaxed);
    true
}

/// Say that a filter went wrong.
fn complain(filter: &Filter, route: &Route<'_>, (line, what): &(u32, String)) {
    if !may_say() {
        return;
    }
    let name = filter.name.as_deref().unwrap_or("(unnamed)");
    bgpfc_log::warn!(
        "filter failed, and rejects the route",
        filter = name,
        line = line,
        error = what,
        prefix = route.prefix
    );
}

/// Run `filter` on `seen`; whether it accepts it, and which way it went.
fn ran(filter: &Filter, seen: &mut Seen<'_>) -> Outcome {
    let outcome = bgpfc_filter::run(filter, seen);
    if let Some(e) = &outcome.error {
        complain(filter, seen.route, e);
    }
    outcome
}

/// What `channels` make of `route`, as [`crate::PolicySet::run_next`] has it: `None` if it
/// is the same as they did to the one before.
///
/// Time: as the filter.
pub(crate) fn run_next(
    channels: &Channels,
    names: &Names,
    route: &Route<'_>,
    last: &mut Option<usize>,
) -> Option<Verdict> {
    let before = last.take();
    let rejected = Some(Verdict::Reject);
    let Some(c) = channels.of(route.family) else {
        return rejected;
    };
    if c.within.is_some_and(|w| !w.contains(&route.prefix)) {
        return rejected;
    }
    let of = |from, extra: Option<&Extra>| names.of(from, extra);
    let mut seen = Seen {
        route,
        names: &of,
        more: None,
        way: Some(names),
        is_stated: true,
        from: route
            .egress
            .map_or((route.neighbor, route.kind), |e| e.from),
        now: Now::Before(route.attrs),
        has_next_hop: false,
        line: String::new(),
    };
    prepare(c, &mut seen);
    if let Through::None = c.through {
        return rejected;
    }
    if let Through::Filter(f) = &c.through {
        let outcome = ran(f, &mut seen);
        if !outcome.accepts {
            return rejected;
        }
        // The next with these attributes that goes the same way is changed the same. On
        // export the routes with them may be from several neighbors, whom the next hop that
        // goes out may depend on as well.
        let depends = route.egress.is_some_and(|e| {
            f.uses.has(Uses::PEER)
                || e.on_link
                || e.gateway.is_some()
                || c.next_hop != NextHopRule::default()
                || c.before.local_pref.is_some()
        });
        let depends = depends || names.asks_ways;
        let tells = !depends && !f.uses.has(Uses::CARRIES) && !f.uses.has(Uses::PRINTS);
        if tells && matches!(seen.now, Now::Changed(_)) {
            *last = outcome.way.and_then(|w| usize::try_from(w).ok());
            if last.is_some() && before == *last {
                return None;
            }
        }
    }
    if route.egress.is_some_and(|e| e.is_sent) {
        next_hop(c, &mut seen);
        local_pref(c, &mut seen);
        originate_aigp(c, &mut seen);
    }
    Some(match seen.now {
        Now::Before(_) => Verdict::Accept,
        Now::Changed(a) if a.is_oversized() => {
            if let Through::Filter(f) = &c.through {
                // Of no line in particular.
                let error = (0, "Attributes are too long for any message".to_owned());
                complain(f, route, &error);
            }
            return rejected;
        }
        Now::Changed(mut a) => {
            a.normalise();
            Verdict::Modified(a)
        }
    })
}

/// What an import filter finds there already.
fn prepare(c: &ChannelFilter, seen: &mut Seen<'_>) {
    if let Some(n) = c.before.preference {
        let extra = seen.attrs().extra.get_or_insert_default();
        extra.preference = Some(n);
    }
    if let Some(policy) = c.before.label {
        let policy = match policy {
            bird::LabelPolicy::Static => LabelPolicy::Static,
            bird::LabelPolicy::Prefix => LabelPolicy::Prefix,
            bird::LabelPolicy::Aggregate => LabelPolicy::Aggregate,
            bird::LabelPolicy::Vrf => LabelPolicy::Vrf,
        };
        seen.attrs().extra.get_or_insert_default().label.policy = Some(policy);
    }
    if let Some(n) = c.before.local_pref
        && seen.route.egress.is_none()
        && seen.route.kind == PeerKind::External
    {
        seen.attrs().local_pref.get_or_insert(n);
    }
}

/// `default bgp_local_pref`, for a route of our own that the filter has given none.
fn local_pref(c: &ChannelFilter, seen: &mut Seen<'_>) {
    if let Some(n) = c.before.local_pref
        && seen.route.kind != PeerKind::External
        && LocalSource::of(seen.from.0).is_some()
    {
        seen.attrs().local_pref.get_or_insert(n);
    }
}

/// `aigp originate` (RFC 7311 §3.4): a route of another protocol has for its AIGP what it costs
/// there, after the filter. The RIB takes it away again where the next hop is not our own.
///
/// NOTE(interop): as with BIRD the networks of `direct` cost nothing, and there is no saying of
/// static routes, those of the kernel, and external ones of OSPF of the second type, whose metric
/// is of another kind.
fn originate_aigp(c: &ChannelFilter, seen: &mut Seen<'_>) {
    let has_one = match &seen.now {
        Now::Before(a) => a.aigp().is_some(),
        Now::Changed(a) => a.aigp.is_some(),
    };
    if !c.originates_aigp || has_one {
        return;
    }
    let cost = match LocalSource::of(seen.from.0) {
        Some(LocalSource::Redistributed) if is_direct(seen.extra()) => Some(0),
        Some(LocalSource::Learned) => match seen.extra() {
            Some(e) if is_babel(e) => seen.own_int(Known::BabelMetric),
            Some(e) if igp_kind(e) == Some(RIP) => seen.own_int(Known::RipMetric),
            _ if seen.own_int(Known::OspfMetric2).is_some() => None,
            _ => seen.own_int(Known::OspfMetric1),
        },
        _ => None,
    };
    if let Some(cost) = cost {
        seen.attrs().aigp = Some(Box::new(Aigp::new(cost.into())));
    }
}

/// `next hop self`, `next hop keep` and `next hop address`, for what the filter has not set
/// itself.
fn next_hop(c: &ChannelFilter, seen: &mut Seen<'_>) {
    if seen.has_next_hop {
        return;
    }
    let ours = c.next_hop.address.unwrap_or(seen.route.local_addr);
    if LocalSource::of(seen.from.0).is_some() {
        own_next_hop(c, ours, seen);
        return;
    }
    let is_for = |f: For| match f {
        For::None => false,
        For::All => true,
        For::Internal => seen.from.1 == PeerKind::Internal,
        For::External => seen.from.1 == PeerKind::External,
    };
    let on_link = seen.route.egress.is_some_and(|e| e.on_link)
        && seen.takes_next_hop(seen.route.attrs.next_hop_addr());
    if is_for(c.next_hop.own) {
        seen.set_our_next_hop(ours);
    } else if is_for(c.next_hop.keep) || on_link {
        if seen.has_a_next_hop() {
            seen.attrs().marks.forward = Forward::Given;
        }
    } else if c.next_hop.address.is_some()
        && (seen.route.kind == PeerKind::External
            || scope::is_scoped(seen.route.attrs.next_hop_addr()))
    {
        // Where the session would put our address, ours is the one that the file has.
        seen.set_our_next_hop(ours);
    }
}

/// The next hop of a route of our own: the router that packets go to, and not one that is found
/// through it, for who may go there too; else our address, as for one that goes over a link
/// alone, or shares its packets among several routers. There is none to keep.
fn own_next_hop(c: &ChannelFilter, ours: IpAddr, seen: &mut Seen<'_>) {
    let r = seen.route;
    let gateway = r.egress.and_then(|e| e.gateway);
    // Which this router may be itself, of an Ethernet VPN.
    let is_near = r.kind != PeerKind::External
        || r.egress.is_some_and(|e| e.on_link)
        || gateway == Some(r.local_addr);
    let gateway = gateway.filter(|g| {
        is_near && c.next_hop.own != For::All && !scope::is_scoped(*g) && seen.takes_next_hop(*g)
    });
    if let Some(gateway) = gateway {
        seen.set_next_hop(gateway);
    } else if c.next_hop.address.is_some() || seen.has_a_next_hop() && seen.takes_next_hop(ours) {
        seen.set_our_next_hop(ours);
    }
}

/// What the protocols of `bgpfc-igpd` tell others of a route that their filter lets through.
impl Seen<'_> {
    fn own_int(&self, k: Known) -> Option<u32> {
        match self.own(Attribute::Known(k)) {
            Value::Int(n) => Some(n),
            _ => None,
        }
    }

    /// NOTE(interop): the defaults are BIRD's: a metric of the second type, 10000, unless a
    /// filter has set one; and with metrics of both types the second is one more.
    fn for_ospf(&self) -> Told {
        /// The most that there is room for (RFC 2328 §A.4.5), which is unreachable.
        const INFINITY: u32 = 0x00ff_ffff;
        let int = |k| self.own_int(k);
        let (first, second) = (int(Known::OspfMetric1), int(Known::OspfMetric2));
        let mut metric = second.unwrap_or(10_000).min(INFINITY);
        let type_2 = second.is_some() || first.is_none();
        if first.is_some_and(|n| n > 0) && metric < INFINITY {
            metric += 1;
        }
        Told {
            type_2,
            is_its_own: false,
            metric: match first {
                Some(n) if !type_2 => n.min(INFINITY),
                _ => metric,
            },
            tag: int(Known::OspfTag).unwrap_or(0),
            // The RIB knows.
            via: None,
            of: None,
        }
    }

    /// NOTE(interop): a metric of 1 unless a filter has set one, as in BIRD.
    fn for_rip(&self, is_its_own: bool) -> Told {
        Told {
            type_2: false,
            is_its_own,
            metric: self.own_int(Known::RipMetric).unwrap_or(1),
            tag: self.own_int(Known::RipTag).unwrap_or(0),
            via: None,
            of: None,
        }
    }

    /// Router advertisements have a preference and a lifetime ([`Told`]).
    fn for_radv(&self) -> Told {
        // The names of the preferences have these numbers (`bgpfc_filter::value`).
        let preference = match self.own(Attribute::Known(Known::RadvPreference)) {
            Value::Enum(_, n) => Some(u32::from(n)),
            _ => None,
        };
        let lifetime = self.own_int(Known::RadvLifetime);
        Told {
            type_2: lifetime.is_some(),
            is_its_own: false,
            metric: preference.map_or(0, |n| n + 1),
            tag: lifetime.unwrap_or(0),
            via: None,
            of: None,
        }
    }

    /// NOTE(interop): as in BIRD, a route of another protocol has a metric of 0 unless a filter
    /// has set one; and that of one of Babel's own is what the filter has made of it.
    fn for_babel(&self, is_its_own: bool) -> Option<Told> {
        /// RFC 8966 §4.6.9.
        const INFINITY: u32 = 0xffff;
        let metric = self.own_int(Known::BabelMetric).unwrap_or(0);
        if metric > INFINITY && may_say() {
            bgpfc_log::warn!(
                "invalid babel_metric, and the route is told of as gone",
                metric = metric,
                prefix = self.route.prefix
            );
        }
        let of = if is_its_own {
            let e = self.extra()?;
            let router = babel_octets(e, Known::BabelRouterId).map(u64::from_be_bytes)?;
            let seqno = e.get(BABEL_SEQNO)?.first_chunk().copied();
            Some((router, seqno.map(u16::from_be_bytes)?))
        } else {
            None
        };
        Some(Told {
            type_2: false,
            is_its_own,
            metric: metric.min(INFINITY),
            tag: 0,
            via: None,
            of,
        })
    }
}

/// What goes to the kernel.
#[derive(Clone, Debug, Default)]
pub(crate) struct Kernel {
    /// By family; `None` where the configuration is not in BIRD's language, and says nothing.
    given: Option<Vec<ChannelFilter>>,
    directs: Vec<Direct>,
    /// An import filter may have said which address packets go out with, or the metric.
    says_how: bool,
    /// A route may have a metric of its own: as with BIRD, without one for all.
    has_metrics: bool,
    /// What the protocols of `bgpfc-igpd` tell others of, in their order there.
    igps: Vec<Telling>,
    /// What the `l3vpn` protocols take to other tables, likewise.
    crossings: Vec<(u16, ChannelFilter)>,
    /// Whether there are routes to labels.
    has_labels: bool,
}

/// What such a protocol tells others of.
#[derive(Clone, Debug)]
struct Telling {
    /// Its place among all protocols.
    source: u16,
    /// By family.
    channels: Vec<ChannelFilter>,
    /// What it is.
    speaks: Speaks,
}

/// A protocol of `bgpfc-igpd`.
#[derive(Clone, Copy, Debug)]
enum Speaks {
    Ospf,
    Rip,
    Babel,
    /// Router advertisements, which take this route and, if so, all others.
    Radv(Option<Prefix>, bool),
}

impl Kernel {
    /// `metric` is that of all routes; 0 for none.
    pub(crate) fn new(bird: Option<&Settings>, metric: u32) -> Kernel {
        let Some(b) = bird else {
            return Kernel::default();
        };
        let mut says_how = false;
        for c in b.filterings.iter().flat_map(|f| &f.channels) {
            if let Through::Filter(f) = &c.through {
                let how = [Known::KrtPrefsrc, Known::KrtMetric];
                let how = how.map(|k| Act::Sets(Attribute::Known(k)));
                visit(&f.body, &mut |act, _| says_how |= how.contains(&act));
            }
        }
        Kernel {
            given: Some(b.kernel.clone()),
            directs: b.directs.clone(),
            says_how,
            has_metrics: metric == 0,
            igps: (b.igps())
                .map(|p| Telling {
                    source: p.source,
                    channels: p.export.to_vec(),
                    speaks: match p.kind {
                        IgpKind::Ospf => Speaks::Ospf,
                        IgpKind::Rip => Speaks::Rip,
                        IgpKind::Babel => Speaks::Babel,
                        IgpKind::Radv => {
                            let run = b.radv.iter().find(|r| r.source == p.source).map(|r| &r.run);
                            Speaks::Radv(
                                run.and_then(|r| r.trigger),
                                run.is_some_and(|r| r.propagates),
                            )
                        }
                    },
                })
                .collect(),
            crossings: (b.crossings.iter())
                .map(|c| (c.source, c.export.clone()))
                .collect(),
            has_labels: !b.labelers.is_empty()
                || b.objects.iter().any(|o| o.0 == AddressFamily::LABELS),
        }
    }

    /// What the filters for the kernel, for other tables and for the IGPs ask of the validation
    /// data.
    pub(crate) fn checks(&self) -> Checks {
        let of_igps = self.igps.iter().flat_map(|t| &t.channels);
        let of_tables = self.crossings.iter().map(|c| &c.1);
        let given = self.given.iter().flatten();
        let all = Channels(given.chain(of_igps).chain(of_tables).cloned().collect());
        Checks {
            origins: all.uses(Uses::VALIDITY) || all.uses(Uses::ORIGINS),
            paths: all.uses(Uses::PATHS),
        }
    }

    /// Which `direct` protocol takes the network `prefix` that the interface `name` has the
    /// address `addr` in, and a carrier if `is_lit`.
    pub(crate) fn direct(
        &self,
        prefix: Prefix,
        addr: IpAddr,
        name: &str,
        is_lit: bool,
    ) -> Option<u16> {
        let has = |d: &&Direct| {
            (is_lit || !d.check_link)
                && d.families.contains(&prefix.family())
                && Interface::is_among(&d.interfaces, name, addr)
        };
        self.directs.iter().find(has).map(|d| d.source)
    }

    /// Whether the configuration is in BIRD's language.
    pub(crate) fn is_of_bird(&self) -> bool {
        self.given.is_some()
    }

    /// Whether it says anything but yes.
    pub(crate) fn filters(&self) -> bool {
        self.given.as_ref().is_some_and(|all| {
            let is_all = |c: &ChannelFilter| c.through == Through::All && c.within.is_none();
            // One that there is none for gets nothing.
            let kinds = 2 + usize::from(self.has_labels);
            self.says_how || all.len() < kinds || !all.iter().all(is_all)
        })
    }

    /// How many protocols of `bgpfc-igpd` there are.
    pub(crate) fn igps(&self) -> usize {
        self.igps.len()
    }

    /// Whether and how the protocol in the place `igp` tells others of `route`.
    ///
    /// Of a route of its own OSPF tells by itself, and RIP and Babel only as the filter says here,
    /// but for one of Babel's that leads nowhere.
    pub(crate) fn told(&self, igp: usize, names: &Names, route: &Route<'_>) -> Option<Told> {
        let p = self.igps.get(igp)?;
        let c = p.channels.iter().find(|c| c.family == route.family)?;
        let is_learned = LocalSource::of(route.neighbor) == Some(LocalSource::Learned);
        let source_of_it = route.attrs.extra().and_then(|e| e.source);
        let is_its_own = is_learned && source_of_it == Some(p.source);
        let is_wanted = match p.speaks {
            Speaks::Ospf => !is_its_own,
            Speaks::Rip => true,
            Speaks::Babel => !is_its_own || route.attrs.forward() != Forward::Discard,
            Speaks::Radv(trigger, all) => all || trigger == Some(route.prefix),
        };
        if !is_wanted {
            return None;
        }
        if c.within.is_some_and(|w| !w.contains(&route.prefix)) || c.through == Through::None {
            return None;
        }
        let of = |from, extra: Option<&Extra>| names.of(from, extra);
        let mut seen = Seen {
            route,
            names: &of,
            more: None,
            way: Some(names),
            is_stated: false,
            from: (route.neighbor, route.kind),
            now: Now::Before(route.attrs),
            has_next_hop: false,
            line: String::new(),
        };
        if let Through::Filter(f) = &c.through
            && !ran(f, &mut seen).accepts
        {
            return None;
        }
        match p.speaks {
            Speaks::Ospf => Some(seen.for_ospf()),
            Speaks::Rip => Some(seen.for_rip(is_its_own)),
            Speaks::Babel => seen.for_babel(is_its_own),
            Speaks::Radv(..) => Some(seen.for_radv()),
        }
    }

    /// What the `l3vpn` protocol in the place `source` makes of `route` on the way to its other
    /// table.
    pub(crate) fn crosses(&self, source: u16, names: &Names, route: &Route<'_>) -> Verdict {
        let is_its = |(of, c): &&(u16, ChannelFilter)| *of == source && c.family == route.family;
        let Some((_, c)) = self.crossings.iter().find(is_its) else {
            return Verdict::Reject;
        };
        if c.within.is_some_and(|w| !w.contains(&route.prefix)) {
            return Verdict::Reject;
        }
        let f = match &c.through {
            Through::All => return Verdict::Accept,
            Through::None => return Verdict::Reject,
            Through::Filter(f) => f,
        };
        let of = |from, extra: Option<&Extra>| names.of(from, extra);
        let mut seen = Seen {
            route,
            names: &of,
            more: None,
            way: Some(names),
            is_stated: false,
            from: (route.neighbor, route.kind),
            now: Now::Before(route.attrs),
            has_next_hop: false,
            line: String::new(),
        };
        if !ran(f, &mut seen).accepts {
            return Verdict::Reject;
        }
        match seen.now {
            Now::Before(_) => Verdict::Accept,
            Now::Changed(a) => Verdict::Modified(a),
        }
    }

    /// Whether and how `route` goes there.
    pub(crate) fn asked(&self, names: &Names, route: &Route<'_>) -> ForKernel {
        let Some(all) = &self.given else {
            return ForKernel::AsItIs;
        };
        let Some(c) = all.iter().find(|c| c.family == route.family) else {
            return ForKernel::Nothing;
        };
        if c.within.is_some_and(|w| !w.contains(&route.prefix)) {
            return ForKernel::Nothing;
        }
        let f = match &c.through {
            Through::All => None,
            Through::None => return ForKernel::Nothing,
            Through::Filter(f) => Some(f),
        };
        let of = |from, extra: Option<&Extra>| names.of(from, extra);
        let mut seen = Seen {
            route,
            names: &of,
            more: None,
            way: Some(names),
            is_stated: false,
            from: (route.neighbor, route.kind),
            now: Now::Before(route.attrs),
            has_next_hop: false,
            line: String::new(),
        };
        if f.is_some_and(|f| !ran(f, &mut seen).accepts) {
            return ForKernel::Nothing;
        }
        let source = match seen.own(Attribute::Known(Known::KrtPrefsrc)) {
            Value::Ip(a) => Some(a),
            _ => None,
        };
        let metric = match seen.own(Attribute::Known(Known::KrtMetric)) {
            Value::Int(n) if self.has_metrics => Some(n),
            _ => None,
        };
        if source.is_none() && metric.is_none() {
            return ForKernel::AsItIs;
        }
        ForKernel::With { source, metric }
    }
}
