//! From what a file in BIRD's language says to what bgpfcd runs.
//!
//! What bgpfcd does otherwise than the file asks for is an error here. Where BIRD has a
//! default that bgpfcd's own language has another for, BIRD's counts.

pub(super) mod labels;
mod neighbor;
mod planes;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bgpfc_filter::tree::{Does, Expr, Op, Statement};
use bgpfc_filter::value::constant;
use bgpfc_filter::visit::{Act, visit};
use bgpfc_filter::{At, Attribute, Filter, Known, Net, Symbols, Uses, Value};
use bgpfc_log::Level;
use bgpfc_rpki::{Aspa, AspaMode, AspaSet, Enforcement, Startup, Vrp};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::scope;
use bgpfc_wire::types::{AddressFamily, Afi, Asn};

use super::others::{Hop, Learn, Route, To};
use super::read::{Channel, File, Kind, Log, LogTo, Protocol, Through, dotted};
use super::{
    BfdNeighbor, ChannelFilter, Direct, Filtering, Igp, Settings, ShownChannel, ShownPipe,
};
use crate::ast::{
    BmpStation, BmpView, Config, Dumps, FibMode, IgpCost, MrtFile, Multipath, Network, Originate,
    Redistribute, RpkiCache, RpkiMode, Way,
};
use crate::error::{ConfigError, Pos};

/// `RTPROT_BIRD` (`<linux/rtnetlink.h>`): who put a route in the kernel.
const RTPROT_BIRD: u8 = 12;
/// `RTPROT_KERNEL`: the kernel's own, those of the addresses of interfaces.
const RTPROT_KERNEL: u8 = 2;
/// The metric that BIRD gives the kernel's routes without `metric`.
const KERNEL_METRIC: u32 = 32;
/// Where `birdc` looks for the socket, as Debian and Ubuntu have it.
const SOCKET: &str = "/run/bird/bird.ctl";
/// How long routes are kept without a word from the cache, without `expire`.
const EXPIRE: u32 = 7200;

/// What the preference of a protocol's routes is without `preference`.
fn preference(kind: &Kind) -> u32 {
    match kind {
        Kind::Direct(_) => 240,
        Kind::Static(_) => 200,
        Kind::Pipe(_) => 70,
        Kind::Kernel(_) => 10,
        Kind::Ospf(_) => 150,
        Kind::Rip(_) => 120,
        // Router advertisements have no routes for a table, and this is what BIRD shows.
        Kind::L3vpn(_) | Kind::Radv(_) => 0,
        Kind::Babel(_) => 130,
        _ => 100,
    }
}

/// What only the kernel's side of bgpfcd knows of a route, or nobody here.
const ELSEWHERE: [Known; 7] = [
    Known::Ifindex,
    Known::Weight,
    Known::Onlink,
    Known::GwMpls,
    Known::IgpMetric,
    Known::LocalMetric,
    Known::AspaProviders,
];

/// Whether `a` is for the kernel alone.
fn of_kernel(a: Attribute) -> bool {
    use Known::{KrtMetric, KrtPrefsrc, KrtRealm, KrtScope, KrtSource};
    match a {
        Attribute::Kernel(_) => true,
        Attribute::Known(k) => {
            matches!(k, KrtPrefsrc | KrtRealm | KrtScope | KrtSource | KrtMetric)
        }
        _ => false,
    }
}

/// Makes the configuration.
pub(super) struct Lower<'f> {
    file: &'f File,
    /// It is what one of several tables sees.
    is_plane: bool,
    config: Config,
    bird: Settings,
    pub(super) pos: &'f dyn Fn(&At) -> Pos,
    errors: Vec<ConfigError>,
    /// The filters there are, by their outlines.
    filters: HashMap<u64, Vec<Arc<Filter>>>,
}

/// The configuration that `file` is. The tables `running` are the main ones now, if any run.
///
/// # Errors
/// Everything in it that bgpfcd does not do.
pub(super) fn lower(
    file: &File,
    symbols: Arc<Symbols>,
    running: &[Arc<str>],
    pos: &dyn Fn(&At) -> Pos,
) -> Result<Config, Vec<ConfigError>> {
    let (main_tables, planes) = planes::split(file, running).map_err(|wrong| {
        let error = |(at, text)| ConfigError::new(pos(&at), text);
        wrong.into_iter().map(error).collect::<Vec<_>>()
    })?;
    let Some(planes) = planes else {
        let mut config = one(file, file, false, symbols, pos)?;
        if let Some(bird) = &mut config.bird {
            bird.main = main_tables;
        }
        return Ok(config);
    };
    let mut errors: Vec<ConfigError> = Vec::new();
    let mut all = Vec::new();
    for plane in planes {
        match one(&plane.file, file, true, Arc::clone(&symbols), pos) {
            Ok(config) => all.push((plane.table, config)),
            Err(more) => {
                let new = |e: &ConfigError| !errors.contains(e);
                let more: Vec<_> = more.into_iter().filter(new).collect();
                errors.extend(more);
            }
        }
    }
    let shared = share_kernel_tables(file, &mut all);
    errors.extend(shared.map(|(at, text)| ConfigError::new(pos(&at), text)));
    if !errors.is_empty() {
        return Err(errors);
    }
    // invariant: that of the main tables is there, and is the first.
    let (_, mut main) = all.remove(0);
    if let Some(bird) = &mut main.bird {
        bird.planes = all;
        bird.main = main_tables;
    }
    Ok(main)
}

/// The families that `config` has routes of for the kernel.
fn for_kernel(config: &Config) -> impl Iterator<Item = Afi> {
    let all = config.bird.iter().flat_map(|b| &b.kernel);
    let all = all.filter(|k| k.through != Through::None && k.family.is_unicast());
    all.map(|k| k.family.afi)
}

/// Have each table of `all` leave the families alone whose routes another has for the same table
/// of the kernel's; a `kernel` protocol whose routes are those of another there too, if any.
fn share_kernel_tables(file: &File, all: &mut [(Arc<str>, Config)]) -> Option<(At, String)> {
    let mut seen: HashMap<u32, Vec<(Afi, usize)>> = HashMap::new();
    for (i, (table, config)) in all.iter().enumerate() {
        let number = config.fib.table;
        let there = seen.entry(number).or_default();
        for afi in for_kernel(config) {
            if there.iter().all(|t| t.0 != afi) {
                there.push((afi, i));
                continue;
            }
            let is_its = |p: &&Protocol| {
                matches!(p.kind, Kind::Kernel(_))
                    && p.channels.iter().any(|c| file.table_of(c) == *table)
            };
            // invariant: this is where the family is from.
            let p = file.protocols.iter().find(is_its)?;
            let text = format!(
                "{}: Kernel table {number} already registered by another protocol, whose table is \
                 not `{table}`",
                p.name
            );
            return Some((p.at.clone(), text));
        }
    }
    for (i, (_, config)) in all.iter_mut().enumerate() {
        let others = seen.get(&config.fib.table).into_iter().flatten();
        let others = others.filter(|(_, at)| *at != i).map(|(afi, _)| *afi);
        if let Some(bird) = &mut config.bird {
            bird.not_in_kernel = others.collect();
        }
    }
    None
}

/// The configuration that `file` is, which is `whole` or what of it one of its tables sees.
fn one(
    file: &File,
    whole: &File,
    is_plane: bool,
    symbols: Arc<Symbols>,
    pos: &dyn Fn(&At) -> Pos,
) -> Result<Config, Vec<ConfigError>> {
    // The defaults of whatever the file says nothing of are bgpfcd's own.
    let blank = "router-id 192.0.2.1; local-as 64512;";
    let config = crate::parse_str("", blank).map_err(|e| e.errors)?;
    let mut l = Lower {
        file,
        is_plane,
        config,
        bird: Settings {
            symbols,
            tables: file.created().collect(),
            ..Settings::default()
        },
        pos,
        errors: Vec::new(),
        filters: HashMap::new(),
    };
    l.config.igp_cost = IgpCost::Learned;
    // Next hops are looked for in BIRD's own tables, in which the kernel's are with `learn`.
    l.config.resolve_via_default = false;
    l.config.threads = file.threads;
    // As `show route` of BIRD has them.
    l.config.route_times = true;
    if whole.protocols.is_empty() {
        let text = "No protocol is specified in the config file";
        (l.errors).push(ConfigError::new(Pos { line: 1, col: 1 }, text));
    }
    l.globals();
    l.kernels();
    l.own_routes();
    l.igps();
    l.bfd_by_itself();
    l.rpki();
    l.stations_and_dumps();
    l.neighbors();
    l.labels();
    l.shown(whole);
    if l.errors.is_empty() {
        l.config.bird = Some(Box::new(l.bird));
        Ok(l.config)
    } else {
        Err(l.errors)
    }
}

/// The family of a channel.
fn family(name: &str) -> Option<AddressFamily> {
    Some(match name {
        "ipv4" => AddressFamily::IPV4_UNICAST,
        "ipv6" => AddressFamily::IPV6_UNICAST,
        "ipv4 mpls" => AddressFamily::IPV4_LABELED,
        "ipv6 mpls" => AddressFamily::IPV6_LABELED,
        "vpn4" | "vpn4 mpls" => AddressFamily::IPV4_VPN,
        "vpn6" | "vpn6 mpls" => AddressFamily::IPV6_VPN,
        "flow4" => AddressFamily::IPV4_FLOW,
        "flow6" => AddressFamily::IPV6_FLOW,
        "evpn" => AddressFamily::EVPN,
        "mpls" => AddressFamily::LABELS,
        _ => return None,
    })
}

/// A filter that accepts everything, or nothing.
fn plain(accepts: bool) -> Vec<Statement> {
    let does = if accepts { Does::Accept } else { Does::Reject };
    vec![Statement { line: 0, does }]
}

fn set(attribute: Known, value: u32) -> Statement {
    Statement {
        line: 0,
        does: Does::Set(Attribute::Known(attribute), Expr::Is(Value::Int(value))),
    }
}

/// Whether the two do the same. Equal filters are one here ([`Lower::one_of`]).
fn same(a: &ChannelFilter, b: &ChannelFilter) -> bool {
    let through = match (&a.through, &b.through) {
        (Through::Filter(a), Through::Filter(b)) => Arc::ptr_eq(a, b),
        (a, b) => a == b,
    };
    through
        && (a.family, a.within, a.before, a.next_hop) == (b.family, b.within, b.before, b.next_hop)
        && a.originates_aigp == b.originates_aigp
}

impl<'f> Lower<'f> {
    pub(super) fn wrong(&mut self, at: &At, what: impl Into<String>) {
        let error = ConfigError::new((self.pos)(at), what);
        // What a template has wrong is wrong with each that is made from it.
        if !self.errors.contains(&error) {
            self.errors.push(error);
        }
    }

    pub(super) fn warn(&mut self, at: &At, what: impl Into<String>) {
        let warning = ConfigError::new((self.pos)(at), what);
        // As with errors.
        if !self.config.warnings.contains(&warning) {
            self.config.warnings.push(warning);
        }
    }

    /// The place of `p` among the protocols, as [`Settings::protocols`] has them.
    fn place(&self, p: &Protocol) -> Option<u16> {
        let at = self.protocols().position(|o| o.name == p.name)?;
        u16::try_from(at).ok()
    }

    /// The protocols there are, templates left out.
    fn protocols(&self) -> impl Iterator<Item = &'f Protocol> + use<'f> {
        self.file.protocols.iter().filter(|p| !p.is_template)
    }

    /// `log`: BIRD's classes are more than our levels.
    fn log(&mut self, log: &Log) {
        let to = match &log.to {
            LogTo::Stderr => bgpfc_log::To::Stderr,
            LogTo::Syslog(name) => bgpfc_log::To::Syslog(name.to_string()),
            LogTo::File(path, limit) => bgpfc_log::To::File {
                path: (&**path).into(),
                limit: (limit.as_ref()).map(|(most, old)| (u64::from(*most), (&**old).into())),
            },
            LogTo::Fixed(_) => {
                self.wrong(&log.at, "bgpfcd has no log of a fixed size: use a limit");
                return;
            }
            LogTo::Udp => {
                self.wrong(&log.at, "bgpfcd does not send its log to another host");
                return;
            }
        };
        let is_in = |level: &Level| {
            let names: &[&str] = match level {
                Level::Error => &["error", "fatal", "bug"],
                Level::Warn => &["warning", "auth", "remote"],
                Level::Info => &["info"],
                Level::Debug | Level::Trace => &["debug", "trace"],
            };
            log.classes.is_empty() || log.classes.iter().any(|c| names.contains(&c.as_str()))
        };
        let levels = Level::ALL.into_iter().filter(is_in).collect();
        self.config.logs.push(bgpfc_log::Target { to, levels });
    }

    fn globals(&mut self) {
        let file = self.file;
        for (at, note) in &file.notes {
            self.warn(at, note.clone());
        }
        let first = At {
            file: "".into(),
            line: 1,
            col: 1,
        };
        match (file.router_id, &file.router_id_from) {
            (Some(0), _) => self.wrong(&first, "Router ID must not be 0"),
            (Some(id), _) => self.config.router_id = bgpfc_wire::types::RouterId::from(dotted(id)),
            // bgpfcd looks once it is where it runs: this one stands there for the checks.
            (None, from) => {
                self.config.router_id = bgpfc_wire::types::RouterId::from(dotted(u32::MAX));
                let patterns = from.as_ref().map_or_else(Vec::new, |f| f.1.clone());
                self.bird.router_id_from = Some(patterns);
            }
        }
        for log in &file.logs {
            self.log(log);
        }
        if file.debug {
            self.config.log_level = bgpfc_log::Level::Debug;
        }
        let first = file.sockets.first();
        let path = first.map_or(SOCKET, |s| &*s.0);
        self.config.control.bird_socket = Some(path.into());
        self.bird.hostname.clone_from(&self.file.hostname);
        // `DEFAULT_GR_WAIT` in BIRD.
        let wait = self.file.restart_wait.unwrap_or(240);
        self.bird.restart_wait = Duration::from_secs(wait.into());
        self.bird.times = self.file.times.clone();
        self.bird.restricted = first.is_some_and(|s| s.1);
        for p in self.protocols() {
            if p.router_id.is_some_and(|id| file.router_id != Some(id)) {
                self.wrong(&p.at, "bgpfcd has one router ID for all protocols");
            }
        }
        self.vrf();
    }

    /// The routes that go to the kernel.
    fn kernels(&mut self) {
        let fib = &mut self.config.fib;
        fib.protocol = RTPROT_BIRD;
        fib.metric = KERNEL_METRIC;
        let mut seen: Option<(Option<u32>, Option<u32>, Option<u8>)> = None;
        for p in self.protocols() {
            let Kind::Kernel(k) = &p.kind else { continue };
            let [c] = &p.channels[..] else {
                let what = if p.channels.is_empty() {
                    "Channel not specified"
                } else {
                    "Different channel type"
                };
                self.wrong(&p.at, what);
                continue;
            };
            let family = match c.name.as_str() {
                "ipv4" => AddressFamily::IPV4_UNICAST,
                "ipv6" => AddressFamily::IPV6_UNICAST,
                "mpls" => AddressFamily::LABELS,
                _ => {
                    self.wrong(
                        &c.at,
                        "bgpfcd has routes to IP prefixes and labels for the kernel",
                    );
                    continue;
                }
            };
            // What comes from the kernel to another table comes here through a pipe.
            if p.disabled || c.elsewhere.is_some() {
                continue;
            }
            if self.bird.kernel.iter().any(|k| k.family == family) {
                let text = format!("Kernel syncer ({}) already attached to table", p.name);
                self.wrong(&p.at, text);
                continue;
            }
            let own = (k.table, k.metric, k.paths);
            if family == AddressFamily::LABELS {
                self.labels_for_kernel(p, c, k);
                continue;
            }
            if seen.is_some_and(|s| s != own) {
                self.wrong(
                    &p.at,
                    "`kernel table`, `metric` and `merge paths` have to be the same for IPv4 and \
                     IPv6",
                );
            }
            seen = Some(own);
            self.config.fib.persist |= k.persist;
            let mut through = ChannelFilter::new(family, c.export.clone().unwrap_or(Through::None));
            through.within = c.export_in;
            if through.through != Through::None {
                self.config.fib.mode = FibMode::Install;
            }
            self.check(&c.at, Some(&through.through), true);
            self.bird.kernel.push(through);
        }
        let Some((table, metric, paths)) = seen else {
            return;
        };
        self.config.fib.table = table.unwrap_or(self.config.fib.table);
        self.config.fib.metric = metric.unwrap_or(KERNEL_METRIC);
        if let Some(most) = paths {
            let most = most.min(crate::ast::Multipath::MAX);
            self.config.multipath = Multipath {
                external: most,
                internal: most,
                relax: true,
            };
        }
    }

    /// The routes to labels go to the one table that the kernel has for them.
    fn labels_for_kernel(&mut self, p: &Protocol, c: &Channel, k: &super::others::Kernel) {
        if k.table.is_some() || k.metric.is_some() || k.paths.is_some() || k.learn != Learn::None {
            let text = "bgpfcd has no `kernel table`, `metric`, `merge paths` and `learn` for the \
                        kernel's routes to labels";
            self.wrong(&p.at, text);
        }
        self.config.fib.persist |= k.persist;
        let export = c.export.clone().unwrap_or(Through::None);
        if export != Through::None {
            self.config.fib.mode = FibMode::Install;
        }
        let through = ChannelFilter::new(AddressFamily::LABELS, export);
        self.check(&c.at, Some(&through.through), true);
        self.bird.kernel.push(through);
    }

    /// What the filter of a channel may do. BIRD's filters see more of a route than bgpfcd's:
    /// what there is nothing of here must not look as if it were not there.
    fn check(&mut self, at: &At, through: Option<&Through>, to_kernel: bool) {
        let Some(Through::Filter(f)) = through else {
            return;
        };
        let mut found: Vec<(String, u32)> = Vec::new();
        visit(&f.body, &mut |act, line| {
            let text = match act {
                Act::Reads(Attribute::Known(k)) if ELSEWHERE.contains(&k) => {
                    format!("bgpfcd tells filters nothing of `{}`", Attribute::Known(k))
                }
                Act::Sets(Attribute::Known(k))
                    if ELSEWHERE.contains(&k)
                        || matches!(k, Known::From | Known::Gw | Known::Ifname) =>
                {
                    format!("filters cannot set `{}` with bgpfcd", Attribute::Known(k))
                }
                Act::Sets(Attribute::Known(Known::Dest)) if to_kernel => {
                    "filters cannot set `dest` for the kernel alone with bgpfcd".to_owned()
                }
                // What is not for the kernel makes no difference to its routes, but to the rest
                // of the filter.
                Act::Sets(a) if of_kernel(a) => {
                    if let Attribute::Known(Known::KrtPrefsrc | Known::KrtMetric) = a {
                        return;
                    }
                    format!(
                        "bgpfcd gives the kernel's routes no `{a}`: `krt_prefsrc` and \
                         `krt_metric` alone"
                    )
                }
                Act::ChecksPrefix => "bgpfcd checks a route's own prefix alone: \
                                      `roa_check(TABLE, net, AS)`"
                    .to_owned(),
                _ => return,
            };
            if !found.contains(&(text.clone(), line)) {
                found.push((text, line));
            }
        });
        let name = f
            .name
            .as_deref()
            .map_or_else(String::new, |n| format!(" {n}"));
        for (text, line) in found {
            self.wrong(at, format!("{text} (the filter{name}, line {line})"));
        }
    }

    /// Those of `static`, and those that `direct` and `learn` take from the kernel.
    fn own_routes(&mut self) {
        // With the pipes that they came through and their preference before those: of routes
        // that are level BIRD keeps the one that it had first.
        let mut networks: Vec<((usize, u32), Network)> = Vec::new();
        let mut known: HashSet<(Prefix, Option<u16>)> = HashSet::new();
        let mut channels: Vec<ChannelFilter> = Vec::new();
        let mut pos = Pos { line: 1, col: 1 };
        for p in self.protocols() {
            let Kind::Static(s) = &p.kind else { continue };
            let Some(c) = self.own_channel(p) else {
                continue;
            };
            if p.disabled {
                continue;
            }
            if c.name.starts_with("roa") {
                self.own_roas(&p.name, c, &s.routes);
                continue;
            }
            if c.name == "aspa" {
                self.own_aspas(&p.name, c, &s.routes);
                continue;
            }
            pos = (self.pos)(&p.at);
            let mut settings: Vec<Statement> = Vec::new();
            if let Some(m) = labels::giving(p).filter(|m| m.name != c.name) {
                settings.push(labels::label_by(m.labels.policy));
            }
            for r in &s.routes {
                if !labels::fits(&r.net, &c.name) {
                    let text = format!("Route {} incompatible with channel type", r.net);
                    self.wrong(&r.at, text);
                    break;
                }
                let Some(mut network) = self.network(r, s.check_link) else {
                    continue;
                };
                network.source = self.place(p);
                let ways = network.way.iter();
                if p.vrf.is_some() && ways.flat_map(Way::watched).next().is_some() {
                    self.wrong(&r.at, "bgpfcd has BFD in the default VRF alone");
                }
                if let Some(label) = r.label {
                    if labels::giving(p).is_none() {
                        let text = format!(
                            "Route {} has MPLS label, but MPLS channel not specified",
                            r.net
                        );
                        self.wrong(&r.at, text);
                    }
                    let own = vec![
                        labels::label_by(super::LabelPolicy::Static),
                        set(Known::MplsLabel, label),
                    ];
                    settings.push(only_for(&r.net, &p.name, own));
                }
                if let Some((family, key)) = labels::object(&r.net) {
                    if let Some(f) = &r.with {
                        self.check(&r.at, Some(&Through::Filter(Arc::clone(f))), false);
                        settings.push(only_for(&r.net, &p.name, own_statements(f)));
                    }
                    self.bird.objects.push((family, key, network));
                    continue;
                }
                if !known.insert((network.prefix, network.source)) {
                    let text = format!("bgpfcd has one route to {} a protocol", network.prefix);
                    self.wrong(&r.at, text);
                    continue;
                }
                if let Some(f) = &r.with {
                    self.check(&r.at, Some(&Through::Filter(Arc::clone(f))), false);
                    settings.push(only_for(&r.net, &p.name, own_statements(f)));
                }
                let own = c.preference.unwrap_or(preference(&p.kind));
                networks.push(((c.pipes, own), network));
            }
            let Some(family) = family(&c.name) else {
                self.wrong(&c.at, "bgpfcd has no static routes of this kind");
                continue;
            };
            self.check(&c.at, c.import.as_ref(), false);
            let mut import = c.import.clone().unwrap_or(Through::All);
            if !settings.is_empty() {
                let (body, slots) = body_of(&import);
                settings.extend(body);
                import = Through::Filter(made(settings, slots));
            }
            let own = c.preference.unwrap_or(preference(&p.kind));
            into(&mut channels, family, (&p.name, import, own));
        }
        if channels.is_empty() {
            self.taken_routes();
            return;
        }
        self.one_interface_a_router(&networks, pos);
        let policy = self.filtering("static", channels);
        let networks = in_order(networks);
        self.config.originate = Some(Originate {
            pos,
            policy: Some(policy),
            networks,
        });
        self.taken_routes();
    }

    /// A router that two routes have on different interfaces is one for next hops.
    fn one_interface_a_router(&mut self, networks: &[((usize, u32), Network)], pos: Pos) {
        let mut on: HashMap<IpAddr, &str> = HashMap::new();
        let ways = networks.iter().filter_map(|(_, n)| n.way.as_ref());
        for (router, interface) in ways.flat_map(Way::placed) {
            if *on.entry(router).or_insert(interface) != interface {
                let text =
                    format!("bgpfcd has the router {router} on one interface for all routes");
                self.errors.push(ConfigError::new(pos, text));
                return;
            }
        }
    }

    /// Those that the file itself has, for `c`.
    fn own_roas(&mut self, name: &Arc<str>, c: &Channel, routes: &[Route]) {
        let mut own = Vec::with_capacity(routes.len());
        if c.import.as_ref().is_some_and(|i| *i != Through::All) {
            self.wrong(&c.at, "bgpfcd takes every ROA of a `static` protocol");
        }
        for r in routes {
            let Net::Roa(prefix, max, asn) = r.net else {
                let text = format!("Route {} incompatible with channel type", r.net);
                self.wrong(&r.at, text);
                return;
            };
            match Vrp::new(prefix, max, Asn(asn)) {
                Ok(vrp) => own.push(vrp),
                Err(e) => self.wrong(&r.at, e.to_string()),
            }
        }
        self.config.rpki.own.extend(&own);
        self.bird.roas.push((Arc::clone(name), own));
    }

    fn own_aspas(&mut self, name: &Arc<str>, c: &Channel, routes: &[Route]) {
        let mut own = Vec::with_capacity(routes.len());
        let mut written = Vec::with_capacity(routes.len());
        if c.import.as_ref().is_some_and(|i| *i != Through::All) {
            self.wrong(&c.at, "bgpfcd takes every ASPA of a `static` protocol");
        }
        for r in routes {
            let (Net::Aspa(customer), To::Providers(to)) = (&r.net, &r.to) else {
                let text = format!("Route {} incompatible with channel type", r.net);
                self.wrong(&r.at, text);
                return;
            };
            written.push((*customer, to.clone()));
            // Only what can be next to the customer in a path makes a difference.
            let mut to: Vec<Asn> = to.iter().copied().map(Asn).collect();
            to.retain(|p| *p != Asn(0) && *p != Asn(*customer));
            to.sort_unstable();
            to.dedup();
            if to.is_empty() {
                to.push(Asn(0));
            }
            match Aspa::new(Asn(*customer), to) {
                Ok(aspa) => own.push(aspa),
                Err(e) => self.wrong(&r.at, e.to_string()),
            }
        }
        let mut all: AspaSet = AspaSet::new();
        (self.config.rpki.own_aspas.iter().chain(&own)).for_each(|a| all.add(a));
        self.config.rpki.own_aspas = all.iter().collect();
        let by_customer = |a: &Aspa| a.customer();
        self.config.rpki.own_aspas.sort_unstable_by_key(by_customer);
        self.bird.aspas.push((Arc::clone(name), written));
    }

    /// The one channel of a protocol that has one.
    fn own_channel(&mut self, p: &'f Protocol) -> Option<&'f Channel> {
        // The routes to labels are of the protocol itself, unless there is nothing else.
        let mut all = p.channels.iter().filter(|c| c.name != "mpls");
        if let (Some(c), None) = (all.next().or(p.channels.first()), all.next()) {
            return Some(c);
        }
        let what = if p.channels.is_empty() {
            "Channel not specified"
        } else {
            "Different channel type"
        };
        self.wrong(&p.at, what);
        None
    }

    fn network(&mut self, r: &Route, check_link: bool) -> Option<Network> {
        let prefix = match (&r.net, labels::object(&r.net)) {
            (Net::Ip(prefix), _) => *prefix,
            // It is named beside it.
            (_, Some(_)) => Prefix::Object([0; 4]),
            _ => {
                self.wrong(&r.at, "bgpfcd has no static routes of this kind");
                return None;
            }
        };
        let way = match &r.to {
            To::Blackhole | To::Nothing => None,
            To::Unreachable => Some(Way::Unreachable),
            To::Prohibit => Some(Way::Prohibit),
            To::Recursive(a, labels) => Some(with_labels(Way::Recursive(*a), labels)),
            To::Providers(_) => {
                self.wrong(&r.at, "bgpfcd has static routes to IP prefixes alone");
                return None;
            }
            To::Via(hops) => {
                let mut ways: Vec<(Way, u16)> = Vec::new();
                for hop in hops {
                    let mut way = self.hop(&r.at, hop)?;
                    if check_link {
                        way = Way::Lit(Box::new(way));
                    }
                    ways.push((way, u16::try_from(hop.weight).unwrap_or(1)));
                }
                if ways.len() > 1 {
                    Some(Way::Several(ways))
                } else {
                    ways.pop().map(|w| w.0)
                }
            }
        };
        let discard = r.to == To::Blackhole;
        Some(Network {
            prefix,
            if_route: false,
            discard,
            way,
            label_index: None,
            communities: Vec::new(),
            large_communities: Vec::new(),
            source: None,
        })
    }

    /// Where one hop of a static route goes.
    fn hop(&mut self, at: &At, hop: &Hop) -> Option<Way> {
        let way = match (hop.gateway, &hop.interface) {
            (Some(a), Some(name)) => {
                let on_link = scope::parse(&format!("{a}%{name}"));
                if on_link.is_some() && hop.onlink {
                    self.wrong(
                        at,
                        "bgpfcd has no `onlink` for a link-local address, which is on its link \
                         by itself",
                    );
                }
                Some(on_link.map_or_else(
                    || Way::At {
                        router: a,
                        interface: name.to_string(),
                        onlink: hop.onlink,
                    },
                    Way::Gateway,
                ))
            }
            _ if hop.onlink => {
                self.wrong(
                    at,
                    "`onlink` needs an address and `dev`: BIRD never uses the route without",
                );
                None
            }
            (Some(a), None) => Some(Way::Gateway(a)),
            (None, Some(name)) => Some(Way::Link(name.to_string())),
            (None, None) => None,
        };
        let way = match way {
            Some(way @ (Way::Gateway(_) | Way::At { .. })) if hop.bfd => Way::Alive(Box::new(way)),
            way => way?,
        };
        if hop.bfd && hop.gateway.is_none() {
            self.warn(at, "`bfd` does nothing for a next hop without an address");
        }
        Some(with_labels(way, &hop.labels))
    }

    /// `direct`, and `learn` of `kernel`.
    fn taken_routes(&mut self) {
        let mut channels: Vec<ChannelFilter> = Vec::new();
        let mut protocols: Vec<u8> = Vec::new();
        let mut sources: Vec<(Afi, u8, u16)> = Vec::new();
        let mut pos = Pos { line: 1, col: 1 };
        for p in self.protocols().filter(|p| !p.disabled) {
            let is_direct = match &p.kind {
                Kind::Direct(d) => {
                    for (what, at) in &d.not_here {
                        self.wrong(at, format!("bgpfcd has no `{what}` for `direct`"));
                    }
                    let of = |c: &Channel| family(&c.name);
                    if let Some(source) = self.place(p) {
                        self.bird.directs.push(Direct {
                            source,
                            families: p.channels.iter().filter_map(of).collect(),
                            interfaces: d.interfaces.clone(),
                            check_link: d.check_link,
                        });
                    }
                    true
                }
                Kind::Kernel(k) if k.learn != Learn::None => false,
                _ => continue,
            };
            // `<linux/rtnetlink.h>`: 0 to 2 are the kernel's own, and of those `learn all` takes
            // the last, the routes that come with addresses.
            let with_own = matches!(&p.kind, Kind::Kernel(k) if k.learn == Learn::All);
            let first = if with_own {
                RTPROT_KERNEL
            } else {
                RTPROT_KERNEL + 1
            };
            let taken = (first..=u8::MAX).filter(|p| !is_direct && *p != RTPROT_BIRD);
            let taken: Vec<u8> = taken.collect();
            pos = (self.pos)(&p.at);
            for c in &p.channels {
                let family = match c.name.as_str() {
                    "ipv4" => AddressFamily::IPV4_UNICAST,
                    "ipv6" => AddressFamily::IPV6_UNICAST,
                    _ => {
                        self.wrong(&c.at, "bgpfcd takes IP routes alone from the kernel");
                        continue;
                    }
                };
                let own = c.preference.unwrap_or(preference(&p.kind));
                self.check(&c.at, c.import.as_ref(), false);
                let import = c.import.clone().unwrap_or(Through::All);
                if let Some(place) = self.place(p) {
                    sources.extend(taken.iter().map(|t| (family.afi, *t, place)));
                }
                into(&mut channels, family, (&p.name, import, own));
            }
            protocols.extend(taken);
        }
        if channels.is_empty() {
            return;
        }
        protocols.sort_unstable();
        protocols.dedup();
        self.config.resolve_via_default = !protocols.is_empty();
        let policy = self.filtering("kernel", channels);
        self.config.redistribute = Some(Redistribute {
            pos,
            protocols,
            policy,
            sources,
        });
    }

    /// The protocols that `bgpfc-igpd` runs: what it is told, and what their routes go through.
    fn igps(&mut self) {
        let mut channels: Vec<ChannelFilter> = Vec::new();
        for p in self.protocols().filter(|p| !p.disabled) {
            let family = match &p.kind {
                Kind::Ospf(o) => super::ospf::family(o, &p.channels),
                Kind::Rip(r) => r.family(),
                Kind::Radv(_) => AddressFamily::IPV6_UNICAST,
                _ => continue,
            };
            let Some(source) = self.place(p) else {
                continue;
            };
            let c = p.channels.first();
            let (at, given) = c.map_or((&p.at, None), |c| (&c.at, c.import.as_ref()));
            self.check(at, given, false);
            let import = given.cloned().unwrap_or(Through::All);
            let given = c.and_then(|c| c.export.as_ref());
            self.check(at, given, false);
            let mut export = ChannelFilter::new(family, given.cloned().unwrap_or(Through::None));
            export.within = c.and_then(|c| c.export_in);
            // One whose routes only come here through a pipe is told of nothing here.
            let is_here = c.is_none_or(|c| c.elsewhere.is_none());
            let bfd = match &p.kind {
                Kind::Ospf(o) => {
                    let run = self.ospf(p, o);
                    let mut all = run.areas.iter().flat_map(|a| &a.interfaces);
                    let bfd = all.any(|i| i.bfd);
                    let new = Igp {
                        source,
                        run,
                        export,
                    };
                    self.bird.ospf.extend(is_here.then_some(new));
                    bfd
                }
                Kind::Rip(r) => {
                    let run = self.rip(p, r);
                    let bfd = run.interfaces.iter().any(|i| i.bfd);
                    let new = Igp {
                        source,
                        run,
                        export,
                    };
                    self.bird.rip.extend(is_here.then_some(new));
                    bfd
                }
                Kind::Radv(r) => {
                    let run = self.radv(p, r);
                    let new = Igp {
                        source,
                        run,
                        export,
                    };
                    self.bird.radv.extend(is_here.then_some(new));
                    // It has no routes for a table.
                    continue;
                }
                _ => false,
            };
            if bfd && self.bird.bfd.is_empty() {
                self.links_with_bfd(p);
            }
            let given = c.and_then(|c| c.preference);
            let own = given.unwrap_or(preference(&p.kind));
            into(&mut channels, family, (&p.name, import, own));
        }
        self.babels(&mut channels);
        if !channels.is_empty() {
            let name = self.filtering("igp", channels);
            self.bird.igp_import = Some(name);
        }
    }

    /// The sessions of BFD that are for no other protocol, or for static routes.
    fn bfd_by_itself(&mut self) {
        let networks = self.config.originate.iter().flat_map(|o| &o.networks);
        let objects = self.bird.objects.iter().map(|o| &o.2);
        let mut ways = networks.chain(objects).filter_map(|n| n.way.as_ref());
        let has_routes = ways.any(|w| !w.watched().is_empty());
        let found = self.protocols().find_map(|p| match &p.kind {
            Kind::Bfd(b) if !p.disabled => Some((p, b)),
            _ => None,
        });
        let Some((p, bfd)) = found else {
            if has_routes {
                // As with BIRD.
                let text = "static routes with `bfd` are not used without a `protocol bfd`";
                self.config
                    .warnings
                    .push(ConfigError::new(Pos { line: 1, col: 1 }, text));
            }
            return;
        };
        for n in &bfd.neighbors {
            let far = n
                .is_far
                .then(|| self.bfd_session(bfd.multihop.as_ref(), None, true));
            self.bird.bfd_neighbors.push(BfdNeighbor {
                address: n.address,
                interface: n.interface.clone(),
                local: n.local,
                far,
            });
        }
        if (has_routes || !bfd.neighbors.is_empty()) && self.bird.bfd.is_empty() {
            self.links_with_bfd(p);
        }
    }

    /// The `babel` ones.
    fn babels(&mut self, channels: &mut Vec<ChannelFilter>) {
        for p in self.protocols().filter(|p| !p.disabled) {
            let Kind::Babel(b) = &p.kind else { continue };
            let Some(source) = self.place(p) else {
                continue;
            };
            let run = self.babel(p, b);
            let mut exports = Vec::new();
            for c in &p.channels {
                let Some(family) = family(&c.name) else {
                    continue;
                };
                self.check(&c.at, c.import.as_ref(), false);
                self.check(&c.at, c.export.as_ref(), false);
                let mut export =
                    ChannelFilter::new(family, c.export.clone().unwrap_or(Through::None));
                export.within = c.export_in;
                exports.push(export);
                let own = c.preference.unwrap_or(preference(&p.kind));
                let import = held(c.import.as_ref().unwrap_or(&Through::All));
                into(channels, family, (&p.name, import, own));
            }
            // As with OSPF.
            if p.channels.iter().all(|c| c.elsewhere.is_none()) {
                self.bird.babel.push(super::Babel {
                    source,
                    run,
                    export: exports,
                });
            }
        }
    }

    /// The first filter that is equal to `f`: what neighbors have in common is worked out for
    /// all of them at once, wherever in the file each says it.
    fn one_of(&mut self, f: &Arc<Filter>) -> Arc<Filter> {
        let alike = self.filters.entry(f.outline()).or_default();
        if let Some(same) = alike.iter().find(|a| Arc::ptr_eq(a, f) || *a == f) {
            return Arc::clone(same);
        }
        alike.push(Arc::clone(f));
        Arc::clone(f)
    }

    /// The name of what `channels` are, new or that of what is the same.
    fn filtering(&mut self, name: &str, mut channels: Vec<ChannelFilter>) -> String {
        for c in &mut channels {
            if let Through::Filter(f) = &c.through {
                c.through = Through::Filter(self.one_of(f));
            }
        }
        let is = |f: &&Filtering| {
            f.channels.len() == channels.len()
                && f.channels.iter().zip(&channels).all(|(a, b)| same(a, b))
        };
        if let Some(there) = self.bird.filterings.iter().find(is) {
            return there.name.clone();
        }
        self.bird.filterings.push(Filtering {
            name: name.to_owned(),
            channels,
        });
        name.to_owned()
    }

    /// The caches, which all have the same to say.
    fn rpki(&mut self) {
        let mut rpki = self.config.rpki.clone();
        let mut expire: Option<u32> = None;
        for p in self.protocols().filter(|p| !p.disabled) {
            let Kind::Rpki(r) = &p.kind else { continue };
            let Some(host) = &r.remote else {
                self.wrong(&p.at, "IP address or hostname of cache server must be set");
                continue;
            };
            if p.channels.is_empty() {
                self.wrong(&p.at, "Channel not specified");
            }
            for c in &p.channels {
                if c.import.as_ref().is_some_and(|i| *i != Through::All) {
                    self.wrong(&c.at, "bgpfcd takes everything that a cache says");
                }
                if c.name == "aspa" {
                    rpki.aspa = AspaMode::Monitor;
                }
            }
            if rpki.caches.len() == 1 {
                self.warn(
                    &p.at,
                    "bgpfcd takes the data of one cache at a time, the first that answers in the \
                     order of the file, and not of all together",
                );
            }
            // Of several caches, as for the first.
            if rpki.caches.is_empty() {
                rpki.polls = [r.refresh, r.retry];
                rpki.any_length = r.any_length;
            } else if rpki.any_length != r.any_length {
                self.wrong(&p.at, "bgpfcd has one `ignore max length` for all caches");
            }
            // What the kernel takes (`TCP_MD5SIG_MAXKEYLEN`, `<linux/tcp.h>`).
            if (r.password.as_ref()).is_some_and(|p| !(1..=80).contains(&p.0.len())) {
                self.wrong(&p.at, "a password for TCP MD5 has 1 to 80 octets");
            }
            if let Some((n, _)) = r.expire {
                expire = Some(expire.unwrap_or(0).max(n));
            }
            rpki.mode = RpkiMode::External;
            rpki.version = match (r.least_version, r.most_version) {
                (_, Some(n)) => u8::try_from(n).unwrap_or(1),
                _ if rpki.aspa == AspaMode::Monitor => 2,
                _ => 1,
            };
            let preference = u32::try_from(rpki.caches.len()).unwrap_or(u32::MAX);
            rpki.caches.push(RpkiCache {
                host: host.to_string(),
                port: r.port.unwrap_or(323),
                preference,
                local: r.local,
                password: r.password.clone(),
            });
        }
        rpki.own.sort_unstable();
        rpki.own.dedup();
        // The filters alone say what becomes of a route.
        rpki.enforcement = Enforcement::Off;
        rpki.startup = Startup::Accept;
        rpki.max_expire = Duration::from_secs(expire.unwrap_or(EXPIRE).into());
        self.config.rpki = rpki;
    }

    /// `mrtdump`: one file, to which everything is added.
    fn mrtdump(&mut self) {
        let Some((_, name)) = &self.file.mrtdump else {
            return;
        };
        let everything = Dumps {
            states: true,
            messages: true,
        };
        let mut is_used = false;
        for p in self.protocols() {
            let Kind::Bgp(b) = &p.kind else { continue };
            let dumps = p.mrtdump.unwrap_or(self.file.mrtdump_all);
            is_used |= dumps != Dumps::default();
            let who = b.range.or(b.neighbor.map(Prefix::host));
            if let Some(who) = who.filter(|_| dumps != everything) {
                self.config.mrt.only.push((who, dumps));
            }
        }
        if is_used {
            self.config.mrt.updates = Some(MrtFile {
                // BIRD's names stand as they are.
                name: name.replace('%', "%%"),
                period: 86_400,
            });
            self.config.mrt.whole_seconds = true;
        } else {
            self.config.mrt.only.clear();
        }
    }

    fn stations_and_dumps(&mut self) {
        self.mrtdump();
        for p in self.protocols().filter(|p| !p.disabled) {
            match &p.kind {
                Kind::Bmp(b) => {
                    let (Some(ip), Some(port)) = (b.station, b.port) else {
                        self.wrong(&p.at, "Station address must be set");
                        continue;
                    };
                    if let Some(at) = &b.local {
                        self.wrong(at, "bgpfcd has no `local address` for a station");
                    }
                    let views = [
                        (b.before, BmpView::PrePolicy),
                        (b.after, BmpView::PostPolicy),
                    ];
                    self.config.bmp_stations.push(BmpStation {
                        name: p.name.to_string(),
                        address: SocketAddr::new(ip, port),
                        monitor: views.into_iter().filter(|v| v.0).map(|v| v.1).collect(),
                        statistics_interval: 0,
                    });
                }
                Kind::Mrt(m) => {
                    let (Some(name), Some(period)) = (&m.file, m.period) else {
                        self.wrong(&p.at, "Filename and period must be set");
                        continue;
                    };
                    if m.filter.as_ref().is_some_and(|f| *f != Through::All) {
                        self.wrong(&p.at, "bgpfcd dumps every route: there is no filter for it");
                    }
                    if self.config.mrt.table.is_some() {
                        self.wrong(&p.at, "bgpfcd has one `mrt` for the tables");
                    }
                    if name.contains("%N") {
                        self.warn(&p.at, "bgpfcd dumps all tables to one file: `%N` is `all`");
                    }
                    self.config.mrt.table = Some(MrtFile {
                        name: name.replace("%N", "all"),
                        period,
                    });
                }
                _ => {}
            }
        }
    }

    /// The protocols and their channels, for the commands.
    fn shown(&mut self, whole: &File) {
        for p in whole.protocols.iter().filter(|p| !p.is_template) {
            let is_bgp = matches!(p.kind, Kind::Bgp(_));
            let text = |t: Option<&Through>, default: &str| -> Arc<str> {
                match t {
                    None => default.into(),
                    Some(Through::All) => "ACCEPT".into(),
                    Some(Through::None) => "REJECT".into(),
                    Some(Through::Filter(f)) => {
                        f.name.clone().unwrap_or_else(|| "(unnamed)".into())
                    }
                }
            };
            let channels = p.channels.iter().map(|c| ShownChannel {
                name: c.name.replace(' ', "-").into(),
                table: whole.table_of(c),
                preference: c.preference.unwrap_or(match p.kind {
                    Kind::L3vpn(_) => labels::preference(&c.name),
                    _ => preference(&p.kind),
                }),
                import: text(c.import.as_ref(), "ACCEPT"),
                export: match p.kind {
                    Kind::L3vpn(_) if c.name != "mpls" => text(c.export.as_ref(), "ACCEPT"),
                    _ => text(c.export.as_ref(), "REJECT"),
                },
                keeps: c.keep_filtered || c.bgp.import_table,
                next_hop: c.bgp.next_hop_address,
            });
            let channels = channels.collect();
            let kind = match &p.kind {
                _ if is_bgp => "BGP",
                Kind::Static(_) => "Static",
                Kind::Kernel(_) => "Kernel",
                Kind::Device => "Device",
                Kind::Direct(_) => "Direct",
                Kind::Rpki(_) => "RPKI",
                Kind::Bfd(_) => "BFD",
                Kind::Mrt(_) => "MRT",
                Kind::Bmp(_) => "BMP",
                Kind::Ospf(_) => "OSPF",
                Kind::L3vpn(_) => "L3VPN",
                Kind::Rip(_) => "RIP",
                Kind::Radv(_) => "RAdv",
                Kind::Babel(_) => "Babel",
                _ => "Pipe",
            };
            let pipe = match &p.kind {
                Kind::Pipe(pipe) => pipe
                    .table
                    .clone()
                    .zip(pipe.peer.clone())
                    .map(|of| ShownPipe {
                        table: of.0,
                        peer: of.1,
                        import: text(Some(&pipe.import), ""),
                        export: text(Some(&pipe.export), ""),
                    }),
                _ => None,
            };
            self.bird.protocols.push(super::Protocol {
                name: Arc::clone(&p.name),
                kind,
                disabled: p.disabled,
                description: p.description.clone(),
                vrf: p.vrf.clone(),
                channels,
                pipe,
            });
        }
    }
}

/// `networks`, each with the pipes that it comes through and its preference before those, as BIRD
/// has them when it starts: with fewer pipes first. A pipe tells of all routes to a destination
/// at once, first of the one that is best where they are from.
///
/// Time: O(n log n), n of them.
fn in_order(networks: Vec<((usize, u32), Network)>) -> Vec<Network> {
    let mut best: HashMap<(usize, Prefix), (u32, Option<u16>)> = HashMap::new();
    for ((pipes, own), n) in networks.iter().filter(|((pipes, _), _)| *pipes > 0) {
        let first = best.entry((*pipes, n.prefix)).or_insert((*own, n.source));
        if *own > first.0 {
            *first = (*own, n.source);
        }
    }
    let mut networks = networks;
    networks.sort_by_key(|((pipes, _), n)| {
        let first = best.get(&(*pipes, n.prefix));
        (*pipes, first.is_some_and(|b| b.1 != n.source))
    });
    networks.into_iter().map(|(_, n)| n).collect()
}

/// Have the routes of the protocol `name` go through `import`, with the preference `own`, those
/// of `family` of the others among `channels` through what is there already.
fn into(
    channels: &mut Vec<ChannelFilter>,
    family: AddressFamily,
    (name, import, own): (&Arc<str>, Through, u32),
) {
    let mut filter = ChannelFilter::new(family, import);
    filter.before.preference = Some(own);
    let Some(there) = channels.iter_mut().find(|c| c.family == family) else {
        channels.push(filter);
        return;
    };
    if same(there, &filter) {
        return;
    }
    let is_its = Expr::Two(
        Op::Is,
        Box::new((
            Expr::Get(Attribute::Known(Known::Proto)),
            Expr::Is(Value::Text(Arc::clone(name))),
        )),
    );
    let with = |c: &ChannelFilter| {
        let (body, slots) = body_of(&c.through);
        let preference = c.before.preference.map(|n| set(Known::Preference, n));
        let body: Vec<Statement> = preference.into_iter().chain(body).collect();
        (body, slots)
    };
    let ((its, a), (others, b)) = (with(&filter), with(there));
    there.before.preference = None;
    there.through = Through::Filter(made(vec![one_if(is_its, its, others)], a.max(b)));
}

/// The statements of what routes go through, and how many variables they have.
fn body_of(t: &Through) -> (Vec<Statement>, u16) {
    match t {
        Through::All => (plain(true), 0),
        Through::None => (plain(false), 0),
        Through::Filter(f) => (f.body.clone(), f.slots),
    }
}

fn made(body: Vec<Statement>, slots: u16) -> Arc<Filter> {
    Arc::new(Filter {
        name: None,
        slots,
        uses: Uses::of(&body),
        body,
    })
}

fn one_if(e: Expr, then: Vec<Statement>, other: Vec<Statement>) -> Statement {
    Statement {
        line: 0,
        does: Does::If(e, then, other),
    }
}

/// `way`, with `labels` on what goes there if there are any.
fn with_labels(way: Way, labels: &[u32]) -> Way {
    if labels.is_empty() {
        way
    } else {
        Way::Labeled(Box::new(way), labels.to_vec())
    }
}

/// What `f`, the settings of a static route, does: it goes on with the filter of the channel, and
/// not with an `accept` of its own.
fn own_statements(f: &Filter) -> Vec<Statement> {
    let mut body = f.body.clone();
    body.pop();
    body
}

/// `body` for the static route to `net` of `protocol` alone.
fn only_for(net: &Net, protocol: &Arc<str>, body: Vec<Statement>) -> Statement {
    let has = |known, value| {
        let pair = (Expr::Get(Attribute::Known(known)), Expr::Is(value));
        Expr::Two(Op::Is, Box::new(pair))
    };
    let is = Expr::And(Box::new((
        has(Known::Net, Value::Net(net.clone())),
        has(Known::Proto, Value::Text(Arc::clone(protocol))),
    )));
    one_if(is, body, Vec::new())
}

/// What routes of Babel go through on the way in: one that leads nowhere, for a while, comes after
/// any other, whatever the preference of the channel is.
fn held(import: &Through) -> Through {
    let nowhere = constant("RTD_UNREACHABLE").unwrap_or(Value::Void);
    let pair = (Expr::Get(Attribute::Known(Known::Dest)), Expr::Is(nowhere));
    let is_nowhere = Expr::Two(Op::Is, Box::new(pair));
    let last = vec![set(Known::Preference, 1)];
    let (mut body, slots) = body_of(import);
    body.insert(0, one_if(is_nowhere, last, Vec::new()));
    Through::Filter(made(body, slots))
}

/// `a` as one of the family of `b`'s kind of address.
fn same_kind(a: IpAddr, b: IpAddr) -> bool {
    a.is_ipv4() == b.is_ipv4()
}
