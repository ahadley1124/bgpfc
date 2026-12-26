//! `show route` and `show static`.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use bgpfc_birdc::command::{
    Channel, Destination, Exports, Filter, ShowRoute, Stats, Tables, TimeFormat,
};
use bgpfc_birdc::expr::{self, Subject};
use bgpfc_birdc::reply::code;
use bgpfc_birdc::value::{Segment, Value, constant};
use bgpfc_fsm::State;
use bgpfc_rib::nexthop::{Resolution, Target};
use bgpfc_rib::{AttrSet, Forward, LocalSource, RovState};
use bgpfc_wire::as_path::{AsPathSegment, SegmentType};
use bgpfc_wire::attribute::Origin;
use bgpfc_wire::community::ExtendedCommunity;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, RouterId};

use super::coordinator::View;
use super::protocols::channel;
use super::{COORDINATOR, Done, Failed, Out, Session, nothing, silent};
use crate::control;
use crate::messages::{NextHopsReport, PAGE, RouteReport, Which};
use crate::peer::Brief;
use crate::text;

/// The preference that BIRD has for a route, by where it comes from. bgpfcd has none: a route
/// of its own wins by its weight (`docs/config.md`, "Routes of our own").
fn preference(peer: IpAddr) -> u32 {
    match LocalSource::of(peer) {
        None => 100,
        Some(LocalSource::Redistributed) => 10,
        Some(_) => 200,
    }
}

/// Where packets for a next hop go.
struct Way {
    gateway: Option<IpAddr>,
    interface: Option<String>,
    cost: u32,
    onlink: bool,
}

/// What the lines of routes need beside the routes.
struct Shown<'a> {
    asked: &'a ShowRoute,
    names: HashMap<IpAddr, String>,
    /// Since when each neighbor's session is up. When a route last changed is not kept: it
    /// would take a quarter more memory.
    since: HashMap<IpAddr, String>,
    /// Since when bgpfcd runs, and with it our own routes.
    started: String,
    /// The BGP Identifiers of the neighbors.
    ids: HashMap<IpAddr, RouterId>,
    ways: HashMap<Target, Way>,
    /// The VRPs, if there are any.
    vrps: Option<std::sync::Arc<bgpfc_rpki::VrpSet>>,
}

/// How many there were.
#[derive(Clone, Copy, Default)]
struct Counts {
    shown: usize,
    routes: usize,
    networks: usize,
}

/// A route as a filter sees it.
struct Seen<'a> {
    route: &'a RouteReport,
    shown: &'a Shown<'a>,
}

fn origin(o: Origin) -> (&'static str, char) {
    match o {
        Origin::Igp => ("IGP", 'i'),
        Origin::Egp => ("EGP", 'e'),
        Origin::Incomplete => ("Incomplete", '?'),
    }
}

/// The path, as BIRD prints it and its filters take it.
fn path(a: &AttrSet) -> Vec<Segment> {
    let segment = |s: AsPathSegment| Segment {
        is_set: matches!(s.kind, SegmentType::Set | SegmentType::ConfedSet),
        is_confederation: s.kind.is_confed(),
        asns: s.asns.into_iter().map(|a| a.0).collect(),
    };
    a.as_path()
        .segments()
        .map(|s| segment(s.into_owned()))
        .collect()
}

fn extended(c: ExtendedCommunity) -> Value {
    let [kind, sub, rest @ ..] = c.0;
    let (high, low) = (u32::from_be_bytes([kind, sub, rest[0], rest[1]]), {
        u32::from_be_bytes([rest[2], rest[3], rest[4], rest[5]])
    });
    let name = match sub {
        2 => "rt",
        3 => "ro",
        _ => return Value::Ec("generic".to_owned(), high, low),
    };
    match kind {
        // Two octets of AS and four of its own; the other way round for the other two.
        0 => Value::Ec(name.to_owned(), high & 0xffff, low),
        1 | 2 => {
            let asn = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
            Value::Ec(name.to_owned(), asn, low & 0xffff)
        }
        _ => Value::Ec("generic".to_owned(), high, low),
    }
}

fn lists(a: &AttrSet) -> [Vec<Value>; 3] {
    let pair = |c: bgpfc_wire::community::Community| {
        let [a, b, c, d] = c.0.to_be_bytes();
        Value::Pair(u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d]))
    };
    [
        a.communities().map(pair).collect(),
        a.ext_communities().map(extended).collect(),
        (a.large_communities())
            .map(|c| Value::Lc(c.global, c.local1, c.local2))
            .collect(),
    ]
}

impl Subject for Seen<'_> {
    fn attribute(&self, name: &str) -> Option<Value> {
        let (r, a) = (self.route, &*self.route.attrs);
        let number = |n: Option<u32>| n.map_or(Value::Void, Value::Int);
        let way = self.shown.ways.get(&a.target());
        Some(match name {
            "net" => Value::Net(r.prefix),
            "proto" => Value::Text(self.shown.name(r.peer)),
            "source" => Shown::source(r)?,
            "scope" => constant("SCOPE_UNIVERSE")?,
            "dest" => constant(match a.forward() {
                Forward::Discard => "RTD_BLACKHOLE",
                _ => "RTD_UNICAST",
            })?,
            "preference" => Value::Int(preference(r.peer)),
            "from" => Value::Ip(r.peer),
            "gw" => way.and_then(|w| w.gateway).map_or(Value::Void, Value::Ip),
            "ifname" => {
                let name = way.and_then(|w| w.interface.clone());
                Value::Text(name.unwrap_or_default())
            }
            "igp_metric" => Value::Int(way.map_or(0, |w| w.cost)),
            "bgp_origin" => constant(match a.origin() {
                Origin::Igp => "ORIGIN_IGP",
                Origin::Egp => "ORIGIN_EGP",
                Origin::Incomplete => "ORIGIN_INCOMPLETE",
            })?,
            "bgp_path" => Value::Path(path(a)),
            "bgp_next_hop" => Value::Ip(a.next_hop_addr()),
            "bgp_med" => number(a.med()),
            "bgp_local_pref" => Value::Int(a.local_pref().unwrap_or(100)),
            "bgp_atomic_aggr" if a.atomic_aggregate() => Value::Text(String::new()),
            "bgp_aggregator" => (a.aggregator()).map_or(Value::Void, |g| {
                Value::Text(format!("{} AS{}", g.address, g.asn.0))
            }),
            "bgp_community" => Value::List(lists(a)[0].clone()),
            "bgp_ext_community" => Value::List(lists(a)[1].clone()),
            "bgp_large_community" => Value::List(lists(a)[2].clone()),
            "bgp_originator_id" => {
                let id = a.reflection().and_then(|r| r.originator);
                id.map_or(Value::Void, |id| Value::Quad(id.to_u32()))
            }
            "bgp_cluster_list" => {
                let clusters = a.reflection().map(|r| r.clusters.iter());
                let clusters = clusters.into_iter().flatten();
                Value::List(clusters.map(|c| Value::Int(c.0)).collect())
            }
            "bgp_otc" => number(a.otc().map(|a| a.0)),
            "bgp_aigp" | "bgp_atomic_aggr" => Value::Void,
            _ => return None,
        })
    }

    fn roa_check(&self, of: Option<(Prefix, u32)>) -> Option<Value> {
        let state = match of {
            None => self.route.rov,
            Some((prefix, asn)) => {
                let origin = bgpfc_rpki::RouteOrigin::As(bgpfc_wire::types::Asn(asn));
                self.shown.vrps.as_ref()?.validate(prefix, origin)
            }
        };
        constant(match state {
            RovState::Valid => "ROA_VALID",
            RovState::Invalid => "ROA_INVALID",
            RovState::NotFound | RovState::Disabled => "ROA_UNKNOWN",
        })
    }
}

impl Shown<'_> {
    fn name(&self, peer: IpAddr) -> String {
        let own = LocalSource::of(peer).map(|s| match s {
            LocalSource::Originated => "static1",
            LocalSource::Redistributed => "kernel1",
            LocalSource::Aggregated => "aggregate1",
        });
        match (self.names.get(&peer), own) {
            (Some(n), _) => n.clone(),
            (_, Some(own)) => own.to_owned(),
            // Gone from the configuration, and its routes about to go.
            _ => peer.to_string(),
        }
    }

    fn source(r: &RouteReport) -> Option<Value> {
        constant(match LocalSource::of(r.peer) {
            None => "RTS_BGP",
            Some(LocalSource::Originated) => "RTS_STATIC",
            Some(LocalSource::Redistributed) => "RTS_INHERIT",
            Some(LocalSource::Aggregated) => "RTS_AGGREGATED",
        })
    }

    /// Whether it is one of those that were asked for.
    fn wants(&self, r: &RouteReport) -> bool {
        let seen = Seen {
            route: r,
            shown: self,
        };
        let is_from = |p: &String| self.name(r.peer) == *p || r.peer.to_string() == *p;
        self.asked.protocol.as_ref().is_none_or(is_from)
            && match &self.asked.filter {
                None | Some(Filter::Named(_)) => true,
                Some(Filter::Where(e)) => e.holds(&seen).unwrap_or(false),
                Some(Filter::Block(b)) => expr::accepts(b, &seen).unwrap_or(false),
            }
    }

    /// The lines of a route, `first` being the first of its network that is shown. `line` is
    /// there to put them together in: a listing has millions.
    fn write(
        &self,
        r: &RouteReport,
        first: bool,
        line: &mut String,
        out: &mut dyn Out,
    ) -> io::Result<()> {
        let a = &*r.attrs;
        let own = LocalSource::of(r.peer);
        let way = self.ways.get(&a.target());
        line.clear();
        if first {
            control::write_destination(line, r);
        }
        text::left(line, 0, 20);
        let discards = a.forward() == Forward::Discard;
        line.push_str(if discards {
            " blackhole ["
        } else {
            " unicast ["
        });
        match self.names.get(&r.peer) {
            Some(name) => line.push_str(name),
            None => line.push_str(&self.name(r.peer)),
        }
        line.push(' ');
        line.push_str(self.since.get(&r.peer).unwrap_or(&self.started));
        if own.is_none() && way.and_then(|w| w.gateway) != Some(r.peer) {
            line.push_str(" from ");
            text::address(line, r.peer);
        }
        line.push_str(if r.best { "] * (" } else { "] (" });
        text::number(line, preference(r.peer));
        if own.is_none() {
            if r.stale {
                line.push('s');
            }
            if let Some(cost) = way.map(|w| w.cost).filter(|c| *c > 0) {
                line.push('/');
                text::number(line, cost);
            }
            line.push_str(") [");
            if let Some(last) = a.as_path().outside_asns().last() {
                line.push_str("AS");
                text::number(line, last.0);
            }
            line.push(origin(a.origin()).1);
            line.push(']');
        } else {
            line.push(')');
        }
        out.line(code::ROUTE, line)?;
        if !discards {
            line.clear();
            write_hop(line, way, a);
            out.line(code::ROUTE, line)?;
        }
        if self.asked.verbose {
            attributes(r, self.ids.get(&r.peer), out)?;
        }
        Ok(())
    }
}

fn write_hop(line: &mut String, way: Option<&Way>, a: &AttrSet) {
    line.push_str("\tvia ");
    let gateway = way.and_then(|w| w.gateway);
    text::address(line, gateway.unwrap_or(a.next_hop_addr()));
    line.push_str(" on ");
    line.push_str(way.and_then(|w| w.interface.as_deref()).unwrap_or("---"));
    if way.is_some_and(|w| w.onlink) {
        line.push_str(" onlink");
    }
}

/// An extended community as BIRD prints it.
fn extended_text(c: ExtendedCommunity) -> String {
    let [kind, sub, rest @ ..] = c.0;
    let name = match (kind, sub) {
        (0..=2, 2) => "rt".to_owned(),
        (0..=2, 3) => "ro".to_owned(),
        _ => format!("unknown 0x{:x}", u16::from_be_bytes([kind, sub])),
    };
    let whole = u64::from_be_bytes(c.0);
    // The number of the assigning AS or address, and the one that it assigned.
    let (long, short) = ((whole >> 16) & 0xffff_ffff, whole & 0xffff);
    match kind & 0xbf {
        0 => format!(
            "({name}, {}, {})",
            u16::from_be_bytes([rest[0], rest[1]]),
            whole & 0xffff_ffff
        ),
        1 => {
            let address = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            format!("({name}, {address}, {short})")
        }
        2 => format!("({name}, {long}, {short})"),
        _ => format!(
            "(generic, 0x{:x}, 0x{:x})",
            whole >> 32,
            whole & 0xffff_ffff
        ),
    }
}

/// The attributes, in the order of their codes.
fn attributes(r: &RouteReport, from: Option<&RouterId>, out: &mut dyn Out) -> io::Result<()> {
    let a = &*r.attrs;
    let mut say =
        |name: &str, value: &str| out.line(code::ATTRIBUTE, &format!("\t{name}: {value}"));
    say("preference", &preference(r.peer).to_string())?;
    let source = match LocalSource::of(r.peer) {
        None => "BGP",
        Some(LocalSource::Originated) => "static",
        Some(LocalSource::Redistributed) => "inherit",
        Some(LocalSource::Aggregated) => "aggregated",
    };
    let is_bgp = source == "BGP";
    if is_bgp {
        say("from", &r.peer.to_string())?;
    }
    say("source", source)?;
    if is_bgp {
        bgp_attributes(a, from, &mut say)?;
    }
    // BIRD's own numbers for its routes, of which there are none here.
    let number = r.path_id.map_or(0, |id| id.0);
    out.line(
        code::ROUTE_TYPE,
        &format!("\tInternal route handling values: 0L 0G 0S id {number}"),
    )
}

fn bgp_attributes(
    a: &AttrSet,
    from: Option<&RouterId>,
    say: &mut impl FnMut(&str, &str) -> io::Result<()>,
) -> io::Result<()> {
    say("bgp_origin", origin(a.origin()).0)?;
    say("bgp_path", &Value::Path(path(a)).to_string())?;
    say("bgp_next_hop", &a.next_hop_addr().to_string())?;
    if let Some(med) = a.med() {
        say("bgp_med", &med.to_string())?;
    }
    say("bgp_local_pref", &a.local_pref().unwrap_or(100).to_string())?;
    if a.atomic_aggregate() {
        say("bgp_atomic_aggr", "")?;
    }
    if let Some(g) = a.aggregator() {
        say("bgp_aggregator", &format!("{} AS{}", g.address, g.asn.0))?;
    }
    let mut list = |name: &str, all: Vec<String>| {
        if all.is_empty() {
            Ok(())
        } else {
            say(name, &all.join(" "))
        }
    };
    let [communities, _, large] = lists(a);
    let text = |all: Vec<Value>| all.iter().map(Value::to_string).collect();
    list("bgp_community", text(communities))?;
    if let Some(r) = a.reflection() {
        // One that it came without is the neighbor's own ([`bgpfc_rib::Reflection`]).
        let ours = r.clusters.is_empty() && r.originator.as_ref() == from;
        let id = r.originator.filter(|_| !ours);
        list(
            "bgp_originator_id",
            id.iter().map(ToString::to_string).collect(),
        )?;
        let clusters = r.clusters.iter();
        let clusters = clusters.map(|c| Ipv4Addr::from_bits(c.0).to_string());
        list("bgp_cluster_list", clusters.collect())?;
    }
    list(
        "bgp_ext_community",
        a.ext_communities().map(extended_text).collect(),
    )?;
    list("bgp_large_community", text(large))?;
    list(
        "bgp_otc",
        a.otc().iter().map(|asn| asn.0.to_string()).collect(),
    )?;
    for u in a.unknown() {
        let octets = u.value.iter().map(|o| format!("{o:02x}")).collect();
        list(&format!("bgp_unknown_0x{:02x}", u.code), octets)?;
    }
    Ok(())
}

impl Session<'_> {
    /// The families whose tables were asked for.
    fn tables(r: &ShowRoute, v: &View) -> Result<Vec<AddressFamily>, Failed> {
        let usual = [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST];
        let mut all: Vec<AddressFamily> = usual.to_vec();
        for n in v.config.neighbor_blocks() {
            all.extend(n.families.iter().filter(|f| !usual.contains(f)));
        }
        all.sort();
        all.dedup();
        let wrong = |t: &str| {
            let text = format!("syntax error, unexpected CF_SYM_UNDEFINED: {t}");
            Failed::Said(code::PARSE_ERROR, text)
        };
        let mut families = match &r.tables {
            Tables::Usual => usual.to_vec(),
            Tables::All => all.clone(),
            Tables::These(names) => {
                let find = |t: &String| {
                    let is = |f: &&AddressFamily| channel(**f).1 == *t;
                    all.iter().find(is).copied().ok_or_else(|| wrong(t))
                };
                names.iter().map(find).collect::<Result<_, _>>()?
            }
        };
        let of = (r.exports.as_ref().map(|e| &e.1)).or(r.channel_table.as_ref().map(|t| &t.1));
        if let Some(name) = of.and_then(|c| c.name.as_ref()) {
            let is = |f: &&AddressFamily| channel(**f).0 == *name;
            families = all.iter().filter(is).copied().collect();
        }
        if let Destination::Net(p) | Destination::For(p) | Destination::In(p) = r.to {
            let v4 = p.addr().is_ipv4();
            families.retain(|f| f.is_unicast() && (*f == AddressFamily::IPV4_UNICAST) == v4);
        }
        if families.is_empty() {
            return Err(Failed::Said(
                code::PARSE_ERROR,
                "No valid tables".to_owned(),
            ));
        }
        Ok(families)
    }

    /// The neighbor that `c` names.
    fn neighbor(c: &Channel, names: &HashMap<IpAddr, String>) -> Result<IpAddr, Failed> {
        let mut found = names.iter().filter(|(_, n)| **n == c.protocol);
        found.next().map(|(a, _)| *a).ok_or_else(|| {
            let text = format!("syntax error, unexpected CF_SYM_UNDEFINED: {}", c.protocol);
            Failed::Said(code::PARSE_ERROR, text)
        })
    }

    pub(super) fn routes(&self, r: &ShowRoute, out: &mut dyn Out) -> Done {
        if let Some(Filter::Named(n)) = &r.filter {
            let text =
                format!("Not in bgpfc: `{n}` would be a policy; use `where` or `filter {{ ... }}`");
            return Err(Failed::Said(code::DENIED, text));
        }
        // The coordinator and the RIB thread at the same time.
        let v = self.ask_view()?;
        let ways = control::rib_next_hops(self.ctx);
        let mut early = match (&r.tables, &r.exports, &r.channel_table, &r.to) {
            (Tables::Usual, None, None, Destination::Net(p)) => Some((*p, Which::Used)),
            (Tables::Usual, None, None, Destination::For(p)) => Some((*p, Which::Longest)),
            _ => None,
        }
        .map(|(p, which)| control::rib_routes(self.ctx, p.family(), Some(p), None, which));
        let v = v.recv_timeout(COORDINATOR).map_err(|_| silent())?;
        let families = Session::tables(r, &v)?;
        let names = Session::names(&v);
        let exports = match &r.exports {
            Some((how, c)) => Some((*how, Session::neighbor(c, &names)?)),
            None => None,
        };
        let of_channel = match &r.channel_table {
            Some((_, c)) => Some(Session::neighbor(c, &names)?),
            None => None,
        };
        if let Some((_, to)) = exports {
            let up = |(a, b): &(IpAddr, Brief)| *a == to && b.state == State::Established;
            if !control::briefs(self.ctx)?.iter().any(up) {
                let text = "Requested 'show route export' to protocols which aren't accepting exports at all.";
                return Err(Failed::Said(code::PARSE_ERROR, text.to_owned()));
            }
        }
        if let Some(p) = &r.protocol {
            let others = ["static1", "kernel1", "aggregate1"];
            if !names.values().any(|n| n == p) && !others.contains(&p.as_str()) {
                let text = format!("syntax error, unexpected CF_SYM_UNDEFINED: {p}");
                return Err(Failed::Said(code::PARSE_ERROR, text));
            }
        }
        // How many there are in all is known, and nothing of each need be looked at.
        let plain = r.to == Destination::All && r.filter.is_none() && r.protocol.is_none();
        if plain
            && exports.is_none()
            && of_channel.is_none()
            && r.stats == Stats::CountOnly
            && !r.filtered
        {
            return self.count(&families, r.primary, out);
        }
        let started = self.time(v.started, &TimeFormat::SHORT);
        let shown = self.shown(r, names, started, ways.get()?)?;
        let several = families.len() > 1;
        let mut total = Counts::default();
        let mut any = false;
        for family in families {
            let mut c = Counts::default();
            let mut table = Table {
                shown: &shown,
                family,
                named: false,
                after_one: any,
                counts: &mut c,
                line: String::new(),
            };
            self.table(&mut table, (exports, of_channel), early.take(), out)?;
            if r.stats != Stats::No {
                if r.stats == Stats::Yes {
                    table.name(out)?;
                }
                out.line(code::ROUTE, &counted(&c, &channel(family).1))?;
            }
            any |= c.shown > 0;
            total.shown += c.shown;
            total.routes += c.routes;
            total.networks += c.networks;
        }
        let one = matches!(r.to, Destination::Net(_) | Destination::For(_));
        if one && total.routes == 0 {
            return Err(Failed::Said(code::NO_ROUTE, "Network not found".to_owned()));
        }
        if r.stats != Stats::No && several {
            if any && r.stats == Stats::Yes {
                out.line(code::ROUTE, "")?;
            }
            return Ok((code::ROUTE_COUNT, in_all(&total, 2)));
        }
        Ok(nothing())
    }

    /// `show route count` alone.
    fn count(&self, families: &[AddressFamily], primary: bool, out: &mut dyn Out) -> Done {
        let mut total = Counts::default();
        for family in families {
            let t = control::rib_totals(self.ctx, *family).get()?;
            let c = Counts {
                shown: if primary { t.chosen } else { t.candidates },
                routes: if primary { t.chosen } else { t.candidates },
                networks: t.chosen,
            };
            out.line(code::ROUTE, &counted(&c, &channel(*family).1))?;
            total.shown += c.shown;
            total.routes += c.routes;
            total.networks += c.networks;
        }
        if families.len() > 1 {
            return Ok((code::ROUTE_COUNT, in_all(&total, families.len())));
        }
        Ok(nothing())
    }

    fn shown<'a>(
        &self,
        r: &'a ShowRoute,
        names: HashMap<IpAddr, String>,
        started: String,
        ways: NextHopsReport,
    ) -> Result<Shown<'a>, Failed> {
        let (now, briefs) = (Instant::now(), control::briefs(self.ctx)?);
        let since = (briefs.iter())
            .map(|(addr, b)| (*addr, self.ago(now.saturating_duration_since(b.since))));
        let ids = briefs
            .iter()
            .filter_map(|(addr, b)| Some((*addr, b.router_id?)));
        let ways = ways.next_hops.into_iter().map(|n| {
            let (hop, cost) = match n.resolution {
                Resolution::Resolved { hop, cost, .. } => (Some(hop), cost),
                _ => (None, 0),
            };
            let way = Way {
                gateway: hop.map(|h| h.gateway),
                interface: n.interface,
                cost,
                onlink: hop.is_some_and(|h| h.onlink),
            };
            (n.to, way)
        });
        // Only a filter asks for it.
        let rpki = (r.filter.as_ref()).and_then(|_| control::rpki_report(self.ctx).ok());
        Ok(Shown {
            asked: r,
            names,
            since: since.collect(),
            started,
            ids: ids.collect(),
            ways: ways.collect(),
            vrps: rpki.and_then(|r| r.status).and_then(|s| s.vrps),
        })
    }

    /// The routes of one table.
    fn table(
        &self,
        t: &mut Table<'_>,
        (exports, of_channel): (Option<(Exports, IpAddr)>, Option<IpAddr>),
        early: Option<control::Later<Vec<RouteReport>>>,
        out: &mut dyn Out,
    ) -> Result<(), Failed> {
        let (r, family) = (t.shown.asked, t.family);
        if r.tables != Tables::Usual {
            t.name(out)?;
        }
        if let Destination::Net(p) | Destination::For(p) = r.to {
            let which = match r.to {
                Destination::For(_) => Which::Longest,
                _ => Which::Used,
            };
            let ask = || control::rib_routes(self.ctx, family, Some(p), None, which);
            let routes = early.unwrap_or_else(ask).get()?;
            return t.network(&routes, exports, of_channel, out);
        }
        let within = match r.to {
            Destination::In(p) => Some(p),
            _ => None,
        };
        let which = match exports {
            Some((Exports::NoExport, peer)) => Which::Refused(peer),
            Some((Exports::Export | Exports::Exported, peer)) => Which::Exported(peer),
            Some((Exports::PreExport, peer)) => Which::Offered(peer),
            _ if r.filtered => Which::Held,
            _ if r.primary && of_channel.is_none() => Which::Used,
            _ => Which::Every,
        };
        let ask = |after| control::rib_routes(self.ctx, family, None, after, which);
        let mut next = Some(ask(within.and_then(before)));
        while let Some(page) = next.take() {
            let page = page.get()?;
            // Asked for now, to be there once this one is written.
            let last = page.last().filter(|_| page.len() >= PAGE);
            next = last.map(|l| ask(Some(l.prefix)));
            for network in page.chunk_by(|a, b| a.prefix == b.prefix) {
                let prefix = network[0].prefix;
                if let Some(p) = within {
                    if prefix > p && !p.covers(prefix.addr()) {
                        return Ok(());
                    }
                    if !p.contains(&prefix) {
                        continue;
                    }
                }
                t.network(network, exports, of_channel, out)?;
            }
        }
        Ok(())
    }

    pub(super) fn own_routes(&self, name: Option<&str>, out: &mut dyn Out) -> Done {
        let v = self.view()?;
        let own = v.config.originate.as_ref();
        let (Some(own), None | Some("static1")) = (own, name) else {
            return Err(Session::not_running("Static", name));
        };
        for p in &own.networks {
            let state = control::rib_routes(
                self.ctx,
                p.prefix.family(),
                Some(p.prefix),
                None,
                Which::Used,
            )
            .get()?;
            let there = state.iter().any(|r| LocalSource::of(r.peer).is_some());
            let dormant = if there { "" } else { " (dormant)" };
            let to = if p.discard {
                "blackhole"
            } else {
                "unreachable"
            };
            let text = format!("{}\t{to}{dormant}", p.prefix);
            out.line(code::STATIC_ROUTE, &text)?;
        }
        Ok(nothing())
    }
}

/// The last prefix there may be before those in `p`; `None` if there is none.
fn before(p: Prefix) -> Option<Prefix> {
    match p.addr() {
        IpAddr::V4(a) => Prefix::new(
            a.to_bits().checked_sub(1).map(Ipv4Addr::from_bits)?.into(),
            32,
        ),
        IpAddr::V6(a) => Prefix::new(
            a.to_bits().checked_sub(1).map(Ipv6Addr::from_bits)?.into(),
            128,
        ),
    }
}

fn counted(c: &Counts, table: &str) -> String {
    format!(
        "{} of {} routes for {} networks in table {table}",
        c.shown, c.routes, c.networks
    )
}

fn in_all(c: &Counts, tables: usize) -> String {
    format!(
        "Total: {} of {} routes for {} networks in {tables} tables",
        c.shown, c.routes, c.networks
    )
}

/// A table that is being shown.
struct Table<'a> {
    shown: &'a Shown<'a>,
    family: AddressFamily,
    /// Whether its name stands there.
    named: bool,
    /// Whether another one was shown before.
    after_one: bool,
    counts: &'a mut Counts,
    /// See [`Shown::write`].
    line: String,
}

impl Table<'_> {
    fn name(&mut self, out: &mut dyn Out) -> io::Result<()> {
        if std::mem::replace(&mut self.named, true) {
            return Ok(());
        }
        if self.after_one {
            out.line(code::ROUTE, "")?;
        }
        out.line(code::ROUTE, &format!("Table {}:", channel(self.family).1))
    }

    /// The routes to one network.
    fn network(
        &mut self,
        routes: &[RouteReport],
        exports: Option<(Exports, IpAddr)>,
        of_channel: Option<IpAddr>,
        out: &mut dyn Out,
    ) -> Result<(), Failed> {
        let asked = self.shown.asked;
        let mut first = true;
        let used = routes.iter().filter(|r| r.held.is_some() == asked.filtered);
        let used = used.filter(|r| of_channel.is_none_or(|p| p == r.peer));
        let mut some = false;
        for r in used {
            // The others are not even looked at.
            if asked.primary && !r.best {
                continue;
            }
            self.counts.routes += 1;
            self.counts.networks += usize::from(!some);
            some = true;
            // Only the best goes to a neighbor, and never back to who it is from.
            let goes = exports.is_none_or(|(_, to)| r.best && r.peer != to);
            if !goes || !self.shown.wants(r) {
                continue;
            }
            self.counts.shown += 1;
            if asked.stats != Stats::CountOnly {
                self.name(out)?;
                self.shown.write(r, first, &mut self.line, out)?;
            }
            first = false;
        }
        Ok(())
    }
}
