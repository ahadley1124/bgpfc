//! The protocols: the neighbors, and what else of bgpfcd BIRD would call one.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bgpfc_birdc::command::{Direction, Protocols};
use bgpfc_birdc::reply::code;
use bgpfc_config::Config;
use bgpfc_config::ast::{
    Also, DynamicNeighbors, FibMode, LimitAction, LimitOn, MaximumPrefix, Neighbor, NextHopCheck,
    RouteServerClient, RpkiMode,
};
use bgpfc_config::bird::{Protocol, Settings, ShownChannel, ShownPipe};
use bgpfc_fsm::State;
use bgpfc_rib::{Counted, LocalSource, PeerStats};
use bgpfc_wire::capability::{AddPathMode, Capability};
use bgpfc_wire::open::OpenMessage;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Safi};
use bgpfc_wire::update::PeerKind;

use super::coordinator::{Ask, View};
use super::{Done, Failed, Out, Session, nothing};
use crate::control;
use crate::drain::Drain;
use crate::ended::Ended;
use crate::messages::{PeerInput, PeerReport, RibMsg, RouteReport};
use crate::peer::{Brief, PeerHandle};

/// A protocol that is no neighbor.
pub(super) struct Other {
    pub(super) name: Arc<str>,
    pub(super) kind: &'static str,
    state: &'static str,
    info: &'static str,
    /// The number that routes from it have ([`bgpfc_rib::Extra::source`]).
    pub(super) source: Option<u16>,
    description: Option<Arc<str>>,
    vrf: Option<Arc<str>>,
    pub(super) channels: Vec<ShownChannel>,
    /// The tables that a `pipe` is between.
    pipe: Option<ShownPipe>,
}

impl Other {
    /// The one table that it is of, as its line has it.
    fn table(&self) -> &str {
        match self.channels.as_slice() {
            // The first is what its routes are of, and there may be one for their labels.
            [one, ..] if self.kind == "Static" => &one.table,
            [one] if matches!(self.kind, "Kernel" | "OSPF" | "RIP" | "RAdv" | "Babel") => {
                &one.table
            }
            _ => "---",
        }
    }
}

/// A line of `show protocols` and what comes with it.
enum Row {
    Other(Other),
    Neighbor(IpAddr, String, Option<PeerHandle>),
}

/// `master4 <=> other`.
fn ends(pipe: &ShownPipe) -> String {
    format!("{} <=> {}", pipe.table, pipe.peer)
}

impl Row {
    fn name(&self) -> &str {
        match self {
            Row::Other(o) => &o.name,
            Row::Neighbor(_, name, _) => name,
        }
    }
}

/// Neighbors with their names, and other protocols.
pub(super) type Named = (Vec<(IpAddr, String)>, Vec<Other>);

/// `d` in seconds, with as many digits as BIRD shows.
pub(super) fn seconds(d: Duration) -> String {
    format!("{}.{:03}", d.as_secs(), d.subsec_millis())
}

/// The names of the channel and of the table of `family`.
pub(super) fn channel(family: AddressFamily) -> (String, String) {
    match family {
        AddressFamily::IPV4_UNICAST => return ("ipv4".to_owned(), "master4".to_owned()),
        AddressFamily::IPV6_UNICAST => return ("ipv6".to_owned(), "master6".to_owned()),
        _ => {}
    }
    let word = word(family);
    let labeled = matches!(
        family,
        AddressFamily::IPV4_LABELED
            | AddressFamily::IPV6_LABELED
            | AddressFamily::IPV4_VPN
            | AddressFamily::IPV6_VPN
    );
    let labels = if labeled { "-mpls" } else { "" };
    (format!("{word}{labels}"), format!("{word}tab"))
}

/// The word for the tables with routes of `family`.
pub(super) fn word(family: AddressFamily) -> String {
    let word = match family {
        AddressFamily::IPV4_UNICAST | AddressFamily::IPV4_LABELED => "ipv4",
        AddressFamily::IPV6_UNICAST | AddressFamily::IPV6_LABELED => "ipv6",
        AddressFamily::IPV4_VPN => "vpn4",
        AddressFamily::IPV6_VPN => "vpn6",
        AddressFamily::IPV4_FLOW => "flow4",
        AddressFamily::IPV6_FLOW => "flow6",
        AddressFamily::EVPN => "evpn",
        AddressFamily::LABELS => "mpls",
        other => return other.to_string(),
    };
    word.to_owned()
}

/// The family of the routes of a channel called `name`, in the table or on the wire.
fn family_of(name: &str) -> Option<AddressFamily> {
    let known = [
        AddressFamily::LABELS,
        AddressFamily::IPV4_LABELED,
        AddressFamily::IPV6_LABELED,
    ];
    let all = known.into_iter();
    let mut all = all.chain(AddressFamily::KNOWN.iter().map(|(f, _)| *f));
    match name {
        // The channels of `l3vpn` have the name of their table.
        "vpn4" => Some(AddressFamily::IPV4_VPN),
        "vpn6" => Some(AddressFamily::IPV6_VPN),
        _ => all.find(|f| channel(*f).0 == name),
    }
}

/// The line of a protocol.
fn row(name: &str, kind: &str, table: &str, state: &str, since: &str, info: &str) -> String {
    format!("{name:<10} {kind:<10} {table:<10} {state:<6} {since:<12}  {info}")
}

/// What the session does. BIRD has a word of its own for waiting to be connected to.
fn doing(r: &Brief, passive: bool) -> String {
    if r.admin_down || r.drain == Drain::Down {
        return "Down".to_owned();
    }
    match r.state {
        State::Active if passive => "Passive".to_owned(),
        // It waits to try again.
        State::Idle if matches!(r.ended, Some(Ended::Limit(..))) => "Down".to_owned(),
        State::Idle if is_refused(r.ended.as_ref()) => State::Active.to_string(),
        s => s.to_string(),
    }
}

/// Whether nothing is wrong but that there was no connection, which BIRD tries again before long.
fn is_refused(ended: Option<&Ended>) -> bool {
    matches!(ended, Some(Ended::Connection(_)))
}

/// `up`, `start` or `down`, and what the session does.
fn state_of(r: &Brief, passive: bool) -> (&'static str, String) {
    let error = match &r.ended {
        Some(e) => e.text(),
        None if r.restart_limit_reached => "Automatic shutdown: Too many restarts".to_owned(),
        None => String::new(),
    };
    if r.admin_down || r.drain == Drain::Down {
        return ("down", String::new());
    }
    match r.state {
        State::Idle if matches!(r.ended, Some(Ended::Limit(..))) => ("down", error),
        State::Established => ("up", format!("{:<14}", "Established")),
        _ => ("start", format!("{:<14}{error}", doing(r, passive))),
    }
}

impl Session<'_> {
    /// The neighbors that `which` names, and the other protocols.
    ///
    /// # Errors
    /// There is none.
    pub(super) fn named(&self, v: &View, which: &Protocols) -> Result<Named, Failed> {
        let mut neighbors = v.config.protocol_names();
        // By address as well: that is what bgpfc's own commands know them by.
        neighbors.retain(|(a, n)| which.has(n) || which.has(&a.to_string()));
        let others = self.others(v, which);
        if neighbors.is_empty() && others.is_empty() {
            return Err(match which {
                Protocols::Named(n) => Failed::Said(
                    code::PARSE_ERROR,
                    format!("syntax error, unexpected CF_SYM_UNDEFINED: {n}"),
                ),
                _ => Failed::Said(code::NO_PROTOCOL, "No protocols match".to_owned()),
            });
        }
        Ok((neighbors, others))
    }

    /// What BIRD has as protocols beside the neighbors: those that `which` names.
    pub(super) fn others(&self, v: &View, which: &Protocols) -> Vec<Other> {
        let mut all = match &v.config.bird {
            Some(settings) => written(settings),
            None => assumed(&v.config),
        };
        all.retain(|o| which.has(&o.name));
        for o in &mut all {
            if o.state == "down" {
                continue;
            }
            let export = o.channels.first().map(|c| (&*c.table, &*c.export));
            let is_dry = export.is_some_and(|(table, export)| {
                v.fib_mode(table) == FibMode::DryRun
                    && (export != "REJECT" || v.config.bird.is_none())
            });
            (o.state, o.info) = match (o.kind, is_dry) {
                ("Kernel", true) => ("down", "dry-run"),
                ("RPKI", _) => {
                    let synced = control::rpki_report(self.ctx).is_ok_and(|r| {
                        (r.status.as_ref()).is_some_and(|s| s.connected && s.synced_at.is_some())
                    });
                    if synced {
                        ("up", "Established")
                    } else {
                        ("start", "Connecting")
                    }
                }
                ("BGP", _) => ("start", "Passive"),
                ("OSPF", _) if self.ctx.igpd.is_running(&o.name) => ("up", "Running"),
                ("OSPF", _) => ("up", "Alone"),
                ("RAdv", _) if !self.ctx.igpd.is_running(&o.name) => ("up", "Suppressed"),
                _ => ("up", ""),
            };
        }
        all
    }

    /// The lines of `show protocols`, in the order that BIRD has.
    fn rows(&self, v: &View, which: &Protocols) -> Result<Vec<Row>, Failed> {
        let (neighbors, others) = self.named(v, which)?;
        let handles = self.handles(&neighbors)?;
        let others = others.into_iter().map(Row::Other);
        let neighbors = neighbors.into_iter().zip(handles);
        let neighbors = neighbors.map(|((addr, name), h)| Row::Neighbor(addr, name, h));
        let mut rows: Vec<Row> = others.chain(neighbors).collect();
        if let Some(settings) = &v.config.bird {
            let listed = settings.listed();
            let places = listed.iter().enumerate().map(|(i, p)| (&*p.name, i));
            let places: HashMap<&str, usize> = places.collect();
            // Those of a range come last.
            rows.sort_by_key(|r| places.get(r.name()).copied().unwrap_or(usize::MAX));
        }
        Ok(rows)
    }

    pub(super) fn protocols(&self, which: &Protocols, verbose: bool, out: &mut dyn Out) -> Done {
        let v = self.view()?;
        let rows = self.rows(&v, which)?;
        out.line(
            code::PROTOCOLS,
            &row("Name", "Proto", "Table", "State", "Since", "Info"),
        )?;
        let started = self.time(v.started, self.usual.protocol.as_ref());
        // The threads are asked for the details alone.
        let mut reports: HashMap<IpAddr, PeerReport> = HashMap::new();
        let mut stats: HashMap<IpAddr, PeerStats> = HashMap::new();
        let mut own = Own::default();
        if verbose {
            let mut neighbors = rows.iter().filter_map(|r| match r {
                Row::Neighbor(addr, ..) => Some(*addr),
                Row::Other(_) => None,
            });
            let only = neighbors.next().filter(|_| neighbors.next().is_none());
            let all = control::peer_reports(self.ctx, only)?.all;
            reports.extend(all.into_iter().map(|r| (r.addr, r)));
            stats = self.counted(&v, only)?;
            let igps = v.config.bird.iter().flat_map(|b| b.igps());
            let igps: Vec<u16> = igps.map(|p| p.source).collect();
            let told = control::rib_told(self.ctx, igps.len()).get()?;
            own.told = igps.into_iter().zip(told).collect();
            own.records = self.record_counts(&v.config);
            for n in 0..=v.planes.len() {
                let ctx = self.plane(n);
                let routes = control::rib_own(&ctx).get()?;
                own.tables
                    .push((routes, control::fib_report(&ctx, None)?.counts));
                let (crossed, labels) = control::rib_crossed(&ctx).get()?;
                own.crossed.extend(crossed);
                own.labels += labels;
            }
        }
        let blocks: HashMap<IpAddr, &Neighbor> =
            v.config.neighbors.iter().map(|n| (n.addr, n)).collect();
        let now = Instant::now();
        for r in rows {
            let (addr, name, handle) = match r {
                Row::Other(o) => {
                    let info = o.pipe.as_ref().map_or_else(|| o.info.to_owned(), ends);
                    let since = v
                        .since
                        .get(&o.name)
                        .map(|t| self.time(*t, self.usual.protocol.as_ref()));
                    let since = since.as_ref().unwrap_or(&started);
                    let text = row(&o.name, o.kind, o.table(), o.state, since, &info);
                    out.line(code::PROTOCOL, &text)?;
                    if verbose {
                        self.details_of_other(&v, &o, &started, &own, out)?;
                        out.line(code::PROTOCOL_DETAILS, "")?;
                    }
                    continue;
                }
                Row::Neighbor(addr, name, handle) => (addr, name, handle),
            };
            // It went as this was put together.
            let Some(brief) = handle.map(|h| h.brief()) else {
                continue;
            };
            let block = blocks.get(&addr);
            let (up, info) = state_of(&brief, block.is_some_and(|n| n.passive));
            let since = self.ago(
                now.saturating_duration_since(brief.since),
                self.usual.protocol.as_ref(),
            );
            let text = row(&name, "BGP", "---", up, &since, &info);
            out.line(code::PROTOCOL, &text)?;
            if !verbose {
                continue;
            }
            match (reports.get(&addr), block) {
                (Some(r), Some(n)) => {
                    let counts = (stats.get(&addr), &own);
                    details((&v, n, &started), (r, &brief), counts, out)?;
                }
                _ => out.line(code::PROTOCOL_DETAILS, "  Busy, did not answer")?,
            }
            out.line(code::PROTOCOL_DETAILS, "")?;
        }
        Ok(nothing())
    }

    /// `disable` and `enable`.
    pub(super) fn switch(
        &self,
        which: &Protocols,
        off: bool,
        message: Option<&str>,
        out: &mut dyn Out,
    ) -> Done {
        let v = self.view()?;
        let (neighbors, others) = self.named(&v, which)?;
        let changed = self.stopped(&neighbors, off, message)?;
        let is_off = |o: &Other| o.state == "down" && o.info.is_empty();
        let turned = others.iter().filter(|o| is_off(o) != off);
        let turned: Vec<Arc<str>> = turned.map(|o| Arc::clone(&o.name)).collect();
        let done = self.switched(&v, &turned, Some(off));
        let mut lines = Vec::new();
        for (addr, name) in &neighbors {
            lines.push((name.clone(), said(off, changed.contains(addr))));
        }
        for o in &others {
            let line = match &done {
                Err(e) if turned.contains(&o.name) => (code::RELOAD_FAILED, e.as_str()),
                _ => said(off, turned.contains(&o.name)),
            };
            lines.push((o.name.to_string(), line));
        }
        listed(&v, lines, out)?;
        Ok(nothing())
    }

    /// Have protocols of a file in BIRD's language that are no neighbors be disabled, or not, or
    /// start again.
    fn switched(
        &self,
        v: &View,
        protocols: &[Arc<str>],
        disabled: Option<bool>,
    ) -> Result<(), String> {
        if v.config.bird.is_none() {
            return Err("only the configuration changes that".to_owned());
        }
        if protocols.is_empty() {
            return Ok(());
        }
        let ask = |reply| Ask::Switched {
            protocols: protocols.to_vec(),
            disabled,
            reply,
        };
        match self.ask(ask) {
            Ok(done) => done,
            Err(Failed::Said(_, e)) => Err(e),
            Err(Failed::Io(e)) => Err(e.to_string()),
        }
    }

    fn stopped(
        &self,
        neighbors: &[(IpAddr, String)],
        stopped: bool,
        message: Option<&str>,
    ) -> Result<Vec<IpAddr>, Failed> {
        let changed: Vec<IpAddr> = self.ask(|reply| Ask::Stopped {
            neighbors: neighbors.iter().map(|(a, _)| *a).collect(),
            stopped,
            message: message.map(str::to_owned),
            reply,
        })?;
        // Whoever asks next finds it done.
        for addr in &changed {
            control::peer_reports(self.ctx, Some(*addr))?;
        }
        Ok(changed)
    }

    pub(super) fn restart(
        &self,
        which: &Protocols,
        message: Option<&str>,
        out: &mut dyn Out,
    ) -> Done {
        let v = self.view()?;
        let (neighbors, others) = self.named(&v, which)?;
        let table = self.handles(&neighbors)?;
        let mut lines = Vec::new();
        for ((_, name), handle) in neighbors.iter().zip(table) {
            let down = (handle.as_ref()).is_some_and(|h| h.brief().drain == Drain::Down);
            let input = PeerInput::Reset {
                message: message.map(str::to_owned),
                hard: false,
            };
            let (code, text) = if down {
                (code::WAS_DISABLED, "already disabled")
            } else if handle.is_some_and(|h| h.tx.try_send(input).is_ok()) {
                (code::RESTARTED, "restarted")
            } else {
                (code::RELOAD_FAILED, "busy, not restarted")
            };
            lines.push((name.clone(), (code, text)));
        }
        let is_off = |o: &Other| o.state == "down" && o.info.is_empty();
        let on = others.iter().filter(|o| !is_off(o));
        let on: Vec<Arc<str>> = on.map(|o| Arc::clone(&o.name)).collect();
        let done = self.switched(&v, &on, None);
        for o in &others {
            let line = match &done {
                _ if is_off(o) => (code::WAS_DISABLED, "already disabled"),
                Err(e) => (code::RELOAD_FAILED, e.as_str()),
                Ok(()) => (code::RESTARTED, "restarted"),
            };
            lines.push((o.name.to_string(), line));
        }
        listed(&v, lines, out)?;
        Ok(nothing())
    }

    /// `reload filters`, or `reload bgp` if `is_bgp`. The outcome is the same for both: a
    /// neighbor sends its routes again, for which import policy decides anew, or is sent ours.
    pub(super) fn reload(
        &self,
        which: &Protocols,
        (what, is_bgp): (Direction, bool),
        out: &mut dyn Out,
    ) -> Done {
        let v = self.view()?;
        let (neighbors, others) = self.named(&v, which)?;
        let table = self.handles(&neighbors)?;
        let mut lines = Vec::new();
        for ((addr, name), handle) in neighbors.iter().zip(table) {
            let Some(handle) = handle else { continue };
            let brief = handle.brief();
            if brief.state != State::Established {
                let is_off = brief.admin_down || brief.drain == Drain::Down;
                let all: &[&str] = match what {
                    _ if !is_bgp && is_off => &["already disabled"],
                    _ if !is_bgp => &["is not UP"],
                    Direction::In => &[NO_REFRESH],
                    Direction::Out => &["not reloading, not up"],
                    Direction::Both => &[NO_REFRESH, "not reloading, not up"],
                };
                let code = if is_bgp {
                    code::RELOAD_FAILED
                } else {
                    code::WAS_DISABLED
                };
                let all = all
                    .iter()
                    .map(|t| (name.clone(), code, format!("{name}: {t}")));
                lines.extend(all);
                continue;
            }
            let families = v.config.neighbor(*addr).map(|n| n.families.clone());
            let families = families.unwrap_or_default();
            let sent = match what {
                Direction::Both => handle.tx.try_send(PeerInput::SoftReset).is_ok(),
                Direction::In => {
                    let ask = PeerInput::RequestRoutes(families.clone());
                    handle.tx.try_send(ask).is_ok()
                }
                Direction::Out => self.ctx.rib.send(RibMsg::Resend { peer: *addr }).is_ok(),
            };
            if sent && is_bgp {
                let ways = [
                    (Direction::Out, ""),
                    (Direction::In, " from table by simple refeed"),
                ];
                for (_, how) in ways.iter().filter(|(not, _)| what != *not) {
                    for family in &families {
                        let text = format!("{name}.{}: reloading{how}", channel(*family).0);
                        lines.push((name.clone(), code::RELOADING, text));
                    }
                }
                continue;
            }
            let (code, text) = if sent {
                (code::RELOADING, "reloading")
            } else {
                (code::RELOAD_FAILED, "reload failed")
            };
            lines.push((name.clone(), code, format!("{name}: {text}")));
        }
        for o in &others {
            // Their routes are those that they have: there is nothing to ask them for.
            let is_off = o.state == "down" && o.info.is_empty();
            let kinds = ["Direct", "RPKI", "Babel"];
            let has_none = kinds.contains(&o.kind) && !o.channels.is_empty();
            let (code, text) = match () {
                () if is_bgp && what == Direction::Out => continue,
                () if is_bgp => (code::RELOAD_FAILED, NO_REFRESH),
                () if is_off => (code::WAS_DISABLED, "already disabled"),
                () if has_none && what != Direction::Out => (code::RELOAD_FAILED, "reload failed"),
                () => (code::RELOADING, "reloading"),
            };
            lines.push((o.name.to_string(), code, format!("{}: {text}", o.name)));
        }
        in_order(&v, &mut lines, |(name, ..)| name);
        for (_, code, text) in &lines {
            out.line(*code, text)?;
        }
        Ok(nothing())
    }

    fn handles(&self, neighbors: &[(IpAddr, String)]) -> Result<Vec<Option<PeerHandle>>, Failed> {
        let table = self.ctx.peers.read();
        let table = table.map_err(|_| "peer table poisoned".to_owned())?;
        Ok(neighbors
            .iter()
            .map(|(a, _)| table.get(a).cloned())
            .collect())
    }
}

/// The routes of our own, and how many of IPv4 and IPv6 the kernel has.
#[derive(Default)]
struct Own {
    /// By the number of the plane, 0 for the main tables.
    tables: Vec<(Vec<RouteReport>, (usize, usize))>,
    /// How many routes of IPv4 and of IPv6 the protocol of `bgpfc-igpd` in each place tells others of.
    told: HashMap<u16, [usize; 2]>,
    /// How many ROAs and ASPA records are from each protocol and channel.
    records: super::tables::RecordCounts,
    /// How many routes of a table each `l3vpn` protocol has in the other one.
    crossed: Vec<(u16, AddressFamily, usize)>,
    /// How many labels the kernel has something for.
    labels: usize,
}

impl Own {
    /// How many routes of `family` that are from the protocol `source` by way of `from` there are
    /// in the plane `plane`, and how many of them are the best ones.
    fn count(
        &self,
        plane: usize,
        family: AddressFamily,
        (from, source): (LocalSource, Option<u16>),
    ) -> [usize; 2] {
        let is_its = |r: &&RouteReport| {
            r.held.is_none()
                && LocalSource::of(r.peer) == Some(from)
                && (source.is_none() || r.attrs.extra().and_then(|e| e.source) == source)
                && r.name.as_ref().map_or(r.prefix.family(), |n| n.0) == family
        };
        let routes = self.tables.get(plane).map_or(&[][..], |t| &t.0);
        let its = routes.iter().filter(is_its);
        its.fold([0, 0], |[all, best], r| {
            [all + 1, best + usize::from(r.best)]
        })
    }
}

/// The protocols of a file in BIRD's language, but for neighbors.
fn written(settings: &Settings) -> Vec<Other> {
    let all = settings.protocols.iter().enumerate();
    // One with a range waits for them.
    let waits = |p: &Protocol| settings.numbered.iter().any(|n| n.protocol == p.name);
    all.filter(|(_, p)| p.kind != "BGP" || waits(p))
        .map(|(i, p)| Other {
            name: Arc::clone(&p.name),
            kind: p.kind,
            state: if p.disabled { "down" } else { "up" },
            info: "",
            source: u16::try_from(i).ok(),
            description: p.description.clone(),
            vrf: p.vrf.clone(),
            channels: p.channels.clone(),
            pipe: p.pipe.clone(),
        })
        .collect()
}

/// What BIRD would call a protocol of what a file in our own language has.
fn assumed(c: &Config) -> Vec<Other> {
    let channel = |family, preference, [import, export]: [&str; 2]| {
        let (name, table) = channel(family);
        ShownChannel {
            name: name.into(),
            table: table.into(),
            preference,
            import: import.into(),
            export: export.into(),
            keeps: false,
            next_hop: None,
        }
    };
    let one = |name: &str, kind, channels| Other {
        name: name.into(),
        kind,
        state: "up",
        info: "",
        source: None,
        description: None,
        vrf: None,
        channels,
        pipe: None,
    };
    let (v4, v6) = (AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST);
    let kernel = |family| channel(family, 10, ["REJECT", "ACCEPT"]);
    let mut all = vec![
        one("device1", "Device", Vec::new()),
        one("kernel1", "Kernel", vec![kernel(v4)]),
        one("kernel2", "Kernel", vec![kernel(v6)]),
    ];
    if let Some(own) = &c.originate {
        let is_v6 = own.networks.iter().all(|n| !n.prefix.addr().is_ipv4());
        let family = if is_v6 { v6 } else { v4 };
        let channel = channel(family, 200, ["ACCEPT", "REJECT"]);
        all.push(one("static1", "Static", vec![channel]));
    }
    if c.rpki.mode != RpkiMode::Disabled {
        all.push(one("rpki1", "RPKI", Vec::new()));
    }
    if c.neighbor_blocks().any(|n| n.bfd.is_some()) {
        all.push(one("bfd1", "BFD", Vec::new()));
    }
    all
}

impl Session<'_> {
    /// What `show protocols all` has of a protocol that is no neighbor after its line.
    fn details_of_other(
        &self,
        v: &View,
        o: &Other,
        created: &str,
        own: &Own,
        out: &mut dyn Out,
    ) -> Result<(), Failed> {
        let mut say = |text: &str| out.line(code::PROTOCOL_DETAILS, text);
        if let Some(d) = &o.description {
            say(&format!("  Description:        {d}"))?;
        }
        say(&format!("  Created:            {created}"))?;
        if let Some(vrf) = &o.vrf {
            say(&format!("  VRF:                {vrf}"))?;
        }
        if let Some(pipe) = &o.pipe {
            let settings = v.config.bird.iter().flat_map(|b| &b.protocols);
            let mut settings = settings.filter(|p| p.name == o.name && o.state == "up");
            let count = settings.next().map(|p| self.through(v, p)).transpose()?;
            return Ok(details_of_pipe(pipe, count, &mut say)?);
        }
        // One that waits for neighbors in its range.
        let waits = |d: &&DynamicNeighbors| d.names.as_ref().is_some_and(|n| n.protocol == o.name);
        if let Some(d) = v.config.dynamic.iter().find(waits) {
            let local = d.neighbor.local_as.map_or(v.config.local_as, |l| l.asn);
            say("  BGP state:          Passive")?;
            say(&format!("    Neighbor range:   {}", d.prefix))?;
            say(&format!("    Neighbor AS:      {}", d.neighbor.remote_as.0))?;
            say(&format!("    Local AS:         {}", local.0))?;
        }
        for c in &o.channels {
            details_of_channel(o, c, own, v.plane_of(&c.table), &mut say)?;
        }
        Ok(())
    }
}

/// `count` is how many routes came from the second table, and how many went there; `None` if it
/// is down.
fn details_of_pipe(
    pipe: &ShownPipe,
    count: Option<[usize; 2]>,
    say: &mut impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    let state = if count.is_some() { "READY" } else { "DOWN" };
    say("  Channel main")?;
    say(&format!("    Table:          {}", pipe.table))?;
    say(&format!("    Peer table:     {}", pipe.peer))?;
    say(&format!("    Import state:   {state}"))?;
    say(&format!("    Export state:   {state}"))?;
    say(&format!("    Import filter:  {}", pipe.import))?;
    say(&format!("    Export filter:  {}", pipe.export))?;
    let Some([imported, exported]) = count else {
        return Ok(());
    };
    say(&format!(
        "  Routes:         {imported} imported, {exported} exported"
    ))?;
    say("  Route change stats:     received   rejected   filtered    ignored   accepted")?;
    // Routes that go through a pipe are not counted one by one, only those that are there.
    for (what, accepted) in [("Import", imported), ("Export", exported)] {
        say(&format!(
            "    {what} updates:             ---        ---        ---        --- {accepted:>10}"
        ))?;
        say(&format!(
            "    {what} withdraws:           ---        ---        ---        ---        ---"
        ))?;
    }
    Ok(())
}

/// The channel `c` of `o`, whose table is the plane `plane`.
fn details_of_channel(
    o: &Other,
    c: &ShownChannel,
    own: &Own,
    plane: usize,
    say: &mut impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    // The routes to labels are from the protocol that gave these, but for static ones.
    let is_giving = &*c.name == "mpls" && c.table != o.channels[0].table;
    let wanted = match o.kind {
        "Static" | "L3VPN" if is_giving => Some(LocalSource::Labeled),
        "Static" => Some(LocalSource::Originated),
        "L3VPN" => Some(LocalSource::Crossed),
        "Direct" | "Kernel" => Some(LocalSource::Redistributed),
        "OSPF" | "RIP" | "Babel" => Some(LocalSource::Learned),
        _ => None,
    };
    let up = o.state == "up";
    let family = family_of(&c.name);
    let installed = own.tables.get(plane).map_or((0, 0), |t| t.1);
    let crossed = || {
        let is_its = |(source, f, _): &&(u16, AddressFamily, usize)| {
            Some(*source) == o.source && Some(*f) == family
        };
        own.crossed.iter().find(is_its).map_or(0, |c| c.2)
    };
    let exported = match (o.kind, family) {
        ("Kernel", Some(AddressFamily::IPV4_UNICAST)) => installed.0,
        ("Kernel", Some(AddressFamily::IPV6_UNICAST)) => installed.1,
        ("Kernel", _) => own.labels,
        ("L3VPN", _) => crossed(),
        ("OSPF" | "RIP" | "RAdv" | "Babel", _) => {
            let at = usize::from(family == Some(AddressFamily::IPV6_UNICAST));
            (o.source.and_then(|s| own.told.get(&s))).map_or(0, |told| told[at])
        }
        _ => 0,
    };
    let exports = match () {
        // Those that take no routes at all have no use for any.
        () if !up || matches!(o.kind, "Static" | "Direct" | "RPKI") => "DOWN",
        () => "READY",
    };
    channel_head(c, [up, up], exports, say)?;
    if !up {
        return Ok(());
    }
    let [mut all, mut best] = match (wanted, family) {
        (Some(from), Some(family)) => own.count(plane, family, (from, o.source)),
        _ => [0, 0],
    };
    if let Some(n) = own
        .records
        .iter()
        .find(|((p, of), _)| **p == *o.name && **of == *c.name)
    {
        [all, best] = *n.1;
    }
    say(&format!(
        "    Routes:         {all} imported, {exported} exported, {best} preferred",
    ))?;
    Changes::of(all).write(say)
}

/// The first lines of a channel, which is up and takes routes in as the first two say.
fn channel_head(
    c: &ShownChannel,
    [up, takes]: [bool; 2],
    exports: &str,
    say: &mut impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    let word = |up: bool| if up { "UP" } else { "DOWN" };
    say(&format!("  Channel {}", c.name))?;
    say(&format!("    State:          {}", word(up)))?;
    say(&format!("    Import state:   {}", word(takes)))?;
    say(&format!("    Export state:   {exports}"))?;
    say(&format!("    Table:          {}", c.table))?;
    say(&format!("    Preference:     {}", c.preference))?;
    say(&format!("    Input filter:   {}", c.import))?;
    say(&format!("    Output filter:  {}", c.export))
}

/// The table of what came. What bgpfcd does not count, it says so of.
struct Changes {
    announced: u64,
    refused: u64,
    rejected: u64,
    ignored: u64,
    withdrawn: u64,
    /// Of routes that there were not.
    in_vain: u64,
    /// Whether some may have been left out for a limit.
    is_limited: bool,
}

impl Changes {
    /// Of a protocol of which nothing is counted but the routes that there are.
    fn of(routes: usize) -> Changes {
        Changes {
            announced: routes as u64,
            refused: 0,
            rejected: 0,
            ignored: 0,
            withdrawn: 0,
            in_vain: 0,
            is_limited: false,
        }
    }

    fn write(&self, say: &mut impl FnMut(&str) -> io::Result<()>) -> io::Result<()> {
        let left_out = self.refused + self.rejected + self.ignored;
        let limit = if self.is_limited { "---" } else { "0" };
        say(
            "    Route change stats:     received   rejected   filtered    ignored   RX limit      limit   accepted",
        )?;
        say(&format!(
            "      Import updates:     {:>10} {:>10} {:>10} {:>10} {limit:>10} {limit:>10} {:>10}",
            self.announced,
            self.refused,
            self.rejected,
            self.ignored,
            self.announced.saturating_sub(left_out)
        ))?;
        say(&format!(
            "      Import withdraws:   {:>10} {:>10}        --- {:>10}        ---        --- {:>10}",
            self.withdrawn,
            0,
            self.in_vain,
            self.withdrawn.saturating_sub(self.in_vain)
        ))?;
        say(
            "      Export updates:            ---        ---        ---        ---        ---        ---        ---",
        )?;
        say(
            "      Export withdraws:          ---        ---        ---        ---        ---        ---        ---",
        )
    }
}

/// What is said of a protocol that is to be `off`, or not, and was not if it `changed`.
fn said(off: bool, changed: bool) -> (u16, &'static str) {
    match (changed, off) {
        (true, true) => (code::DISABLED, "disabled"),
        (false, true) => (code::WAS_DISABLED, "already disabled"),
        (true, false) => (code::ENABLED, "enabled"),
        (false, false) => (code::WAS_ENABLED, "already enabled"),
    }
}

/// Why nobody is asked for routes.
const NO_REFRESH: &str = "not reloading, route refresh unavailable";

/// Put `lines`, each of the protocol that `of` says, in the order that `show protocols` has.
fn in_order<T>(v: &View, lines: &mut [T], of: impl Fn(&T) -> &str) {
    if let Some(settings) = &v.config.bird {
        let order = settings.listed();
        let place = |name: &str| order.iter().position(|p| *p.name == *name);
        lines.sort_by_cached_key(|l| place(of(l)).unwrap_or(usize::MAX));
    }
}

/// `lines`, each of a protocol, in the order that `show protocols` has.
fn listed(v: &View, mut lines: Vec<(String, (u16, &str))>, out: &mut dyn Out) -> io::Result<()> {
    in_order(v, &mut lines, |(name, _)| name);
    for (name, (code, text)) in lines {
        out.line(code, &format!("{name}: {text}"))?;
    }
    Ok(())
}

/// What our address `ours` is as the next hop of routes of `family`: IPv6 over IPv4 as RFC 4659
/// §3.2.1.2 and RFC 4798 §2 have it, and for flow specifications nothing (RFC 8955 §4).
fn as_next_hop(ours: IpAddr, family: AddressFamily) -> IpAddr {
    match (ours, family) {
        (IpAddr::V4(_), AddressFamily::IPV6_FLOW) => Ipv6Addr::UNSPECIFIED.into(),
        (IpAddr::V4(a), AddressFamily::IPV6_VPN | AddressFamily::IPV6_LABELED) => {
            a.to_ipv6_mapped().into()
        }
        _ => ours,
    }
}

/// The families of `n`, whose protocol `written` is, in the order of the file.
fn in_file(n: &Neighbor, written: Option<&Protocol>) -> Vec<AddressFamily> {
    let channels = written.map(|p| p.channels.iter().filter_map(|c| family_of(&c.name)));
    channels.map_or_else(|| n.families.clone(), Iterator::collect)
}

/// What `show protocols all` has of a neighbor after its line.
fn details(
    (v, n, created): (&View, &Neighbor, &str),
    (r, brief): (&PeerReport, &Brief),
    (stats, own): (Option<&PeerStats>, &Own),
    out: &mut dyn Out,
) -> io::Result<()> {
    let mut say = |text: &str| out.line(code::PROTOCOL_DETAILS, text);
    if let Some(d) = &n.description {
        say(&format!("  Description:        {d}"))?;
    }
    let of_a_command = v.messages.iter().find(|(a, _)| *a == r.addr);
    if let Some(m) = of_a_command.map(|(_, m)| m).or(r.message.as_ref()) {
        // The neighbor's own words (RFC 9003 §2): any UTF-8.
        say(&format!("  Message:            {}", control::one_line(m)))?;
    }
    let vrf = v.config.device_of(n).filter(|_| v.config.bird.is_some());
    let vrf = vrf.map_or_else(String::new, |vrf| format!("\n  VRF:                {vrf}"));
    say(&format!(
        "  Created:            {}{vrf}\n  BGP state:          {}",
        created,
        doing(brief, n.passive)
    ))?;
    match r.range {
        Some(range) if v.config.bird.is_none() => {
            say(&format!("    Neighbor range:   {range}"))?;
        }
        _ => say(&format!(
            "    Neighbor address: {}",
            bgpfc_wire::scope::show(&r.addr.to_string())
        ))?,
    }
    if n.port != 179 {
        say(&format!("    Neighbor port:    {}", n.port))?;
    }
    say(&format!("    Neighbor AS:      {}", r.remote_as.0))?;
    say(&format!("    Local AS:         {}", r.local_as.0))?;
    if let (State::Idle, Some(left)) = (r.state, r.timers[3]) {
        let words = if is_refused(r.ended.as_ref()) {
            "    Connect delay:   "
        } else {
            "    Error wait:      "
        };
        // Ours is a bit shorter, by chance (RFC 4271 §10).
        let waits = n.also.iter().find_map(|a| match a {
            Also::Waits(w) => Some(w.after_errors),
            _ => None,
        });
        let (mut all, most) = waits.unwrap_or((1, u32::MAX));
        while Duration::from_secs(all.into()) < left && all < most {
            all = all.saturating_mul(2).min(most);
        }
        say(&format!("{words} {:.3}/{all}", left.as_secs_f64()))?;
    }
    if let Some(s) = &r.session {
        say(&format!("    Neighbor ID:      {}", s.peer_router_id))?;
        if let Some((ours, theirs)) = r.opens.as_deref() {
            say("    Local capabilities")?;
            capabilities(ours, &mut say)?;
            say("    Neighbor capabilities")?;
            capabilities(theirs, &mut say)?;
        }
        session(&v.config, n, r, s, &mut say)?;
    }
    if let Some(e) = &r.ended {
        say(&format!("    Last error:       {}", e.text()))?;
    }
    let named = (n.name.as_deref()).zip(v.config.bird.as_ref());
    let written = named.and_then(|(name, b)| b.protocol(name));
    for family in &in_file(n, written) {
        if *family == AddressFamily::LABELS {
            let up = r.session.is_some();
            label_channel(v, written, up, own, &mut say)?;
            continue;
        }
        let up = r
            .session
            .as_ref()
            .is_some_and(|s| s.families.contains(family));
        let hit: Vec<Counted> = match (&r.ended, stats) {
            (Some(Ended::Limit(f, counted)), _) if f == family => vec![*counted],
            (_, Some(s)) if up => (s.over.iter())
                .filter(|(f, _)| f == family)
                .map(|(_, counted)| *counted)
                .collect(),
            _ => Vec::new(),
        };
        a_channel((n, written), *family, up, (stats, &hit), &mut say)?;
        let ours = r.local_addr.filter(|_| up);
        let (name, _) = channel(*family);
        let its = written.and_then(|p| p.channels.iter().find(|c| *c.name == *name));
        let given = its.and_then(|c| c.next_hop);
        let next_hop = ours.map(|a| as_next_hop(a, *family));
        if let Some(a) = given.filter(|_| up).or(next_hop) {
            say(&format!("    BGP Next hop:   {a}"))?;
        }
        if v.config.bird.is_some() && n.next_hop_check == NextHopCheck::Off {
            let a = ours.unwrap_or(n.addr);
            let ip = if a.is_ipv4() { "IPv4" } else { "IPv6" };
            let table = super::tables::name_of(&v.config, Prefix::host(a).family());
            say(&format!("    IGP {ip} table: {table}"))?;
        }
        if up {
            say("    Pending 0 attribute sets with total 0 prefixes to send")?;
        }
    }
    Ok(())
}

fn session(
    c: &Config,
    n: &Neighbor,
    r: &PeerReport,
    s: &bgpfc_fsm::Session,
    say: &mut impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    let kind = c.kind(n);
    let mut what = if kind == PeerKind::Internal {
        "internal"
    } else {
        "external"
    }
    .to_owned();
    for (is, word) in [
        (
            // An internal one is that by itself.
            n.multihop.is_some_and(|h| h.get() > 1)
                || c.bird.is_some() && !n.also.contains(&Also::Direct),
            " multihop",
        ),
        (r.reflector.is_some_and(|r| r.client), " route-reflector"),
        (
            n.route_server_client != RouteServerClient::No,
            " route-server",
        ),
        (s.four_octet_as, " AS4"),
    ] {
        what += if is { word } else { "" };
    }
    say(&format!("    Session:          {what}"))?;
    if let Some(a) = r.local_addr {
        say(&format!("    Source address:   {a}"))?;
    }
    let timer = |left: Option<Duration>, whole: u64| {
        let left = left.map_or_else(|| "0.000".to_owned(), seconds);
        format!("{left}/{whole}")
    };
    let [hold, keepalive, send_hold, _] = r.timers;
    say(&format!(
        "    Hold timer:       {}",
        timer(hold, s.hold_time.secs().into())
    ))?;
    say(&format!(
        "    Keepalive timer:  {}",
        timer(keepalive, s.keepalive_time.as_secs())
    ))?;
    let whole = r.send_hold_time.map_or(0, |d| d.as_secs());
    say(&format!(
        "    TX pending:       {} bytes\n    Send hold timer:  {}",
        r.unsent,
        timer(send_hold, whole)
    ))
}

/// A line for each capability of an OPEN, in BIRD's order.
fn capabilities(
    open: &OpenMessage,
    say: &mut impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    let all = &open.capabilities;
    let list = |head: &str, families: Vec<AddressFamily>| {
        let names: Vec<String> = families.into_iter().map(|f| channel(f).0).collect();
        let blank = if names.is_empty() { "" } else { " " };
        format!("        {head}{blank}{}", names.join(" "))
    };
    let mp = all.iter().filter_map(|c| match c {
        Capability::Multiprotocol(f) => Some(*f),
        _ => None,
    });
    let mp: Vec<_> = mp.collect();
    if !mp.is_empty() {
        say("      Multiprotocol")?;
        say(&list("AF announced:", mp))?;
    }
    let has = |is: fn(&Capability) -> bool| all.iter().any(is);
    if has(|c| matches!(c, Capability::RouteRefresh)) {
        say("      Route refresh")?;
    }
    for c in all {
        if let Capability::ExtendedNextHop(e) = c {
            let of = |e: &bgpfc_wire::capability::NextHopEncoding| {
                Some(AddressFamily {
                    afi: e.nlri_afi,
                    safi: Safi::from_u8(u8::try_from(e.nlri_safi).ok()?),
                })
            };
            say("      Extended next hop")?;
            say(&list("IPv6 nexthop:", e.iter().filter_map(of).collect()))?;
        }
    }
    if has(|c| matches!(c, Capability::ExtendedMessage)) {
        say("      Extended message")?;
    }
    for c in all {
        if let Capability::GracefulRestart(g) = c {
            say("      Graceful restart")?;
            if !g.families.is_empty() {
                say(&format!("        Restart time: {}", g.restart_time.secs()))?;
                if g.restarting {
                    say("        Restart recovery")?;
                }
                let kept = g.families.iter().filter(|f| f.forwarding);
                say(&list(
                    "AF supported:",
                    g.families.iter().map(|f| f.family).collect(),
                ))?;
                say(&list("AF preserved:", kept.map(|f| f.family).collect()))?;
            }
        }
    }
    if has(|c| matches!(c, Capability::FourOctetAs(_))) {
        say("      4-octet AS numbers")?;
    }
    more_capabilities(all, &list, say)
}

fn more_capabilities(
    all: &[Capability],
    list: &dyn Fn(&str, Vec<AddressFamily>) -> String,
    say: &mut impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    for c in all {
        if let Capability::AddPath(tuples) = c {
            let with = |not: AddPathMode| {
                let with = tuples.iter().filter(|t| t.mode != not);
                with.map(|t| t.family).collect()
            };
            say("      ADD-PATH")?;
            say(&list("RX:", with(AddPathMode::Send)))?;
            say(&list("TX:", with(AddPathMode::Receive)))?;
        }
    }
    if all
        .iter()
        .any(|c| matches!(c, Capability::EnhancedRouteRefresh))
    {
        say("      Enhanced refresh")?;
    }
    for c in all {
        if let Capability::LongLived(families) = c {
            let longest = families.iter().map(|f| f.stale_time).max().unwrap_or(0);
            let kept = families.iter().filter(|f| f.forwarding);
            say("      Long-lived graceful restart")?;
            if families.is_empty() {
                continue;
            }
            say(&format!("        LL stale time: {longest}"))?;
            say(&list(
                "AF supported:",
                families.iter().map(|f| f.family).collect(),
            ))?;
            say(&list("AF preserved:", kept.map(|f| f.family).collect()))?;
        }
    }
    for c in all {
        if let Capability::Role(role) = c {
            let name = role.to_string().to_ascii_lowercase().replace('-', "_");
            say(&format!("      Role: {name}"))?;
        }
    }
    Ok(())
}

/// The channel of a neighbor, whose protocol `written` is, for the routes to the labels that its
/// routes got.
fn label_channel(
    v: &View,
    written: Option<&Protocol>,
    up: bool,
    own: &Own,
    say: &mut impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    let Some(p) = written else { return Ok(()) };
    let Some(c) = p.channels.iter().find(|c| &*c.name == "mpls") else {
        return Ok(());
    };
    let exports = if up { "READY" } else { "DOWN" };
    channel_head(c, [up, up], exports, say)?;
    if !up {
        return Ok(());
    }
    let mut all = v.config.bird.iter().flat_map(|b| &b.protocols);
    let source = all.position(|o| o.name == p.name);
    let source = source.and_then(|n| u16::try_from(n).ok());
    let [all, best] = own.count(0, AddressFamily::LABELS, (LocalSource::Labeled, source));
    say(&format!(
        "    Routes:         {all} imported, 0 exported, {best} preferred"
    ))?;
    Changes::of(all).write(say)
}

/// What the numbers of one family come to in `of`.
///
/// Those that a neighbor has labels for are counted as what they are in the table.
fn number(of: &[(AddressFamily, usize)], family: AddressFamily) -> usize {
    let family = match family {
        AddressFamily::IPV4_LABELED => AddressFamily::IPV4_UNICAST,
        AddressFamily::IPV6_LABELED => AddressFamily::IPV6_UNICAST,
        other => other,
    };
    of.iter().find(|(f, _)| *f == family).map_or(0, |(_, n)| *n)
}

fn a_channel(
    (n, written): (&Neighbor, Option<&Protocol>),
    family: AddressFamily,
    up: bool,
    (stats, hit): (Option<&PeerStats>, &[Counted]),
    say: &mut impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    let (name, table) = channel(family);
    let written = written.and_then(|p| p.channels.iter().find(|c| *c.name == *name));
    let shown = written.cloned().unwrap_or_else(|| ShownChannel {
        name: name.into(),
        table: table.into(),
        preference: 100,
        import: n.import.as_str().into(),
        export: n.export.as_str().into(),
        // It says so where there are any.
        keeps: stats.is_some_and(|s| number(&s.held, family) > 0),
        next_hop: None,
    });
    let blocks = |on: LimitOn| {
        let its = |l: &&MaximumPrefix| l.family == family && l.on == on;
        let all = n.maximum_prefix.iter().filter(its);
        all.into_iter().any(|l| l.action == LimitAction::Discard)
    };
    let export = match up {
        false => "DOWN",
        // Of `action block` alone, as the session goes on.
        true if hit.contains(&Counted::Sent) && blocks(LimitOn::Sent) => "PARTIAL",
        true => "READY",
    };
    channel_head(&shown, [up, up], export, say)?;
    for (on, counted, text) in [
        (LimitOn::Received, Counted::Received, "Receive limit:"),
        (LimitOn::Kept, Counted::Kept, "Receive limit:"),
        (LimitOn::Accepted, Counted::Accepted, "Import limit:"),
        (LimitOn::Sent, Counted::Sent, "Export limit:"),
    ] {
        for l in (n.maximum_prefix.iter()).filter(|l| l.on == on && l.family == family) {
            let action = match l.action {
                LimitAction::Log => "warn",
                LimitAction::Discard => "block",
                LimitAction::Shutdown | LimitAction::Disable => "disable",
                LimitAction::Restart(_) => "restart",
            };
            let hit = hit.contains(&counted) && l.action != LimitAction::Log;
            let hit = if hit { " [HIT]" } else { "" };
            say(&format!("    {text:<16}{}{hit}", l.max))?;
            say(&format!("      Action:       {action}"))?;
        }
    }
    let Some(stats) = stats.filter(|_| up) else {
        return Ok(());
    };
    let held = number(&stats.held, family);
    let filtered = if shown.keeps {
        format!("{held} filtered, ")
    } else {
        String::new()
    };
    say(&format!(
        "    Routes:         {} imported, {filtered}{} exported, {} preferred",
        number(&stats.received, family).saturating_sub(held),
        number(&stats.advertised, family),
        number(&stats.chosen, family)
    ))?;
    // What bgpfcd counts of these is of the session, not of a family.
    let i = &stats.input;
    let drops = |l: &MaximumPrefix| l.family == family && l.action == LimitAction::Discard;
    let its = Changes {
        announced: i.announced,
        refused: i.refused,
        rejected: i.rejected,
        ignored: i.duplicate_announcements,
        withdrawn: i.withdrawn,
        in_vain: i.withdrawn_in_vain,
        is_limited: n.maximum_prefix.iter().any(drops),
    };
    its.write(say)
}
