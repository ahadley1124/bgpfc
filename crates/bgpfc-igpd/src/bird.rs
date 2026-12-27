//! BIRD's commands for `birdc` and `bgpfcctl` (`docs/control.md`, "BIRD's commands"): those of
//! OSPF, and those of a protocol like any other. bgpfcd answers those of BGP.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, BufReader, BufWriter};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Sender, SyncSender, channel};
use std::time::{Duration, Instant, SystemTime};

use bgpfc_birdc::command::{
    Command, Destination, Flooded, Lsas, Ospf, Protocols, ShowOspf, ShowRoute, Stats, TimeFormat,
};
use bgpfc_birdc::reply::{self, Out, VERSION, code};
use bgpfc_filter::run::{Nothing, evaluate};
use bgpfc_filter::value::glob;
use bgpfc_ospf::body::{
    ExternalBody, IntraPrefixBody, RouterBody, To, read_asbr, read_network, read_summary,
};
use bgpfc_ospf::config::BACKBONE;
use bgpfc_ospf::interface::{Interface, InterfaceState};
use bgpfc_ospf::lsa::{LsType, LsaHeader};
use bgpfc_ospf::neighbor::{Neighbor, State};
use bgpfc_ospf::{AreaKind, At, Kind, Path, PathKind, Version};
use bgpfc_wire::prefix::Prefix;

use crate::daemon::{Daemon, Msg};
use crate::ospf::Process;
use crate::show_babel;

/// The lines of an answer, each with its number, and the last one.
pub(crate) type Answer = (Vec<(u16, String)>, (u16, String));

/// A client that says nothing for so long is let go.
const IDLE: Duration = Duration::from_hours(24);
/// How long a client may take to read.
const SLOW: Duration = Duration::from_mins(1);

/// Answer the commands that come from `from`, until the client goes.
pub(crate) fn client(from: &mut BufReader<&UnixStream>, stream: &UnixStream, tx: &SyncSender<Msg>) {
    let _ = stream.set_read_timeout(Some(IDLE));
    let _ = stream.set_write_timeout(Some(SLOW));
    let hello = format!(
        "BIRD {VERSION} ready (bgpfc-igpd {}).",
        env!("CARGO_PKG_VERSION")
    );
    let (mut restricted, mut time) = (false, None);
    let _ = reply::serve(from, BufWriter::new(stream), &hello, |line, out| {
        let command = match Command::parse(line) {
            Ok(command) => command,
            Err(e) => return out.end(code::PARSE_ERROR, &e),
        };
        if restricted && command.is_restricted() {
            return out.end(code::DENIED, "Access denied");
        }
        match command {
            Command::Restrict => {
                restricted = true;
                out.end(code::RESTRICTED, "Access restricted")
            }
            Command::TimeFormat(format) => {
                time = Some(format);
                out.end(code::OK, "")
            }
            command => ask(tx, command, time.clone(), out),
        }
    });
}

/// Have the daemon's thread answer.
fn ask(
    tx: &SyncSender<Msg>,
    command: Command,
    time: Option<TimeFormat>,
    out: &mut dyn Out,
) -> io::Result<()> {
    let (reply, wait): (Sender<Answer>, _) = channel();
    let asked = tx.send(Msg::Bird(Box::new(command), time, reply));
    let answer = asked.ok().and_then(|()| wait.recv().ok());
    let Some((lines, (code, last))) = answer else {
        return out.end(code::RELOAD_FAILED, "the daemon is stopping");
    };
    for (code, line) in lines {
        out.line(code, &line)?;
    }
    out.end(code, &last)
}

/// The names of the processes: BIRD's for the first, and so on. By what they are called
/// elsewhere (`v2`, `v3`) they are known too.
fn processes(d: &Daemon) -> impl Iterator<Item = (String, &Process)> {
    let numbered = d.ospf.iter().enumerate();
    numbered.map(|(i, p)| {
        let own = p.config.name.clone();
        (own.unwrap_or_else(|| format!("ospf{}", i + 1)), p)
    })
}

/// Answer `command`.
pub(crate) fn answer(d: &mut Daemon, command: &Command, time: Option<&TimeFormat>) -> Answer {
    let mut a = Lines {
        time,
        lines: Vec::new(),
    };
    let last = match command {
        Command::ShowStatus => a.status(d),
        Command::ShowProtocols { which, verbose } => a.protocols(d, which, *verbose),
        Command::ShowOspf(o) => a.ospf(d, o),
        Command::ShowRoute(r) => a.routes(d, r),
        Command::Configure {
            file: None,
            timeout: None,
            ..
        } => {
            let path = d.path().display();
            a.line(code::READING, format!("Reading configuration from {path}"));
            match d.reload() {
                Ok(()) => (code::RECONFIGURED, "Reconfigured".to_owned()),
                Err(e) => (code::CONFIG_ERROR, e),
            }
        }
        // The daemon ends once this is sent.
        Command::Down => (code::SHUTDOWN, "Shutdown requested".to_owned()),
        Command::Eval(e) => match evaluate(e, &mut Nothing) {
            Ok(v) => (code::VALUE, v.to_string()),
            Err(e) => (code::PARSE_ERROR, e),
        },
        Command::ShowBfdSessions(_) => (code::PARSE_ERROR, not_running("BFD")),
        Command::ShowStatic(_) => (code::PARSE_ERROR, not_running("Static")),
        Command::ShowOther {
            kind: "RIP",
            what,
            name,
            interface,
        } => a.rip(d, what, name.as_deref(), interface.as_deref()),
        Command::ShowOther {
            kind: "RAdv",
            name,
            interface,
            ..
        } => a.radv(d, name.as_deref(), interface.as_deref()),
        Command::ShowBabel(b) => return show_babel::answer(d, b),
        Command::ShowOther { kind, .. } => (code::PARSE_ERROR, not_running(kind)),
        _ => (
            code::DENIED,
            "Not in bgpfc-igpd: ask bgpfcd (docs/control.md)".to_owned(),
        ),
    };
    (a.lines, last)
}

pub(crate) fn not_running(kind: &str) -> String {
    format!("There is no {kind} protocol running")
}

pub(crate) fn nothing() -> (u16, String) {
    (code::OK, String::new())
}

/// An answer that is being put together.
pub(crate) struct Lines<'a> {
    time: Option<&'a TimeFormat>,
    lines: Vec<(u16, String)>,
}

impl Lines<'_> {
    pub(crate) fn line(&mut self, code: u16, text: impl Into<String>) {
        self.lines.push((code, text.into()));
    }

    pub(crate) fn show(&self, at: SystemTime, usual: &TimeFormat) -> String {
        self.time.unwrap_or(usual).show(at, SystemTime::now())
    }

    fn status(&mut self, d: &Daemon) -> (u16, String) {
        let version = env!("CARGO_PKG_VERSION");
        self.line(
            code::VERSION,
            format!("BIRD {VERSION} (bgpfc-igpd {version})"),
        );
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        let time = |a: &Self, t| a.show(t, &TimeFormat::LONG);
        for text in [
            format!("Router ID is {}", d.router_id()),
            format!("Hostname is {}", host.trim()),
            format!("Current server time is {}", time(self, SystemTime::now())),
            format!("Last reboot on {}", time(self, d.started)),
            format!("Last reconfiguration on {}", time(self, d.loaded)),
        ] {
            self.line(code::UPTIME, text);
        }
        (code::STATUS, "Daemon is up and running".to_owned())
    }

    fn protocols(&mut self, d: &Daemon, which: &Protocols, verbose: bool) -> (u16, String) {
        let row = |name: &str, kind: &str, table: &str, since: &str, info: &str| {
            format!(
                "{name:<10} {kind:<10} {table:<10} {:<6} {since:<12}  {info}",
                "up"
            )
        };
        let since = self.show(d.started, &TimeFormat::SHORT);
        let mut rows = vec![
            ("device1".to_owned(), "Device", "---", ""),
            ("kernel1".to_owned(), "Kernel", "master4", ""),
        ];
        for (name, p) in processes(d) {
            let full = p
                .engine
                .interfaces()
                .any(|i| i.neighbors.values().any(is_full));
            rows.push((
                name,
                "OSPF",
                table(p),
                if full { "Running" } else { "Alone" },
            ));
        }
        if d.isis.is_some() {
            rows.push(("isis1".to_owned(), "ISIS", "master4", ""));
        }
        rows.retain(|(name, ..)| which.has(name));
        if rows.is_empty() {
            return (code::NO_PROTOCOL, "No protocols match".to_owned());
        }
        self.line(
            code::PROTOCOLS,
            format!(
                "{:<10} {:<10} {:<10} {:<6} {:<12}  {}",
                "Name", "Proto", "Table", "State", "Since", "Info"
            ),
        );
        for (name, kind, table, info) in rows {
            self.line(code::PROTOCOL, row(&name, kind, table, &since, info));
            if !verbose {
                continue;
            }
            if let Some((_, p)) = processes(d).find(|(n, _)| *n == name) {
                let routes = p.engine.table().len();
                let (version, channel) = (table, if table == "master4" { "ipv4" } else { "ipv6" });
                for text in [
                    format!("  Channel {channel}"),
                    "    State:          UP".to_owned(),
                    format!("    Table:          {version}"),
                    "    Preference:     150".to_owned(),
                    format!(
                        "    Routes:         {routes} imported, --- exported, {routes} preferred"
                    ),
                ] {
                    self.line(code::PROTOCOL_DETAILS, text);
                }
            }
            self.line(code::PROTOCOL_DETAILS, "");
        }
        nothing()
    }

    fn ospf(&mut self, d: &Daemon, o: &ShowOspf) -> (u16, String) {
        let named = |(name, p): &(String, &Process)| {
            (o.name.as_ref()).is_none_or(|n| n == name || *n == p.name)
        };
        if o.what == Ospf::Summary {
            for (i, (name, p)) in processes(d).filter(named).enumerate() {
                if i > 0 {
                    self.line(code::OSPF, "");
                }
                self.summary(&name, p);
            }
            if processes(d).any(|x| named(&x)) {
                return nothing();
            }
        }
        let found = processes(d).find(named);
        let Some((name, p)) = found else {
            let text = match &o.name {
                Some(n) if !d.ospf.is_empty() => format!("{n}: Not a OSPF protocol"),
                _ => not_running("OSPF"),
            };
            return (code::PARSE_ERROR, text);
        };
        let several = o.name.is_none() && d.ospf.len() > 1;
        if several {
            let text = "There are multiple OSPF protocols running".to_owned();
            return (code::PARSE_ERROR, text);
        }
        let wanted = |i: &&Interface| {
            (o.interface.as_ref()).is_none_or(|pattern| glob(pattern, &i.config.name))
        };
        match o.what {
            // Done above.
            Ospf::Summary => {}
            Ospf::Interfaces => {
                self.line(code::OSPF_INTERFACES, format!("{name}:"));
                for i in virtual_first(p).filter(wanted) {
                    self.interface(p, i);
                }
            }
            Ospf::Neighbors => {
                self.line(code::OSPF_NEIGHBORS, format!("{name}:"));
                let head = "Router ID   \tPri\t     State     \tDTime\tInterface  Router IP";
                self.line(code::OSPF_NEIGHBORS, head);
                for i in virtual_first(p).filter(wanted) {
                    for n in i.neighbors.values() {
                        self.line(code::OSPF_NEIGHBORS, neighbor(p, i, n));
                    }
                }
            }
            Ospf::Topology { state, all } => self.topology(p, state, all),
            Ospf::Lsas(lsas) => self.lsas(p, &lsas),
        }
        nothing()
    }

    fn summary(&mut self, name: &str, p: &Process) {
        let c = p.engine.config();
        let yes = |b: bool| if b { "Yes" } else { "No" };
        let able = |b: bool| if b { "enabled" } else { "disabled" };
        for text in [
            format!("{name}:"),
            format!("RFC1583 compatibility: {}", able(c.rfc1583)),
            format!("Stub router: {}", yes(c.stub_router)),
            // The back-off of RFC 8405 in its place.
            "RT scheduler tick: 1".to_owned(),
            format!("Number of areas: {}", c.areas.len()),
            format!(
                "Number of LSAs in DB:\t{}",
                p.engine.database(Instant::now()).count()
            ),
        ] {
            self.line(code::OSPF, text);
        }
        for (id, area) in &c.areas {
            let backbone = if *id == BACKBONE { "[BACKBONE]" } else { "" };
            let is_its = |i: &&Interface| i.config.area == *id;
            let interfaces = || p.engine.interfaces().filter(is_its);
            let neighbors = || interfaces().flat_map(|i| i.neighbors.values());
            let (stub, nssa) = (
                matches!(area.kind, AreaKind::Stub(_)),
                matches!(area.kind, AreaKind::Nssa(_)),
            );
            for text in [
                format!("\tArea: {id} ({}) {backbone}", id.to_bits()),
                format!("\t\tStub:\t{}", yes(stub)),
                format!("\t\tNSSA:\t{}", yes(nssa)),
                format!("\t\tTransit:\t{}", yes(p.engine.is_transit_area(*id))),
                format!("\t\tNSSA translation:\t{}", yes(p.engine.translates(*id))),
                format!("\t\tNumber of interfaces:\t{}", interfaces().count()),
                format!("\t\tNumber of neighbors:\t{}", neighbors().count()),
                format!(
                    "\t\tNumber of adjacent neighbors:\t{}",
                    neighbors().filter(|n| is_full(n)).count()
                ),
            ] {
                if nssa || !text.contains("translation") {
                    self.line(code::OSPF, text);
                }
            }
            let table = || p.engine.table().iter();
            let inside = |range: &Prefix| {
                table().any(|(net, path)| {
                    path.kind == PathKind::IntraArea && path.area == *id && range.contains(&net)
                })
            };
            let ranges: Vec<_> = (area.ranges.iter())
                .map(|r| (r.prefix, r.advertise, inside(&r.prefix)))
                .collect();
            self.ranges("Area networks:", &ranges);
            let outside = |range: &Prefix| {
                table().any(|(net, path)| {
                    path.kind >= PathKind::External1 && path.area == *id && range.contains(&net)
                })
            };
            let ranges: Vec<_> = (area.externals.iter())
                .map(|r| (r.prefix, r.advertise, outside(&r.prefix)))
                .collect();
            self.ranges("Area external networks:", &ranges);
        }
    }

    /// Ranges of prefixes, each with whether others see it, and whether there is anything in it.
    fn ranges(&mut self, head: &str, all: &[(Prefix, bool, bool)]) {
        if !all.is_empty() {
            self.line(code::OSPF, format!("\t\t{head}"));
        }
        for (net, advertise, active) in all {
            let how = if *advertise { "Advertise" } else { "Hidden" };
            let active = if *active { "Active" } else { "" };
            let net = net.to_string();
            self.line(code::OSPF, format!("\t\t\t{net:>18}\t{how}\t{active}"));
        }
    }

    fn interface(&mut self, p: &Process, i: &Interface) {
        let c = &i.config;
        let net = c
            .addresses
            .first()
            .and_then(|(a, len)| Prefix::new(*a, *len));
        let net = net.filter(|_| p.engine.config().version == Version::V2);
        let peer = p.peers.get(&c.index).map(|a| format!("peer {a}"));
        let net = peer.or(net.map(|n| n.to_string()));
        let net = net.unwrap_or_else(|| format!("IID {}", c.instance));
        let kind = match c.kind {
            Kind::PointToPoint => "ptp",
            Kind::PointToMultipoint => "ptmp",
            // NOTE(interop): as BIRD has it.
            Kind::NonBroadcast | Kind::Loopback => "nbma",
            Kind::Broadcast | Kind::Passive => "broadcast",
            Kind::Virtual { .. } => "virtual",
        };
        let state = match i.state {
            // NOTE(interop): as BIRD has it, though there is nobody to wait for.
            InterfaceState::Passive => "Waiting (stub)",
            InterfaceState::Loopback if c.kind == Kind::Passive => "Loopback (stub)",
            InterfaceState::Loopback if matches!(c.kind, Kind::Virtual { .. }) => "Down",
            InterfaceState::Loopback => "Loopback",
            InterfaceState::PointToPoint => "PtP",
            InterfaceState::Waiting => "Waiting",
            InterfaceState::Designated => "DR",
            InterfaceState::Backup => "Backup",
            InterfaceState::Other => "DROther",
        };
        let is_two = c.kind.is_of_pairs() || matches!(c.kind, Kind::Virtual { .. });
        let more = match () {
            () if c.everybody.is_some() => " (real)",
            () if c.kind.is_unicast() && c.statics.strict => " (strict)",
            () => "",
        };
        let head = if let Kind::Virtual { transit, router } = c.kind {
            let nobody = std::net::IpAddr::V6(Ipv6Addr::UNSPECIFIED);
            let peer = c.everybody.unwrap_or(nobody);
            [
                format!("Virtual link {} to {router}", c.name),
                format!("\tPeer IP: {peer}"),
                format!("\tTransit area: {transit} ({})", transit.to_bits()),
            ]
        } else {
            [
                format!("Interface {} ({net})", c.name),
                format!("\tType: {kind}{more}"),
                format!("\tArea: {} ({})", c.area, c.area.to_bits()),
            ]
        };
        for text in head.into_iter().chain([
            format!("\tState: {state}"),
            format!("\tPriority: {}", c.priority),
            format!("\tCost: {}", c.cost),
        ]) {
            self.line(code::OSPF_INTERFACES, text);
        }
        if p.engine.config().max_paths > 1 {
            let weight = p.weights.get(&c.index).copied().unwrap_or(1);
            self.line(code::OSPF_INTERFACES, format!("\tECMP weight: {weight}"));
        }
        self.line(code::OSPF_INTERFACES, format!("\tHello timer: {}", c.hello));
        if kind == "nbma" {
            let poll = c.statics.poll.max(1);
            self.line(code::OSPF_INTERFACES, format!("\tPoll timer: {poll}"));
        }
        for text in [
            format!("\tWait timer: {}", c.wait),
            format!("\tDead timer: {}", c.dead),
            format!("\tRetransmit timer: {}", c.retransmit),
        ] {
            self.line(code::OSPF_INTERFACES, text);
        }
        if is_two {
            return;
        }
        for (what, who) in [
            ("Designated router", i.designated),
            ("Backup designated router", i.backup),
        ] {
            let (id, address) = whose(p, i, who);
            for text in [
                format!("\t{what} (ID): {id}"),
                format!("\t{what} (IP): {address}"),
            ] {
                self.line(code::OSPF_INTERFACES, text);
            }
        }
    }

    fn topology(&mut self, p: &Process, state: bool, all: bool) {
        let now = Instant::now();
        let db: Vec<_> = p.engine.database(now).collect();
        let version = p.engine.config().version;
        let networks = Networks::of(&db, version);
        for area in p.engine.config().areas.keys() {
            let distances = p.engine.distances(*area, now);
            self.line(code::OSPF_TOPOLOGY, "");
            self.line(code::OSPF_TOPOLOGY, format!("area {area}"));
            let of = |kind: LsType, router: Ipv4Addr| {
                let its = db.iter().filter(move |(at, h, _)| {
                    (*at == At::Area(*area) || *at == At::As)
                        && h.key.kind == kind
                        && h.key.router == router
                });
                its.map(|(_, h, body)| (h, *body))
            };
            let in_area = |kind: LsType| {
                let there = db.iter();
                there.filter(move |(at, h, _)| *at == At::Area(*area) && h.key.kind == kind)
            };
            let mut routers: Vec<Ipv4Addr> = in_area(LsType::ROUTER)
                .map(|(_, h, _)| h.key.router)
                .collect();
            routers.dedup();
            for router in routers {
                let distance = distances.routers.get(&router).copied();
                if !self.node(&format!("router {router}"), None, distance, all) {
                    continue;
                }
                let bodies = of(LsType::ROUTER, router);
                let bodies =
                    bodies.filter_map(|(h, b)| RouterBody::read(version, h.options, b).ok());
                let links: Vec<_> = bodies.flat_map(|b| b.links).collect();
                for l in &links {
                    let to = match l.to {
                        To::Router(id, _) => format!("router {id}"),
                        To::Virtual(id, _) => format!("vlink {id}"),
                        To::Network(id, dr) => format!("network {}", networks.name(*area, id, dr)),
                        To::Stub(_) => continue,
                    };
                    self.line(code::OSPF_TOPOLOGY, format!("\t\t{to} metric {}", l.metric));
                }
                if !state {
                    continue;
                }
                for l in &links {
                    if let To::Stub(net) = l.to {
                        let text = format!("\t\tstubnet {net} metric {}", l.metric);
                        self.line(code::OSPF_TOPOLOGY, text);
                    }
                }
                self.attached(p, version, &of, router);
            }
            for (_, h, body) in in_area(LsType::NETWORK) {
                let key = (h.key.id, h.key.router);
                let name = networks.name(*area, h.key.id, Some(h.key.router));
                let distance = distances.networks.get(&key).copied();
                if !self.node(
                    &format!("network {name}"),
                    // In version 3 it is in the name.
                    (version == Version::V2).then_some(h.key.router),
                    distance,
                    all,
                ) {
                    continue;
                }
                let routers = read_network(version, body).map(|(.., r)| r);
                for r in routers.unwrap_or_default() {
                    self.line(code::OSPF_TOPOLOGY, format!("\t\trouter {r}"));
                }
                if !state || version == Version::V2 {
                    continue;
                }
                for (_, body) in of(LsType::INTRA_PREFIX, h.key.router) {
                    let its = IntraPrefixBody::read(p.engine.config().afi, body).ok();
                    let its = its.filter(|b| b.of.kind == LsType::NETWORK && b.of.id == h.key.id);
                    for x in its.into_iter().flat_map(|b| b.prefixes) {
                        self.line(code::OSPF_TOPOLOGY, format!("\t\taddress {}", x.prefix));
                    }
                }
            }
        }
    }

    /// The first lines of a router or network; whether it is shown at all.
    fn node(&mut self, name: &str, dr: Option<Ipv4Addr>, at: Option<u32>, all: bool) -> bool {
        if at.is_none() && !all {
            return false;
        }
        self.line(code::OSPF_TOPOLOGY, "");
        self.line(code::OSPF_TOPOLOGY, format!("\t{name}"));
        if let Some(dr) = dr {
            self.line(code::OSPF_TOPOLOGY, format!("\t\tdr {dr}"));
        }
        let distance = at.map_or_else(
            || "\t\tunreachable".to_owned(),
            |cost| format!("\t\tdistance {cost}"),
        );
        self.line(code::OSPF_TOPOLOGY, distance);
        true
    }

    /// The prefixes that `router` tells of.
    fn attached<'d, I>(
        &mut self,
        p: &Process,
        version: Version,
        of: &dyn Fn(LsType, Ipv4Addr) -> I,
        router: Ipv4Addr,
    ) where
        I: Iterator<Item = (&'d LsaHeader, &'d [u8])>,
    {
        let afi = p.engine.config().afi;
        let mut texts = Vec::new();
        for (_, body) in of(LsType::INTRA_PREFIX, router) {
            let its = IntraPrefixBody::read(afi, body).ok();
            let its = its.filter(|b| b.of.kind == LsType::ROUTER);
            for x in its.into_iter().flat_map(|b| b.prefixes) {
                texts.push(format!("stubnet {} metric {}", x.prefix, x.metric));
            }
        }
        for (h, body) in of(LsType::SUMMARY, router) {
            if let Ok((net, metric, _)) = read_summary(version, afi, h.key.id, body) {
                texts.push(format!("xnetwork {net} metric {metric}"));
            }
        }
        for (h, body) in of(LsType::ASBR_SUMMARY, router) {
            if let Ok((id, metric)) = read_asbr(version, h.key.id, body) {
                texts.push(format!("xrouter {id} metric {metric}"));
            }
        }
        for (kind, name) in [(LsType::NSSA, "nssa-ext"), (LsType::EXTERNAL, "external")] {
            for (h, body) in of(kind, router) {
                let Ok(x) = ExternalBody::read(version, afi, (h.key.id, h.options), body) else {
                    continue;
                };
                let via = x.forward.map_or_else(String::new, |a| format!(" via {a}"));
                let tag = match x.tag {
                    0 => String::new(),
                    tag => format!(" tag {tag:08x}"),
                };
                let two = if x.type_2 { "2" } else { "" };
                let text = format!("{name} {} metric{two} {}{via}{tag}", x.prefix, x.metric);
                texts.push(text);
            }
        }
        for text in texts {
            self.line(code::OSPF_TOPOLOGY, format!("\t\t{text}"));
        }
    }

    fn lsas(&mut self, p: &Process, wanted: &Lsas) {
        let c = p.engine.config();
        let router = wanted.router.or(wanted.ours.then_some(c.router.to_bits()));
        let mut last = None;
        // Global ones first.
        let mut all: Vec<_> = p.engine.database(Instant::now()).collect();
        all.sort_by_key(|(at, h, _)| {
            let place = match at {
                At::As => (0, 0),
                At::Area(a) => (1, a.to_bits()),
                At::Link(i) => (2, *i),
            };
            // NOTE(interop): what a router says of itself, and then all else by its number.
            let is_other = h.key.kind != LsType::ROUTER;
            (place, h.key.router, is_other, h.key.id, h.key.kind)
        });
        for (at, h, _) in all {
            let kind = match c.version {
                Version::V2 => h.key.kind.0 & 0xff,
                Version::V3 => h.key.kind.0,
            };
            let there = match (wanted.flooded, at) {
                (None, _)
                | (Some(Flooded::Global), At::As)
                | (Some(Flooded::Link), At::Link(_)) => true,
                (Some(Flooded::Area(a)), At::Area(b)) => a == b.to_bits(),
                _ => false,
            };
            let is = |wanted: Option<u32>, n: u32| wanted.is_none_or(|w| w == n);
            // A type of version 3 also without the bits that say how far it goes.
            let kinds = [kind, h.key.kind.0 & 0x1fff];
            if !there
                || !(kinds.iter().any(|k| is(wanted.kind, (*k).into())))
                || !is(wanted.id, h.key.id)
                || !is(router, h.key.router.to_bits())
            {
                continue;
            }
            if last != Some(at) {
                last = Some(at);
                let place = match at {
                    At::As => "Global".to_owned(),
                    At::Area(a) => format!("Area {a}"),
                    At::Link(i) => format!("Link {}", p.interface_name(i)),
                };
                let head = " Type   LS ID           Router          Sequence   Age  Checksum";
                for text in [String::new(), place, String::new(), head.to_owned()] {
                    self.line(code::OSPF_LSAS, text);
                }
            }
            let id = Ipv4Addr::from_bits(h.key.id).to_string();
            let text = format!(
                " {kind:04x}  {id:<15} {:<15}  {:08x} {:>5}    {:04x}",
                h.key.router.to_string(),
                h.sequence,
                h.age,
                h.checksum
            );
            self.line(code::OSPF_LSAS, text);
        }
    }

    fn routes(&mut self, d: &Daemon, r: &ShowRoute) -> (u16, String) {
        if r.filter.is_some() || r.exports.is_some() || r.channel_table.is_some() {
            let text = "Not in bgpfc-igpd: filters and what is exported";
            return (code::DENIED, text.to_owned());
        }
        let since = self.show(d.started, &TimeFormat::SHORT);
        let mut count: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        let mut shown = 0;
        for (name, p) in processes(d) {
            if r.protocol.as_ref().is_some_and(|n| *n != name) {
                continue;
            }
            let table = p.engine.table();
            let longest = |of: Prefix| {
                let shorter = (0..=of.prefix_len()).rev();
                let mut nets = shorter.filter_map(|len| Prefix::new(of.addr(), len));
                nets.find_map(|net| Some((net, table.get(&net)?)))
            };
            let routes: Vec<(Prefix, Path)> = match r.to {
                Destination::All => table.iter().collect(),
                Destination::In(within) => {
                    let all = table.iter();
                    all.filter(|(net, _)| within.contains(net)).collect()
                }
                Destination::Net(net) => table.get(&net).map(|x| (net, x)).into_iter().collect(),
                Destination::For(of) => longest(of).into_iter().collect(),
                Destination::Aspa(_) | Destination::Other(_) | Destination::ForOther(_) => {
                    Vec::new()
                }
            };
            let in_table = count.entry(self::table(p)).or_default();
            in_table.0 += routes.len();
            in_table.1 += table.len();
            if r.stats == Stats::CountOnly {
                continue;
            }
            for (net, x) in &routes {
                if shown == 0 {
                    self.line(code::ROUTE, format!("Table {}:", self::table(p)));
                }
                shown += 1;
                self.route(p, (&name, &since), (*net, x), r.verbose);
            }
        }
        if r.stats != Stats::No {
            for (table, (some, all)) in &count {
                let text = format!("{some} of {all} routes for {all} networks in table {table}");
                self.line(code::ROUTE, text);
            }
        }
        let one = !matches!(r.to, Destination::All | Destination::In(_));
        if one && count.values().all(|(some, _)| *some == 0) {
            return (code::NO_ROUTE, "Network not found".to_owned());
        }
        nothing()
    }

    fn route(
        &mut self,
        p: &Process,
        (name, since): (&str, &str),
        (net, x): (Prefix, &Path),
        verbose: bool,
    ) {
        let (short, long, outside) = match x.kind {
            PathKind::IntraArea => ("I", "OSPF", false),
            PathKind::InterArea => ("IA", "OSPF-IA", false),
            PathKind::External1 => ("E1", "OSPF-E1", true),
            PathKind::External2 => ("E2", "OSPF-E2", true),
        };
        let mut cost = format!("150/{}", x.cost);
        if x.kind == PathKind::External2 {
            let _ = write!(cost, "/{}", x.external);
        }
        let tag = match x.tag {
            0 => String::new(),
            tag => format!("[{tag:x}] "),
        };
        self.line(
            code::ROUTE,
            format!(
                "{:<20} unicast [{name} {since}] * {short} ({cost}) {tag}[{}]",
                net.to_string(),
                x.router
            ),
        );
        for h in &x.hops {
            let on = p.interface_name(h.interface);
            let text = match h.gateway {
                Some(g) => format!("\tvia {g} on {on}"),
                None => format!("\tdev {on}"),
            };
            self.line(code::ROUTE, text);
        }
        if x.hops.is_empty() {
            // A network that we are on.
            let on = p.engine.interfaces().find(|i| {
                let its = |(a, len): &(_, u8)| Prefix::new(*a, *len) == Some(net);
                i.config.addresses.iter().any(its)
            });
            let on = on.map_or("---", |i| i.config.name.as_str()).to_owned();
            self.line(code::ROUTE, format!("\tdev {on}"));
        }
        if !verbose {
            return;
        }
        self.line(code::ROUTE_TYPE, format!("\tType: {long} univ"));
        self.line(code::ATTRIBUTE, format!("\tOSPF.metric1: {}", x.cost));
        if x.kind == PathKind::External2 {
            self.line(code::ATTRIBUTE, format!("\tOSPF.metric2: {}", x.external));
        }
        if outside {
            self.line(code::ATTRIBUTE, format!("\tOSPF.tag: 0x{:08x}", x.tag));
        }
        self.line(code::ATTRIBUTE, format!("\tOSPF.router_id: {}", x.router));
    }
}

/// The interfaces of `p`, in the order of BIRD.
fn virtual_first(p: &Process) -> impl Iterator<Item = &Interface> {
    let is_virtual = |i: &&Interface| matches!(i.config.kind, Kind::Virtual { .. });
    let others = p.engine.interfaces().filter(move |i| !is_virtual(i));
    p.engine.interfaces().filter(is_virtual).chain(others)
}

fn is_full(n: &Neighbor) -> bool {
    n.state == State::Full
}

/// The table that BIRD would have the routes of `p` in.
fn table(p: &Process) -> &'static str {
    match p.engine.config().afi {
        bgpfc_wire::types::Afi::Ipv4 => "master4",
        _ => "master6",
    }
}

/// The Router ID and the address of the one that is `who` in the Hellos on `i`.
fn whose(p: &Process, i: &Interface, who: Ipv4Addr) -> (String, String) {
    let c = p.engine.config();
    let ours = match c.version {
        Version::V2 => i.config.source == std::net::IpAddr::V4(who),
        Version::V3 => c.router == who,
    };
    if ours {
        return (c.router.to_string(), i.config.source.to_string());
    }
    let is = |n: &&Neighbor| n.router == who || n.address == std::net::IpAddr::V4(who);
    match i.neighbors.values().find(is) {
        Some(n) => (n.router.to_string(), n.address.to_string()),
        None if c.version == Version::V3 && who.is_unspecified() => {
            (who.to_string(), "::".to_owned())
        }
        None => (Ipv4Addr::UNSPECIFIED.to_string(), who.to_string()),
    }
}

fn neighbor(p: &Process, i: &Interface, n: &Neighbor) -> String {
    let state = match n.state {
        State::Down => "Down",
        State::Init => "Init",
        State::TwoWay => "2-Way",
        State::ExStart => "ExStart",
        State::Exchange => "Exchange",
        State::Loading => "Loading",
        State::Full => "Full",
    };
    let is = |who| whose(p, i, who).0 == n.router.to_string();
    let role = if i.state == InterfaceState::PointToPoint {
        "PtP"
    } else if is(i.designated) {
        "DR"
    } else if is(i.backup) {
        "BDR"
    } else {
        "Other"
    };
    let left = n.dead_at.saturating_duration_since(Instant::now());
    format!(
        "{:<12}\t{:>3}\t{:<10}\t{:>2}.{:03}\t{:<10} {}",
        n.router.to_string(),
        n.priority,
        format!("{state}/{role}"),
        left.as_secs(),
        left.subsec_millis(),
        i.config.name,
        n.address
    )
}

/// The networks with several routers, by area, number and Designated Router.
struct Networks(BTreeMap<(Ipv4Addr, u32), String>, Version);

impl Networks {
    fn of(db: &[(At, LsaHeader, &[u8])], version: Version) -> Networks {
        let mut all = BTreeMap::new();
        for (at, h, body) in db {
            let (At::Area(area), LsType::NETWORK, Version::V2) = (at, h.key.kind, version) else {
                continue;
            };
            let len = read_network(version, body).map(|(len, ..)| len);
            let net = len.ok().and_then(|len| {
                let address = Ipv4Addr::from_bits(h.key.id);
                Prefix::new(address.into(), len)
            });
            if let Some(net) = net {
                all.insert((*area, h.key.id), net.to_string());
            }
        }
        Networks(all, version)
    }

    fn name(&self, area: Ipv4Addr, id: u32, dr: Option<Ipv4Addr>) -> String {
        match (self.1, dr) {
            (Version::V3, Some(dr)) => format!("[{dr}-{id}]"),
            _ => (self.0.get(&(area, id)).cloned())
                .unwrap_or_else(|| Ipv4Addr::from_bits(id).to_string()),
        }
    }
}
