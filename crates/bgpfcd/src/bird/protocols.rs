//! The protocols: the neighbors, and what else of bgpfcd BIRD would call one.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use bgpfc_birdc::command::{Direction, Protocols, TimeFormat};
use bgpfc_birdc::reply::code;
use bgpfc_config::Config;
use bgpfc_config::ast::{FibMode, LimitAction, LimitOn, Neighbor, RouteServerClient, RpkiMode};
use bgpfc_fsm::State;
use bgpfc_rib::PeerStats;
use bgpfc_wire::capability::{AddPathMode, Capability};
use bgpfc_wire::open::OpenMessage;
use bgpfc_wire::types::{AddressFamily, Safi};
use bgpfc_wire::update::PeerKind;

use super::coordinator::{Ask, View};
use super::{Done, Failed, Out, Session, nothing};
use crate::control;
use crate::drain::Drain;
use crate::messages::{PeerInput, PeerReport, RibMsg};
use crate::peer::Brief;

/// A protocol that is no neighbor.
pub(super) struct Other {
    pub(super) name: &'static str,
    kind: &'static str,
    table: &'static str,
    state: &'static str,
    info: String,
}

/// Neighbors with their names, and other protocols.
pub(super) type Named = (Vec<(IpAddr, String)>, Vec<Other>);

/// `d` in seconds, with as many digits as BIRD shows.
pub(super) fn seconds(d: Duration) -> String {
    format!("{}.{:03}", d.as_secs(), d.subsec_millis())
}

/// The names of the channel and of the table of `family`.
pub(super) fn channel(family: AddressFamily) -> (String, String) {
    let known = [
        (AddressFamily::IPV4_UNICAST, "ipv4", "master4"),
        (AddressFamily::IPV6_UNICAST, "ipv6", "master6"),
    ];
    let known = known.into_iter().find(|(f, ..)| *f == family);
    if let Some((_, channel, table)) = known {
        return (channel.to_owned(), table.to_owned());
    }
    let name = family.to_string();
    let short = match name.as_str() {
        "ipv4-labeled-unicast" => "ipv4-mpls",
        "ipv6-labeled-unicast" => "ipv6-mpls",
        "ipv4-vpn" => "vpn4-mpls",
        "ipv6-vpn" => "vpn6-mpls",
        "ipv4-flowspec" => "flow4",
        "ipv6-flowspec" => "flow6",
        other => other,
    };
    (
        short.to_owned(),
        format!("{}tab", short.replace("-mpls", "")),
    )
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
        s => s.to_string(),
    }
}

/// `up`, `start` or `down`, and what the session does.
fn state_of(r: &Brief, passive: bool) -> (&'static str, String) {
    let error = match &r.last_error {
        Some((e, _)) => format!("Socket: {e}"),
        None if r.restart_limit_reached => "Automatic shutdown: Too many restarts".to_owned(),
        None => String::new(),
    };
    if r.admin_down || r.drain == Drain::Down {
        return ("down", String::new());
    }
    match r.state {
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

    /// What BIRD has as protocols beside the neighbors.
    /// Those that `which` names.
    pub(super) fn others(&self, v: &View, which: &Protocols) -> Vec<Other> {
        let c = &v.config;
        let one = |name, kind, table, state, info: &str| Other {
            name,
            kind,
            table,
            state,
            info: info.to_owned(),
        };
        let mut all = vec![one("device1", "Device", "---", "up", "")];
        let (state, info) = match c.fib.mode {
            FibMode::Install => ("up", ""),
            FibMode::DryRun => ("down", "dry-run"),
        };
        all.push(one("kernel1", "Kernel", "master4", state, info));
        all.push(one("kernel2", "Kernel", "master6", state, info));
        if c.originate.is_some() {
            all.push(one("static1", "Static", "master4", "up", ""));
        }
        if c.rpki.mode != RpkiMode::Disabled && which.has("rpki1") {
            let synced = control::rpki_report(self.ctx).is_ok_and(|r| {
                (r.status.as_ref()).is_some_and(|s| s.connected && s.synced_at.is_some())
            });
            let (state, info) = if synced {
                ("up", "Established")
            } else {
                ("start", "Connecting")
            };
            all.push(one("rpki1", "RPKI", "---", state, info));
        }
        if c.neighbor_blocks().any(|n| n.bfd.is_some()) {
            all.push(one("bfd1", "BFD", "---", "up", ""));
        }
        all.retain(|o| which.has(o.name));
        all
    }

    pub(super) fn protocols(&self, which: &Protocols, verbose: bool, out: &mut dyn Out) -> Done {
        let v = self.view()?;
        let (neighbors, others) = self.named(&v, which)?;
        let only = match neighbors.as_slice() {
            [(addr, _)] => Some(*addr),
            _ => None,
        };
        out.line(
            code::PROTOCOLS,
            &row("Name", "Proto", "Table", "State", "Since", "Info"),
        )?;
        let started = self.time(v.started, &TimeFormat::SHORT);
        for o in others {
            let text = row(o.name, o.kind, o.table, o.state, &started, &o.info);
            out.line(code::PROTOCOL, &text)?;
            if verbose {
                out.line(code::PROTOCOL_DETAILS, "")?;
            }
        }
        if neighbors.is_empty() {
            return Ok(nothing());
        }
        // The threads are asked for the details alone.
        let mut reports: HashMap<IpAddr, PeerReport> = HashMap::new();
        let mut stats: HashMap<IpAddr, PeerStats> = HashMap::new();
        if verbose {
            let its = control::rib_peers(self.ctx, only);
            let all = control::peer_reports(self.ctx, only)?.all;
            reports.extend(all.into_iter().map(|r| (r.addr, r)));
            stats.extend(its.get()?.into_iter().map(|(p, s)| (p.addr, s)));
        }
        let handles = self.handles(&neighbors)?;
        let blocks: HashMap<IpAddr, &Neighbor> =
            v.config.neighbors.iter().map(|n| (n.addr, n)).collect();
        let now = Instant::now();
        for ((addr, name), handle) in neighbors.into_iter().zip(handles) {
            // It went as this was put together.
            let Some(brief) = handle.map(|h| h.brief()) else {
                continue;
            };
            let block = blocks.get(&addr);
            let (up, info) = state_of(&brief, block.is_some_and(|n| n.passive));
            let since = self.ago(now.saturating_duration_since(brief.since));
            let text = row(&name, "BGP", "---", up, &since, &info);
            out.line(code::PROTOCOL, &text)?;
            if !verbose {
                continue;
            }
            match (reports.get(&addr), block) {
                (Some(r), Some(n)) => {
                    details((&v, n, &started), (r, &brief), stats.get(&addr), out)?;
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
        for (addr, name) in &neighbors {
            let (code, text) = match (changed.contains(addr), off) {
                (true, true) => (code::DISABLED, "disabled"),
                (false, true) => (code::WAS_DISABLED, "already disabled"),
                (true, false) => (code::ENABLED, "enabled"),
                (false, false) => (code::WAS_ENABLED, "already enabled"),
            };
            out.line(code, &format!("{name}: {text}"))?;
        }
        only_by_configuration(&others, out)?;
        Ok(nothing())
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
            out.line(code, &format!("{name}: {text}"))?;
        }
        only_by_configuration(&others, out)?;
        Ok(nothing())
    }

    pub(super) fn reload(&self, which: &Protocols, what: Direction, out: &mut dyn Out) -> Done {
        let v = self.view()?;
        let (neighbors, _) = self.named(&v, which)?;
        let table = self.handles(&neighbors)?;
        for ((addr, name), handle) in neighbors.iter().zip(table) {
            let Some(handle) = handle else { continue };
            if handle.brief().state != State::Established {
                out.line(code::WAS_DISABLED, &format!("{name}: is not UP"))?;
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
            if sent && what == Direction::In {
                for family in &families {
                    let text = format!("{name}.{}: reloading", channel(*family).0);
                    out.line(code::RELOADING, &text)?;
                }
                continue;
            }
            let (code, text) = if sent {
                (code::RELOADING, "reloading")
            } else {
                (code::RELOAD_FAILED, "reload failed")
            };
            out.line(code, &format!("{name}: {text}"))?;
        }
        Ok(nothing())
    }

    fn handles(
        &self,
        neighbors: &[(IpAddr, String)],
    ) -> Result<Vec<Option<crate::peer::PeerHandle>>, Failed> {
        let table = self.ctx.peers.read();
        let table = table.map_err(|_| "peer table poisoned".to_owned())?;
        Ok(neighbors
            .iter()
            .map(|(a, _)| table.get(a).cloned())
            .collect())
    }
}

/// What the configuration alone turns on and off.
fn only_by_configuration(others: &[Other], out: &mut dyn Out) -> io::Result<()> {
    for o in others {
        let text = format!("{}: only the configuration changes that", o.name);
        out.line(code::RELOAD_FAILED, &text)?;
    }
    Ok(())
}

/// What `show protocols all` has of a neighbor after its line.
fn details(
    (v, n, created): (&View, &Neighbor, &str),
    (r, brief): (&PeerReport, &Brief),
    stats: Option<&PeerStats>,
    out: &mut dyn Out,
) -> io::Result<()> {
    let mut say = |text: &str| out.line(code::PROTOCOL_DETAILS, text);
    if let Some(d) = &n.description {
        say(&format!("  Description:        {d}"))?;
    }
    if let Some((_, m)) = v.messages.iter().find(|(a, _)| *a == r.addr) {
        say(&format!("  Message:        {m}"))?;
    }
    say(&format!(
        "  Created:            {}\n  BGP state:          {}",
        created,
        doing(brief, n.passive)
    ))?;
    match r.range {
        Some(range) => say(&format!("    Neighbor range:   {range}"))?,
        None => say(&format!(
            "    Neighbor address: {}",
            bgpfc_wire::scope::show(&r.addr.to_string())
        ))?,
    }
    if n.port != 179 {
        say(&format!("    Neighbor port:    {}", n.port))?;
    }
    say(&format!("    Neighbor AS:      {}", r.remote_as.0))?;
    say(&format!("    Local AS:         {}", r.local_as.0))?;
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
    if let Some((e, _)) = &r.last_error {
        say(&format!("    Last error:       Socket: {e}"))?;
    }
    for family in &n.families {
        let up = r
            .session
            .as_ref()
            .is_some_and(|s| s.families.contains(family));
        a_channel(n, *family, up, stats, &mut say)?;
        if let (true, Some(a)) = (up, r.local_addr) {
            say(&format!("    BGP Next hop:   {a}"))?;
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
        (n.multihop.is_some(), " multihop"),
        (r.reflector.is_some_and(|r| r.client), " route-reflector"),
        (
            n.route_server_client == RouteServerClient::Yes,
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
    let [hold, keepalive, send_hold] = r.timers;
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

/// What the numbers of one family come to in `of`.
fn number(of: &[(AddressFamily, usize)], family: AddressFamily) -> usize {
    of.iter().find(|(f, _)| *f == family).map_or(0, |(_, n)| *n)
}

fn a_channel(
    n: &Neighbor,
    family: AddressFamily,
    up: bool,
    stats: Option<&PeerStats>,
    say: &mut impl FnMut(&str) -> io::Result<()>,
) -> io::Result<()> {
    let (name, table) = channel(family);
    say(&format!("  Channel {name}"))?;
    say(&format!(
        "    State:          {}\n    Import state:   {}\n    Export state:   {}",
        if up { "UP" } else { "DOWN" },
        if up { "UP" } else { "DOWN" },
        if up { "READY" } else { "DOWN" }
    ))?;
    say(&format!("    Table:          {table}"))?;
    say("    Preference:     100")?;
    say(&format!("    Input filter:   {}", n.import))?;
    say(&format!("    Output filter:  {}", n.export))?;
    for (on, text) in [
        (LimitOn::Received, "Receive limit:"),
        (LimitOn::Accepted, "Import limit:"),
        (LimitOn::Sent, "Export limit:"),
    ] {
        for l in (n.maximum_prefix.iter()).filter(|l| l.on == on && l.family == family) {
            let action = match l.action {
                LimitAction::Log => "warn",
                LimitAction::Discard => "block",
                LimitAction::Shutdown => "disable",
                LimitAction::Restart(_) => "restart",
            };
            say(&format!("    {text:<16}{}", l.max))?;
            say(&format!("      Action:       {action}"))?;
        }
    }
    let Some(stats) = stats.filter(|_| up) else {
        return Ok(());
    };
    let held = number(&stats.held, family);
    let filtered = if held > 0 {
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
    // What bgpfcd counts of these is of the session, not of a family. What it does not count,
    // it says so of.
    let i = &stats.input;
    let ignored = i.duplicate_announcements;
    let accepted = i.announced.saturating_sub(i.refused + i.rejected + ignored);
    say(
        "    Route change stats:     received   rejected   filtered    ignored   RX limit      limit   accepted",
    )?;
    say(&format!(
        "      Import updates:     {:>10} {:>10} {:>10} {ignored:>10}        ---        --- {accepted:>10}",
        i.announced, i.refused, i.rejected
    ))?;
    say(&format!(
        "      Import withdraws:   {:>10}        ---        ---        ---        ---        ---        ---",
        i.withdrawn
    ))?;
    say(
        "      Export updates:            ---        ---        ---        ---        ---        ---        ---",
    )?;
    say(
        "      Export withdraws:          ---        ---        ---        ---        ---        ---        ---",
    )
}
