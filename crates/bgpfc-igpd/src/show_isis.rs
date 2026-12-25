//! What the commands that ask of IS-IS show, as [`crate::show`] does of OSPF.

use std::fmt::Write as _;
use std::time::Instant;

use bgpfc_isis::pdu::{ATTACHED, OVERLOAD};
use bgpfc_isis::{Circuit, Kind, Level, Path, State};
use bgpfc_wire::prefix::Prefix;

use crate::daemon::Daemon;
use crate::isis::Process;

/// `show isis`.
pub(crate) fn summary(d: &Daemon) -> Vec<String> {
    let one = |p: &Process| {
        let c = p.engine.config();
        let areas: Vec<String> = c.areas.iter().map(ToString::to_string).collect();
        let up = p.engine.circuits().flat_map(Circuit::neighbors);
        let mut line = format!(
            "isis system {} areas {} level {} interfaces {} neighbors {} lsps {} routes {}",
            c.system,
            areas.join(","),
            c.levels,
            p.engine.circuits().count(),
            up.filter(|n| n.state == State::Up).count(),
            p.engine.database(Instant::now()).count(),
            p.engine.table().len(),
        );
        if c.multi_topology {
            line += " multi-topology";
        }
        if c.overload {
            line += " stub-router";
        }
        line
    };
    d.isis.iter().map(one).collect()
}

/// `show isis interfaces`.
pub(crate) fn interfaces(d: &Daemon) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(p) = &d.isis {
        for circuit in p.engine.circuits() {
            let c = &circuit.config;
            let kind = match c.kind {
                Kind::Broadcast => "broadcast",
                Kind::PointToPoint => "point-to-point",
                Kind::Passive => "passive",
            };
            let mut line = format!(
                "isis {} level {} type {kind} cost {}",
                c.name, c.levels, c.metric
            );
            if c.speaks() {
                let _ = write!(
                    line,
                    " hello {} multiplier {} neighbors {}",
                    c.hello,
                    c.multiplier,
                    circuit.neighbors().count()
                );
            }
            if c.kind == Kind::Broadcast {
                let _ = write!(line, " priority {}", c.priority);
                for level in Level::ALL {
                    if let Some(lan) = circuit.designated(level) {
                        let _ = write!(line, " designated-{level} {lan}");
                    }
                }
            }
            out.push(line);
        }
    }
    out
}

/// `show isis neighbors`.
pub(crate) fn neighbors(d: &Daemon) -> Vec<String> {
    let now = Instant::now();
    let mut out = Vec::new();
    if let Some(p) = &d.isis {
        for circuit in p.engine.circuits() {
            for n in circuit.neighbors() {
                let areas: Vec<String> = n.areas.iter().map(ToString::to_string).collect();
                let v4 = n.v4.first().map(ToString::to_string);
                let v6 = n.v6.first().map(ToString::to_string);
                let unsent: usize = n.levels.iter().map(|l| circuit.unsent(l)).sum();
                out.push(format!(
                    "isis {} {} level {} state {} mac {} areas {} addresses {} since {}s \
                     dead-in {}s unacknowledged {unsent}",
                    circuit.config.name,
                    p.system(n.system),
                    n.levels,
                    n.state,
                    n.mac,
                    areas.join(","),
                    v4.into_iter().chain(v6).collect::<Vec<_>>().join(","),
                    now.saturating_duration_since(n.since).as_secs(),
                    n.until.saturating_duration_since(now).as_secs(),
                ));
            }
        }
    }
    out
}

/// `show isis database`.
pub(crate) fn database(d: &Daemon) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(p) = &d.isis {
        for (level, h, tlvs) in p.engine.database(Instant::now()) {
            let e = h.entry;
            let mut line = format!(
                "isis level {level} {} lifetime {} sequence {:#010x} checksum {:#06x}",
                e.id, e.lifetime, e.sequence, e.checksum
            );
            if let Some(name) = tlvs.hostname() {
                let _ = write!(line, " name {name}");
            }
            for (bit, word) in [(ATTACHED, " attached"), (OVERLOAD, " overloaded")] {
                if h.flags & bit != 0 {
                    line += word;
                }
            }
            out.push(line);
        }
    }
    out
}

/// `show isis routes [PREFIX]`.
pub(crate) fn routes(d: &Daemon, only: Option<Prefix>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(p) = &d.isis {
        let table = p.engine.table();
        match only {
            Some(prefix) => out.extend(table.get(&prefix).map(|r| route(p, prefix, &r))),
            None => out.extend(table.iter().map(|(prefix, r)| route(p, prefix, &r))),
        }
    }
    out
}

fn route(p: &Process, prefix: Prefix, r: &Path) -> String {
    let from = p.system(r.system);
    let mut line = format!("isis {prefix} {} cost {} from {from}", r.kind, r.cost);
    if r.hops.is_empty() {
        line += " local";
    }
    for h in &r.hops {
        if let Some(gateway) = h.gateway {
            let _ = write!(line, " via {gateway}");
        }
        let _ = write!(line, " dev {}", p.interface_name(h.interface));
    }
    line
}
