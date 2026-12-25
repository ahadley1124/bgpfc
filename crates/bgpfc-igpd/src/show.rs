//! What the commands that ask show: a line for each thing, with words before values, the
//! process first (`docs/igp.md`).

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};

use bgpfc_ospf::neighbor::State;
use bgpfc_ospf::{At, Kind, Path};
use bgpfc_wire::prefix::Prefix;

use crate::daemon::Daemon;
use crate::fib::{self, FibMsg};
use crate::process::Process;

/// `none` for nobody.
fn router(a: Ipv4Addr) -> String {
    if a.is_unspecified() {
        "none".to_owned()
    } else {
        a.to_string()
    }
}

/// `show ospf`.
pub(crate) fn summary(d: &Daemon) -> Vec<String> {
    let one = |p: &Process| {
        let config = p.engine.config();
        let neighbors = || p.engine.interfaces().flat_map(|i| i.neighbors.values());
        let full = neighbors().filter(|n| n.state == State::Full).count();
        let mut line = format!(
            "{} router-id {} areas {} interfaces {} neighbors {} full {full} lsas {} routes {}",
            p.name,
            config.router,
            config.areas.len(),
            p.engine.interfaces().count(),
            neighbors().count(),
            p.engine.database(Instant::now()).count(),
            p.engine.table().len(),
        );
        if p.engine.is_border() {
            line += " border-router";
        }
        if config.stub_router {
            line += " stub-router";
        }
        line
    };
    d.processes.iter().map(one).collect()
}

/// `show ospf interfaces`.
pub(crate) fn interfaces(d: &Daemon) -> Vec<String> {
    let of = |p: &Process| -> Vec<String> {
        (p.engine.interfaces())
            .map(|i| {
                let c = &i.config;
                let mut line = format!(
                    "{} {} area {} state {} cost {}",
                    p.name, c.name, c.area, i.state, c.cost
                );
                if c.speaks() {
                    let _ = write!(
                        line,
                        " hello {} dead {} neighbors {}",
                        c.hello,
                        c.dead,
                        i.neighbors.len()
                    );
                }
                if c.kind == Kind::Broadcast {
                    let (dr, backup) = (router(i.designated), router(i.backup));
                    let _ = write!(
                        line,
                        " priority {} designated {dr} backup {backup}",
                        c.priority
                    );
                }
                line
            })
            .collect()
    };
    d.processes.iter().flat_map(of).collect()
}

/// `show ospf neighbors`.
pub(crate) fn neighbors(d: &Daemon) -> Vec<String> {
    let now = Instant::now();
    let mut out = Vec::new();
    for p in &d.processes {
        for i in p.engine.interfaces() {
            for n in i.neighbors.values() {
                let (unacknowledged, wanted) = n.backlog();
                out.push(format!(
                    "{} {} {} state {} address {} priority {} since {}s dead-in {}s \
                     unacknowledged {unacknowledged} wanted {wanted}",
                    p.name,
                    i.config.name,
                    n.router,
                    n.state,
                    n.address,
                    n.priority,
                    now.saturating_duration_since(n.since).as_secs(),
                    n.dead_at.saturating_duration_since(now).as_secs(),
                ));
            }
        }
    }
    out
}

/// `show ospf database`.
pub(crate) fn database(d: &Daemon) -> Vec<String> {
    let now = Instant::now();
    let mut out = Vec::new();
    for p in &d.processes {
        let name = |index: u32| {
            let mut all = p.engine.interfaces();
            all.find(|i| i.config.index == index)
                .map(|i| i.config.name.as_str())
        };
        for (at, h, body) in p.engine.database(now) {
            let place = match at {
                At::Link(i) => format!("link {}", name(i).unwrap_or("?")),
                At::Area(a) => format!("area {a}"),
                At::As => "as".to_owned(),
            };
            out.push(format!(
                "{} {place} {} age {} sequence {:#010x} checksum {:#06x} length {}",
                p.name,
                h.key,
                h.age,
                h.sequence,
                h.checksum,
                body.len() + bgpfc_ospf::lsa::HEADER,
            ));
        }
    }
    out
}

/// `show ospf routes [PREFIX]`.
pub(crate) fn routes(d: &Daemon, only: Option<Prefix>) -> Vec<String> {
    let mut out = Vec::new();
    for p in &d.processes {
        let table = p.engine.table();
        match only {
            Some(prefix) => out.extend(table.get(&prefix).map(|r| route(p, prefix, &r))),
            None => out.extend(table.iter().map(|(prefix, r)| route(p, prefix, &r))),
        }
    }
    out
}

fn route(p: &Process, prefix: Prefix, r: &Path) -> String {
    let name = |index: u32| {
        let mut all = p.engine.interfaces();
        let found = all.find(|i| i.config.index == index);
        found.map_or_else(|| index.to_string(), |i| i.config.name.clone())
    };
    let mut line = format!("{} {prefix} {} cost {}", p.name, r.kind, r.cost);
    if r.kind == bgpfc_ospf::PathKind::External2 {
        let _ = write!(line, " metric {}", r.external);
    }
    if r.tag != 0 {
        let _ = write!(line, " tag {}", r.tag);
    }
    let _ = write!(line, " area {} from {}", r.area, r.router);
    if r.hops.is_empty() {
        line += " local";
    }
    for h in &r.hops {
        if let Some(gateway) = h.gateway {
            let _ = write!(line, " via {gateway}");
        }
        let _ = write!(line, " dev {}", name(h.interface));
    }
    line
}

/// `show fib`.
pub(crate) fn fib(tx: &Sender<FibMsg>) -> Option<Vec<String>> {
    let (reply, wait) = channel();
    tx.send(FibMsg::Report(reply)).ok()?;
    let r = wait.recv_timeout(Duration::from_secs(5)).ok()?;
    let mode = fib::name(r.mode);
    Some(vec![format!(
        "mode {mode} routes {} failed {}",
        r.wanted, r.failed
    )])
}
