//! `show babel` of BIRD (`docs/control.md`, "BIRD's commands"), of one protocol: bgpfcd puts
//! them together.

use std::time::{Duration, Instant};

use bgpfc_birdc::command::{Babel, ShowBabel};
use bgpfc_birdc::reply::code;
use bgpfc_filter::value::glob;

use crate::babel::Process;
use crate::bird::{Answer, not_running};
use crate::daemon::Daemon;

/// `d` in seconds.
fn seconds(d: Duration) -> String {
    format!("{}.{:03}", d.as_secs(), d.subsec_millis())
}

pub(crate) fn answer(d: &Daemon, asked: &ShowBabel) -> Answer {
    let mut its = d.babel.iter();
    let its = its.find(|p| asked.name.as_ref().is_none_or(|n| *n == p.config.name));
    let Some(p) = its else {
        let text = match &asked.name {
            Some(name) => format!("{name}: Not a Babel protocol"),
            None => not_running("Babel"),
        };
        return (Vec::new(), (code::PARSE_ERROR, text));
    };
    let now = Instant::now();
    let (code, lines) = match asked.what {
        Babel::Interfaces => (code::BABEL_INTERFACES, interfaces(p, asked, now)),
        Babel::Neighbors => (code::BABEL_NEIGHBORS, neighbors(p, asked, now)),
        Babel::Entries => (code::BABEL_ENTRIES, entries(p)),
        Babel::Routes => (code::BABEL_ENTRIES, routes(p, now)),
    };
    let name = format!("{}:", p.config.name);
    let lines = std::iter::once(name).chain(lines).map(|l| (code, l));
    (lines.collect(), (code::OK, String::new()))
}

fn is_asked(asked: &ShowBabel, name: &str) -> bool {
    asked.interface.as_ref().is_none_or(|i| glob(i, name))
}

fn interfaces(p: &Process, asked: &ShowBabel, now: Instant) -> Vec<String> {
    let mut lines = vec![format!(
        "{:<10} {:<6} {:<5} {:>7} {:>6} {:>7} {:<15} {}",
        "Interface", "State", "Auth", "RX cost", "Nbrs", "Timer", "Next hop (v4)", "Next hop (v6)"
    )];
    for (c, neighbors, timer) in p.engine.interfaces(now) {
        if !is_asked(asked, &c.name) {
            continue;
        }
        let auth = match &c.auth {
            None => "No",
            Some(a) if a.permissive => "Perm",
            Some(_) => "Yes",
        };
        // The address that is none.
        let v4 = c
            .next_hop_v4
            .map_or_else(|| "::".to_owned(), |a| a.to_string());
        lines.push(format!(
            "{:<10} {:<6} {auth:<5} {:>7} {neighbors:>6} {:>7} {v4:<15} {}",
            c.name,
            if c.up { "Up" } else { "Down" },
            c.rxcost,
            seconds(timer),
            c.next_hop_v6
        ));
    }
    lines
}

fn neighbors(p: &Process, asked: &ShowBabel, now: Instant) -> Vec<String> {
    let mut lines = vec![format!(
        "{:<25} {:<10} {:>6} {:>6} {:>6} {:>7} {:>4} {:>9}",
        "IP address", "Interface", "Metric", "Routes", "Hellos", "Expires", "Auth", "RTT (ms)"
    )];
    // By interface, as those are.
    for (c, ..) in p.engine.interfaces(now) {
        let its = p.engine.neighbors().filter(|n| n.interface == c.index);
        for n in its.filter(|_| is_asked(asked, &c.name)) {
            let rtt = n.rtt();
            let rtt = format!("{}.{:03}", rtt.as_millis(), rtt.subsec_micros() % 1000);
            lines.push(format!(
                "{:<25} {:<10} {:>6} {:>6} {:>6} {:>7} {:<4} {rtt:>9}",
                n.address.to_string(),
                c.name,
                n.cost,
                p.engine.routes_of(n),
                n.hellos(),
                seconds(p.engine.hello_left(n, now)),
                if n.is_authentic { "Yes" } else { "No" }
            ));
        }
    }
    lines
}

fn entries(p: &Process) -> Vec<String> {
    let mut lines = vec![format!(
        "{:<24} {:<23} {:>6} {:>5} {:>7} {:>7}",
        "Prefix", "Router ID", "Metric", "Seqno", "Routes", "Sources"
    )];
    lines.extend(p.engine.known().map(|k| {
        let (router, metric, seqno) = match k.route {
            Some((r, m, s)) => (r.to_string(), m.to_string(), s.to_string()),
            None => ("<none>".to_owned(), "-".to_owned(), "-".to_owned()),
        };
        format!(
            "{:<24} {router:<23} {metric:>6} {seqno:>5} {:>7} {:>7}",
            k.prefix.to_string(),
            k.routes,
            k.sources
        )
    }));
    lines
}

fn routes(p: &Process, now: Instant) -> Vec<String> {
    let mut lines = vec![format!(
        "{:<24} {:<25} {:<9} {:>6} F {:>5} {:>7}",
        "Prefix", "Nexthop", "Interface", "Metric", "Seqno", "Expires"
    )];
    lines.extend(p.engine.routes(now).map(|r| {
        let flag = match (r.is_selected, r.is_feasible) {
            (true, _) => '*',
            (false, true) => '+',
            (false, false) => ' ',
        };
        format!(
            "{:<24} {:<25} {:<10} {:>5} {flag} {:>5} {:>7}",
            r.prefix.to_string(),
            r.next_hop.to_string(),
            p.interface_name(r.interface),
            r.metric,
            r.seqno,
            seconds(r.left)
        )
    }));
    lines
}
