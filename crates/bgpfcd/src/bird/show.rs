//! Interfaces, memory, names, BFD sessions and labels.

use std::collections::HashSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use bgpfc_bfd::Diag;
use bgpfc_birdc::command::{Protocols, ShowBfd};
use bgpfc_birdc::reply::code;
use bgpfc_fib::interfaces::{Interface, Watch};
use bgpfc_filter::Symbol;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::scope;

use super::protocols::seconds;
use super::{Done, Failed, Out, Session, nothing};
use crate::bfd::BfdReport;
use crate::control;

/// The interfaces, as the kernel has them now.
fn all_interfaces() -> Result<Vec<Interface>, Failed> {
    let failed = |e: bgpfc_fib::FibError| format!("cannot read the interfaces: {e}");
    let mut watch = Watch::open().map_err(failed)?;
    let there = watch.next(Duration::from_secs(2)).map_err(failed)?;
    Ok(there
        .map(|i| i.all.into_values().collect())
        .unwrap_or_default())
}

pub(super) fn interfaces(summary: bool, out: &mut dyn Out) -> Done {
    let all = all_interfaces()?;
    if summary {
        let head = format!(
            "{:<10} {:<6} {:<18} {}",
            "Interface", "State", "IPv4 address", "IPv6 address"
        );
        out.line(code::INTERFACES, &head)?;
    }
    for i in all {
        let state = if i.up { "up" } else { "down" };
        let first = |v4: bool| {
            let mut of = i.addresses.iter().filter(|(a, _)| a.is_ipv4() == v4);
            of.next()
                .map_or_else(String::new, |(a, len)| format!("{a}/{len}"))
        };
        if summary {
            let text = format!(
                "{:<10} {state:<6} {:<18} {}",
                i.name,
                first(true),
                first(false)
            );
            out.line(code::INTERFACE_SUMMARY, &text)?;
            continue;
        }
        out.line(
            code::INTERFACE,
            &format!("{} {state} (index={})", i.name, i.index),
        )?;
        let kind = if i.point_to_point {
            "PtP"
        } else if i.loopback {
            "MultiAccess"
        } else {
            "MultiAccess Broadcast Multicast"
        };
        let (admin, more) = if i.up { ("Up", "Up") } else { ("Down", "Down") };
        let loopback = if i.loopback { " Loopback Ignored" } else { "" };
        out.line(
            code::INTERFACE_FLAGS,
            &format!("\t{kind} Admin{admin} Link{more}{loopback} MTU={}", i.mtu),
        )?;
        let v4 = i.addresses.iter().filter(|(a, _)| a.is_ipv4());
        let v6 = i.addresses.iter().filter(|(a, _)| a.is_ipv6());
        let mut preferred = [true, true];
        let mut before = HashSet::new();
        for (a, len) in v4.chain(v6) {
            let first = &mut preferred[usize::from(a.is_ipv6())];
            // As the kernel has it: another one of the same network came first.
            let is_new = before.insert(Prefix::new(*a, *len));
            let how = if std::mem::replace(first, false) {
                "Preferred, "
            } else if a.is_ipv4() && !is_new {
                "Secondary, "
            } else {
                ""
            };
            let text = format!("\t{a}/{len} ({how}scope {})", scope(*a));
            out.line(code::ADDRESS, &text)?;
        }
    }
    Ok(nothing())
}

/// What BIRD calls the scope of an address.
fn scope(a: IpAddr) -> &'static str {
    let (host, link, site) = match a {
        IpAddr::V4(a) => (a.is_loopback(), a.is_link_local(), a.is_private()),
        IpAddr::V6(a) => (
            a.is_loopback(),
            a.is_unicast_link_local(),
            a.is_unique_local(),
        ),
    };
    match (host, link, site) {
        (true, ..) => "host",
        (_, true, _) => "link",
        (.., true) => "site",
        _ => "univ",
    }
}

/// `n` octets as BIRD prints a size.
fn size(n: u64) -> String {
    // One digit after the point.
    let mut n = n.saturating_mul(10);
    let mut unit = 0;
    while n >= 100_000 && unit < 4 {
        n = (n + 512) / 1024;
        unit += 1;
    }
    let units = [' ', 'k', 'M', 'G', 'T'];
    format!("{:>4}.{} {}B", n / 10, n % 10, units[unit])
}

/// The threads, and how long each has worked.
pub(super) fn threads(out: &mut dyn Out) -> Done {
    const THREADS: u16 = 1027;
    // `USER_HZ`, which is 100 on every architecture that there is Linux and Rust for.
    const TICKS: f64 = 100.0;
    let head = "Thread ID       Working         Overhead        Last Pickup/Drop";
    out.line(THREADS, head)?;
    let tasks = std::fs::read_dir("/proc/self/task").map_err(Failed::Io)?;
    let mut all: Vec<_> = (tasks.flatten())
        .filter_map(|t| std::fs::read_to_string(t.path().join("stat")).ok())
        .collect();
    all.sort_by_key(|s| s.split(' ').next().and_then(|id| id.parse::<u32>().ok()));
    for (i, stat) in all.iter().enumerate() {
        // proc(5): the name is in parentheses, and may have any character in it.
        let Some((name, rest)) = stat.rsplit_once(") ") else {
            continue;
        };
        let name = name.split_once('(').map_or("", |(_, n)| n);
        let ticks = |n: usize| {
            let field = rest.split(' ').nth(n).and_then(|t| t.parse::<u32>().ok());
            f64::from(field.unwrap_or(0)) / TICKS
        };
        // `utime` and `stime`, the 14th and 15th field.
        let text = format!(
            "{:04x}         {:>12.3} s{:>12.3} s       {name}",
            i + 1,
            ticks(11),
            ticks(12)
        );
        out.line(THREADS, &text)?;
    }
    Ok(nothing())
}

/// What the kernel says that the process takes: bgpfcd does not count by what it is for,
/// but in profiling builds (`docs/PROFILING.md`).
pub(super) fn memory(out: &mut dyn Out) -> Done {
    let status = std::fs::read_to_string("/proc/self/status").map_err(Failed::Io)?;
    let of = |key: &str| {
        let line = status.lines().find_map(|l| l.strip_prefix(key));
        let kib = line.and_then(|l| l.trim_start_matches(':').split_whitespace().next());
        kib.and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) * 1024
    };
    out.line(code::MEMORY, "BIRD memory usage")?;
    out.line(code::MEMORY, &format!("{:<17} Effective    Overhead", ""))?;
    for (name, key) in [
        ("Total:", "VmRSS"),
        ("Most so far:", "VmHWM"),
        ("Swapped:", "VmSwap"),
    ] {
        let text = format!("{name:<17} {}   {}", size(of(key)), size(0));
        out.line(code::MEMORY, &text)?;
    }
    Ok(nothing())
}

/// Why a session of BFD is as it is, as BIRD says it.
fn why(diag: Diag) -> String {
    match diag {
        Diag::None => "None",
        Diag::DetectionTimeExpired => "Time expired",
        Diag::EchoFailed => "Echo failed",
        Diag::NeighborSignaledDown => "Neighbor down",
        Diag::ForwardingPlaneReset => "Fwd plane reset",
        Diag::PathDown => "Path down",
        Diag::ConcatenatedPathDown => "Concat path down",
        Diag::AdministrativelyDown => "Admin down",
        Diag::ReverseConcatenatedPathDown => "Rev concat path down",
        Diag::Unknown(_) => "Unknown",
    }
    .to_owned()
}

/// A session of BFD, with everything there is to say of it.
fn in_full(
    (shown, on, since): (&str, &str, &str),
    (is_far, s): (bool, &bgpfc_bfd::Report),
    out: &mut dyn Out,
) -> std::io::Result<()> {
    let left = |at: Option<Instant>| {
        seconds(at.map_or(Duration::ZERO, |at| {
            at.saturating_duration_since(Instant::now())
        }))
    };
    let kind = if is_far { "Multihop" } else { "Direct" };
    let transmit = format!("{} / {}", left(s.sends_at), seconds(s.tx_interval));
    let detect = (s.fails_at).map(|at| {
        format!(
            "{} / {}",
            left(Some(at)),
            seconds(s.detection_time.unwrap_or_default())
        )
    });
    for (name, value) in [
        ("Address:", Some(shown.to_owned())),
        ("Interface:", Some(on.to_owned())),
        ("Session type:", Some(kind.to_owned())),
        ("Session state:", Some(s.state.to_string())),
        ("Remote state:", Some(s.remote.to_string())),
        ("Last state change:", Some(since.to_owned())),
        ("Local diagnostic:", Some(why(s.diag))),
        ("Remote diagnostic:", Some(why(s.remote_diag))),
        ("Local discriminator:", Some(s.ours.discr.to_string())),
        ("Remote discriminator:", Some(s.theirs.discr.to_string())),
        ("Transmit timer:", Some(transmit)),
        ("Detect timer:", detect),
    ] {
        if let Some(value) = value {
            out.line(code::BFD, &format!("  {name:<21} {value}"))?;
        }
    }
    for (whose, end) in [("Local", s.ours), ("Remote", s.theirs)] {
        let time = |micros: u32| seconds(Duration::from_micros(micros.into()));
        let demand = if end.demand { "Yes" } else { "No" };
        out.line(
            code::BFD,
            &format!(
                "  {whose} parameters:\n    Min TX interval:    {}\n    \
                 Min RX interval:    {}\n    Demand mode:        {demand}\n    \
                 Multiplier:         {}",
                time(end.min_tx),
                time(end.min_rx),
                end.multiplier
            ),
        )?;
    }
    Ok(())
}

impl Session<'_> {
    /// The names of the configuration, by what BIRD calls their class.
    pub(super) fn symbols(
        &self,
        class: Option<&str>,
        name: Option<&str>,
        out: &mut dyn Out,
    ) -> Done {
        let v = self.view()?;
        let c = &v.config;
        let mut all: Vec<(String, &str, &str)> = Vec::new();
        let others = self.others(&v, &Protocols::All);
        let names = c.protocol_names().into_iter().map(|(_, n)| n);
        for n in names.chain(others.into_iter().map(|o| o.name.to_string())) {
            all.push((n, "protocol", "protocol"));
        }
        match &c.bird {
            Some(b) => all.extend(b.symbols.iter().filter_map(|(n, s)| {
                let (class, what) = match s {
                    Symbol::Constant(_) => ("constant", "constant"),
                    Symbol::Function(_) => ("function", "function"),
                    Symbol::Filter(_) => ("filter", "filter"),
                    Symbol::Attribute(_) => ("attribute", "custom attribute"),
                    Symbol::Table(_) => ("table", "routing table"),
                    Symbol::Template => ("template", "protocol template"),
                    Symbol::Protocol | Symbol::Other(_) => return None,
                };
                Some((n.to_owned(), class, what))
            })),
            None => {
                for t in ["master4", "master6"] {
                    all.push((t.to_owned(), "table", "routing table"));
                }
            }
        }
        for p in &c.policies {
            all.push((p.name.clone(), "filter", "filter"));
        }
        for p in &c.prefix_lists {
            all.push((p.name.clone(), "constant", "constant"));
        }
        for s in &c.community_sets {
            all.push((s.name.clone(), "constant", "constant"));
        }
        if let Some(name) = name {
            let found = all.iter().find(|(n, ..)| n == name);
            let (n, _, what) = found.ok_or_else(|| {
                Failed::Said(
                    code::PARSE_ERROR,
                    format!("syntax error, unexpected CF_SYM_UNDEFINED: {name}"),
                )
            })?;
            return Ok((code::SYMBOL, format!("{n:<8}\t{what}")));
        }
        all.retain(|(_, k, _)| class.is_none_or(|c| c == *k));
        for (n, _, what) in all {
            out.line(code::SYMBOL, &format!("{n:<8}\t{what}"))?;
        }
        Ok(nothing())
    }

    pub(super) fn bfd(&self, args: &ShowBfd, out: &mut dyn Out) -> Done {
        let v = self.view()?;
        let written = v.config.bird.as_ref().map(|b| {
            let bfd = b.protocols.iter().find(|p| p.kind == "BFD" && !p.disabled);
            bfd.map(|p| p.name.to_string())
        });
        let assumed = || {
            let any = v.config.neighbor_blocks().any(|n| n.bfd.is_some());
            any.then(|| "bfd1".to_owned())
        };
        let name = written.unwrap_or_else(assumed);
        let name = name.filter(|n| args.protocol.as_ref().is_none_or(|p| p == n));
        let Some(name) = name else {
            return Err(Session::not_running("BFD", args.protocol.as_deref()));
        };
        out.line(code::BFD, &format!("{name}:"))?;
        if !args.verbose {
            let head = format!(
                "{:<25} {:<10} {:<10} {:<12}  {:>8} {:>8}",
                "IP address", "Interface", "State", "Since", "Interval", "Timeout"
            );
            out.line(code::BFD, &head)?;
        }
        let interfaces = all_interfaces()?;
        let of_bgp = control::peer_reports(self.ctx, None)?.all.into_iter();
        let of_bgp = of_bgp.filter_map(|r| Some((r.addr, r.local_addr, r.bfd?)));
        let mut all: Vec<(IpAddr, Option<IpAddr>, BfdReport)> = of_bgp.collect();
        for (path, report) in self.ctx.igpd.sessions() {
            if !all
                .iter()
                .any(|a| (a.0, a.1) == (path.remote, Some(path.local)))
            {
                all.push((path.remote, Some(path.local), report));
            }
        }
        for (addr, local, b) in &all {
            let (addr, shown) = (*addr, scope::show(&addr.to_string()).into_owned());
            // Where our end is: the interface with that address.
            let on = interfaces.iter().find(|i| {
                let ours = |(a, _): &(IpAddr, u8)| Some(*a) == local.map(scope::raw);
                i.addresses.iter().any(ours)
            });
            let on = on.filter(|_| !b.multihop).map(|i| i.name.as_str());
            let wanted = args.address.is_none_or(|p| p.covers(addr))
                && args.interface.as_deref().is_none_or(|i| Some(i) == on)
                && args.ipv4.is_none_or(|v4| v4 == addr.is_ipv4())
                && args.direct.is_none_or(|d| d != b.multihop);
            let Some((s, since)) = b.session.as_ref().filter(|_| wanted) else {
                continue;
            };
            let since = self.ago(*since, self.usual.protocol.as_ref());
            let detect = s.detection_time.unwrap_or_default();
            let on = on.unwrap_or("---");
            if !args.verbose {
                let text = format!(
                    "{shown:<25} {on:<10} {:<10} {since:<12}  {:>7}  {:>7}",
                    s.state.to_string(),
                    seconds(s.tx_interval),
                    seconds(detect)
                );
                out.line(code::BFD, &text)?;
                continue;
            }
            in_full((&shown, on, &since), (b.multihop, s), out)?;
            out.line(code::BFD, "")?;
        }
        Ok(nothing())
    }

    pub(super) fn labels(&self, out: &mut dyn Out) -> Done {
        let v = self.view()?;
        if v.config.mpls.is_none() {
            let text = "No MPLS domain defined".to_owned();
            return Err(Failed::Said(code::PARSE_ERROR, text));
        }
        out.line(
            code::MPLS,
            &format!(
                "{:<11} {:>8} {:>8} {:>8} {:>8}",
                "MPLS range", "Start", "Length", "Pools", "Labels"
            ),
        )?;
        if let Some(m) = &v.config.mpls {
            let (first, last) = (m.first.to_u32(), m.last.to_u32());
            let next_hops = control::rib_next_hops(self.ctx).get()?;
            let used = next_hops.next_hops.iter().filter(|n| n.label.is_some());
            let text = format!(
                "{:<11} {first:>8} {:>8} {:>8} {:>8}",
                "dynamic",
                last - first + 1,
                1,
                used.count()
            );
            out.line(code::MPLS, &text)?;
        }
        Ok(nothing())
    }
}

#[cfg(test)]
mod tests {
    use super::size;

    #[test]
    fn sizes_have_four_digits_at_the_most() {
        for (n, shown) in [
            (0, "   0.0  B"),
            (9_999, "9999.0  B"),
            (10_240, "  10.0 kB"),
            (658_505_728, " 628.0 MB"),
        ] {
            assert_eq!(size(n), shown);
        }
    }
}
