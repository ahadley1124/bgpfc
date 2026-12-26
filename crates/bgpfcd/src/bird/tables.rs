//! The tables of `show route`, by the names that a file in BIRD's language gives them, and what
//! those with the ROAs have in them.

use std::collections::HashSet;
use std::sync::Arc;

use bgpfc_birdc::command::{Destination, ShowRoute, Stats, Tables};
use bgpfc_birdc::reply::{Out, code};
use bgpfc_config::Config;
use bgpfc_config::bird::{Settings, net_word};
use bgpfc_rpki::Vrp;
use bgpfc_wire::types::AddressFamily;

use super::coordinator::View;
use super::protocols::channel;
use super::route::Counts;
use super::{Failed, Session};
use crate::control;

/// What a table has in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Holds {
    /// The routes of a family.
    Routes(AddressFamily),
    /// ROAs, for IPv6 or for IPv4.
    Roas(bool),
    /// Nothing: no protocol has a channel to it.
    Nothing,
}

/// A table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Listed {
    pub(super) name: String,
    pub(super) holds: Holds,
    /// The plane that it is, or 0 for a main one.
    pub(super) plane: usize,
    /// Which routes could be there, by the word for them.
    kind: &'static str,
    /// Whether it is shown without being asked for.
    is_usual: bool,
}

/// The table that `family` has with `config`.
pub(super) fn name_of(config: &Config, family: AddressFamily) -> String {
    let (kind, assumed) = channel(family);
    let settings = config.bird.as_deref();
    let used = settings.and_then(|s| used(s, &kind)).map(str::to_owned);
    used.unwrap_or(assumed)
}

/// The one table that channels of `kind` are to, or the main one of several: the first in the
/// file, after the ones that are always there.
fn used<'a>(settings: &'a Settings, kind: &str) -> Option<&'a str> {
    let of_kind = |name: &str| {
        let is_it = |t: &&(Arc<str>, u8)| *t.0 == *name;
        let table = settings.tables.iter().find(is_it);
        table.is_some_and(|t| net_word(t.1) == kind)
    };
    let channels = settings.protocols.iter().flat_map(|p| &p.channels);
    let pipes = settings.protocols.iter().filter_map(|p| p.pipe.as_ref());
    let used: HashSet<&str> = (channels.map(|c| &*c.table))
        .chain(pipes.flat_map(|p| [&*p.table, &*p.peer]))
        .collect();
    let mut all = settings.tables.iter().map(|t| &*t.0);
    all.find(|t| used.contains(t) && of_kind(t))
}

/// All tables: those that the file declares, and then those that are always there.
fn all(v: &View) -> Vec<Listed> {
    let config = &*v.config;
    let family_of = |kind: &str| {
        let mut known = AddressFamily::KNOWN.iter();
        known.find(|(f, _)| channel(*f).0 == kind).map(|(f, _)| *f)
    };
    let Some(settings) = config.bird.as_deref() else {
        let mut families = vec![AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST];
        families.extend(config.neighbor_blocks().flat_map(|n| n.families.clone()));
        families.sort();
        families.dedup();
        let one = |f: AddressFamily| Listed {
            name: channel(f).1,
            holds: Holds::Routes(f),
            plane: 0,
            kind: "",
            is_usual: f.is_unicast(),
        };
        return families.into_iter().map(one).collect();
    };
    let mut found: Vec<Listed> = Vec::new();
    let always = |name: &str| name == "master4" || name == "master6";
    let mut listed: Vec<&(Arc<str>, u8)> = settings.tables.iter().collect();
    listed.sort_by_key(|t| always(&t.0));
    for (name, kind) in listed {
        let kind = net_word(*kind);
        let plane = v.plane_of(name);
        let is_used = plane > 0 || used(settings, kind) == Some(&**name);
        let holds = match (kind, family_of(kind)) {
            _ if !is_used => Holds::Nothing,
            ("roa4" | "roa6", _) => Holds::Roas(kind == "roa6"),
            (_, Some(family)) => Holds::Routes(family),
            _ => Holds::Nothing,
        };
        let has_usual = matches!(kind, "ipv4" | "ipv6") || found.iter().any(|t| t.kind == kind);
        found.push(Listed {
            name: name.to_string(),
            holds,
            plane,
            kind,
            is_usual: always(name) || !has_usual,
        });
    }
    found
}

/// The tables that `r` asks for.
pub(super) fn asked(r: &ShowRoute, v: &View) -> Result<Vec<Listed>, Failed> {
    let all = all(v);
    let of = (r.exports.as_ref().map(|e| &e.1)).or(r.channel_table.as_ref().map(|t| &t.1));
    let mut tables: Vec<Listed> = if let Some(kind) = of.and_then(|c| c.name.as_ref()) {
        let is = |t: &Listed| matches!(t.holds, Holds::Routes(f) if channel(f).0 == *kind);
        all.into_iter().filter(is).collect()
    } else {
        match &r.tables {
            // Those of the protocol, among which the caller chooses.
            Tables::Usual if of.is_some() && v.config.bird.is_some() => all,
            Tables::Usual => {
                let mut usual: Vec<Listed> = all.into_iter().filter(|t| t.is_usual).collect();
                // By kind, as BIRD numbers them.
                usual.sort_by_key(|t| (1..=u8::MAX).find(|k| net_word(*k) == t.kind));
                usual
            }
            Tables::All => all,
            Tables::These(names) => {
                let find = |name: &String| {
                    let found = all.iter().find(|t| t.name == *name).cloned();
                    found.ok_or_else(|| {
                        let text = format!("syntax error, unexpected CF_SYM_UNDEFINED: {name}");
                        Failed::Said(code::PARSE_ERROR, text)
                    })
                };
                names.iter().map(find).collect::<Result<_, _>>()?
            }
        }
    };
    if let Destination::Net(p) | Destination::For(p) | Destination::In(p) = r.to {
        let family = p.family();
        let fits = |t: &Listed| match t.holds {
            Holds::Routes(f) => f == family,
            Holds::Roas(_) => false,
            Holds::Nothing => t.kind == channel(family).0,
        };
        if matches!(r.tables, Tables::These(_))
            && let Some(t) = tables.iter().find(|t| !fits(t))
        {
            let text = format!("Incompatible type of prefix/ip for table {}", t.name);
            return Err(Failed::Said(code::PARSE_ERROR, text));
        }
        tables.retain(fits);
    }
    if tables.is_empty() {
        let text = "No valid tables".to_owned();
        return Err(Failed::Said(code::PARSE_ERROR, text));
    }
    Ok(tables)
}

/// ROAs and the protocol that they are from.
struct Source {
    protocol: Arc<str>,
    preference: u32,
    is_static: bool,
    since: String,
    vrps: Vec<Vrp>,
}

impl Session<'_> {
    /// The ROAs, for IPv6 or IPv4, of each protocol, or of one.
    fn roas(&self, config: &Config, of_v6: bool, only: Option<&str>) -> Vec<Source> {
        let Some(settings) = config.bird.as_deref() else {
            return Vec::new();
        };
        let preference = |name: &str| {
            let p = settings.protocols.iter().find(|p| *p.name == *name);
            let c = p.and_then(|p| p.channels.first());
            c.map_or(100, |c| c.preference)
        };
        let is_asked = |v: &Vrp| v.prefix().addr().is_ipv6() == of_v6;
        let mut found = Vec::new();
        for (name, vrps) in &settings.roas {
            found.push(Source {
                protocol: Arc::clone(name),
                preference: preference(name),
                is_static: true,
                since: String::new(),
                vrps: vrps.iter().copied().filter(is_asked).collect(),
            });
        }
        let status = control::rpki_report(self.ctx).ok().and_then(|r| r.status);
        if let Some(status) = status
            && let Some(set) = &status.vrps
        {
            let mut caches = settings.protocols.iter().filter(|p| p.kind == "RPKI");
            let at = usize::try_from(status.cache.preference).unwrap_or(0);
            let name = caches
                .nth(at)
                .map_or_else(|| "rpki1".into(), |p| Arc::clone(&p.name));
            let ago = status.last_commit.map(|t| t.elapsed()).unwrap_or_default();
            found.push(Source {
                preference: preference(&name),
                protocol: name,
                is_static: false,
                since: self.ago(ago, self.usual.route.as_ref()),
                vrps: set.iter().filter(is_asked).collect(),
            });
        }
        found.retain(|s| only.is_none_or(|n| *s.protocol == *n));
        for s in &mut found {
            s.vrps.sort_unstable();
            s.vrps.dedup();
        }
        found
    }

    /// The table with the ROAs for IPv6 or IPv4. `name` writes the line with its name, if there
    /// is to be one.
    pub(super) fn roa_table(
        &self,
        (r, config, of_v6): (&ShowRoute, &Config, bool),
        started: &str,
        name: &mut dyn FnMut(&mut dyn Out) -> std::io::Result<()>,
        out: &mut dyn Out,
    ) -> Result<Counts, Failed> {
        let mut counts = Counts::default();
        if r.exports.is_some() || r.channel_table.is_some() || r.filtered {
            return Ok(counts);
        }
        if r.filter.is_some() {
            let text = "bgpfcd has filters for routes to IP prefixes, and not for ROAs";
            return Err(Failed::Said(code::PARSE_ERROR, text.to_owned()));
        }
        let sources = self.roas(config, of_v6, r.protocol.as_deref());
        let one = |s: &'_ Source, at: usize| -> Vec<(Vrp, usize)> {
            s.vrps.iter().map(|v| (*v, at)).collect()
        };
        let each = sources.iter().enumerate().flat_map(|(at, s)| one(s, at));
        let mut all: Vec<(Vrp, usize)> = each.collect();
        all.sort_unstable();
        let mut last = None;
        for (vrp, at) in all {
            let s = &sources[at];
            let is_new = last != Some(vrp);
            last = Some(vrp);
            if !is_new && r.primary {
                continue;
            }
            counts.routes += 1;
            counts.shown += 1;
            counts.networks += usize::from(is_new);
            if r.stats == Stats::CountOnly {
                continue;
            }
            name(out)?;
            let net = if is_new { roa(vrp) } else { String::new() };
            let since = if s.is_static { started } else { &s.since };
            let best = if is_new { " *" } else { "" };
            let line = format!(
                "{net:<20}  [{} {since}]{best} ({})",
                s.protocol, s.preference
            );
            out.line(code::ROUTE, &line)?;
            if r.verbose {
                let source = if s.is_static { "static" } else { "RPKI" };
                let more = format!("\tpreference: {}\n\tsource: {source}", s.preference);
                out.line(code::ATTRIBUTE, &more)?;
            }
        }
        Ok(counts)
    }
}

/// As BIRD writes it.
pub(super) fn roa(v: Vrp) -> String {
    format!("{}-{} AS{}", v.prefix(), v.max_len(), v.asn().0)
}
