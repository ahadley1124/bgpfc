//! The tables of `show route`, by the names that a file in BIRD's language gives them, and what
//! those with the ROAs have in them.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use bgpfc_birdc::attribute;
use bgpfc_birdc::command::{Destination, ShowRoute, Stats, Tables};
use bgpfc_birdc::reply::{Out, code};
use bgpfc_config::Config;
use bgpfc_config::bird::{Providers, Settings, net_word, object};
use bgpfc_filter::Filter;
use bgpfc_filter::value::Net;
use bgpfc_policy::bird;
use bgpfc_rpki::Vrp;
use bgpfc_rtr::client::Status as RtrStatus;
use bgpfc_wire::types::AddressFamily;

use super::coordinator::View;
use super::protocols::{channel, word};
use super::route::Counts;
use super::{Failed, Session};
use crate::control;

/// No table has what was asked for.
pub(super) const NO_TABLES: &str = "No valid tables";

/// What a table has in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Holds {
    /// The routes of a family.
    Routes(AddressFamily),
    /// ROAs, for IPv6 or for IPv4.
    Roas(bool),
    /// ASPA records.
    Aspas,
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
    let (kind, assumed) = (word(family), channel(family).1);
    let settings = config.bird.as_deref();
    let used = settings.and_then(|s| used(s, &kind)).map(str::to_owned);
    used.unwrap_or(assumed)
}

/// The one table that channels of `kind` are to, or the main one of several.
fn used<'a>(settings: &'a Settings, kind: &str) -> Option<&'a str> {
    let of_kind = |name: &&Arc<str>| {
        let table = settings.tables.iter().find(|t| t.0 == **name);
        table.is_some_and(|t| net_word(t.1) == kind)
    };
    settings.main.iter().find(of_kind).map(|t| &**t)
}

/// All tables that there are.
fn all(v: &View) -> Vec<Listed> {
    let config = &*v.config;
    let family_of = |kind: &str| {
        let known = AddressFamily::KNOWN.iter().map(|(f, _)| *f);
        let mut known = known.chain([AddressFamily::LABELS]);
        known.find(|f| word(*f) == kind)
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
    for (name, kind) in &settings.tables {
        let kind = net_word(*kind);
        let plane = v.plane_of(name);
        let is_used = plane > 0 || used(settings, kind) == Some(&**name);
        let holds = match (kind, family_of(kind)) {
            _ if !is_used => Holds::Nothing,
            ("roa4" | "roa6", _) => Holds::Roas(kind == "roa6"),
            ("aspa", _) => Holds::Aspas,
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
    let one = of.is_some() || r.protocol.is_some();
    let mut tables: Vec<Listed> = if let Some(kind) = of.and_then(|c| c.name.as_ref()) {
        // `ipv4-mpls` is a channel to a table for `ipv4`.
        let kind = kind.strip_suffix("-mpls").unwrap_or(kind);
        let is = |t: &Listed| matches!(t.holds, Holds::Routes(f) if word(f) == kind);
        all.into_iter().filter(is).collect()
    } else {
        match &r.tables {
            // Those of the protocol, among which the caller chooses.
            Tables::Usual if one && v.config.bird.is_some() => all,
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
            Holds::Roas(_) | Holds::Aspas => false,
            Holds::Nothing => t.kind == word(family),
        };
        if matches!(r.tables, Tables::These(_))
            && let Some(t) = tables.iter().find(|t| !fits(t))
        {
            let text = format!("Incompatible type of prefix/ip for table {}", t.name);
            return Err(Failed::Said(code::PARSE_ERROR, text));
        }
        tables.retain(fits);
    }
    if let Destination::Aspa(_) = r.to {
        if matches!(r.tables, Tables::These(_))
            && let Some(t) = tables.iter().find(|t| t.kind != "aspa")
        {
            let text = format!("Incompatible type of prefix/ip for table {}", t.name);
            return Err(Failed::Said(code::PARSE_ERROR, text));
        }
        tables.retain(|t| t.kind == "aspa");
    }
    if let Destination::Other(net) | Destination::ForOther(net) = &r.to {
        let kind = object(net).map_or_else(String::new, |(family, _)| word(family));
        if matches!(r.tables, Tables::These(_))
            && let Some(t) = tables.iter().find(|t| t.kind != kind)
        {
            let text = format!("Incompatible type of prefix/ip for table {}", t.name);
            return Err(Failed::Said(code::PARSE_ERROR, text));
        }
        tables.retain(|t| t.kind == kind);
    }
    if tables.is_empty() {
        return Err(Failed::Said(code::PARSE_ERROR, NO_TABLES.to_owned()));
    }
    Ok(tables)
}

/// Records of the RPKI and the protocol that they are from.
struct Source<T> {
    protocol: Arc<str>,
    preference: u32,
    is_static: bool,
    since: String,
    records: Vec<T>,
}

/// How many records there are of a protocol and channel, and how many of them are the first of
/// their network.
pub(super) type RecordCounts = HashMap<(Arc<str>, &'static str), [usize; 2]>;

/// How the records of a table are shown.
struct Look<T> {
    /// Whether two are of one network.
    same: fn(&T, &T) -> bool,
    net: fn(&T) -> String,
    /// What it has with `all` besides what each has.
    more: fn(&T) -> Option<String>,
    /// As filters have it.
    seen: fn(&T) -> Net,
}

const ROAS: Look<Vrp> = Look {
    same: |a, b| a == b,
    net: |v| roa(*v),
    more: |_| None,
    seen: |v| Net::Roa(v.prefix(), v.max_len(), v.asn().0),
};

const ASPAS: Look<Providers> = Look {
    same: |a, b| a.0 == b.0,
    net: |a| a.0.to_string(),
    more: |(_, providers)| {
        let mut all: Vec<String> = providers.iter().map(ToString::to_string).collect();
        if all.is_empty() {
            all.push("0".to_owned());
        }
        Some(attribute::lines("aspa_providers", &all.join(" ")).join("\n"))
    },
    seen: |a| Net::Aspa(a.0),
};

impl Session<'_> {
    /// The records of each protocol: `own` are those of the file, and `of_cache` has
    /// those of a cache.
    fn records<T: Ord + Clone>(
        &self,
        settings: &Settings,
        own: impl Iterator<Item = (Arc<str>, Vec<T>)>,
        of_cache: impl Fn(&RtrStatus) -> Option<Vec<T>>,
    ) -> Vec<Source<T>> {
        let preference = |name: &str| {
            let p = settings.protocols.iter().find(|p| *p.name == *name);
            let c = p.and_then(|p| p.channels.first());
            c.map_or(100, |c| c.preference)
        };
        let of_file = |(name, records): (Arc<str>, Vec<T>)| Source {
            preference: preference(&name),
            protocol: name,
            is_static: true,
            since: String::new(),
            records,
        };
        let mut found: Vec<Source<T>> = own.map(of_file).collect();
        let status = control::rpki_report(self.ctx).ok().and_then(|r| r.status);
        if let Some(status) = status
            && let Some(records) = of_cache(&status)
        {
            let name = cache_name(settings, &status);
            let ago = status.last_commit.map_or_default(|t| t.elapsed());
            found.push(Source {
                preference: preference(&name),
                protocol: name,
                is_static: false,
                since: self.ago(ago, self.usual.route.as_ref()),
                records,
            });
        }
        for s in &mut found {
            s.records.sort_unstable();
            s.records.dedup();
        }
        found
    }

    /// How many records each protocol that has any has for each of its channels, and how many
    /// that none before it has.
    pub(super) fn record_counts(&self, config: &Config) -> RecordCounts {
        let mut counts = RecordCounts::new();
        let Some(settings) = config.bird.as_deref() else {
            return counts;
        };
        let word = |v: &Vrp| {
            let is_ipv6 = v.prefix().addr().is_ipv6();
            if is_ipv6 { "roa6" } else { "roa4" }
        };
        let mut seen = HashSet::new();
        for (name, vrps) in &settings.roas {
            for v in vrps {
                let n = counts.entry((Arc::clone(name), word(v))).or_default();
                n[0] += 1;
                n[1] += usize::from(seen.insert(*v));
            }
        }
        let mut seen = HashSet::new();
        for (name, aspas) in &settings.aspas {
            let first = aspas.iter().filter(|a| seen.insert(a.0)).count();
            counts.insert((Arc::clone(name), "aspa"), [aspas.len(), first]);
        }
        let status = control::rpki_report(self.ctx).ok().and_then(|r| r.status);
        if let Some(status) = status.filter(|s| s.vrps.is_some()) {
            let name = cache_name(settings, &status);
            let aspas = status.aspas.as_ref().map_or(0, |a| a.len());
            for (word, n) in [
                ("roa4", status.vrps_ipv4),
                ("roa6", status.vrps_ipv6),
                ("aspa", aspas),
            ] {
                counts.insert((Arc::clone(&name), word), [n, n]);
            }
        }
        counts
    }

    /// How many records of a kind a cache has, each of a network of its own, if that is all that
    /// `r` asks for and nobody else has any.
    ///
    /// Time: O(p), p the protocols; and O(n), n the records, where maximum lengths do not count.
    fn count_of_cache(
        &self,
        (r, holds): (&ShowRoute, Holds),
        settings: &Settings,
    ) -> Option<usize> {
        let is_all = matches!(r.to, Destination::All) && r.filter.is_none() && r.protocol.is_none();
        let own = match holds {
            Holds::Aspas => !settings.aspas.is_empty(),
            _ => settings.roas.iter().any(|(_, vrps)| !vrps.is_empty()),
        };
        if r.stats != Stats::CountOnly || !is_all || own {
            return None;
        }
        let status = control::rpki_report(self.ctx).ok()?.status?;
        Some(match holds {
            Holds::Aspas => status.aspas.as_ref()?.len(),
            Holds::Roas(true) => status.vrps.as_ref()?.counts().1,
            Holds::Roas(false) => status.vrps.as_ref()?.counts().0,
            _ => return None,
        })
    }

    /// The table with the ROAs for IPv6 or IPv4, or with the ASPA records. `name` writes the
    /// line with its name, if there is to be one.
    pub(super) fn record_table(
        &self,
        (r, config, holds): (&ShowRoute, &Config, Holds),
        started: &str,
        name: &mut dyn FnMut(&mut dyn Out) -> std::io::Result<()>,
        out: &mut dyn Out,
    ) -> Result<Counts, Failed> {
        let Some(settings) = config.bird.as_deref() else {
            return Ok(Counts::default());
        };
        if r.exports.is_some() || r.channel_table.is_some() || r.filtered {
            return Ok(Counts::default());
        }
        if let Some(n) = self.count_of_cache((r, holds), settings) {
            return Ok(Counts {
                shown: n,
                routes: n,
                networks: n,
            });
        }
        let filter = r.filter.as_ref().map(|f| (f, self.validity()));
        let filter = filter.as_ref();
        if holds == Holds::Aspas {
            let own = settings.aspas.iter().cloned();
            let sources = self.records(settings, own, |s| {
                let of = |a: bgpfc_rpki::Aspa| {
                    let providers = a.providers().iter().map(|p| p.0).collect();
                    (a.customer().0, providers)
                };
                Some(s.aspas.as_ref()?.iter().map(of).collect())
            });
            let mut sources = sources;
            if let Destination::Aspa(n) = r.to {
                for s in &mut sources {
                    s.records.retain(|a| a.0 == n);
                }
            }
            return show_records(&sources, (&ASPAS, filter), r, started, name, out);
        }
        let is_asked = |v: &Vrp| Holds::Roas(v.prefix().addr().is_ipv6()) == holds;
        let own = settings.roas.iter().map(|(name, vrps)| {
            let vrps = vrps.iter().copied().filter(is_asked).collect();
            (Arc::clone(name), vrps)
        });
        let sources = self.records(settings, own, |s| {
            Some(s.vrps.as_ref()?.in_effect().filter(is_asked).collect())
        });
        show_records(&sources, (&ROAS, filter), r, started, name, out)
    }
}

/// The protocol of the cache that is in use.
fn cache_name(settings: &Settings, status: &RtrStatus) -> Arc<str> {
    let mut caches = settings.protocols.iter().filter(|p| p.kind == "RPKI");
    let at = usize::try_from(status.cache.preference).unwrap_or(0);
    caches
        .nth(at)
        .map_or_else(|| "rpki1".into(), |p| Arc::clone(&p.name))
}

fn show_records<T: Ord>(
    sources: &[Source<T>],
    (look, filter): (&Look<T>, Option<&(&Arc<Filter>, bird::Records)>),
    r: &ShowRoute,
    started: &str,
    name: &mut dyn FnMut(&mut dyn Out) -> std::io::Result<()>,
    out: &mut dyn Out,
) -> Result<Counts, Failed> {
    let mut counts = Counts::default();
    let each = sources
        .iter()
        .flat_map(|s| s.records.iter().map(move |v| (v, s)));
    let mut all: Vec<(&T, &Source<T>)> = each.collect();
    // Those of one network stay in the order of the protocols.
    all.sort_by(|a, b| {
        if (look.same)(a.0, b.0) {
            Ordering::Equal
        } else {
            a.0.cmp(b.0)
        }
    });
    let (mut last, mut shown) = (None, None);
    for (record, s) in all {
        let is_new = last.is_none_or(|l| !(look.same)(l, record));
        last = Some(record);
        if !is_new && r.primary {
            continue;
        }
        counts.routes += 1;
        counts.networks += usize::from(is_new);
        if r.protocol.as_ref().is_some_and(|p| *s.protocol != **p) {
            continue;
        }
        let wants = |(f, records): &(&Arc<Filter>, bird::Records)| {
            let of = (&s.protocol, s.preference);
            bird::shows_record(f, (look.seen)(record), of, s.is_static, records)
        };
        if !filter.is_none_or(wants) {
            continue;
        }
        counts.shown += 1;
        if r.stats == Stats::CountOnly {
            continue;
        }
        name(out)?;
        let is_first = shown.is_none_or(|l| !(look.same)(l, record));
        shown = Some(record);
        let net = if is_first {
            (look.net)(record)
        } else {
            String::new()
        };
        let since = if s.is_static { started } else { &s.since };
        let best = if is_new { " *" } else { "" };
        let line = format!(
            "{net:<20}  [{} {since}]{best} ({})",
            s.protocol, s.preference
        );
        out.line(code::ROUTE, &line)?;
        if r.verbose {
            let source = if s.is_static { "static" } else { "RPKI" };
            let mut more = format!("\tpreference: {}\n\tsource: {source}", s.preference);
            if let Some(m) = (look.more)(record) {
                more.push('\n');
                more.push_str(&m);
            }
            more.push_str("\n\tInternal route handling values: 0L 0G 0S id 0");
            out.line(code::ATTRIBUTE, &more)?;
        }
    }
    Ok(counts)
}

/// As BIRD writes it.
pub(super) fn roa(v: Vrp) -> String {
    format!("{}-{} AS{}", v.prefix(), v.max_len(), v.asn().0)
}
