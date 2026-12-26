//! Several tables for one kind of routes, and the `pipe` protocols between them.
//!
//! bgpfcd has one table for each kind. A file with more is run as one configuration for each
//! further table beside the main one, a plane: with what has this table for its routes, and
//! with what comes to it through pipes. A pipe hands on every route of a table, not only the
//! best, and a route stays that of the protocol it is from. So what comes through one is as if
//! that protocol gave its routes to this table as well, through its own filter and then through
//! the pipe's.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use bgpfc_filter::At;
use bgpfc_filter::tree::{Does, Statement};
use bgpfc_filter::value::glob;

use super::super::others::Learn;
use super::super::read::{Channel, File, Kind, LimitAction, Protocol, Through};
use super::{labels, made};

/// How many further tables there may be: each has threads of its own.
const MOST: usize = 999;

/// The kinds of tables that there may be more than one of: `ipv4` and `ipv6`.
const KINDS: [u8; 2] = [1, 2];

/// Those that every table goes by: `roa4`, `roa6` and `aspa`.
const EVERYWHERE: [u8; 3] = [5, 6, 12];

/// A file as one of its tables sees it.
pub(super) struct Plane {
    /// The table; empty for the main one, which is that of every kind.
    pub(super) table: Arc<str>,
    pub(super) file: File,
}

/// What is wrong with a file, and where.
type Wrong = (At, String);

/// The main table of each kind that is used, and a file for them and for each other table, if
/// there are any.
type Split = (Vec<Arc<str>>, Option<Vec<Plane>>);

/// One direction of a pipe.
struct Way<'f> {
    from: &'f str,
    to: &'f str,
    through: &'f Through,
}

struct Tables<'f> {
    file: &'f File,
    /// The kind of each table.
    kinds: HashMap<&'f str, u8>,
    /// The main table of each kind.
    main: Vec<Arc<str>>,
    ways: Vec<Way<'f>>,
    /// Those that end at a table, by their places in `ways`.
    into: HashMap<&'f str, Vec<usize>>,
    /// The tables that some way begins at.
    leading: HashSet<&'f str>,
    wrong: Vec<Wrong>,
}

/// How routes of a table come to another.
struct Route<'f> {
    /// The filters on the way, in order.
    through: Vec<&'f Through>,
    /// The tables on it, the last one first.
    tables: Vec<&'f str>,
}

/// The ways from every table there is one from to some tables.
struct Routes<'f> {
    from: HashMap<&'f str, Route<'f>>,
    /// The tables from which there is a second one.
    twice: HashSet<&'f str>,
}

impl File {
    /// The table of a channel: without a name, the first of its kind.
    pub(super) fn table_of(&self, c: &Channel) -> Arc<str> {
        if let Some(t) = &c.table {
            return Arc::clone(t);
        }
        let kind = c.name.split(' ').next().and_then(super::super::read::net);
        let found = self.tables.iter().find(|t| Some(t.kind) == kind);
        found.map_or_else(|| "".into(), |t| Arc::clone(&t.name))
    }
}

/// What `file` is for each of its tables, the main ones first; `None` if it has one of each kind,
/// and is run as it is.
///
/// # Errors
/// What of it has no such form.
pub(super) fn split(file: &File, running: &[Arc<str>]) -> Result<Split, Vec<Wrong>> {
    let mut t = Tables {
        file,
        kinds: file.tables.iter().map(|t| (&*t.name, t.kind)).collect(),
        main: Vec::new(),
        ways: Vec::new(),
        into: HashMap::new(),
        leading: HashSet::new(),
        wrong: Vec::new(),
    };
    let others = t.used(running);
    if !t.wrong.is_empty() {
        return Err(t.wrong);
    }
    if others.is_empty() {
        return Ok((t.main, None));
    }
    if others.len() > MOST {
        let text = format!("bgpfcd has {MOST} further tables at most");
        return Err(vec![(others[MOST].1.clone(), text)]);
    }
    t.watched(&others);
    for (i, w) in t.ways.iter().enumerate() {
        t.into.entry(w.to).or_default().push(i);
        t.leading.insert(w.from);
    }
    let main = t.main.clone();
    let mut planes = vec![Plane {
        table: "".into(),
        file: t.seen_from(&main, true),
    }];
    for (table, _) in &others {
        planes.push(Plane {
            table: Arc::clone(table),
            file: t.seen_from(std::slice::from_ref(table), false),
        });
    }
    if t.wrong.is_empty() {
        Ok((main, Some(planes)))
    } else {
        Err(t.wrong)
    }
}

impl<'f> Tables<'f> {
    fn protocols(&self) -> impl Iterator<Item = &'f Protocol> + use<'f> {
        self.file.protocols.iter().filter(|p| !p.is_template)
    }

    /// The tables that are not the main one of their kind, each with where it is used first.
    /// Fills in those and the ways between all. The ones that are main in `running` stay so while
    /// they are there, used or not: what goes on in the others is not to move.
    fn used(&mut self, running: &[Arc<str>]) -> Vec<(Arc<str>, At)> {
        let mut used: Vec<(Arc<str>, At)> = Vec::new();
        let mut add = |name: Arc<str>, at: &At| {
            if !used.iter().any(|u| u.0 == name) {
                used.push((name, at.clone()));
            }
        };
        for p in self.protocols() {
            for c in &p.channels {
                add(self.file.table_of(c), &c.at);
            }
            let Kind::Pipe(pipe) = &p.kind else { continue };
            // invariant: the reader wants both.
            let (Some(from), Some(to)) = (&pipe.table, &pipe.peer) else {
                continue;
            };
            for (from, to, through) in [(from, to, &pipe.export), (to, from, &pipe.import)] {
                add(Arc::clone(from), &p.at);
                if !p.disabled && *through != Through::None {
                    self.ways.push(Way { from, to, through });
                }
            }
        }
        let mut others = Vec::new();
        // The table that is there without being defined is the main one if anything has it.
        let first = |name: &Arc<str>| self.file.tables.iter().position(|t| t.name == *name);
        used.sort_by_key(|(name, _)| first(name));
        for name in running {
            let kind = self.kind_of(name);
            if KINDS.contains(&kind) && used.iter().any(|(n, _)| self.kind_of(n) == kind) {
                self.main.push(Arc::clone(name));
                used.retain(|(n, _)| n != name);
            }
        }
        let of = self.vrf_of_main(&used);
        for (name, at) in used {
            let kind = self.kind_of(&name);
            match self.main.iter().find(|m| self.kind_of(m) == kind) {
                None if KINDS.contains(&kind) && self.vrf_of(&name) != of => {
                    others.push((name, at));
                }
                None => self.main.push(name),
                Some(_) if KINDS.contains(&kind) => others.push((name, at)),
                Some(m) => {
                    let text = format!(
                        "bgpfcd has one table for each kind of routes but IPv4 and IPv6 ones, and \
                         here are `{m}` and `{name}`"
                    );
                    self.wrong.push((at, text));
                }
            }
        }
        others
    }

    /// The VRF that the main tables are of: that of those there are already, else none if some
    /// table in `used` is of none, else that of the first.
    fn vrf_of_main(&self, used: &[(Arc<str>, At)]) -> Option<&'f str> {
        let is_of_ip = |n: &&Arc<str>| KINDS.contains(&self.kind_of(n));
        if let Some(main) = self.main.iter().find(is_of_ip) {
            return self.vrf_of(main);
        }
        let mut all = used.iter().map(|u| &u.0).filter(is_of_ip);
        let first = self.vrf_of(all.next()?)?;
        let one_has_none = all.any(|n| self.vrf_of(n).is_none());
        (!one_has_none).then_some(first)
    }

    /// The VRF of the protocols that have their routes in `table`.
    ///
    /// Time: O(p), p the protocols.
    fn vrf_of(&self, table: &str) -> Option<&'f str> {
        let mut its = self.protocols().filter(|p| {
            let mut channels = p.channels.iter();
            p.vrf.is_some() && channels.any(|c| *self.file.table_of(c) == *table)
        });
        its.next()?.vrf.as_deref()
    }

    /// Refuse what watches routes and would not see those of `others`.
    fn watched(&mut self, others: &[(Arc<str>, At)]) {
        let is_other = |name: &str| others.iter().any(|(o, _)| **o == *name);
        for p in self.protocols().filter(|p| !p.disabled) {
            let text = match &p.kind {
                Kind::Mrt(m) => {
                    let pattern = m.table.as_deref().unwrap_or("*");
                    let is_meant = |(o, _): &&(Arc<str>, At)| glob(pattern, o);
                    let Some((o, _)) = others.iter().find(is_meant) else {
                        continue;
                    };
                    format!("bgpfcd dumps the main tables alone, and not `{o}`")
                }
                Kind::Bmp(_) => {
                    let of_bgp = self.protocols().filter(|p| matches!(p.kind, Kind::Bgp(_)));
                    let mut all = of_bgp.flat_map(|p| &p.channels);
                    if !all.any(|c| is_other(&self.file.table_of(c))) {
                        continue;
                    }
                    "bgpfcd tells BMP stations of neighbors with the main tables alone".to_owned()
                }
                _ => continue,
            };
            self.wrong.push((p.at.clone(), text));
        }
    }

    fn kind_of(&self, table: &str) -> u8 {
        self.kinds.get(table).copied().unwrap_or(0)
    }

    /// The ways to the tables `to` from all others.
    ///
    /// Time: O(n d), n the pipes, d how many follow each other.
    fn routes_to(&self, to: &[Arc<str>]) -> Routes<'f> {
        let mut found = Routes {
            from: HashMap::new(),
            twice: HashSet::new(),
        };
        let mut open: VecDeque<&'f str> = VecDeque::new();
        for (name, _) in self
            .kinds
            .iter()
            .filter(|(n, _)| to.iter().any(|t| **t == ***n))
        {
            let here = Route {
                through: Vec::new(),
                tables: vec![name],
            };
            found.from.insert(name, here);
            open.push_back(name);
        }
        // Backwards, from where they end.
        while let Some(here) = open.pop_front() {
            for w in self.into.get(here).into_iter().flatten() {
                let w = &self.ways[*w];
                let next = &found.from[here];
                // What was in a table before does not go on from there again.
                if next.tables.contains(&w.from) {
                    continue;
                }
                let on = Route {
                    through: std::iter::once(w.through)
                        .chain(next.through.iter().copied())
                        .collect(),
                    tables: next.tables.iter().copied().chain([w.from]).collect(),
                };
                match found.from.entry(w.from) {
                    Entry::Occupied(_) => {
                        found.twice.insert(w.from);
                    }
                    Entry::Vacant(v) => {
                        v.insert(on);
                        open.push_back(w.from);
                    }
                }
            }
        }
        found
    }

    /// The filters on the way of routes from the table `from`, if there is one among `routes`.
    fn way(&mut self, from: &Arc<str>, routes: &Routes<'f>, at: &At) -> Option<Vec<&'f Through>> {
        let found = routes.from.get(&**from)?;
        if found.tables.iter().any(|t| routes.twice.contains(t)) {
            let to = found.tables[0];
            let text = format!(
                "routes of `{from}` have two ways through pipes to `{to}`: BIRD takes them from \
                 whichever comes first"
            );
            if !self.wrong.iter().any(|w| w.1 == text) {
                self.wrong.push((at.clone(), text));
            }
        }
        Some(found.through.clone())
    }

    /// The file for the tables `to`, which are the main ones if `is_main`. Protocols that have
    /// nothing to do with them stay, disabled, so that each keeps its place.
    fn seen_from(&mut self, to: &[Arc<str>], is_main: bool) -> File {
        let mut file = self.file.clone();
        let routes = self.routes_to(to);
        for p in &mut file.protocols {
            if p.is_template {
                continue;
            }
            self.protocol(p, (to, &routes), is_main);
        }
        file
    }

    fn protocol(
        &mut self,
        p: &mut Protocol,
        (to, routes): (&[Arc<str>], &Routes<'f>),
        is_main: bool,
    ) {
        let is_bgp = matches!(p.kind, Kind::Bgp(_));
        let is_l3vpn = matches!(p.kind, Kind::L3vpn(_));
        match &p.kind {
            Kind::Pipe(_) => p.disabled = true,
            Kind::Mrt(_) | Kind::Bmp(_) if !is_main => p.disabled = true,
            _ => {}
        }
        let mut channels = Vec::with_capacity(p.channels.len());
        for mut c in std::mem::take(&mut p.channels) {
            let from = self.file.table_of(&c);
            if to.contains(&from) {
                channels.push(c);
                continue;
            }
            if is_l3vpn {
                // Each end is for its table, but where its routes go on.
                if self.way(&from, routes, &c.at.clone()).is_some() {
                    c.elsewhere = Some(true);
                    channels.push(c);
                }
                continue;
            }
            if !KINDS.contains(&self.kind_of(&from)) {
                // The caches and their ROAs are the same for all; other routes are in the main
                // tables.
                p.disabled |= !is_bgp && !EVERYWHERE.contains(&self.kind_of(&from));
                if !is_bgp {
                    channels.push(c);
                }
                continue;
            }
            let way = if p.disabled && !is_bgp {
                None
            } else {
                let at = c.at.clone();
                self.way(&from, routes, &at)
            };
            self.goes_on(p, &c);
            match way {
                Some(way) => {
                    c.import = Some(after(c.import.as_ref(), &way));
                    c.elsewhere = Some(true);
                    c.pipes = way.len();
                }
                None if is_bgp && !is_main => continue,
                // The session has it all the same.
                None => {
                    c.import = Some(Through::None);
                    c.elsewhere = Some(false);
                }
            }
            c.export = Some(Through::None);
            c.export_in = None;
            // The session is the main one's.
            if !is_main {
                c.keep_filtered = false;
                (c.receive_limit, c.import_limit, c.export_limit) = (None, None, None);
            }
            channels.push(c);
        }
        // One of whose channels none leads here has nothing to do with it.
        let is_far = |c: &Channel| c.elsewhere == Some(false);
        p.disabled |= !is_bgp && !channels.is_empty() && channels.iter().all(is_far);
        p.channels = channels;
    }

    /// Refuse what of the protocol `p`, whose channel `c` is of another table than some, would not
    /// be the same.
    fn goes_on(&mut self, p: &Protocol, c: &Channel) {
        let from = self.file.table_of(c);
        let leads_on = self.leading.contains(&*from);
        let blocks = [c.receive_limit, c.import_limit].into_iter().flatten();
        let blocks = blocks.map(|l| l.action).any(|a| a == LimitAction::Block);
        let text = if leads_on && blocks {
            "bgpfcd has no `action block` for routes that go on through a `pipe`"
        } else if self.main.contains(&from) {
            return;
        } else if labels::giving(p).is_some() && c.name != "ipv4" && c.name != "ipv6"
            || matches!(p.kind, Kind::Static(_)) && labels::giving(p).is_some()
        {
            "bgpfcd gives the routes of the main tables labels alone"
        } else if matches!(p.kind, Kind::Ospf(_)) {
            "bgpfcd has OSPF in the main table alone"
        } else if matches!(p.kind, Kind::Rip(_)) {
            "bgpfcd has RIP in the main table alone"
        } else if matches!(p.kind, Kind::Radv(_)) {
            "bgpfcd has RAdv in the main table alone"
        } else if matches!(p.kind, Kind::Babel(_)) {
            "bgpfcd has Babel in the main tables alone"
        } else if matches!(&p.kind, Kind::Kernel(k) if k.learn != Learn::None) {
            "bgpfcd has `learn` for the main table alone"
        } else {
            return;
        };
        let wrong = (c.at.clone(), text.to_owned());
        if !self.wrong.contains(&wrong) {
            self.wrong.push(wrong);
        }
    }
}

/// `import`, and then all of `way`. What ran for another table before prints nothing here.
fn after(import: Option<&Through>, way: &[&Through]) -> Through {
    let all = import.into_iter().chain(way.iter().copied());
    let last = all.clone().count() - 1;
    let mut steps: Vec<Statement> = Vec::new();
    for (i, t) in all.enumerate() {
        match t {
            Through::All => {}
            Through::None => return Through::None,
            Through::Filter(f) => steps.push(Statement {
                line: 0,
                does: Does::Through(Arc::clone(f), i < last),
            }),
        }
    }
    if steps.is_empty() {
        return Through::All;
    }
    steps.push(Statement {
        line: 0,
        does: Does::Accept,
    });
    Through::Filter(made(steps, 0))
}
