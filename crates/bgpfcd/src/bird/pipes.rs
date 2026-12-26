//! What the commands know of several tables of a kind: which table the routes of a protocol are
//! in first, and which `pipe` they came to another through.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};

use bgpfc_config::ast::FibMode;
use bgpfc_config::bird::{Protocol, Settings, ShownPipe};
use bgpfc_rib::PeerStats;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;

use super::coordinator::View;
use super::protocols::channel;
use super::{Failed, Session};
use crate::control::{self, Ctx};
use crate::messages::{PAGE, RouteReport, Which};

/// The table that the protocol `name` has for `family`.
pub(super) fn home<'a>(s: &'a Settings, name: &str, family: AddressFamily) -> Option<&'a Arc<str>> {
    let p = s.protocol(name)?;
    let kind = channel(family).0;
    // A protocol for tables of any kind has one channel for each at the most.
    let c = p.channels.iter().find(|c| *c.name == *kind)?;
    Some(&c.table)
}

/// The two tables of `pipe` that routes go from and to, for each direction that lets any through.
fn ways(pipe: &ShownPipe) -> impl Iterator<Item = (&Arc<str>, &Arc<str>)> {
    let out = (&*pipe.export != "REJECT").then_some((&pipe.table, &pipe.peer));
    let back = (&*pipe.import != "REJECT").then_some((&pipe.peer, &pipe.table));
    out.into_iter().chain(back)
}

/// The last pipe on the way of routes from the table `from` to `to`, of which there is one at the
/// most.
pub(super) fn last<'a>(s: &'a Settings, from: &str, to: &str) -> Option<&'a Protocol> {
    let pipes = || {
        let all = s.protocols.iter().filter(|p| !p.disabled);
        all.filter_map(|p| Some((p, p.pipe.as_ref()?)))
    };
    let mut open: VecDeque<(&str, Option<&Protocol>)> = VecDeque::from([(from, None)]);
    let mut seen = vec![from];
    while let Some((here, by)) = open.pop_front() {
        if here == to {
            return by;
        }
        for (p, pipe) in pipes() {
            for (a, b) in ways(pipe) {
                if **a == *here && !seen.contains(&&**b) {
                    seen.push(b);
                    open.push_back((b, Some(p)));
                }
            }
        }
    }
    None
}

/// The routes of a table by their destinations, which are asked for in order.
pub(super) struct Cursor {
    ctx: Ctx,
    family: AddressFamily,
    page: VecDeque<RouteReport>,
    /// The last destination that was asked for; `None` before the first.
    last: Option<Prefix>,
    is_last: bool,
}

impl Cursor {
    pub(super) fn new(ctx: Ctx, family: AddressFamily, after: Option<Prefix>) -> Cursor {
        Cursor {
            ctx,
            family,
            page: VecDeque::new(),
            last: after,
            is_last: false,
        }
    }

    /// Those to `prefix`, none being asked for before it any more.
    pub(super) fn at(&mut self, prefix: Prefix) -> Result<Vec<RouteReport>, Failed> {
        let mut found = Vec::new();
        loop {
            while self.page.front().is_some_and(|r| r.prefix < prefix) {
                self.page.pop_front();
            }
            while let Some(r) = self.page.pop_front_if(|r| r.prefix == prefix) {
                found.push(r);
            }
            // Pages end between destinations.
            if !self.page.is_empty() || !found.is_empty() || self.is_last {
                return Ok(found);
            }
            let page = control::rib_routes(&self.ctx, self.family, None, self.last, Which::Every);
            let page = page.get()?;
            self.is_last = page.len() < PAGE;
            self.last = page.last().map(|r| r.prefix).or(self.last);
            self.page = page.into();
        }
    }
}

impl Session<'_> {
    /// Where to ask for the routes of the plane `n`, 0 being the main tables.
    pub(super) fn plane(&self, n: usize) -> Ctx {
        let mut ctx = self.ctx.clone();
        let fibs = self.ctx.fibs.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(fib) = n.checked_sub(1).and_then(|n| fibs.get(n)) {
            (ctx.plane, ctx.fib) = (n, fib.clone());
        }
        ctx
    }

    /// What is counted for the neighbors, or for `only`: of each family in the table that its
    /// channel has.
    pub(super) fn counted(
        &self,
        v: &View,
        only: Option<IpAddr>,
    ) -> Result<HashMap<IpAddr, PeerStats>, Failed> {
        let main = control::rib_peers(self.ctx, only);
        let names: HashMap<IpAddr, String> = v.config.protocol_names().into_iter().collect();
        let settings = v.config.bird.as_deref().filter(|_| !v.planes.is_empty());
        let mut all: HashMap<IpAddr, PeerStats> = HashMap::new();
        all.extend(main.get()?.into_iter().map(|(p, s)| (p.addr, s)));
        let Some(settings) = settings else {
            return Ok(all);
        };
        let is_in = |peer: &IpAddr, table: Option<&Arc<str>>, family: &AddressFamily| {
            let own = names.get(peer).and_then(|n| home(settings, n, *family));
            match table {
                Some(table) => own == Some(table),
                None => own.is_none_or(|own| !v.planes.contains(own)),
            }
        };
        for (peer, s) in &mut all {
            for of in [
                &mut s.received,
                &mut s.held,
                &mut s.chosen,
                &mut s.advertised,
            ] {
                of.retain(|(f, _)| is_in(peer, None, f));
            }
        }
        for (i, table) in v.planes.iter().enumerate() {
            let ctx = self.plane(i + 1);
            for (p, theirs) in control::rib_peers(&ctx, only).get()? {
                let Some(s) = all.get_mut(&p.addr) else {
                    continue;
                };
                let both = [
                    (&mut s.received, theirs.received),
                    (&mut s.held, theirs.held),
                    (&mut s.chosen, theirs.chosen),
                    (&mut s.advertised, theirs.advertised),
                ];
                for (to, of) in both {
                    to.extend(
                        of.into_iter()
                            .filter(|(f, _)| is_in(&p.addr, Some(table), f)),
                    );
                }
                let its = theirs.over.into_iter();
                s.over
                    .extend(its.filter(|(f, _)| is_in(&p.addr, Some(table), f)));
            }
        }
        Ok(all)
    }

    /// How many routes `pipe` has brought to its first table, and how many to the second.
    pub(super) fn through(&self, v: &View, pipe: &Protocol) -> Result<[usize; 2], Failed> {
        let (Some(settings), Some(of)) = (v.config.bird.as_deref(), &pipe.pipe) else {
            return Ok([0; 2]);
        };
        let kind = settings.tables.iter().find(|t| t.0 == of.table);
        let family = match kind {
            Some((_, 2)) => AddressFamily::IPV6_UNICAST,
            _ => AddressFamily::IPV4_UNICAST,
        };
        let names: HashMap<IpAddr, String> = v.config.protocol_names().into_iter().collect();
        let mut both = [0; 2];
        for (count, table) in both.iter_mut().zip([&of.table, &of.peer]) {
            let came = |name: &str| {
                let from = home(settings, name, family);
                let last = from.and_then(|from| last(settings, from, table));
                last.is_some_and(|p| p.name == pipe.name)
            };
            let ctx = self.plane(v.plane_of(table));
            let (peers, own) = (control::rib_peers(&ctx, None), control::rib_own(&ctx));
            for (p, s) in peers.get()? {
                if names.get(&p.addr).is_some_and(|n| came(n)) {
                    let of = |all: &[(AddressFamily, usize)]| {
                        let its = all.iter().filter(|(f, _)| *f == family);
                        its.map(|(_, n)| n).sum::<usize>()
                    };
                    // Those that its filter rejects may be kept, to be asked for again.
                    *count += of(&s.received).saturating_sub(of(&s.held));
                }
            }
            let own = own.get()?;
            let own = own
                .iter()
                .filter(|r| r.prefix.family() == family && r.held.is_none());
            let places = own.filter_map(|r| r.attrs.extra()?.source);
            let names = places.filter_map(|n| settings.protocols.get(usize::from(n)));
            *count += names.filter(|p| came(&p.name)).count();
        }
        Ok(both)
    }
}

impl View {
    /// Whether the routes of `table` go to the kernel.
    pub(super) fn fib_mode(&self, table: &str) -> FibMode {
        let planes = self.config.bird.iter().flat_map(|b| &b.planes);
        let its = planes.filter(|(t, _)| **t == *table).map(|(_, c)| c).next();
        its.unwrap_or(&self.config).fib.mode
    }

    /// The number of the plane that `table` is, or 0 for a main one.
    pub(crate) fn plane_of(&self, table: &str) -> usize {
        (self.planes.iter().position(|t| **t == *table)).map_or(0, |n| n + 1)
    }
}
