//! What is known of a prefix (RFC 8966 §3.2.5 to §3.2.7): the routes to it, how far those that
//! we have told of were at the nearest, and what we have asked for.

use std::net::IpAddr;

use crate::engine::{Micros, NEVER};
use crate::neighbor::NeighborId;
use crate::packet::{INFINITY, RouterId};

/// §3.2.1: whether `a` is after `b`.
pub(crate) fn is_after(a: u16, b: u16) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000
}

/// A route that a neighbor tells of.
#[derive(Clone, Debug)]
pub(crate) struct Path {
    pub(crate) neighbor: NeighborId,
    /// Its metric, and with what the neighbor costs.
    pub(crate) advertised: u16,
    pub(crate) metric: u16,
    pub(crate) seqno: u16,
    pub(crate) router: RouterId,
    pub(crate) next_hop: IpAddr,
    /// When the neighbor is asked for it again.
    pub(crate) refresh: Micros,
    pub(crate) expires: Micros,
}

impl Path {
    /// Whether it says the same as `other`, but for how long.
    pub(crate) fn is_as(&self, other: &Path) -> bool {
        let what = |p: &Path| (p.advertised, p.metric, p.seqno, p.router, p.next_hop);
        what(self) == what(other)
    }
}

/// §3.2.5: how far a route of a router that we told of was at the nearest.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Source {
    pub(crate) router: RouterId,
    pub(crate) seqno: u16,
    pub(crate) metric: u16,
    pub(crate) expires: Micros,
}

/// §3.2.7: a request for a newer route that nobody has answered yet.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Request {
    pub(crate) router: RouterId,
    pub(crate) seqno: u16,
    pub(crate) hops: u8,
    /// It is somebody else's: until then another like it is not handed on.
    pub(crate) forwarded: Option<Micros>,
    /// How many times it was sent again.
    pub(crate) count: u8,
    pub(crate) expires: Micros,
}

/// What we tell others of a prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Telling {
    /// Nothing.
    Nothing,
    /// The route.
    Route,
    /// That it is gone, for a while.
    Gone,
}

/// A prefix.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    /// The neighbor whose route is used.
    pub(crate) selected: Option<NeighborId>,
    pub(crate) paths: Vec<Path>,
    pub(crate) sources: Vec<Source>,
    pub(crate) requests: Vec<Request>,
    pub(crate) telling: Telling,
    /// With this router, sequence number and metric.
    pub(crate) router: RouterId,
    pub(crate) seqno: u16,
    pub(crate) metric: u16,
    /// Since when that is so, or somebody has asked for it.
    pub(crate) updated: Micros,
    /// There is a route to it to nowhere.
    pub(crate) is_unreachable: bool,
    /// There is one of any kind, as those know who have the routes.
    pub(crate) is_known: bool,
}

impl Entry {
    pub(crate) fn new(now: Micros) -> Entry {
        Entry {
            selected: None,
            paths: Vec::new(),
            sources: Vec::new(),
            requests: Vec::new(),
            telling: Telling::Nothing,
            router: RouterId(0),
            seqno: 0,
            metric: 0,
            updated: now,
            is_unreachable: false,
            is_known: false,
        }
    }

    pub(crate) fn path(&self, neighbor: NeighborId) -> Option<&Path> {
        self.paths.iter().find(|p| p.neighbor == neighbor)
    }

    pub(crate) fn path_mut(&mut self, neighbor: NeighborId) -> Option<&mut Path> {
        self.paths.iter_mut().find(|p| p.neighbor == neighbor)
    }

    pub(crate) fn selected(&self) -> Option<&Path> {
        self.path(self.selected?)
    }

    pub(crate) fn source(&self, router: RouterId) -> Option<&Source> {
        self.sources.iter().find(|s| s.router == router)
    }

    /// §3.5.1: whether no loop can come of a route of `router` that is told of with this
    /// sequence number and metric.
    pub(crate) fn is_feasible(&self, router: RouterId, seqno: u16, metric: u16) -> bool {
        metric == INFINITY
            || self
                .source(router)
                .is_none_or(|s| is_after(seqno, s.seqno) || seqno == s.seqno && metric < s.metric)
    }

    /// The same of a route that there is. It may have been when it came, and not be any longer
    /// for what we have told of since.
    pub(crate) fn may_use(&self, p: &Path) -> bool {
        self.is_feasible(p.router, p.seqno, p.advertised)
    }

    /// §3.6: the nearest route; of several, the one that is used already. "an unfeasible route
    /// is never selected", nor is one that is gone.
    pub(crate) fn best(&self) -> Option<NeighborId> {
        let is_usable = |p: &&Path| p.metric < INFINITY && self.may_use(p);
        let now = self.selected().filter(is_usable);
        let nearer = |best: Option<&'_ Path>, p: &Path| best.is_none_or(|b| p.metric < b.metric);
        let mut best = now;
        for p in self.paths.iter().filter(is_usable) {
            if nearer(best, p) {
                best = Some(p);
            }
        }
        best.map(|p| p.neighbor)
    }

    /// §3.7.3: we are about to tell of the route. "the feasibility distance is not updated
    /// [...] when a retraction [...] is sent".
    pub(crate) fn told(&mut self, expires: Micros) {
        if self.metric == INFINITY {
            return;
        }
        let (router, seqno, metric) = (self.router, self.seqno, self.metric);
        let Some(s) = self.sources.iter_mut().find(|s| s.router == router) else {
            self.sources.push(Source {
                router,
                seqno,
                metric,
                expires,
            });
            return;
        };
        s.expires = expires;
        if is_after(seqno, s.seqno) || seqno == s.seqno && metric < s.metric {
            (s.seqno, s.metric) = (seqno, metric);
        }
    }

    /// Whether there is nothing to keep it for.
    pub(crate) fn is_empty(&self) -> bool {
        self.telling == Telling::Nothing
            && self.paths.is_empty()
            && self.sources.is_empty()
            && self.requests.is_empty()
            && !self.is_unreachable
    }

    /// When something of it is to be looked at, a route that is gone being told of for `hold`,
    /// on the router `us`.
    ///
    /// Time: O(n), n what is known of it.
    pub(crate) fn due(&self, hold: Micros, us: RouterId) -> Micros {
        if self.is_empty() || self.is_unreachable && !self.is_held(us) {
            return 0;
        }
        let gone = match self.telling {
            Telling::Gone => self.updated + hold,
            _ => NEVER,
        };
        let paths = self.paths.iter().map(|p| p.refresh.min(p.expires));
        let sources = self.sources.iter().map(|s| s.expires);
        let requests = self.requests.iter().map(|r| r.expires);
        paths.chain(sources).chain(requests).fold(gone, Micros::min)
    }

    /// §3.5.4: whether packets for it must go nowhere if there is no route, as somebody may
    /// still have one through us.
    pub(crate) fn is_held(&self, us: RouterId) -> bool {
        self.telling != Telling::Nothing && self.router != us
    }
}
