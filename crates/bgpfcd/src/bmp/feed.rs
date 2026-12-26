//! The RIB thread's side of the monitoring stations: it puts every message
//! about a session or a route together, in the order things happened, and
//! into the queue of each station that wants it.
//!
//! The tables go to a station that has just connected a page at a time,
//! the next one when it has written the last, so that a dump neither holds
//! the RIB thread up nor piles up in the queue. What changes meanwhile is
//! queued as it happens: whichever of a route's two messages comes later has
//! the later state (RFC 7854 §9).
//!
//! Implements: RFC 7854 §3.3, §4.6 to §4.10, §5; RFC 8671 §5.1, §6.2;
//! RFC 9069 §5.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

use bgpfc_bmp::{Peer, Route, Stat, View, stat};
use bgpfc_config::ast::BmpView;
use bgpfc_fsm::Session;
use bgpfc_rib::attrs::announced;
use bgpfc_rib::export::Encoded;
use bgpfc_rib::{AttrSet, Batch, Change, Names, Output, PathAttrs, Rib, Sink, Watch};
use bgpfc_wire::capability::{Capability, NextHopEncoding};
use bgpfc_wire::error::EncodeError;
use bgpfc_wire::header::{MessageType, frame};
use bgpfc_wire::mp::MpReach;
use bgpfc_wire::open::OpenMessage;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Afi, Asn, HoldTime, PathId, RouterId};
use bgpfc_wire::update::{AddPathFamilies, DecodedUpdate, EncodeContext, UpdateMessage};

use super::{Queue, Request};
use crate::messages::{PAGE, RibMsg};

const FAMILIES: [AddressFamily; 2] = [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST];

/// What the RIB thread keeps for the stations.
pub(crate) struct Feed {
    /// This router's Loc-RIB as a peer (RFC 9069 §5.1).
    me: Peer,
    us: bgpfc_rib::Ases,
    /// The Peer Up of it.
    me_up: Arc<[u8]>,
    /// The sessions that are up, whether or not a station is there to hear
    /// of them.
    sessions: BTreeMap<IpAddr, Up>,
    subscribers: Vec<Subscriber>,
    /// The UPDATEs the input at hand had the RIB send.
    sent: Sent,
    /// The families it ended the deferral of route selection for.
    selected: Vec<AddressFamily>,
    /// The peer whose session it brought up.
    came_up: Option<IpAddr>,
}

/// A session that is up.
struct Up {
    peer: Peer,
    /// Its Peer Up message.
    message: Arc<[u8]>,
    families: Vec<AddressFamily>,
    receive_families: Vec<AddressFamily>,
    four_octet_as: bool,
    /// UPDATEs treated as withdrawals, and the prefixes in them (RFC 7606).
    treated: (u32, u32),
}

/// A station that is connected.
struct Subscriber {
    id: u64,
    views: Vec<BmpView>,
    queue: Arc<Queue>,
    /// What it has yet to be told of the tables.
    jobs: VecDeque<Job>,
    /// A page is on its way, and it will ask for the next.
    busy: bool,
}

/// A table to send, from `from` on.
struct Job {
    table: Table,
    family: AddressFamily,
    from: Option<Prefix>,
}

enum Table {
    /// The Adj-RIBs-In of these peers, before and after policy as the
    /// station wants them.
    AdjRibsIn(BTreeSet<IpAddr>),
    /// The Adj-RIB-Out of this peer.
    AdjRibOut(IpAddr),
    LocRib,
}

/// Which stream of Route Monitoring messages: the neighbor, or none for the
/// Loc-RIB, and the view.
type Stream = (Option<IpAddr>, View);

/// UPDATEs sent, by the neighbor they went to.
type Sent = Vec<(IpAddr, Vec<Vec<u8>>)>;

/// Passes the RIB's output on, and keeps what the stations are to hear of.
pub(crate) struct Tee<'a, S> {
    out: &'a mut S,
    /// `None` if no station wants what was sent.
    sent: Option<&'a mut Sent>,
    selected: &'a mut Vec<AddressFamily>,
}

impl<S: Sink> Sink for Tee<'_, S> {
    fn put(&mut self, output: Output) {
        match &output {
            Output::Send { peer, messages } => {
                if let Some(sent) = &mut self.sent {
                    sent.push((*peer, messages.clone()));
                }
            }
            Output::SendAll { messages, .. } => {
                if let (Some(sent), Some((peers, _))) = (&mut self.sent, output.updates()) {
                    sent.extend(peers.into_iter().map(|p| (p, messages.clone())));
                }
            }
            Output::SelectionDone { family } => self.selected.push(*family),
            _ => {}
        }
        self.out.put(output);
    }

    fn behind(&mut self) -> Vec<IpAddr> {
        self.out.behind()
    }
}

fn whole(write: impl FnOnce(&mut Vec<u8>)) -> Arc<[u8]> {
    let mut out = Vec::new();
    write(&mut out);
    out.into()
}

/// The fabricated OPEN of the Loc-RIB: "Capabilities MUST include the
/// 4-octet ASN and all necessary capabilities to represent the Loc-RIB Route
/// Monitoring messages" (RFC 9069 §5.2), which are both families and an IPv6
/// next hop for IPv4 routes.
pub(super) fn open_of(local_as: Asn, router_id: RouterId) -> Vec<u8> {
    let mut capabilities = vec![Capability::FourOctetAs(local_as)];
    capabilities.extend(FAMILIES.map(Capability::Multiprotocol));
    capabilities.push(Capability::ExtendedNextHop(vec![NextHopEncoding {
        nlri_afi: Afi::Ipv4,
        nlri_safi: 1,
        next_hop_afi: Afi::Ipv6,
    }]));
    // No hold timer runs.
    OpenMessage::new(local_as, HoldTime::ZERO, router_id, capabilities)
        .encode()
        .and_then(|body| frame(MessageType::Open, &body))
        .unwrap_or_default()
}

/// The End-of-RIB marker of `family` (RFC 4724 §2), framed.
fn end_of_rib(family: AddressFamily) -> Vec<u8> {
    UpdateMessage::end_of_rib(family)
        .encode(&EncodeContext {
            four_octet_as: true,
            extended_next_hop: false,
            add_path: AddPathFamilies::NONE,
        })
        .and_then(|body| frame(MessageType::Update, &body))
        .unwrap_or_default()
}

/// What the station calls the route tables it wants told of.
fn wanted(view: View) -> BmpView {
    match view {
        View::PrePolicy => BmpView::PrePolicy,
        View::PostPolicy => BmpView::PostPolicy,
        View::AdjRibOut => BmpView::AdjRibOut,
    }
}

impl Subscriber {
    fn wants(&self, view: BmpView) -> bool {
        self.views.contains(&view)
    }
}

impl Feed {
    pub(crate) fn new(us: impl Into<bgpfc_rib::Ases>, router_id: RouterId) -> Feed {
        let us = us.into();
        let me = Peer::LocRib {
            asn: us.member,
            router_id: router_id.to_u32().into(),
        };
        let open = open_of(us.member, router_id);
        Feed {
            me,
            us,
            me_up: whole(|o| bgpfc_bmp::loc_rib_up(o, &me, Some(SystemTime::now()), &open)),
            sessions: BTreeMap::new(),
            subscribers: Vec::new(),
            sent: Vec::new(),
            selected: Vec::new(),
            came_up: None,
        }
    }

    fn wanted(&self, view: BmpView) -> bool {
        self.subscribers.iter().any(|s| s.wants(view))
    }

    /// Where the RIB's output goes while an input is handled.
    pub(crate) fn tee<'a, S: Sink>(&'a mut self, out: &'a mut S) -> Tee<'a, S> {
        let sent = self.wanted(BmpView::AdjRibOut);
        Tee {
            out,
            sent: sent.then_some(&mut self.sent),
            selected: &mut self.selected,
        }
    }

    /// `msg` is about to be handled: what it says of a session, and the
    /// routes of an UPDATE before policy.
    pub(crate) fn before(&mut self, rib: &Rib, msg: &RibMsg) {
        match msg {
            RibMsg::PeerUp {
                peer,
                session,
                transport,
                ..
            } => self.session_up(*peer, session, transport),
            RibMsg::PeerDown { peer, why, .. } => self.session_down(*peer, why),
            RibMsg::Update { peer, update, .. } => self.received(rib, *peer, update),
            _ => {}
        }
    }

    fn session_up(&mut self, addr: IpAddr, session: &Session, transport: &bgpfc_bmp::Session) {
        // The peer thread says when a session ends; if it did not, the
        // station has to forget the old routes all the same.
        self.session_down(addr, &bgpfc_bmp::Down::LocalEvent(0));
        let peer = Peer::Neighbor {
            addr,
            asn: session.peer_as,
            router_id: session.peer_router_id.to_u32().into(),
        };
        let time = Some(SystemTime::now());
        let message = whole(|o| bgpfc_bmp::peer_up(o, &peer, time, transport));
        for s in &self.subscribers {
            s.queue.put(&message);
        }
        let up = Up {
            peer,
            message,
            families: session.families.clone(),
            receive_families: session.receive_families.clone(),
            four_octet_as: session.four_octet_as,
            treated: (0, 0),
        };
        self.sessions.insert(addr, up);
        self.came_up = Some(addr);
    }

    fn session_down(&mut self, addr: IpAddr, why: &bgpfc_bmp::Down) {
        // One whose session was not up has nothing to tell of.
        let Some(up) = self.sessions.remove(&addr) else {
            return;
        };
        let time = Some(SystemTime::now());
        let message = whole(|o| bgpfc_bmp::peer_down(o, &up.peer, time, why));
        for s in &mut self.subscribers {
            s.queue.put(&message);
            // "A Peer Down message implicitly withdraws all routes" (RFC
            // 7854 §4.9).
            s.jobs.retain_mut(|j| match &mut j.table {
                Table::AdjRibsIn(peers) => {
                    peers.remove(&addr);
                    !peers.is_empty()
                }
                Table::AdjRibOut(peer) => *peer != addr,
                Table::LocRib => true,
            });
        }
    }

    /// The routes of an UPDATE as they came (RFC 7854 §5): those of the
    /// families the RIB takes from the peer. The AS numbers have four octets
    /// whatever the peer's do (§4.2).
    fn received(&mut self, rib: &Rib, addr: IpAddr, update: &DecodedUpdate) {
        let Some(up) = self.sessions.get_mut(&addr) else {
            return;
        };
        if update.treated_as_withdraw.is_some() {
            let m = &update.message;
            let mp = |r: &MpReach| r.nlri.len() + r.objects.all.len();
            let prefixes = m.nlri.len() + m.mp_reach.as_ref().map_or(0, mp);
            let prefixes = u32::try_from(prefixes).unwrap_or(u32::MAX);
            up.treated.0 = up.treated.0.wrapping_add(1);
            up.treated.1 = up.treated.1.wrapping_add(prefixes);
        }
        if !self.wanted(BmpView::PrePolicy) {
            return;
        }
        let Some(info) = rib.peer(addr) else {
            return;
        };
        // The RIB has yet to number the destinations it does not know.
        let mut names = Names::default();
        let numbered = names.read(update);
        let update = numbered.as_ref().unwrap_or(update);
        let mut batches: BTreeMap<AddressFamily, Batch> = BTreeMap::new();
        let taken = |family| {
            info.receives(family) && !update.disables(family) && !rib.family_disabled(addr, family)
        };
        let withdrawn = update.withdrawn_paths().filter(|(f, ..)| taken(*f));
        for (family, prefix, id) in withdrawn {
            let id = info.receives_paths(family).then_some(id);
            withdraw(batches.entry(family).or_default(), prefix, id);
        }
        for (family, batch) in std::mem::take(&mut batches) {
            self.routes((Some(addr), View::PrePolicy), family, &batch, &names);
        }
        for part in announced(update).filter(|a| taken(a.family)) {
            let (family, prefixes, ids) = (part.family, part.prefixes, part.ids);
            let mut attrs = PathAttrs::from_update(&update.message, part.next_hop);
            attrs.nlri_rest = part.rest.into();
            let attrs = Arc::from(attrs);
            let mut batch = Batch::default();
            for (i, prefix) in prefixes.iter().enumerate() {
                let id = ids.get(i).copied().unwrap_or_default();
                let id = info.receives_paths(family).then_some(id);
                announce(&mut batch, &attrs, *prefix, id);
            }
            self.routes((Some(addr), View::PrePolicy), family, &batch, &names);
        }
    }

    /// The input was handled: tell the stations what it changed.
    pub(crate) fn after(&mut self, rib: &mut Rib) {
        let came_up = self.came_up.take();
        if self.subscribers.is_empty() {
            self.selected.clear();
            return;
        }
        self.changes(rib);
        for (peer, messages) in std::mem::take(&mut self.sent) {
            for m in &messages {
                self.sent_update(peer, m);
            }
        }
        if let Some(addr) = came_up {
            self.tables_of(rib, addr);
        }
        for family in std::mem::take(&mut self.selected) {
            for s in self
                .subscribers
                .iter_mut()
                .filter(|s| s.wants(BmpView::LocRib))
            {
                s.jobs.push_back(Job::new(Table::LocRib, family));
            }
            let speak: Vec<IpAddr> = (self.sessions.iter())
                .filter(|(_, up)| up.families.contains(&family))
                .map(|(a, _)| *a)
                .collect();
            for addr in speak {
                self.sent_update(addr, &end_of_rib(family));
            }
        }
        self.pages(rib);
    }

    /// The tables of a session that has just come up: what it sent on an
    /// earlier one and is kept (RFC 4724 §4.2), and the end of what it was
    /// sent, which went out already.
    fn tables_of(&mut self, rib: &Rib, addr: IpAddr) {
        let Some(up) = self.sessions.get(&addr) else {
            return;
        };
        let stats = rib.peer_stats(addr).unwrap_or_default();
        let (families, receive) = (up.families.clone(), up.receive_families.clone());
        for family in receive {
            let kept = stats.received.iter().any(|(f, n)| *f == family && *n > 0);
            if !kept {
                let marker = end_of_rib(family);
                self.update((Some(addr), View::PrePolicy), false, &marker);
                self.update((Some(addr), View::PostPolicy), false, &marker);
                continue;
            }
            for s in self.subscribers.iter_mut().filter(|s| s.wants_in()) {
                let table = Table::AdjRibsIn(BTreeSet::from([addr]));
                s.jobs.push_back(Job::new(table, family));
            }
        }
        for family in families {
            // One that is deferred ends with the deferral.
            if !rib.selection_deferred(family) {
                self.sent_update(addr, &end_of_rib(family));
            }
        }
    }

    /// The routes that changed after policy, and in the Loc-RIB.
    fn changes(&mut self, rib: &mut Rib) {
        let mut batches: BTreeMap<(Stream, AddressFamily), Batch> = BTreeMap::new();
        rib.changes(|c| match c {
            Change::AdjRibIn {
                peer,
                family,
                prefix,
                path_id,
                attrs,
                removed,
            } => {
                let of = |view| ((Some(peer.addr), view), family);
                let after = batches.entry(of(View::PostPolicy)).or_default();
                match attrs {
                    Some(a) => announce(after, a, prefix, path_id),
                    None => withdraw(after, prefix, path_id),
                }
                // No message of the peer's says so.
                if removed {
                    let before = batches.entry(of(View::PrePolicy)).or_default();
                    withdraw(before, prefix, path_id);
                }
            }
            Change::LocRib {
                family,
                prefix,
                attrs,
            } => {
                let batch = batches
                    .entry(((None, View::PostPolicy), family))
                    .or_default();
                match attrs {
                    Some(a) => announce(batch, a, prefix, None),
                    None => withdraw(batch, prefix, None),
                }
            }
        });
        for ((stream, family), batch) in batches {
            self.routes(stream, family, &batch, rib.names());
        }
    }

    /// Routes that came or went just now.
    fn routes(&self, stream: Stream, family: AddressFamily, batch: &Batch, names: &Names) {
        for update in described(batch, family, names) {
            self.update(stream, false, &update);
        }
    }

    /// An UPDATE `peer` was sent, as it was (RFC 8671 §5.1).
    fn sent_update(&self, peer: IpAddr, update: &[u8]) {
        let two = self.sessions.get(&peer).is_some_and(|s| !s.four_octet_as);
        self.update((Some(peer), View::AdjRibOut), two, update);
    }

    /// An UPDATE for every station that wants it.
    fn update(&self, stream: Stream, two_octet_as: bool, update: &[u8]) {
        let view = stream.0.map_or(BmpView::LocRib, |_| wanted(stream.1));
        if !self.wanted(view) {
            return;
        }
        let Some(m) = self.message(stream, two_octet_as, Some(SystemTime::now()), update) else {
            return;
        };
        for s in self.subscribers.iter().filter(|s| s.wants(view)) {
            s.queue.put(&m);
        }
    }

    /// A Route Monitoring message; `None` if the session is not up.
    fn message(
        &self,
        (peer, view): Stream,
        two_octet_as: bool,
        time: Option<SystemTime>,
        update: &[u8],
    ) -> Option<Arc<[u8]>> {
        let peer = match peer {
            Some(addr) => &self.sessions.get(&addr)?.peer,
            None => &self.me,
        };
        let route = Route {
            view,
            two_octet_as,
            time,
            update,
        };
        Some(whole(|o| bgpfc_bmp::route_monitoring(o, peer, &route)))
    }

    /// What a station asks for.
    pub(crate) fn request(&mut self, rib: &mut Rib, request: Request) {
        match request {
            Request::Subscribe { id, views, queue } => {
                self.subscribe(id, views, queue);
                self.watch(rib);
            }
            Request::More(id) => {
                if let Some(s) = self.subscribers.iter_mut().find(|s| s.id == id) {
                    s.busy = false;
                }
            }
            Request::Statistics(id) => self.statistics(rib, id),
            Request::Unsubscribe(id) => {
                self.subscribers.retain(|s| s.id != id);
                self.watch(rib);
            }
        }
    }

    fn watch(&self, rib: &mut Rib) {
        rib.watch(Watch {
            // Before policy too, for the routes the RIB removes by itself.
            adj_ribs_in: self.subscribers.iter().any(Subscriber::wants_in),
            loc_rib: self.wanted(BmpView::LocRib),
        });
    }

    /// RFC 7854 §3.3: "a Peer Up message [...] for each of its monitored BGP
    /// peers that is in the Established state", then the tables.
    fn subscribe(&mut self, id: u64, views: Vec<BmpView>, queue: Arc<Queue>) {
        let mut jobs = VecDeque::new();
        let mut s = Subscriber {
            id,
            views,
            queue,
            jobs: VecDeque::new(),
            busy: false,
        };
        if s.wants(BmpView::LocRib) {
            s.queue.put(&self.me_up);
            jobs.extend(FAMILIES.map(|f| Job::new(Table::LocRib, f)));
        }
        for up in self.sessions.values() {
            s.queue.put(&up.message);
        }
        for family in FAMILIES {
            let of = |pick: fn(&Up) -> &Vec<AddressFamily>| {
                (self.sessions.iter())
                    .filter(move |(_, up)| pick(up).contains(&family))
                    .map(|(a, _)| *a)
            };
            let peers: BTreeSet<IpAddr> = of(|up| &up.receive_families).collect();
            if s.wants_in() && !peers.is_empty() {
                jobs.push_back(Job::new(Table::AdjRibsIn(peers), family));
            }
            if s.wants(BmpView::AdjRibOut) {
                jobs.extend(of(|up| &up.families).map(|a| Job::new(Table::AdjRibOut(a), family)));
            }
        }
        s.jobs = jobs;
        self.subscribers.push(s);
    }

    /// The next page of the tables for each station that has written the
    /// last one.
    fn pages(&mut self, rib: &Rib) {
        for i in 0..self.subscribers.len() {
            let s = &mut self.subscribers[i];
            if s.busy {
                continue;
            }
            let Some(mut job) = s.jobs.pop_front() else {
                continue;
            };
            job.from = self.page(rib, &self.subscribers[i], &job);
            let s = &mut self.subscribers[i];
            if job.from.is_some() {
                s.jobs.push_front(job);
            }
            s.queue.more();
            s.busy = true;
        }
    }

    /// A page of `job` for `s`: where the next goes on, if there is one.
    /// Whatever is the last ends with the End-of-RIB markers.
    fn page(&self, rib: &Rib, s: &Subscriber, job: &Job) -> Option<Prefix> {
        let family = job.family;
        // RFC 7854 §4.2: "If zero, the time is unavailable", as it is for
        // when a route came.
        let put = |stream: Stream, two, update: &[u8]| {
            if let Some(m) = self.message(stream, two, None, update) {
                s.queue.put(&m);
            }
        };
        let mut batches: BTreeMap<Stream, Batch> = BTreeMap::new();
        let mut next = None;
        match &job.table {
            Table::AdjRibsIn(peers) => {
                let mut last = None;
                let mut received = bgpfc_rib::ReceivedSets::default();
                for (n, (prefix, routes)) in rib.adj_ribs_in_after(family, job.from).enumerate() {
                    if n == PAGE {
                        next = last;
                        break;
                    }
                    last = Some(prefix);
                    for r in routes.filter(|r| peers.contains(&r.peer)) {
                        let mut add = |view, attrs: &Arc<AttrSet>| {
                            let batch = batches.entry((Some(r.peer), view)).or_default();
                            announce(batch, attrs, prefix, r.path_id);
                        };
                        if s.wants(wanted(View::PrePolicy)) {
                            add(View::PrePolicy, &received.get(r.received));
                        }
                        let after = r.post_policy();
                        if let Some(a) = after.filter(|_| s.wants(wanted(View::PostPolicy))) {
                            add(View::PostPolicy, a);
                        }
                    }
                }
            }
            Table::AdjRibOut(addr) => {
                let (Some(info), false) = (rib.peer(*addr), rib.selection_deferred(family)) else {
                    return None;
                };
                let page = rib.adj_rib_out_after(*addr, family, job.from, PAGE);
                next = page.next;
                let mut batch = Batch::default();
                for (prefix, id, attrs) in &page.routes {
                    announce(&mut batch, attrs, *prefix, *id);
                }
                // What it was sent, so with what the session rewrites.
                let sent = batch.encode(self.us, family, info, rib.names());
                for m in in_messages(sent) {
                    put((Some(*addr), View::AdjRibOut), !info.four_octet_as, &m);
                }
            }
            Table::LocRib => {
                if rib.selection_deferred(family) {
                    return None;
                }
                let mut last = None;
                for (n, (prefix, r)) in rib.loc_rib_after(family, job.from).enumerate() {
                    if n == PAGE {
                        next = last;
                        break;
                    }
                    last = Some(prefix);
                    let batch = batches.entry((None, View::PostPolicy)).or_default();
                    announce(batch, r.attrs, prefix, None);
                }
            }
        }
        for (stream, batch) in &batches {
            for m in described(batch, family, rib.names()) {
                put(*stream, false, &m);
            }
        }
        if next.is_none() {
            let marker = end_of_rib(family);
            for (stream, two) in self.streams(s, &job.table) {
                put(stream, two, &marker);
            }
        }
        next
    }

    /// The streams that `table` is sent to `s` in, and whether each has
    /// two-octet AS numbers.
    fn streams(&self, s: &Subscriber, table: &Table) -> Vec<(Stream, bool)> {
        match table {
            Table::AdjRibsIn(peers) => (peers.iter())
                .flat_map(|a| [View::PrePolicy, View::PostPolicy].map(|v| ((Some(*a), v), false)))
                .filter(|((_, view), _)| s.wants(wanted(*view)))
                .collect(),
            Table::AdjRibOut(a) => {
                let two = self.sessions.get(a).is_some_and(|up| !up.four_octet_as);
                vec![((Some(*a), View::AdjRibOut), two)]
            }
            Table::LocRib => vec![((None, View::PostPolicy), false)],
        }
    }

    /// RFC 7854 §4.8, RFC 8671 §6.2, RFC 9069 §5.6.
    fn statistics(&self, rib: &Rib, id: u64) {
        let Some(s) = self.subscribers.iter().find(|s| s.id == id) else {
            return;
        };
        let time = Some(SystemTime::now());
        if s.wants(BmpView::LocRib) {
            let routes = FAMILIES.map(|f| (f, rib.loc_rib(f).count()));
            let mut stats = vec![Stat::Gauge(stat::LOC_RIB, total(&routes))];
            stats.extend(gauges(stat::LOC_RIB_FAMILY, &routes));
            s.queue
                .put(&whole(|o| bgpfc_bmp::statistics(o, &self.me, time, &stats)));
        }
        for (addr, up) in &self.sessions {
            let Some(now) = rib.peer_stats(*addr) else {
                continue;
            };
            let input = now.input;
            // A counter "wraps around".
            let counter = |n: u64| u32::try_from(n & u64::from(u32::MAX)).unwrap_or(0);
            let mut stats = vec![
                Stat::Counter(stat::REJECTED, counter(input.rejected)),
                Stat::Counter(
                    stat::DUPLICATE_ANNOUNCEMENTS,
                    counter(input.duplicate_announcements),
                ),
                Stat::Counter(stat::CLUSTER_LOOPS, counter(input.cluster_loops)),
                Stat::Counter(stat::AS_LOOPS, counter(input.as_loops)),
                Stat::Counter(stat::ORIGINATOR_LOOPS, counter(input.originator_loops)),
                Stat::Gauge(stat::ADJ_RIB_IN, total(&now.received)),
            ];
            stats.extend(gauges(stat::ADJ_RIB_IN_FAMILY, &now.received));
            stats.extend([
                Stat::Counter(stat::TREATED_AS_WITHDRAW, up.treated.0),
                Stat::Counter(stat::PREFIXES_TREATED_AS_WITHDRAW, up.treated.1),
                Stat::Gauge(stat::ADJ_RIB_OUT, total(&now.advertised)),
            ]);
            stats.extend(gauges(stat::ADJ_RIB_OUT_FAMILY, &now.advertised));
            s.queue
                .put(&whole(|o| bgpfc_bmp::statistics(o, &up.peer, time, &stats)));
        }
    }
}

impl Subscriber {
    /// Whether it wants the Adj-RIBs-In, before policy or after it.
    fn wants_in(&self) -> bool {
        self.wants(BmpView::PrePolicy) || self.wants(BmpView::PostPolicy)
    }
}

impl Job {
    fn new(table: Table, family: AddressFamily) -> Job {
        Job {
            table,
            family,
            from: None,
        }
    }
}

fn total(routes: &[(AddressFamily, usize)]) -> u64 {
    routes.iter().map(|(_, n)| super::num(*n)).sum()
}

fn gauges(kind: u16, routes: &[(AddressFamily, usize)]) -> impl Iterator<Item = Stat> + '_ {
    (routes.iter()).map(move |(f, n)| Stat::FamilyGauge(kind, *f, super::num(*n)))
}

fn announce(batch: &mut Batch, attrs: &Arc<AttrSet>, prefix: Prefix, id: Option<PathId>) {
    match id {
        Some(id) => batch.announce_path(attrs, prefix, id),
        None => batch.announce(attrs, prefix),
    }
}

fn withdraw(batch: &mut Batch, prefix: Prefix, id: Option<PathId>) {
    match id {
        Some(id) => batch.withdraw_path(prefix, id),
        None => batch.withdraw.push(prefix),
    }
}

/// The batch in UPDATE messages.
fn described(batch: &Batch, family: AddressFamily, names: &Names) -> Vec<Vec<u8>> {
    in_messages(batch.describe(family, names))
}

/// The messages, and a word in the log on the routes that have no room in one, of which the
/// stations are told that they are gone, as neighbors are.
fn in_messages(encoded: Result<Encoded, EncodeError>) -> Vec<Vec<u8>> {
    let encoded = encoded.unwrap_or_else(|e| {
        bgpfc_log::error!("bmp: cannot encode update", error = e);
        Encoded::default()
    });
    if let Some(unsent) = &encoded.unsent {
        bgpfc_log::error!(
            "bmp: no update has room for routes",
            routes = unsent.routes,
            first = unsent.first,
            error = unsent.error
        );
    }
    encoded.messages
}

#[cfg(test)]
mod tests;
