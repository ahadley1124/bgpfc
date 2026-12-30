//! Several tables for one kind of routes, as a file in BIRD's language may have them
//! (`docs/bird.md`, "Tables").
//!
//! Each table beside the main ones, a plane, has a RIB thread and a FIB thread of its own, with a
//! configuration of its own ([`bgpfc_config::bird::Settings::planes`]). The threads are the ones
//! that a bgpfcd with this table alone would have, and know nothing of one another. The main RIB
//! thread is told everything, in the order it happens, and hands on what concerns a plane
//! ([`Links::pass_on`]): it waits for a plane that has too much to do, and none waits for it.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use bgpfc_config::ast::FibMode;
use bgpfc_config::bird::Here;
use bgpfc_config::diff::GlobalChange;
use bgpfc_config::{Config, ConfigDiff};
use bgpfc_policy::Engine;
use bgpfc_rib::local::Learned;
use bgpfc_rib::{PeerInfo, Rejected, Rib};
use bgpfc_rpki::{AffectedPrefixes, ValidationChange};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::{DecodedUpdate, PathIds};

use crate::coordinator::PeerTable;
use crate::crossroads::Crossroads;
use crate::igpd::IgpMsg;
use crate::lookout::Lookout;
use crate::messages::{FibMsg, RibMsg, RibQuery, RibReply};
use crate::restart::RestartState;
use crate::{RIB_QUEUE, bmp, kernel, rib, wiring};

/// What of each neighbor concerns a RIB thread; `None` for everything.
pub(crate) type Reach = Option<Arc<Reaches>>;

/// The neighbors that concern a table, to be found by their addresses.
#[derive(Debug, Default)]
pub(crate) struct Reaches {
    hosts: HashMap<IpAddr, Here>,
    /// The ranges, the longest first.
    ranges: Vec<Here>,
}

impl Reaches {
    fn new(all: &[Here]) -> Reaches {
        let is_host = |h: &&Here| {
            h.neighbor.prefix_len() == if h.neighbor.addr().is_ipv4() { 32 } else { 128 }
        };
        let (hosts, mut ranges): (Vec<&Here>, Vec<&Here>) = all.iter().partition(is_host);
        ranges.sort_by_key(|h| std::cmp::Reverse(h.neighbor.prefix_len()));
        Reaches {
            hosts: (hosts.into_iter())
                .map(|h| (h.neighbor.addr(), h.clone()))
                .collect(),
            ranges: ranges.into_iter().cloned().collect(),
        }
    }

    /// What there is of `peer`: the block for its address, or the range it is one of.
    ///
    /// Time: O(1) for a neighbor with a block, and O(n) for others, n the ranges.
    fn of(&self, peer: IpAddr) -> Option<&Here> {
        let range = || self.ranges.iter().find(|h| h.neighbor.covers(peer));
        self.hosts.get(&peer).or_else(range)
    }
}

/// What of the neighbors concerns the main RIB thread with `config`.
pub(crate) fn reach(config: &Config) -> Reach {
    let bird = config.bird.as_ref()?;
    (!bird.planes.is_empty()).then(|| Arc::new(Reaches::new(&bird.here)))
}

/// What concerns the RIB thread of a plane with `config`.
fn reach_of_plane(config: &Config) -> Arc<Reaches> {
    let here = config.bird.as_ref().map_or(&[][..], |b| &b.here);
    Arc::new(Reaches::new(here))
}

/// Leave in `info` the families to send that `reach` has for the peer. Routes of the others may
/// come through a pipe, now or after a reload.
pub(crate) fn restrict(info: &mut PeerInfo, reach: &Reach) {
    if reach.is_none() {
        return;
    }
    let peer = info.addr;
    let own = |f: &AddressFamily| sends(reach, peer, *f);
    info.receive_families.extend(&info.families);
    info.receive_families.sort_unstable();
    info.receive_families.dedup();
    info.families.retain(own);
    // What filters reject is kept where the session has its table, and not once more elsewhere.
    if info.families.is_empty() {
        info.options.rejected = Rejected::Dropped;
    }
    info.add_path_send.retain(|(f, _)| own(f));
    info.filters.retain(|(f, _)| own(f));
}

/// Whether `update` of `peer` has routes that come here.
pub(crate) fn takes(reach: &Reach, peer: IpAddr, update: &DecodedUpdate) -> bool {
    let Some(here) = reach else { return true };
    here.of(peer)
        .is_some_and(|h| families(update).any(|f| h.own.contains(&f) || h.through.contains(&f)))
}

/// Whether `family` is one that `peer` is sent routes of from here.
pub(crate) fn sends(reach: &Reach, peer: IpAddr, family: AddressFamily) -> bool {
    reach
        .as_ref()
        .is_none_or(|here| here.of(peer).is_some_and(|h| h.own.contains(&family)))
}

/// The way to the RIB thread of a plane.
#[derive(Clone, Debug)]
pub(crate) struct Link {
    rib: SyncSender<RibMsg>,
    here: Arc<Reaches>,
    /// It is the table of a VRF, whose kernel thread tells it of the kernel's.
    in_vrf: bool,
}

/// Those of the main RIB thread.
#[derive(Default)]
pub(crate) struct Links {
    all: Vec<Link>,
    /// There may be planes one day: a file in BIRD's language is running.
    may_grow: bool,
    /// How each session came up that is up, for the planes that start later.
    up: HashMap<IpAddr, RibMsg>,
    /// What the protocols of `bgpfc-igpd` are and have found, likewise.
    igp: Igp,
    jobs: VecDeque<Job>,
}

/// What there is of the protocols of `bgpfc-igpd`, for planes that start later.
#[derive(Default)]
struct Igp {
    /// The last [`IgpMsg::Protocols`].
    protocols: Option<IgpMsg>,
    /// Its routes, by protocol.
    found: BTreeMap<(String, Prefix), Learned>,
}

impl Igp {
    /// Time: O(n log m), n the routes of `msg`, m those there are.
    fn note(&mut self, msg: &IgpMsg) {
        match msg {
            IgpMsg::Protocols(..) => self.protocols = Some(msg.clone()),
            IgpMsg::Found(all) => {
                for (protocol, prefix, path) in all {
                    let of = (protocol.clone(), *prefix);
                    match path {
                        Some(path) => drop(self.found.insert(of, path.clone())),
                        None => drop(self.found.remove(&of)),
                    }
                }
            }
            IgpMsg::FoundNothing => self.found.clear(),
            IgpMsg::TellAgain => {}
        }
    }

    /// What a plane that has just started is told.
    fn messages(&self) -> impl Iterator<Item = RibMsg> {
        let one = |((protocol, prefix), path): (&(String, Prefix), &Learned)| {
            (protocol.clone(), *prefix, Some(path.clone()))
        };
        let found: Vec<_> = self.found.iter().map(one).collect();
        let found = (!found.is_empty()).then_some(IgpMsg::Found(found));
        (self.protocols.clone().into_iter().chain(found)).map(RibMsg::Igp)
    }
}

/// Routes that a table is to have again from another, where the channels of their neighbors are.
#[derive(Debug)]
struct Job {
    from: usize,
    to: usize,
    family: AddressFamily,
    /// In order.
    peers: Arc<[IpAddr]>,
    after: Option<Prefix>,
}

/// Routes of neighbors as they came, and after which destination there are more.
pub(crate) type Page = (Vec<(IpAddr, DecodedUpdate)>, Option<Prefix>);

/// How many destinations a [`Page`] looks at.
const DESTINATIONS: usize = 1024;

/// The next routes of `family` in `rib` that are from `peers`, which are in order, after the destination `after`.
///
/// Time: O(1), as [`DESTINATIONS`] says.
pub(crate) fn page(
    rib: &Rib,
    family: AddressFamily,
    peers: &[IpAddr],
    after: Option<Prefix>,
) -> Page {
    let mut found = Vec::new();
    let mut last = None;
    for (n, (prefix, routes)) in rib.adj_ribs_in_after(family, after).enumerate() {
        if n == DESTINATIONS {
            return (found, last);
        }
        last = Some(prefix);
        for r in routes.filter(|r| peers.binary_search(&r.peer).is_ok()) {
            let mut message = r.received.get().unpack().into_update(family, vec![prefix]);
            message.path_ids = r.path_id.map(|id| {
                Box::new(PathIds {
                    nlri: message.nlri.iter().map(|_| id).collect(),
                    mp_reach: message
                        .mp_reach
                        .iter()
                        .flat_map(|r| &r.nlri)
                        .map(|_| id)
                        .collect(),
                    ..PathIds::default()
                })
            });
            let update = DecodedUpdate {
                message,
                ..DecodedUpdate::default()
            };
            found.push((r.peer, update));
        }
    }
    (found, None)
}

impl Links {
    /// Have the table `to` take the routes again that come to it from others, of these neighbors
    /// and families, a page at a time.
    pub(crate) fn feed(&mut self, to: usize, routes: &[(IpAddr, AddressFamily)], main: &Reach) {
        let homes = std::iter::once(main.as_ref()).chain(self.all.iter().map(|l| Some(&l.here)));
        for (from, here) in homes.enumerate().filter(|(from, _)| *from != to) {
            let Some(here) = here else { continue };
            let mut families: Vec<AddressFamily> = routes.iter().map(|r| r.1).collect();
            families.sort_unstable();
            families.dedup();
            for family in families {
                let own = |peer: IpAddr| here.of(peer).is_some_and(|h| h.own.contains(&family));
                let its = routes.iter().filter(|(p, f)| *f == family && own(*p));
                let mut peers: Vec<IpAddr> = its.map(|(p, _)| *p).collect();
                peers.sort_unstable();
                let peers: Arc<[IpAddr]> = peers.into();
                if !peers.is_empty() {
                    self.jobs.push_back(Job {
                        from,
                        to,
                        family,
                        peers,
                        after: None,
                    });
                }
            }
        }
    }

    /// Whether there is something of this to do.
    pub(crate) fn is_feeding(&self) -> bool {
        !self.jobs.is_empty()
    }

    /// Do the next page of it: what is for the main table is returned. The thread of the table
    /// that has the routes answers once it has done all that it was told so far, and nothing
    /// that comes after goes to the other before the answer: so that has them as they are.
    pub(crate) fn feed_more(&mut self, rib: &Rib) -> Vec<(IpAddr, DecodedUpdate)> {
        let Some(job) = self.jobs.front_mut() else {
            return Vec::new();
        };
        let (found, last) = match job.from.checked_sub(1) {
            None => page(rib, job.family, &job.peers, job.after),
            Some(n) => self.all[n].page(job),
        };
        let to = job.to;
        job.after = last;
        if last.is_none() {
            self.jobs.pop_front();
        }
        let Some(link) = to.checked_sub(1).and_then(|n| self.all.get(n)) else {
            return found;
        };
        for (peer, update) in found {
            let _ = link.rib.send(RibMsg::Update {
                peer,
                common: None,
                update: Arc::new(update),
                #[cfg(feature = "profiling")]
                started: None,
                #[cfg(feature = "profiling")]
                counts: true,
            });
        }
        Vec::new()
    }

    /// Go by `links` from now on: those there were, and new ones, which are told what the main
    /// RIB goes by.
    pub(crate) fn set(&mut self, links: Vec<Link>, rib: &Rib) {
        self.may_grow = true;
        for new in links.iter().skip(self.all.len()) {
            let change = ValidationChange {
                source: rib.validation_source(),
                affected: AffectedPrefixes::All,
                aspa: true,
                keys: false,
            };
            let _ = new.rib.send(RibMsg::Validation(Box::new(change)));
            for up in self.up.values().filter_map(|up| new.copy(up)) {
                let _ = new.rib.send(up);
            }
            for msg in self.igp.messages() {
                let _ = new.rib.send(msg);
            }
        }
        self.all = links;
    }

    /// `msg`, if it is for the main RIB, too, once the planes that it concerns have it.
    ///
    /// Time: O(1) without planes.
    pub(crate) fn pass_on(&mut self, msg: RibMsg) -> Option<RibMsg> {
        if self.may_grow {
            self.note(&msg);
        }
        // It is there before the first plane is.
        if let RibMsg::Igp(msg) = &msg {
            self.igp.note(msg);
        }
        if let RibMsg::Plane(n, msg) = msg {
            if let Some(link) = n.checked_sub(1).and_then(|n| self.all.get(n)) {
                let is_anew = matches!(*msg, RibMsg::SetPolicies { .. });
                let _ = link.rib.send(*msg);
                // What the IGPs have found goes through the new ones too: the main RIB
                // was told of its own before.
                let protocols = self.igp.protocols.clone().filter(|_| is_anew);
                if let Some(protocols) = protocols {
                    let _ = link.rib.send(RibMsg::Igp(protocols));
                }
            }
            return None;
        }
        for link in &self.all {
            if let Some(copy) = link.copy(&msg) {
                let _ = link.rib.send(copy);
            }
        }
        Some(msg)
    }
}

impl Links {
    /// Remember what of `msg` planes have to know that start later.
    fn note(&mut self, msg: &RibMsg) {
        match msg {
            RibMsg::PeerUp { peer, .. } => {
                if let Some(copy) = up(msg) {
                    self.up.insert(*peer, copy);
                }
            }
            RibMsg::PeerDown { peer, .. } => {
                self.up.remove(peer);
            }
            _ => {}
        }
    }
}

/// A copy of a [`RibMsg::PeerUp`].
fn up(msg: &RibMsg) -> Option<RibMsg> {
    let RibMsg::PeerUp {
        peer,
        local_addr,
        session,
        settings,
        transport,
        joint,
    } = msg
    else {
        return None;
    };
    Some(RibMsg::PeerUp {
        peer: *peer,
        local_addr: *local_addr,
        session: session.clone(),
        settings: settings.clone(),
        transport: transport.clone(),
        joint: Arc::clone(joint),
    })
}

impl Link {
    /// The next page of `job` from this plane.
    fn page(&self, job: &Job) -> Page {
        let (tx, rx) = sync_channel(1);
        let query = RibQuery::Page {
            family: job.family,
            peers: Arc::clone(&job.peers),
            after: job.after,
        };
        let sent = self.rib.send(RibMsg::Query(Box::new(query), tx));
        match sent.ok().and_then(|()| rx.recv().ok()) {
            Some(RibReply::Page(page)) => page,
            // It ended, and bgpfcd is about to.
            _ => Default::default(),
        }
    }

    /// What of `msg` concerns the plane.
    fn copy(&self, msg: &RibMsg) -> Option<RibMsg> {
        let has = |peer: IpAddr, family: AddressFamily| {
            let here = self.here.of(peer);
            here.is_some_and(|h| h.own.contains(&family) || h.through.contains(&family))
        };
        Some(match msg {
            // Also of one that has nothing to do with this table so far.
            RibMsg::PeerUp { .. } => up(msg)?,
            RibMsg::Update { peer, update, .. } if families(update).any(|f| has(*peer, f)) => {
                RibMsg::Update {
                    peer: *peer,
                    common: None,
                    update: Arc::clone(update),
                    #[cfg(feature = "profiling")]
                    started: None,
                    #[cfg(feature = "profiling")]
                    counts: true,
                }
            }
            RibMsg::RouteRefresh { peer, family } if has(*peer, *family) => RibMsg::RouteRefresh {
                peer: *peer,
                family: *family,
            },
            RibMsg::RefreshBegin { peer, family } if has(*peer, *family) => RibMsg::RefreshBegin {
                peer: *peer,
                family: *family,
            },
            RibMsg::RefreshEnd { peer, family } if has(*peer, *family) => RibMsg::RefreshEnd {
                peer: *peer,
                family: *family,
            },
            RibMsg::EndOfRib { peer, family } if has(*peer, *family) => RibMsg::EndOfRib {
                peer: *peer,
                family: *family,
            },
            RibMsg::PeerDown { peer, retain, why } => RibMsg::PeerDown {
                peer: *peer,
                retain: retain.clone(),
                why: why.clone(),
            },
            RibMsg::Filter { peer, message } if has(*peer, message.family) => RibMsg::Filter {
                peer: *peer,
                message: message.clone(),
            },
            RibMsg::Resend { peer } => RibMsg::Resend { peer: *peer },
            RibMsg::SetDraining(peers) => RibMsg::SetDraining(peers.clone()),
            RibMsg::Validation(change) => RibMsg::Validation(change.clone()),
            RibMsg::SetStartup(startup) => RibMsg::SetStartup(*startup),
            RibMsg::Igp(msg) => RibMsg::Igp(msg.clone()),
            RibMsg::Kernel(..) | RibMsg::VerifyFib if self.in_vrf => return None,
            RibMsg::Kernel(table, update) => RibMsg::Kernel(*table, update.clone()),
            RibMsg::VerifyFib => RibMsg::VerifyFib,
            RibMsg::Room => RibMsg::Room,
            _ => return None,
        })
    }
}

/// The families that `update` is about.
fn families(update: &DecodedUpdate) -> impl Iterator<Item = AddressFamily> + '_ {
    let m = &update.message;
    let plain = !m.nlri.is_empty() || !m.withdrawn.is_empty();
    let reach = m.mp_reach.as_ref().map(|r| r.family);
    let unreach = m.mp_unreach.as_ref().map(|r| r.family);
    (plain.then_some(AddressFamily::IPV4_UNICAST).into_iter())
        .chain(reach)
        .chain(unreach)
        .chain(update.disabled.iter().map(|d| d.family))
}

/// The FIB threads of the planes, for commands.
pub(crate) type Fibs = Arc<RwLock<Vec<SyncSender<FibMsg>>>>;

/// A plane that runs.
struct Running {
    /// The name of its table.
    table: Arc<str>,
    config: Config,
    rib: SyncSender<RibMsg>,
    fib: SyncSender<FibMsg>,
    /// Until its RIB thread starts, which takes it.
    waiting: Option<Receiver<RibMsg>>,
    /// That of the VRF that it is of, likewise.
    kernel: Option<kernel::Tables>,
}

/// Those there are, for the coordinator. None ever goes: one whose table the configuration has no
/// more is left with nothing in it. So each keeps its number, which is one more than its place
/// here, 0 being the main tables.
#[derive(Default)]
pub(crate) struct Planes {
    all: Vec<Running>,
    fibs: Fibs,
    /// From one table to another, the main ones among them.
    roads: Crossroads,
}

/// The configurations of planes after a reload, checked and not in effect, and what each new one
/// needs of the kernel.
pub(crate) struct Next(Vec<(Arc<str>, Config, Engine)>, HashMap<Arc<str>, Opened>);

/// What a plane has open to the kernel before it starts.
struct Opened {
    fib: bgpfc_fib::Fib,
    /// The table, of one that is of a VRF.
    kernel: Option<kernel::Tables>,
}

impl Opened {
    /// For the plane of `table`. Nothing in the kernel changes.
    fn new(table: &str, config: &Config) -> Result<Opened, String> {
        let fib = crate::open_fib(config);
        let fib = fib.map_err(|e| format!("{table}: cannot open the fib: {e}"))?;
        let kernel = kernel_of_vrf(config).map_err(|e| format!("{table}: {e}"))?;
        Ok(Opened { fib, kernel })
    }
}

/// The kernel's table of `config`, if it is of a VRF.
fn kernel_of_vrf(config: &Config) -> Result<Option<kernel::Tables>, String> {
    let vrf = config.vrf.as_ref();
    vrf.map(|_| crate::kernel_of(config)).transpose()
}

impl Planes {
    /// Those of `config`, with the sockets for the kernel's routes open, which takes privileges.
    ///
    /// # Errors
    /// They cannot be opened.
    pub(crate) fn open(config: &Config) -> Result<Planes, String> {
        let mut planes = Planes::default();
        for (table, config) in config.bird.iter().flat_map(|b| &b.planes) {
            planes.add(table, config, Opened::new(table, config)?)?;
        }
        Ok(planes)
    }

    fn add(
        &mut self,
        table: &Arc<str>,
        config: &Config,
        Opened { fib, kernel }: Opened,
    ) -> Result<(), String> {
        let started = crate::start_fib_of(config, fib, &Arc::new(RestartState::default()));
        let (fib, _) = started.map_err(|e| format!("cannot start the fib of {table}: {e}"))?;
        let (rib, waiting) = sync_channel(RIB_QUEUE);
        let mut fibs = self.fibs.write().unwrap_or_else(PoisonError::into_inner);
        fibs.push(fib.clone());
        self.all.push(Running {
            table: Arc::clone(table),
            config: config.clone(),
            rib,
            fib,
            waiting: Some(waiting),
            kernel,
        });
        Ok(())
    }

    /// Start the RIB threads that do not run yet, each with what `kernel` tells it of the kernel's
    /// table.
    ///
    /// # Errors
    /// The policies of one cannot be used.
    pub(crate) fn start(
        &mut self,
        peers: &PeerTable,
        kernel: impl Fn(&mut Rib),
    ) -> Result<(), String> {
        for (i, plane) in self.all.iter_mut().enumerate() {
            let Some(waiting) = plane.waiting.take() else {
                continue;
            };
            let config = &plane.config;
            let mut rib = wiring::rib(config, Box::new(engine(config)?));
            let own = plane.kernel.take();
            let own = own.map(|k| k.told(std::slice::from_mut(&mut rib)));
            if own.is_none() {
                kernel(&mut rib);
            }
            let mut settings = wiring::rib_settings(config);
            settings.here = Some(reach_of_plane(config));
            settings.plane = i + 1;
            settings.roads = self.roads.clone();
            rib::spawn(
                rib,
                settings,
                waiting,
                Arc::clone(peers),
                plane.fib.clone(),
                Arc::new(RestartState::default()),
                bmp::Feed::new(wiring::ases(config), config.router_id),
            );
            if let Some(own) = own {
                // There is no BFD in a VRF.
                own.spawn(&plane.rib, peers, &Lookout::default());
            }
            let _ = plane
                .rib
                .send(RibMsg::SetOrigination(Box::new(wiring::origination(
                    config,
                ))));
        }
        Ok(())
    }

    /// What tells the main RIB thread of them.
    pub(crate) fn links(&self) -> RibMsg {
        let link = |p: &Running| Link {
            rib: p.rib.clone(),
            here: reach_of_plane(&p.config),
            in_vrf: p.config.vrf.is_some(),
        };
        RibMsg::SetPlanes(self.all.iter().map(link).collect())
    }

    /// The ways between the tables, with what `config` has go over them, `main` being heard by
    /// the main RIB thread.
    pub(crate) fn roads(&self, config: &Config, main: &SyncSender<RibMsg>) -> Crossroads {
        let its = |p: &Running| (Arc::clone(&p.table), p.rib.clone());
        let planes: Vec<_> = self.all.iter().map(its).collect();
        self.roads.follow(config, main, &planes);
        self.roads.clone()
    }

    pub(crate) fn fibs(&self) -> Fibs {
        Arc::clone(&self.fibs)
    }

    /// The FIB threads.
    pub(crate) fn each_fib(&self) -> impl Iterator<Item = &SyncSender<FibMsg>> {
        self.all.iter().map(|p| &p.fib)
    }

    /// The names of their tables, in the order of their numbers.
    pub(crate) fn tables(&self) -> Arc<[Arc<str>]> {
        self.all.iter().map(|p| Arc::clone(&p.table)).collect()
    }

    /// What the planes are to be with `new`.
    ///
    /// # Errors
    /// It asks for what they cannot be without a new start.
    pub(crate) fn next(&self, old: &Config, new: &Config) -> Result<Next, String> {
        let mut next = Vec::new();
        let wanted = || new.bird.iter().flat_map(|b| &b.planes);
        if old.bird.is_none() && wanted().next().is_some() {
            // Nobody has noted how the sessions came up that there are.
            return Err("several tables of a kind are new: restart the daemon".to_owned());
        }
        for p in &self.all {
            let found = wanted().find(|(table, _)| *table == p.table);
            if let Some((table, new)) = found
                && new.vrf != p.config.vrf
            {
                return Err(format!("{table} is of another VRF: restart the daemon"));
            }
            let config = found.map_or_else(|| emptied(&p.config, new), |f| f.1.clone());
            next.push((Arc::clone(&p.table), config));
        }
        let is_new = |(table, _): &&(Arc<str>, Config)| !self.all.iter().any(|p| p.table == *table);
        next.extend(wanted().filter(is_new).cloned());
        // What is not to be had is to fail the reload before it has changed anything.
        let mut opened = HashMap::new();
        for (table, config) in wanted().filter(is_new) {
            opened.insert(Arc::clone(table), Opened::new(table, config)?);
        }
        let mut checked = Vec::new();
        for (table, config) in next {
            let engine = engine(&config)?;
            checked.push((table, config, engine));
        }
        Ok(Next(checked, opened))
    }

    /// The neighbors that `new` has another table for: their sessions start again, as with BIRD.
    pub(crate) fn moved(&self, old: &Config, new: &Config, next: &Next) -> Vec<IpAddr> {
        let main = |c: &Config, here: &Reach, peer| {
            let all = || {
                let n = c.neighbor(peer);
                (n.map_or_else(Vec::new, |n| n.families.clone()), Vec::new())
            };
            let found = |here: &Arc<Reaches>| families_of(here, peer);
            here.as_ref().map_or_else(all, found).0
        };
        // Of the main table and of each plane, before and after.
        let mains = (reach(old), reach(new));
        let planes = next.0.iter().enumerate().map(|(i, n)| {
            let old = self.all.get(i).map(|p| reach_of_plane(&p.config));
            (old.unwrap_or_default(), reach_of_plane(&n.1))
        });
        let planes: Vec<_> = planes.collect();
        let differs = |peer: IpAddr| {
            main(old, &mains.0, peer) != main(new, &mains.1, peer)
                || (planes.iter()).any(|(o, n)| families_of(o, peer).0 != families_of(n, peer).0)
        };
        let both = old.neighbors.iter().map(|n| n.addr);
        let both = both.filter(|a| new.neighbor(*a).is_some());
        both.filter(|a| differs(*a)).collect()
    }

    /// Have the routes out of the kernel that `new`, with the planes `next`, has elsewhere there or
    /// not at all: before any of the others goes to where they are.
    pub(crate) fn leave(
        &self,
        main: &SyncSender<RibMsg>,
        (old, new): (&Config, &Config),
        next: &Next,
    ) {
        let mut done = Vec::new();
        let mut leave = |n: usize| {
            let (tx, rx) = sync_channel(1);
            let msg = RibMsg::ToFib(Box::new(FibMsg::Leave(tx)));
            let msg = match n {
                0 => msg,
                n => RibMsg::Plane(n, Box::new(msg)),
            };
            done.extend(main.send(msg).ok().map(|()| rx));
        };
        if leaves(old, new) && new.fib.protocol == old.fib.protocol {
            leave(0);
        }
        for (i, (p, n)) in self.all.iter().zip(&next.0).enumerate() {
            if leaves(&p.config, &n.1) {
                leave(i + 1);
            }
        }
        for done in done {
            let _ = done.recv_timeout(Duration::from_secs(30));
        }
    }

    /// Run `next` from now on. `soft` leaves routes alone that only changed policies concern.
    ///
    /// # Errors
    /// A new one cannot start.
    pub(crate) fn follow(
        &mut self,
        mut next: Next,
        soft: bool,
        main: &SyncSender<RibMsg>,
        start: impl FnOnce(&mut Planes) -> Result<(), String>,
    ) -> Result<Vec<String>, String> {
        let mut notes = Vec::new();
        let before = self.all.len();
        let mut changed = Vec::new();
        for (i, (table, config, engine)) in next.0.into_iter().enumerate() {
            match self.all.get_mut(i) {
                None => {
                    // invariant: `next` has opened it for each new one.
                    let opened = next.1.remove(&table).unwrap();
                    self.add(&table, &config, opened)?;
                }
                Some(p) => {
                    let old = std::mem::replace(&mut p.config, config);
                    changed.push((i + 1, old, engine));
                }
            }
        }
        // The links first: a plane takes nothing from those that its neighbors no longer have.
        if self.all.len() > before {
            start(self)?;
        }
        if !self.all.is_empty() {
            let _ = main.send(self.links());
        }
        for (i, plane) in self.all.iter().enumerate().skip(before) {
            let here = reach_of_plane(&plane.config);
            let through = |peer: IpAddr| {
                let families = families_of(&here, peer).1.into_iter();
                families.map(move |f| (peer, f))
            };
            let its = plane.config.neighbors.iter().flat_map(|n| through(n.addr));
            let _ = main.send(RibMsg::FeedAgain(i + 1, its.collect()));
        }
        for (n, old, engine) in changed {
            let plane = &self.all[n - 1];
            let (to, new) = (Plane { main, n }, &plane.config);
            let here = RibMsg::SetHere(Some(reach_of_plane(new)));
            to.send(here);
            let mut diff = ConfigDiff::between(&old, new);
            // Whether a session starts again is for the main configuration to say. One that seems to
            // here may go on, with no route that comes anew: what there is goes by the new filters.
            diff.import_changed.extend(&diff.reset);
            diff.export_changed.extend(&diff.reset);
            if soft {
                (diff.import_changed, diff.export_changed) = Default::default();
            }
            notes.extend(to.follow(&plane.table, (&old, new), engine, &diff));
            let again = fed(
                (&old, &reach_of_plane(&old)),
                (new, &reach_of_plane(new)),
                &diff,
            );
            let _ = main.send(RibMsg::FeedAgain(n, again));
        }
        Ok(notes)
    }

    /// Wait until every RIB thread has done what it was told before.
    fn wait_for_all(&self, main: &SyncSender<RibMsg>) {
        let ask = |n: usize| {
            let (tx, rx) = sync_channel(1);
            let msg = RibMsg::Query(Box::new(RibQuery::Crossed), tx);
            let msg = match n {
                0 => msg,
                n => RibMsg::Plane(n, Box::new(msg)),
            };
            main.send(msg).ok().map(|()| rx)
        };
        let answers: Vec<_> = (0..=self.all.len()).filter_map(ask).collect();
        for answer in answers {
            let _ = answer.recv_timeout(Duration::from_secs(30));
        }
    }

    /// Have routes go from table to table as `new` says and no longer `old`, once all have their
    /// policies.
    pub(crate) fn cross(&self, main: &SyncSender<RibMsg>, (old, new): (&Config, &Config)) {
        if !crosses_anew(old, new) {
            return;
        }
        self.wait_for_all(main);
        let of = |c: &Config| RibMsg::SetCrossings(wiring::crossings(c));
        self.roads(new, main);
        let _ = main.send(of(new));
        for (i, plane) in self.all.iter().enumerate() {
            let _ = main.send(RibMsg::Plane(i + 1, Box::new(of(&plane.config))));
        }
    }

    /// Have the routes of the planes out of the kernel, but for those that are to stay.
    pub(crate) fn stop(&self) {
        let ends = (self.all.iter().filter(|p| !p.config.fib.persist)).filter_map(|p| {
            let (tx, rx) = sync_channel(1);
            p.fib.send(FibMsg::Shutdown(tx)).ok().map(|()| rx)
        });
        for end in ends.collect::<Vec<_>>() {
            let _ = end.recv_timeout(Duration::from_secs(10));
        }
    }
}

/// Whether what goes from a table to another through `l3vpn` protocols is not the same with `new`
/// as with `old`, or what it goes through where it comes in, or who gives labels: all of it is to
/// go there once more, as the table that it comes to does not keep what its filter rejects.
fn crosses_anew(old: &Config, new: &Config) -> bool {
    let all = |c: &Config| {
        let of = |c: &Config| {
            let b = c.bird.as_deref()?;
            let import = b.crossing_import.as_deref().and_then(|n| c.filtering(n));
            let import = import.map(|f| f.channels.clone());
            Some((b.crossings.clone(), b.labelers.clone(), import))
        };
        let planes = c.bird.iter().flat_map(|b| &b.planes);
        let each = std::iter::once(c).chain(planes.map(|p| &p.1));
        each.map(of).collect::<Vec<_>>()
    };
    all(old) != all(new)
}

/// Whether the kernel's routes there are with `old` go with `new`, for it has them elsewhere or, in
/// BIRD's language, says of none. In our own, `mode dry-run` leaves those there are.
fn leaves(old: &Config, new: &Config) -> bool {
    let place = |c: &Config| (c.fib.table, c.fib.metric, c.fib.protocol);
    old.fib.mode == FibMode::Install
        && (place(old) != place(new) || new.bird.is_some() && new.fib.mode == FibMode::DryRun)
}

/// What `here` has of `peer`: the families that have the table, and those that come to it.
fn families_of(here: &Reaches, peer: IpAddr) -> (Vec<AddressFamily>, Vec<AddressFamily>) {
    here.of(peer)
        .map_or_else(Default::default, |h| (h.own.clone(), h.through.clone()))
}

/// The neighbors and families whose routes are to come again to a table from that of their channel,
/// once it goes by another configuration than before, each with what it says of neighbors: those
/// that came through none of the pipes there were, or through other filters.
pub(crate) fn fed(
    (old, was): (&Config, &Reaches),
    (new, here): (&Config, &Reaches),
    diff: &ConfigDiff,
) -> Vec<(IpAddr, AddressFamily)> {
    let neighbors = (new.neighbors.iter()).map(|n| n.addr);
    neighbors
        .flat_map(|peer| {
            let changed = diff.import_changed.contains(&peer) || old.neighbor(peer).is_none();
            let had = families_of(was, peer).1;
            let has = families_of(here, peer).1.into_iter();
            has.filter(move |f| changed || !had.contains(f))
                .map(move |f| (peer, f))
        })
        .collect()
}

pub(crate) fn engine(config: &Config) -> Result<Engine, String> {
    Engine::new(config).map_err(|all| {
        let all: Vec<String> = all.iter().map(ToString::to_string).collect();
        all.join("\n")
    })
}

/// The configuration of a plane whose table `new` does not have: nothing comes to it, and nothing
/// goes to the kernel. What it was in the kernel's eyes stays, for its routes to be found.
fn emptied(old: &Config, new: &Config) -> Config {
    let mut config = new.clone();
    config.fib = old.fib.clone();
    config.neighbors.clear();
    config.dynamic.clear();
    config.originate = None;
    config.redistribute = None;
    if let Some(bird) = &mut config.bird {
        bird.planes.clear();
        bird.here.clear();
        bird.kernel.clear();
        bird.directs.clear();
        bird.ospf.clear();
        bird.rip.clear();
        bird.radv.clear();
        bird.babel.clear();
        bird.igp_import = None;
        bird.labelers.clear();
        bird.objects.clear();
        bird.crossings.clear();
        bird.crossing_import = None;
        bird.not_in_kernel = (old.bird.iter())
            .flat_map(|b| b.not_in_kernel.clone())
            .collect();
    }
    config.vrf.clone_from(&old.vrf);
    config
}

/// The way to the RIB thread of a plane that keeps the order of what the main one is told.
struct Plane<'a> {
    main: &'a SyncSender<RibMsg>,
    n: usize,
}

impl Plane<'_> {
    fn send(&self, msg: RibMsg) {
        let _ = self.main.send(RibMsg::Plane(self.n, Box::new(msg)));
    }

    /// Have it go by `new`, with the policies `engine`.
    fn follow(
        &self,
        table: &str,
        (old, new): (&Config, &Config),
        engine: Engine,
        diff: &ConfigDiff,
    ) -> Vec<String> {
        let mut notes = Vec::new();
        let kernel = |c: &Config| c.bird.as_ref().map(|b| b.kernel.clone());
        let moves = crate::fib::place(old) != crate::fib::place(new);
        if moves {
            self.send(crate::fib::move_to_place(new));
        }
        self.send(RibMsg::SetPolicies {
            policies: Box::new(crate::messages::NewPolicies(vec![Box::new(engine)], None)),
            // For those that it has no longer, no policy is there, which rejects what it has.
            reimport: [&diff.import_changed[..], &diff.added, &diff.removed].concat(),
            reexport: diff.export_changed.clone(),
        });
        if diff.global.contains(&GlobalChange::Multipath) {
            self.send(RibMsg::SetMultipath(wiring::multipath(new)));
        }
        if diff.global.contains(&GlobalChange::Own) {
            self.send(RibMsg::SetLabelers(wiring::labelers(new)));
            self.send(RibMsg::SetOrigination(Box::new(wiring::origination(new))));
        }
        self.send(RibMsg::SetPrefixLimits(wiring::prefix_limits(new)));
        self.send(RibMsg::SetAddPathLimits(wiring::add_path_limits(new)));
        let is_installed = new.fib.mode == FibMode::Install;
        if !leaves(old, new) && old.fib.mode != new.fib.mode
            || is_installed && (moves || kernel(old) != kernel(new))
        {
            let (tx, rx) = sync_channel(1);
            self.send(RibMsg::FibMode(crate::fib::mode_of(new.fib.mode), tx));
            let _ = rx.recv_timeout(Duration::from_secs(30));
            notes.push(format!("filters of the kernel changed for {table}"));
        }
        notes
    }
}

#[cfg(test)]
#[path = "planes_tests.rs"]
mod tests;
