//! The route table over several cores.
//!
//! The table has as many parts as there are cores for it (`threads`), each with a RIB thread of
//! its own that has every route to some blocks of addresses ([`Shard`]), and so needs nothing of
//! the others: nothing of the table is ever locked. In front of them is the hub, which is told
//! everything in the order it happens, and hands it on in that order: to one of them what is
//! about one destination, to all of them what is about a session, a table of the kernel's or the
//! configuration. The peers have taken their UPDATEs apart before ([`apart`]), so that the hub
//! does the same little for many routes as for one. While it has nothing to do they hand them on
//! themselves, under its lock and in its order ([`tell`]): no thread is woken for that.
//!
//! What the parts say of one thing is put together by the gatherer, one more thread: the answers
//! to a question, and the lines of the log. And what a neighbor is told of the whole table, that
//! it is complete (RFC 4724 §2) or being sent again (RFC 7313 §4), one part says for all
//! ([`Joint`]).
//!
//! With one part there is neither hub nor gatherer, and the RIB thread is told everything itself.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use bgpfc_config::Config;
use bgpfc_rib::join::{Join, join_next_hops, keyed};
use bgpfc_rib::{Multipath, Output, Rib, Shard, shard};
use bgpfc_rpki::Startup;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Afi, Safi};

use crate::convergence::Tracker;
use crate::coordinator::PeerTable;
use crate::messages::{
    FibMsg, NewPolicies, PAGE, RibMsg, RibQuery, RibReply, RibSettings, Turn, Which,
};
use crate::restart::RestartState;
use crate::rib::Transitions;
use crate::spent::WayBack;
use crate::{bmp, planes, rib};

/// Messages that a part may have queued before the hub waits for it. With 64 here one neighbor's
/// table is there a tenth sooner, but takes a third more memory at its peak. Those that wait for
/// the hub are bounded apart (`RIB_QUEUE`).
const PART_QUEUE: usize = 4;

/// How many parts the table has: decided at the start, and never changed.
static PARTS: AtomicUsize = AtomicUsize::new(1);

/// How many parts the table has.
pub(crate) fn count() -> usize {
    PARTS.load(Ordering::Relaxed)
}

/// Why the table of `config` has to be in one part, if it does: something of it looks at more
/// than one destination at a time.
pub(crate) fn alone(config: &Config) -> Option<&'static str> {
    let all = || {
        let ranges = config.dynamic.iter().map(|d| &d.neighbor);
        config.neighbors.iter().chain(ranges)
    };
    let holds_back = |l: &bgpfc_config::ast::MaximumPrefix| {
        l.action == bgpfc_config::ast::LimitAction::Discard
            || l.on == bgpfc_config::ast::LimitOn::Sent
    };
    match () {
        () if config.bird.as_ref().is_some_and(|b| !b.planes.is_empty()) => {
            Some("there are several tables, each with threads of its own")
        }
        () if !config.aggregates.is_empty() => Some("there are aggregates"),
        () if !config.bmp_stations.is_empty() => Some("there are monitoring stations"),
        () if (config.bird.as_ref())
            .is_some_and(|b| !b.labelers.is_empty() || !b.crossings.is_empty()) =>
        {
            Some("there are protocols that give labels")
        }
        () if config.bird.as_ref().is_some_and(|b| !b.objects.is_empty()) => {
            Some("there are static routes to other than IP prefixes")
        }
        () if config.mpls.is_some() || config.srv6.is_some() || config.vrf.is_some() => {
            Some("there are labels, SRv6 or a VRF")
        }
        () if config.signing_key.is_some() || all().any(|n| n.bgpsec.is_some()) => {
            Some("there are signed paths")
        }
        () if all().any(|n| n.families.iter().any(|f| !f.is_unicast())) => {
            Some("there are routes of other kinds than IPv4 and IPv6 unicast")
        }
        () if all().any(|n| n.maximum_prefix.iter().any(holds_back)) => {
            Some("there are prefix limits past which routes are held back")
        }
        () => None,
    }
}

/// Decide how many parts the table of `config` has while bgpfcd runs: as many as `threads` says,
/// or else as there are cores for us, unless there is a reason for one alone.
pub(crate) fn decide(config: &Config) -> usize {
    let cores = || thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let wanted = config.threads.map_or_else(cores, |n| usize::from(n.get()));
    let mut parts = wanted.clamp(1, shard::MOST);
    if let Some(why) = alone(config).filter(|_| parts > 1) {
        bgpfc_log::info!("the route table has one thread", why = why);
        parts = 1;
    } else {
        bgpfc_log::info!("route table", threads = parts);
    }
    PARTS.store(parts, Ordering::Relaxed);
    parts
}

/// The policies of `config` once for each part, `first` being those of one: each has notes of
/// its own of the route it looks at.
///
/// # Errors
/// `config` cannot do with the parts there are, after a reload; or the policies cannot be
/// compiled, which `first` could.
pub(crate) fn policies(
    config: &Config,
    first: bgpfc_policy::Engine,
) -> Result<NewPolicies, String> {
    if let Some(why) = alone(config).filter(|_| count() > 1) {
        return Err(format!(
            "{why}, which takes a route table with one thread: restart bgpfcd"
        ));
    }
    let mut all: Vec<Box<dyn bgpfc_rib::Policies>> = vec![Box::new(first)];
    for _ in 1..count() {
        all.push(Box::new(planes::engine(config)?));
    }
    Ok(NewPolicies(all, None))
}

/// `updates`, each a [`RibMsg::Update`], for the parts that have the destinations; in their order
/// for each.
///
/// Time: as [`shard::places`] for each.
pub(crate) fn apart(updates: Vec<RibMsg>, parts: usize) -> RibMsg {
    if parts == 1 {
        return RibMsg::Updates(updates);
    }
    let mut each: Vec<Vec<RibMsg>> = Vec::new();
    each.resize_with(parts, Vec::new);
    for msg in updates {
        let RibMsg::Update {
            peer,
            update,
            common: _,
            #[cfg(feature = "profiling")]
            started,
            #[cfg(feature = "profiling")]
                counts: _,
        } = msg
        else {
            continue;
        };
        let places = shard::places(&update, parts);
        let common = (places.len() > 1).then(Arc::default);
        #[cfg(feature = "profiling")]
        let first = places.first().copied();
        for place in places {
            each[place].push(RibMsg::Update {
                peer,
                update: Arc::clone(&update),
                common: common.clone(),
                #[cfg(feature = "profiling")]
                started,
                #[cfg(feature = "profiling")]
                counts: Some(place) == first,
            });
        }
    }
    let some = each.into_iter().enumerate().filter(|(_, u)| !u.is_empty());
    RibMsg::Parts(some.collect())
}

/// What a message to a neighbor says of a whole family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Mark {
    /// Everything has been sent once (RFC 4724 §2).
    EndOfRib,
    /// Everything is sent again from here (RFC 7313 §4).
    Begin,
    /// To here.
    End,
}

/// What the framed `message` marks, if it does.
fn mark_of(message: &[u8]) -> Option<(Mark, AddressFamily)> {
    // RFC 4271 §4.1: the header is 19 octets, the last of them the type.
    let (kind, body) = (*message.get(18)?, message.get(19..)?);
    let family = |afi: [u8; 2], safi: u8| AddressFamily {
        afi: Afi::from_u16(u16::from_be_bytes(afi)),
        safi: Safi::from_u8(safi),
    };
    match (kind, body) {
        // RFC 7313 §3.2: the subtype is between the AFI and the SAFI.
        (5, [a, b, 1, safi]) => Some((Mark::Begin, family([*a, *b], *safi))),
        (5, [a, b, 2, safi]) => Some((Mark::End, family([*a, *b], *safi))),
        // RFC 4724 §2: an empty UPDATE, or one with an empty MP_UNREACH_NLRI alone (type 15).
        (2, [0, 0, 0, 0]) => Some((Mark::EndOfRib, AddressFamily::IPV4_UNICAST)),
        (2, [0, 0, 0, 6, _, 15, 3, a, b, safi]) => Some((Mark::EndOfRib, family([*a, *b], *safi))),
        (2, [0, 0, 0, 7, _, 15, 0, 3, a, b, safi]) => {
            Some((Mark::EndOfRib, family([*a, *b], *safi)))
        }
        _ => None,
    }
}

/// What the parts have in common of one session.
#[derive(Debug, Default)]
pub(crate) struct Joint {
    /// The number of the session among those of the neighbor's thread: 0 for none of its.
    pub(crate) session: u64,
    /// The routes it has sent, for its limits.
    pub(crate) limits: Arc<bgpfc_rib::Joint>,
    /// How often each part has come to each mark.
    marks: Mutex<HashMap<(Mark, AddressFamily), Vec<u64>>>,
    /// The families of which it has been said that a route is held for a next hop that is on no
    /// network of ours.
    off_link: Mutex<Vec<AddressFamily>>,
    /// Where its UPDATEs go once they are done with.
    pub(crate) back: Option<WayBack>,
}

impl Joint {
    /// That of the session with the number `session`, whose UPDATEs go `back` in this way.
    pub(crate) fn of_session(session: u64, back: WayBack) -> Joint {
        Joint {
            session,
            back: Some(back),
            ..Joint::default()
        }
    }

    /// Whether nobody has asked this of `family` before.
    pub(crate) fn first_off_link(&self, family: AddressFamily) -> bool {
        let mut said = self.off_link.lock().unwrap_or_else(PoisonError::into_inner);
        let is_first = !said.contains(&family);
        if is_first {
            said.push(family);
        }
        is_first
    }

    /// `part` has come to `mark`, everything before which it has handed to the peer thread: do
    /// `send` if it is the one to say so for all. The first part that begins to send a family
    /// again says that, before any other goes on, and the last that ends says that. One that
    /// ends after another has begun once more does not: what the neighbor has then is not all.
    ///
    /// Time: O(n), n the parts.
    fn reach(&self, (mark, family): (Mark, AddressFamily), part: Shard, send: impl FnOnce()) {
        let mut marks = self.marks.lock().unwrap_or_else(PoisonError::into_inner);
        let begun = || {
            let all = marks.get(&(Mark::Begin, family));
            all.and_then(|v| v.iter().max().copied()).unwrap_or(0)
        };
        let before = begun();
        let times = (marks.entry((mark, family))).or_insert_with(|| vec![0; part.of]);
        times[part.index] += 1;
        let mine = times[part.index];
        let is_last = times.iter().all(|n| *n >= mine);
        let says = match mark {
            Mark::EndOfRib => is_last,
            Mark::Begin => mine > before,
            Mark::End => is_last && mine == before,
        };
        if says {
            send();
        }
    }

    /// How often all parts have sent `family` again to the end.
    fn sent_again(&self, family: AddressFamily) -> u64 {
        let marks = self.marks.lock().unwrap_or_else(PoisonError::into_inner);
        let ends = marks.get(&(Mark::End, family));
        ends.and_then(|v| v.iter().min().copied()).unwrap_or(0)
    }
}

/// What a RIB thread that has a part knows of the others.
#[derive(Clone, Debug)]
pub(crate) struct Part {
    pub(crate) shard: Shard,
    gatherer: Sender<Gather>,
    /// Whether each defers route selection (RFC 4724 §4.1).
    deferring: Arc<[AtomicBool]>,
}

impl Part {
    /// Have `messages` go to a neighbor with `send`, unless they are a mark that another part
    /// makes. What there was before for the neighbor has to be with its thread.
    pub(crate) fn mark(&self, joint: &Joint, messages: &[Vec<u8>], send: impl FnOnce()) {
        match messages {
            [one] => match mark_of(one) {
                Some(mark) => joint.reach(mark, self.shard, send),
                None => send(),
            },
            _ => send(),
        }
    }

    /// Whether one of `messages` is such a mark. The RIB has each by itself.
    pub(crate) fn is_mark(messages: &[Vec<u8>]) -> bool {
        matches!(messages, [one] if mark_of(one).is_some())
    }

    /// Say what became of the message with the number `seq`, or what came by itself, and whether
    /// this part `goes_on` through its routes to judge them again.
    pub(crate) fn say(&self, seq: Option<u64>, said: Vec<Said>, goes_on: bool) {
        let from = From {
            part: self.shard.index,
            goes_on,
        };
        let gather = match seq {
            Some(seq) => Gather::Counted(from, seq, said),
            None if said.is_empty() => return,
            None => Gather::Late(from, said),
        };
        // It is there as long as bgpfcd is.
        let _ = self.gatherer.send(gather);
    }

    /// Whether route selection is deferred here still, and whether it is anywhere.
    pub(crate) fn defers(&self, here: bool) -> bool {
        self.deferring[self.shard.index].store(here, Ordering::SeqCst);
        self.deferring.iter().any(|d| d.load(Ordering::SeqCst))
    }
}

/// Something of which every part has said its share.
#[derive(Debug)]
pub(crate) enum Said {
    /// A session ended: how many of its routes were deleted, and how many are kept for how long.
    Down {
        peer: IpAddr,
        deleted: usize,
        kept: Option<(usize, u16)>,
    },
    /// A neighbor began to send its routes again: how many wait for it.
    RefreshBegins {
        peer: IpAddr,
        family: AddressFamily,
        stale: usize,
    },
    /// Traffic is shared among other routes from now on: to how many destinations.
    Multipath(Multipath, usize),
    /// One of the reports of the RIB.
    Report(Output),
}

impl Said {
    /// Whether it is said at the end of a way through all routes.
    fn ends_walk(&self) -> bool {
        matches!(
            self,
            Said::Report(Output::Reimported(_) | Output::Revalidated(_))
        )
    }

    /// Add `other` if it is of the same thing, else give it back.
    fn join(&mut self, other: Said) -> Option<Said> {
        match (self, other) {
            (
                Said::Down {
                    peer,
                    deleted,
                    kept,
                },
                Said::Down {
                    peer: its,
                    deleted: more,
                    kept: others,
                },
            ) if *peer == its => {
                *deleted += more;
                if let (Some(all), Some(others)) = (kept, others) {
                    all.0 += others.0;
                }
            }
            (
                Said::RefreshBegins {
                    peer,
                    family,
                    stale,
                },
                Said::RefreshBegins {
                    peer: its,
                    family: of,
                    stale: more,
                },
            ) if (*peer, *family) == (its, of) => *stale += more,
            (Said::Multipath(_, n), Said::Multipath(_, m)) => *n += m,
            (Said::Report(all), Said::Report(more)) => {
                return join_reports(all, more).map(Said::Report);
            }
            (_, other) => return Some(other),
        }
        None
    }
}

/// Add `more` to `all` if it is of the same thing, else give it back.
fn join_reports(all: &mut Output, more: Output) -> Option<Output> {
    use Output as O;
    match (all, more) {
        (O::Revalidated(all), O::Revalidated(more)) => all.join(more),
        (O::Enforcement(all), O::Enforcement(more)) => all.join(more),
        (O::Aspa(all), O::Aspa(more)) => all.join(more),
        (O::Startup(all), O::Startup(more)) => all.join(more),
        (O::Reimported(all), O::Reimported(more)) => all.join(more),
        (O::NextHops(all), O::NextHops(more)) => all.join(more),
        (
            O::RequestRoutes { peer, families },
            O::RequestRoutes {
                peer: its,
                families: more,
            },
        ) if *peer == its => {
            let new = more.into_iter().filter(|f| !families.contains(f));
            let new: Vec<_> = new.collect();
            families.extend(new);
        }
        (
            O::StaleRemoved {
                peer,
                family,
                routes,
                why,
            },
            O::StaleRemoved {
                peer: its,
                family: of,
                routes: more,
                why: end,
            },
        ) if (*peer, *family, *why) == (its, of, end) => *routes += more,
        (
            O::LongLived {
                peer,
                family,
                routes,
                time,
            },
            O::LongLived {
                peer: its,
                family: of,
                routes: more,
                time: long,
            },
        ) if (*peer, *family, *time) == (its, of, long) => *routes += more,
        (_, more) => return Some(more),
    }
    None
}

/// Add each of `more` to the one of `all` that is of the same thing, or by itself.
fn join_all(all: &mut Vec<Said>, more: Vec<Said>) {
    for said in more {
        let mut left = Some(said);
        for a in all.iter_mut() {
            left = left.and_then(|s| a.join(s));
        }
        all.extend(left);
    }
}

/// The part of the table that says something, and whether it is on its way through its routes
/// still, to judge them again.
#[derive(Clone, Copy, Debug)]
struct From {
    part: usize,
    goes_on: bool,
}

/// What the gatherer is told.
enum Gather {
    /// What one part says of the message with this number.
    Counted(From, u64, Vec<Said>),
    /// What one says without being asked: the others will as well, about now.
    Late(From, Vec<Said>),
    /// The answers of all to a question, for who asked it.
    Answers(RibQuery, Vec<Receiver<RibReply>>, SyncSender<RibReply>),
    /// Numbers that belong together.
    Sum(Vec<Receiver<usize>>, SyncSender<usize>),
}

/// How long the others are waited for that have something to say of a thing.
const ABOUT_NOW: Duration = Duration::from_millis(100);

/// What the parts say at the end of their ways through all routes, one long after another:
/// together it is what became of a reload, so it is kept until the last is there.
#[derive(Default)]
struct Walks {
    /// The parts that are on their way.
    on: BTreeSet<usize>,
    said: Vec<Said>,
    /// The last message there was when something was kept: a part that has not come to it may
    /// have a way before it.
    after: u64,
}

impl Walks {
    /// A part says whether it goes on.
    fn hear(&mut self, from: From) {
        if from.goes_on {
            self.on.insert(from.part);
        } else {
            self.on.remove(&from.part);
        }
    }

    /// Keep of `said` what others may add to, and give the rest back. `last` is the number of
    /// the last message that a part has come to.
    fn keep(&mut self, said: Vec<Said>, last: u64) -> Vec<Said> {
        if self.on.is_empty() && self.said.is_empty() {
            return said;
        }
        let (kept, rest): (Vec<_>, Vec<_>) = said.into_iter().partition(Said::ends_walk);
        if !kept.is_empty() {
            self.after = last;
        }
        join_all(&mut self.said, kept);
        rest
    }

    /// What was kept, once no part is on its way or, with `first` the first message that not all
    /// have come to, may be soon.
    fn done(&mut self, first: Option<u64>) -> Vec<Said> {
        if self.on.is_empty() && first.is_none_or(|n| n > self.after) {
            return std::mem::take(&mut self.said);
        }
        Vec::new()
    }
}

/// Put together what `parts` parts say, for as long as there is one.
fn gather(rx: &Receiver<Gather>, parts: usize, say: &mut impl FnMut(Said)) {
    let mut kept = Transitions::default();
    let say = &mut |kept: &mut Transitions, said: Said| {
        if let Said::Report(Output::Revalidated(r)) = &said {
            kept.record(r, SystemTime::now(), Instant::now());
        }
        say(said);
    };
    // What was taken from `rx` ahead of its turn.
    let mut ahead: VecDeque<Gather> = VecDeque::new();
    let mut open: BTreeMap<u64, (usize, Vec<Said>)> = BTreeMap::new();
    let mut late: Vec<Said> = Vec::new();
    let mut due: Option<Instant> = None;
    let mut walks = Walks::default();
    // The last message that a part has come to.
    let mut last = 0;
    loop {
        let msg = match due {
            _ if !ahead.is_empty() => ahead.pop_front().ok_or(RecvTimeoutError::Timeout),
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(at) => rx.recv_timeout(at.saturating_duration_since(Instant::now())),
        };
        match msg {
            Ok(Gather::Counted(from, seq, said)) => {
                last = last.max(seq);
                // One that was on its way says what became of that; what others do by now they
                // may have said without a way.
                let said = if walks.on.contains(&from.part) {
                    walks.keep(said, last)
                } else {
                    said
                };
                walks.hear(from);
                let (heard, all) = open.entry(seq).or_default();
                *heard += 1;
                join_all(all, said);
                if *heard == parts {
                    let (_, all) = open.remove(&seq).unwrap_or_default();
                    for said in walks.keep(all, last) {
                        say(&mut kept, said);
                    }
                }
            }
            Ok(Gather::Late(from, said)) => {
                let said = walks.keep(said, last);
                walks.hear(from);
                if !said.is_empty() {
                    join_all(&mut late, said);
                    due.get_or_insert(Instant::now() + ABOUT_NOW);
                }
            }
            // The changes of state are kept here, where those of all parts are one list. An
            // answer has every change from before the question: once the parts have come to
            // that, what they said of them is there.
            Ok(Gather::Answers(RibQuery::Transitions, answers, reply)) if answers.is_empty() => {
                let _ = reply.send(RibReply::Transitions(kept.report()));
            }
            Ok(Gather::Answers(RibQuery::Transitions, answers, reply)) => {
                for part in answers {
                    drop(part.recv());
                }
                ahead.extend(rx.try_iter());
                ahead.push_back(Gather::Answers(RibQuery::Transitions, Vec::new(), reply));
            }
            Ok(Gather::Answers(query, answers, reply)) => {
                let answers = answers.into_iter().filter_map(|a| a.recv().ok()).collect();
                if let Some(answer) = answer(&query, answers) {
                    let _ = reply.send(answer);
                }
            }
            Ok(Gather::Sum(numbers, reply)) => {
                let sum = numbers.into_iter().filter_map(|n| n.recv().ok()).sum();
                let _ = reply.send(sum);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        for said in walks.done(open.keys().next().copied()) {
            say(&mut kept, said);
        }
        if due.is_some_and(|at| at <= Instant::now()) {
            due = None;
            for said in std::mem::take(&mut late) {
                say(&mut kept, said);
            }
        }
    }
}

/// Put a page of each part together, sorted lists each of whose destinations is in one of them.
/// One that has [`PAGE`] may have more after it: what the others have past its last destination
/// is left out, which is little where the parts are alike. So a page has as many times more as
/// there are parts, and to list the whole table each of them goes through its own once.
fn page<T>(lists: Vec<Vec<T>>, key: impl Fn(&T) -> Prefix) -> Vec<T> {
    let full = lists.iter().filter(|part| part.len() >= PAGE);
    let end = full.filter_map(|part| part.last()).map(&key).min();
    let mut all: Vec<T> = lists.into_iter().flatten().collect();
    if let Some(end) = end {
        all.retain(|t| key(t) <= end);
    }
    // Runs that are in order already.
    all.sort_by_key(|t| key(t));
    all
}

/// What `answers`, those of the parts in their order, come to; `None` without one.
fn answer(query: &RibQuery, answers: Vec<RibReply>) -> Option<RibReply> {
    macro_rules! lists {
        ($kind:ident) => {
            answers
                .into_iter()
                .filter_map(|a| match a {
                    RibReply::$kind(v) => Some(v),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
    }
    /// The first with the others added.
    fn joined<T>(all: Vec<T>, mut add: impl FnMut(&mut T, T)) -> Option<T> {
        let mut all = all.into_iter();
        let mut first = all.next()?;
        all.for_each(|other| add(&mut first, other));
        Some(first)
    }
    Some(match query {
        RibQuery::Routes {
            prefix: Some(_), ..
        } => {
            // The longest one that covers it.
            let found = lists!(Routes).into_iter().filter(|r| !r.is_empty());
            let longest = found.max_by_key(|r| r[0].prefix.prefix_len());
            RibReply::Routes(longest.unwrap_or_default())
        }
        RibQuery::Routes { .. } => RibReply::Routes(page(lists!(Routes), |r| r.prefix)),
        RibQuery::AdjRibsIn { .. } => RibReply::AdjRibsIn(page(lists!(AdjRibsIn), |r| r.0)),
        RibQuery::FibRoutes { .. } => RibReply::FibRoutes(page(lists!(FibRoutes), |r| r.0)),
        RibQuery::Own => {
            let mut all = lists!(Own).concat();
            all.sort_by_key(|r| r.prefix);
            RibReply::Own(all)
        }
        RibQuery::OwnCounts => RibReply::OwnCounts(lists!(OwnCounts).concat()),
        RibQuery::Memory => RibReply::Memory(joined(lists!(Memory), Join::join)?),
        RibQuery::Totals(_) => RibReply::Totals(joined(lists!(Totals), Join::join)?),
        RibQuery::Peers(_) => RibReply::Peers(joined(lists!(Peers), |all, other| {
            keyed(all, other, |p| p.0.addr, |a, b| a.1.join(b.1));
        })?),
        RibQuery::Sources => RibReply::Sources(joined(lists!(Sources), |all, other| {
            keyed(all, other, |p| p.addr, |_, _| {});
        })?),
        RibQuery::Find(..) => RibReply::Found(joined(lists!(Found), |_, _| {})?),
        // There is one part alone where routes get labels.
        RibQuery::Crossed => RibReply::Crossed(Vec::new(), 0),
        RibQuery::LabelsGiven(_) => RibReply::LabelsGiven(joined(lists!(LabelsGiven), |_, _| {})?),
        RibQuery::Told(_) => RibReply::Told(joined(lists!(Told), |all, other| {
            for (a, b) in all.iter_mut().zip(other) {
                *a = [a[0] + b[0], a[1] + b[1]];
            }
        })?),
        RibQuery::NextHops => RibReply::NextHops(joined(lists!(NextHops), |all, other| {
            join_next_hops(&mut all.next_hops, other.next_hops);
        })?),
        RibQuery::Damped(_) => {
            let mut all = lists!(Damped).concat();
            all.sort_by_key(|(_, d)| d.prefix);
            RibReply::Damped(all)
        }
        RibQuery::Restart(_) => RibReply::Restart(joined(lists!(Restart), join_restarts)?),
        // One part alone is asked, or the hub or the gatherer knows.
        RibQuery::Page { .. }
        | RibQuery::Convergence
        | RibQuery::FlowRules
        | RibQuery::Transitions => answers.into_iter().next()?,
    })
}

/// Graceful Restart: whatever waits in one part waits, and the routes are those of all.
fn join_restarts(all: &mut crate::messages::RestartReport, other: crate::messages::RestartReport) {
    keyed(
        &mut all.deferred,
        other.deferred,
        |d| d.0,
        |a, b| {
            a.1 = a.1.max(b.1);
            a.2 = a.2.max(b.2);
        },
    );
    keyed(
        &mut all.stale,
        other.stale,
        |s| s.peer.addr,
        |a, b| {
            keyed(&mut a.routes, b.routes, |r| r.0, |a, b| a.1 += b.1);
        },
    );
    keyed(
        &mut all.refreshing,
        other.refreshing,
        |r| (r.refresh.addr, r.refresh.family),
        |a, b| a.routes += b.routes,
    );
}

/// How long the routes of a family are waited for that are being sent to a neighbor again,
/// before it is sent them once more.
const AT_LAST: Duration = Duration::from_mins(5);

/// How often the hub looks whether they have been.
const LOOK: Duration = Duration::from_millis(100);

/// A family that a neighbor is sent again, between marks.
#[derive(Debug)]
struct Again {
    /// How often it has been.
    times: u64,
    since: Instant,
    /// Once more after that.
    waits: bool,
}

/// A session of whose routes that are sent again the neighbor is told the beginning and the end.
struct Marked {
    joint: Arc<Joint>,
    families: Vec<AddressFamily>,
    again: HashMap<AddressFamily, Again>,
}

/// Hands on what it is told ([the module](self)).
struct Hub {
    parts: Vec<SyncSender<RibMsg>>,
    gatherer: Sender<Gather>,
    fib: SyncSender<FibMsg>,
    deferring: Arc<[AtomicBool]>,
    start: Option<Box<Tracker>>,
    startup: Startup,
    /// The number of the last message that all are to say something of.
    seq: u64,
    marked: HashMap<IpAddr, Marked>,
    /// Whether one of them may have a family that waits ([`Again::waits`]).
    waits: bool,
}

/// Start a RIB thread for each of `ribs`, and what is in front of and behind them.
pub(crate) fn spawn(
    ribs: Vec<Rib>,
    settings: &RibSettings,
    (rx, peers, fib): (Receiver<RibMsg>, &PeerTable, &SyncSender<FibMsg>),
    restart: &Arc<RestartState>,
    (feed, startup): (impl Fn() -> bmp::Feed, Startup),
) {
    let of = ribs.len();
    let (gatherer, answers) = channel();
    let deferring: Arc<[AtomicBool]> = (ribs.iter())
        .map(|r| AtomicBool::new(!r.deferred().is_empty()))
        .collect();
    let mut parts = Vec::with_capacity(of);
    for (index, rib) in ribs.into_iter().enumerate() {
        let (tx, rx) = sync_channel(PART_QUEUE);
        parts.push(tx);
        let part = Part {
            shard: Shard { index, of },
            gatherer: gatherer.clone(),
            deferring: Arc::clone(&deferring),
        };
        let settings = RibSettings {
            part: Some(part),
            ..settings.clone()
        };
        rib::spawn(
            rib,
            settings,
            rx,
            Arc::clone(peers),
            fib.clone(),
            Arc::clone(restart),
            feed(),
        );
    }
    let to = Arc::clone(peers);
    run("rib-reports", move || {
        gather(&answers, of, &mut |said| rib::say(said, &to, &None));
    });
    let hub = Hub {
        parts,
        gatherer,
        fib: fib.clone(),
        deferring,
        start: None,
        startup,
        seq: 0,
        marked: HashMap::new(),
        waits: false,
    };
    let door = Arc::new(Door {
        hub: Mutex::new(hub),
        busy: AtomicBool::new(false),
    });
    // Set once: there is one table in several parts.
    let _ = DOOR.set(Arc::clone(&door));
    run("rib-hub", move || serve(&door, &rx));
}

/// The hub, for its own thread, and for those that have UPDATEs while it has nothing to do and
/// hand them on themselves.
struct Door {
    hub: Mutex<Hub>,
    /// Its thread has something, or waits for the lock with it: nobody goes before.
    busy: AtomicBool,
}

static DOOR: OnceLock<Arc<Door>> = OnceLock::new();

/// Tell the RIB, which `rib` leads to, `msg` of a peer that has `waiting` messages in front of
/// the hub. UPDATEs go to the parts at once if there are none and the hub is free, and all else
/// is in line. What a peer says stays in order, which is what matters of UPDATEs. Whether there
/// is a RIB thread.
pub(crate) fn tell(rib: &SyncSender<RibMsg>, waiting: &Arc<AtomicUsize>, msg: RibMsg) -> bool {
    match DOOR.get() {
        None => rib.send(msg).is_ok(),
        Some(door) => door.tell(rib, waiting, msg),
    }
}

/// UPDATEs, by the part that they are for.
type Parts = Vec<(usize, Vec<RibMsg>)>;

impl Door {
    fn tell(&self, rib: &SyncSender<RibMsg>, waiting: &Arc<AtomicUsize>, msg: RibMsg) -> bool {
        let msg = match msg {
            RibMsg::Parts(parts) if waiting.load(Ordering::SeqCst) == 0 => match self.hand(parts) {
                Ok(()) => return true,
                Err(parts) => RibMsg::Parts(parts),
            },
            msg => msg,
        };
        let msg = RibMsg::InTurn(Box::new(msg), Turn::of(waiting));
        rib.send(msg).is_ok()
    }

    fn lock(&self) -> MutexGuard<'_, Hub> {
        self.hub.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hand on `parts`, or give them back if they have to be in line.
    fn hand(&self, parts: Parts) -> Result<(), Parts> {
        if self.busy.load(Ordering::SeqCst) {
            return Err(parts);
        }
        match self.hub.try_lock() {
            // Until bgpfcd has converged the hub looks at everything.
            Ok(hub) if hub.start.is_none() => hub.hand_parts(parts),
            _ => return Err(parts),
        }
        Ok(())
    }
}

fn serve(door: &Door, rx: &Receiver<RibMsg>) {
    loop {
        let (due, waits) = {
            let hub = door.lock();
            (hub.due(Instant::now()), hub.waits)
        };
        let Ok(msg) = rib::next(rx, due) else {
            return;
        };
        door.busy.store(true, Ordering::SeqCst);
        door.lock().take(msg, waits);
        door.busy.store(false, Ordering::SeqCst);
    }
}

fn run(name: &'static str, f: impl FnOnce() + Send + 'static) {
    let started = thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || crate::vital::run(name, f));
    started.expect("spawning a thread of the rib");
}

impl Hub {
    /// When there is something to do though nothing is said.
    fn due(&self, now: Instant) -> Option<Instant> {
        let start = self.start.as_ref().and_then(|s| s.next_deadline(now));
        // The parts tell nobody when they defer route selection no longer.
        let looks = self.waits || (self.start.is_some() && self.defers());
        start.into_iter().chain(looks.then(|| now + LOOK)).min()
    }

    /// Hand on `msg`, or do what is due. Some family `waits`, or did before it came.
    fn take(&mut self, msg: Option<RibMsg>, waits: bool) {
        let now = Instant::now();
        let (msg, _turn) = match msg {
            Some(RibMsg::InTurn(msg, turn)) => (Some(*msg), Some(turn)),
            msg => (msg, None),
        };
        if let Some(msg) = msg {
            if let Some(start) = &mut self.start {
                start.before(&msg, now);
            }
            self.hand_on(msg, now);
        }
        if waits {
            self.once_more(now);
        }
        self.follow_start(now);
    }

    fn hand_parts(&self, parts: Parts) {
        for (place, updates) in parts {
            self.to(place, RibMsg::Updates(updates));
        }
    }

    /// Whether route selection is deferred in some part (RFC 4724 §4.1).
    fn defers(&self) -> bool {
        self.deferring.iter().any(|d| d.load(Ordering::SeqCst))
    }

    /// One part.
    fn to(&self, place: usize, msg: RibMsg) {
        // A bounded channel: one that has too much to do holds up those that give it more.
        if self.parts[place].send(msg).is_err() {
            bgpfc_log::error!("rib thread gone");
        }
    }

    /// Every part, each with what `msg` has for it.
    fn each(&self, mut msg: impl FnMut(usize) -> RibMsg) {
        for place in 0..self.parts.len() {
            self.to(place, msg(place));
        }
    }

    /// Every part, which says something of it.
    fn counted(&mut self, mut msg: impl FnMut(usize) -> RibMsg) {
        self.seq += 1;
        let seq = self.seq;
        self.each(|place| RibMsg::Counted(seq, Box::new(msg(place))));
    }

    /// Every part, whose numbers `reply` wants the sum of.
    fn summed(&self, reply: SyncSender<usize>, msg: impl Fn(SyncSender<usize>) -> RibMsg) {
        let mut numbers = Vec::new();
        self.each(|_| {
            let (tx, rx) = sync_channel(1);
            numbers.push(rx);
            msg(tx)
        });
        let _ = self.gatherer.send(Gather::Sum(numbers, reply));
    }

    /// Time: O(n), n the parts, whatever is in `msg`, but for UPDATEs that are not taken apart.
    fn hand_on(&mut self, msg: RibMsg, now: Instant) {
        match msg {
            RibMsg::Parts(parts) => self.hand_parts(parts),
            RibMsg::Updates(updates) => self.hand_on(apart(updates, self.parts.len()), now),
            msg @ RibMsg::Update { .. } => {
                self.hand_on(apart(vec![msg], self.parts.len()), now);
            }
            RibMsg::Query(query, reply) => self.ask(*query, reply),
            RibMsg::Converge(tracker) => self.start = Some(tracker),
            RibMsg::SetAwaited(_) => {}
            RibMsg::PeerUp { .. } => self.peer_up(msg),
            RibMsg::RouteRefresh { peer, family } => {
                self.send_again(peer, Some(family), now, || RibMsg::RouteRefresh {
                    peer,
                    family,
                });
            }
            RibMsg::Resend { peer } => {
                self.send_again(peer, None, now, || RibMsg::Resend { peer });
            }
            RibMsg::ClearDamping(peer, reply) => {
                self.summed(reply, |tx| RibMsg::ClearDamping(peer, tx));
            }
            // The mode changes once, and then each says what is to be there.
            RibMsg::FibMode(mode, reply) => {
                if self.fib.send(FibMsg::SetMode(mode)).is_err() {
                    bgpfc_log::error!("fib thread gone");
                }
                self.summed(reply, |tx| RibMsg::FibMode(mode, tx));
            }
            RibMsg::ToFib(msg) => drop(self.fib.send(*msg)),
            RibMsg::VerifyFib => self.to(0, RibMsg::VerifyFib),
            RibMsg::SetPolicies {
                policies,
                reimport,
                reexport,
            } => {
                let mut policies = policies.0.into_iter();
                let common = Arc::new(bgpfc_rib::Common::table());
                self.counted(|_| RibMsg::SetPolicies {
                    policies: Box::new(NewPolicies(
                        policies.next().into_iter().collect(),
                        Some(Arc::clone(&common)),
                    )),
                    reimport: reimport.clone(),
                    reexport: reexport.clone(),
                });
            }
            RibMsg::SetStartup(startup) => {
                self.startup = startup;
                self.counted(|_| RibMsg::SetStartup(startup));
            }
            RibMsg::PeerDown { peer, retain, why } => {
                self.marked.remove(&peer);
                self.counted(|_| RibMsg::PeerDown {
                    peer,
                    retain: retain.clone(),
                    why: why.clone(),
                });
            }
            RibMsg::Validation(change) => {
                self.counted(|_| RibMsg::Validation(change.clone()));
            }
            RibMsg::RefreshBegin { peer, family } => {
                self.counted(|_| RibMsg::RefreshBegin { peer, family });
            }
            RibMsg::SetMultipath(new) => self.counted(|_| RibMsg::SetMultipath(new)),
            RibMsg::SetEnforcement(mode) => self.counted(|_| RibMsg::SetEnforcement(mode)),
            RibMsg::SetAspa(mode) => self.counted(|_| RibMsg::SetAspa(mode)),
            RibMsg::Kernel(table, update) => {
                self.counted(|_| RibMsg::Kernel(table, update.clone()));
            }
            other => self.plainly(other),
        }
    }

    /// The messages of which nothing is said, for every part.
    fn plainly(&self, msg: RibMsg) {
        match msg {
            RibMsg::RefreshEnd { peer, family } => {
                self.each(|_| RibMsg::RefreshEnd { peer, family });
            }
            RibMsg::EndOfRib { peer, family } => {
                self.each(|_| RibMsg::EndOfRib { peer, family });
            }
            RibMsg::Filter { peer, message } => self.each(|_| RibMsg::Filter {
                peer,
                message: message.clone(),
            }),
            RibMsg::AddNeighbor(new) => self.each(|_| RibMsg::AddNeighbor(new.clone())),
            RibMsg::SetIntervals(new) => self.each(|_| RibMsg::SetIntervals(new.clone())),
            RibMsg::SetPrefixLimits(new) => self.each(|_| RibMsg::SetPrefixLimits(new.clone())),
            RibMsg::SetAddPathLimits(new) => {
                self.each(|_| RibMsg::SetAddPathLimits(new.clone()));
            }
            RibMsg::SetDraining(peers) => self.each(|_| RibMsg::SetDraining(peers.clone())),
            RibMsg::SetTimes(on) => self.each(|_| RibMsg::SetTimes(on)),
            RibMsg::SetResolving(cost, on) => self.each(|_| RibMsg::SetResolving(cost, on)),
            RibMsg::SetOrigination(own) => self.each(|_| RibMsg::SetOrigination(own.clone())),
            RibMsg::Igp(msg) => self.each(|_| RibMsg::Igp(msg.clone())),
            RibMsg::Room => self.each(|_| RibMsg::Room),
            // What `alone` keeps from being here: tables beside the main ones, stations, flow
            // specifications and signed paths. That there are none is said all the same.
            _ => {}
        }
    }

    fn peer_up(&mut self, msg: RibMsg) {
        let RibMsg::PeerUp {
            peer,
            local_addr,
            session,
            settings,
            transport,
            joint,
        } = msg
        else {
            return;
        };
        self.marked.remove(&peer);
        if session.route_refresh.enhanced() {
            let marked = Marked {
                joint: Arc::clone(&joint),
                families: session.families.clone(),
                again: HashMap::new(),
            };
            self.marked.insert(peer, marked);
        }
        self.each(|_| RibMsg::PeerUp {
            peer,
            local_addr,
            session: session.clone(),
            settings: settings.clone(),
            transport: transport.clone(),
            joint: Arc::clone(&joint),
        });
    }

    /// Have `peer` be sent `family`, or all it has, again. Where it is told the beginning and the
    /// end, the parts do so once each for each time, and one time after the other: a request
    /// that comes meanwhile is for once more after that, however many there are.
    fn send_again(
        &mut self,
        peer: IpAddr,
        family: Option<AddressFamily>,
        now: Instant,
        msg: impl Fn() -> RibMsg,
    ) {
        let Some(marked) = self.marked.get_mut(&peer) else {
            self.each(|_| msg());
            return;
        };
        let families = family.map_or_else(|| marked.families.clone(), |f| vec![f]);
        for family in families {
            let known = marked.families.contains(&family);
            let again = marked.again.entry(family).or_insert(Again {
                times: 0,
                since: now,
                waits: false,
            });
            // One that is not of the session is passed by.
            again.waits |= known;
            self.waits |= known;
        }
        self.once_more(now);
    }

    /// Begin with the families that wait for the last time to be over, where it is.
    fn once_more(&mut self, now: Instant) {
        if self.defers() {
            // Those that defer route selection would pass it by.
            return;
        }
        let mut due = Vec::new();
        self.waits = false;
        for (peer, marked) in &mut self.marked {
            for (family, again) in marked.again.iter_mut().filter(|(_, a)| a.waits) {
                let is_over = marked.joint.sent_again(*family) >= again.times
                    || now.saturating_duration_since(again.since) >= AT_LAST;
                if is_over {
                    *again = Again {
                        times: again.times + 1,
                        since: now,
                        waits: false,
                    };
                    due.push((*peer, *family));
                } else {
                    self.waits = true;
                }
            }
        }
        for (peer, family) in due {
            self.each(|_| RibMsg::RouteRefresh { peer, family });
        }
    }

    /// Ask the parts that know something of `query`.
    fn ask(&self, query: RibQuery, reply: SyncSender<RibReply>) {
        let one = match &query {
            RibQuery::Convergence => {
                let start = self.start.as_ref().map(|s| s.report(Instant::now()));
                let _ = reply.send(RibReply::Convergence(start));
                return;
            }
            RibQuery::Routes {
                prefix: Some(p),
                which,
                ..
            } if *which != Which::Longest => Some(Shard::place(*p, self.parts.len())),
            RibQuery::FlowRules | RibQuery::Page { .. } => Some(0),
            _ => None,
        };
        if let Some(place) = one {
            return self.to(place, RibMsg::Query(Box::new(query), reply));
        }
        let mut answers = Vec::new();
        self.each(|_| {
            let (tx, rx) = sync_channel(1);
            answers.push(rx);
            RibMsg::Query(Box::new(query.clone()), tx)
        });
        let _ = (self.gatherer).send(Gather::Answers(query, answers, reply));
    }

    /// Whether BGP has converged since the start, as far as that goes on.
    fn follow_start(&mut self, now: Instant) {
        let Some(mut start) = self.start.take() else {
            return;
        };
        // RFC 4724 §4.1, and `startup hold`: as the RIB thread has it.
        let defers = self.defers();
        start.go_on(!defers, self.startup == Startup::Accept, now, || {
            // Each asks the FIB thread after every change it has made so far.
            let mut answers = Vec::new();
            self.each(|_| {
                let (tx, rx) = sync_channel(1);
                answers.push(rx);
                RibMsg::ToFib(Box::new(FibMsg::Mode(tx)))
            });
            answers
        });
        self.start = Some(start);
    }
}

#[cfg(test)]
mod tests {
    use bgpfc_rib::PeerStats;
    use bgpfc_rib::join;
    use bgpfc_wire::header::{MessageType, frame};
    use bgpfc_wire::route_refresh::RouteRefreshMessage;
    use bgpfc_wire::update::{AddPathFamilies, EncodeContext, UpdateMessage};
    use proptest::prelude::*;

    use super::*;

    const V4: AddressFamily = AddressFamily::IPV4_UNICAST;
    const V6: AddressFamily = AddressFamily::IPV6_UNICAST;
    /// Of a part that is not on its way through its routes.
    const DONE: From = From {
        part: 0,
        goes_on: false,
    };

    fn update(u: &UpdateMessage) -> Vec<u8> {
        let to = EncodeContext {
            four_octet_as: true,
            extended_next_hop: false,
            add_path: AddPathFamilies::NONE,
        };
        frame(MessageType::Update, &u.encode(&to).unwrap()).unwrap()
    }

    /// Whether a message goes to the parts at once or by the hub's thread, and whatever others
    /// say meanwhile, what one peer says stays in order.
    #[test]
    fn what_a_peer_says_stays_in_order() {
        const EACH: u8 = 200;
        let (part, parts) = sync_channel(PART_QUEUE);
        let hub = Hub {
            parts: vec![part],
            gatherer: channel().0,
            fib: sync_channel(1).0,
            deferring: Arc::new([]),
            start: None,
            startup: Startup::Accept,
            seq: 0,
            marked: HashMap::new(),
            waits: false,
        };
        let (hub, busy) = (Mutex::new(hub), AtomicBool::new(false));
        let door = Arc::new(Door { hub, busy });
        let (rib, rx) = sync_channel(2);
        let served = Arc::clone(&door);
        let hub = thread::spawn(move || serve(&served, &rx));
        let said = |peer: u8, n: u8| RibMsg::RefreshEnd {
            peer: IpAddr::from([192, 0, peer, n]),
            family: V4,
        };
        let peers = [1, 2, 3].map(|peer| {
            let (door, rib) = (Arc::clone(&door), rib.clone());
            thread::spawn(move || {
                let waiting = Arc::default();
                for n in 0..EACH {
                    // One in five has to be in line.
                    let msg = match n % 5 {
                        0 => said(peer, n),
                        _ => RibMsg::Parts(vec![(0, vec![said(peer, n)])]),
                    };
                    assert!(door.tell(&rib, &waiting, msg));
                }
            })
        });
        drop((rib, door));
        let mut next = [0; 4];
        while let Ok(msg) = parts.recv() {
            let all = match msg {
                RibMsg::Updates(all) => all,
                one => vec![one],
            };
            for msg in all {
                let RibMsg::RefreshEnd {
                    peer: IpAddr::V4(at),
                    ..
                } = msg
                else {
                    panic!("not what was said: {msg:?}");
                };
                let [.., peer, n] = at.octets();
                assert_eq!(n, next[usize::from(peer)]);
                next[usize::from(peer)] += 1;
            }
        }
        assert_eq!(next, [0, EACH, EACH, EACH]);
        for p in peers {
            p.join().unwrap();
        }
        hub.join().unwrap();
    }

    #[test]
    fn marks_are_told_from_routes() {
        for family in [V4, V6] {
            let begin = RouteRefreshMessage::begin(family).frame();
            assert_eq!(mark_of(&begin), Some((Mark::Begin, family)));
            let end = RouteRefreshMessage::end(family).frame();
            assert_eq!(mark_of(&end), Some((Mark::End, family)));
            let end = update(&UpdateMessage::end_of_rib(family));
            assert_eq!(mark_of(&end), Some((Mark::EndOfRib, family)));
        }
        let some = update(&UpdateMessage {
            withdrawn: vec!["10.0.0.0/8".parse().unwrap()],
            ..UpdateMessage::default()
        });
        assert_eq!(mark_of(&some), None);
        assert_eq!(mark_of(&bgpfc_wire::keepalive::KEEPALIVE), None);
        assert!(!Part::is_mark(&[some]));
        assert!(!Part::is_mark(&[]));
    }

    proptest! {
        /// Every part sends the table some times over. In whatever order they get on, each time
        /// is begun by the first, which is before any route of that time, and the last time is
        /// ended by the last, after all of them; and no end is said that is not one.
        #[test]
        fn a_neighbor_is_told_the_beginning_and_the_end_once(
            of in 1usize..5,
            times in 1usize..4,
            order in prop::collection::vec(any::<prop::sample::Index>(), 0..40),
        ) {
            let joint = Joint::default();
            let mut said = Vec::new();
            // For each part, how many marks it has come to: begin, end, begin, ...
            let mut at = vec![0usize; of];
            let mut order = order.into_iter();
            loop {
                let left: Vec<usize> = (0..of).filter(|p| at[*p] < 2 * times).collect();
                if left.is_empty() {
                    break;
                }
                let index = order.next().map_or(left[0], |i| *i.get(&left));
                let mark = if at[index].is_multiple_of(2) { Mark::Begin } else { Mark::End };
                let time = at[index] / 2 + 1;
                joint.reach((mark, V4), Shard { index, of }, || said.push((mark, time)));
                at[index] += 1;
                match mark {
                    // Somebody has said so by now.
                    Mark::Begin => prop_assert!(said.contains(&(Mark::Begin, time))),
                    _ => if said.last() == Some(&(Mark::End, time)) {
                        prop_assert!(at.iter().all(|a| *a == 2 * time), "{:?}", at);
                    },
                }
            }
            let begins: Vec<_> = said.iter().filter(|s| s.0 == Mark::Begin).collect();
            prop_assert_eq!(begins.len(), times);
            prop_assert_eq!(said.last(), Some(&(Mark::End, times)));
            prop_assert_eq!(joint.sent_again(V4), times as u64);
        }

        /// A listing in pages is that of the whole table, whatever the parts.
        #[test]
        fn pages_of_the_parts_are_pages_of_the_table(
            nets in prop::collection::btree_map(0u32..5000, 1usize..4, 0..3000),
            of in 1usize..6,
        ) {
            let prefix = |n: u32| Prefix::new(std::net::Ipv4Addr::from_bits(n << 8).into(), 24).unwrap();
            let all: Vec<(Prefix, usize)> = (nets.iter())
                .flat_map(|(n, k)| (0..*k).map(|i| (prefix(*n), i)))
                .collect();
            // As the parts answer: no destination is cut in two.
            let part = |place: usize, after: Option<Prefix>| {
                let mut page: Vec<(Prefix, usize)> = Vec::new();
                for r in all.iter().filter(|r| Shard::place(r.0, of) == place && Some(r.0) > after) {
                    if page.len() >= PAGE && page.last().is_some_and(|l| l.0 != r.0) {
                        break;
                    }
                    page.push(*r);
                }
                page
            };
            let (mut got, mut after) = (Vec::new(), None);
            loop {
                let lists = (0..of).map(|p| part(p, after)).collect();
                let page = page(lists, |r| r.0);
                let Some(last) = page.last() else { break };
                after = Some(last.0);
                let is_last = page.len() < PAGE;
                got.extend(page);
                if is_last {
                    break;
                }
            }
            prop_assert_eq!(got, all);
        }
    }

    #[test]
    fn what_the_parts_say_of_one_thing_is_said_once() {
        let (tx, rx) = channel();
        let peer = IpAddr::from([192, 0, 2, 1]);
        let down = |deleted, kept| Said::Down {
            peer,
            deleted,
            kept,
        };
        let asks = |families: &[AddressFamily]| {
            Said::Report(Output::RequestRoutes {
                peer,
                families: families.to_vec(),
            })
        };
        // Two messages, of which one part has done with the second before another has with the
        // first.
        tx.send(Gather::Counted(DONE, 1, vec![down(3, Some((1, 120)))]))
            .unwrap();
        tx.send(Gather::Counted(DONE, 2, vec![asks(&[V4])]))
            .unwrap();
        tx.send(Gather::Counted(DONE, 2, vec![])).unwrap();
        tx.send(Gather::Counted(DONE, 1, vec![down(4, Some((2, 120)))]))
            .unwrap();
        tx.send(Gather::Late(DONE, vec![asks(&[V4])])).unwrap();
        tx.send(Gather::Late(DONE, vec![asks(&[V4, V6])])).unwrap();
        let (sum, summed) = sync_channel(1);
        let numbers = [5, 7].map(|n| {
            let (tx, rx) = sync_channel(1);
            tx.send(n).unwrap();
            rx
        });
        tx.send(Gather::Sum(numbers.into(), sum)).unwrap();
        let ends = thread::spawn(move || {
            thread::sleep(3 * ABOUT_NOW);
            drop(tx);
        });
        let mut said = Vec::new();
        gather(&rx, 2, &mut |s| said.push(format!("{s:?}")));
        ends.join().unwrap();
        let want = [asks(&[V4]), down(7, Some((3, 120))), asks(&[V4, V6])];
        assert_eq!(said, want.map(|s| format!("{s:?}")));
        assert_eq!(summed.recv().unwrap(), 12);
    }

    #[test]
    fn what_becomes_of_a_reload_is_one_report_however_long_each_part_takes() {
        let (tx, rx) = channel();
        let imported = |routes| {
            vec![Said::Report(Output::Reimported(bgpfc_rib::Reimport {
                routes,
                ..bgpfc_rib::Reimport::default()
            }))]
        };
        let part = |part, goes_on| From { part, goes_on };
        let on = |n, seq, said| tx.send(Gather::Counted(part(n, true), seq, said)).unwrap();
        let through = |n, seq, said| tx.send(Gather::Counted(part(n, false), seq, said)).unwrap();
        let late = |n, said| tx.send(Gather::Late(part(n, false), said)).unwrap();
        // One has no routes, one is through before the third has come to the message, and one
        // comes to two more messages on its way.
        through(0, 1, imported(0));
        on(1, 1, vec![]);
        late(1, imported(5));
        on(2, 1, vec![]);
        for seq in 2..=3 {
            through(0, seq, vec![]);
            through(1, seq, vec![]);
        }
        on(2, 2, vec![]);
        through(2, 3, imported(7));
        // The next one, which no part takes long for.
        (0..3).for_each(|n| through(n, 4, imported(1)));
        // And one that some come to later than others have done with it.
        on(0, 5, vec![]);
        on(1, 5, vec![]);
        late(0, imported(1));
        late(1, imported(1));
        through(2, 5, imported(2));
        drop(tx);
        let mut said = Vec::new();
        gather(&rx, 3, &mut |s| said.push(s));
        let routes = said.iter().map(|s| match s {
            Said::Report(Output::Reimported(r)) => r.routes,
            _ => usize::MAX,
        });
        assert_eq!(routes.collect::<Vec<_>>(), [12, 3, 4]);
    }

    #[test]
    fn the_changes_of_state_in_the_parts_are_kept_as_one_list() {
        use bgpfc_rib::{Revalidation, RouteStatus, RovState, Transition};
        let (tx, rx) = channel();
        // Of the networks `nets`, as one part of the table has moved them.
        let moved = |nets: &[&str]| {
            let one = |n: &&str| Transition {
                family: V4,
                prefix: n.parse().unwrap(),
                peer: IpAddr::from([192, 0, 2, 1]),
                origin: bgpfc_rpki::RouteOrigin::None,
                from: RovState::Valid,
                to: RovState::Invalid,
                route: RouteStatus::Candidate,
            };
            vec![Said::Report(Output::Revalidated(Revalidation {
                transitions: nets.iter().map(one).collect(),
                ..Revalidation::default()
            }))]
        };
        // A part that has come to the question by now.
        let answers = || {
            [(); 2]
                .map(|()| {
                    let (tx, rx) = sync_channel(1);
                    let kept = Transitions::default().report();
                    tx.send(RibReply::Transitions(kept)).unwrap();
                    rx
                })
                .into()
        };
        let (reply, got) = sync_channel(1);
        tx.send(Gather::Counted(
            DONE,
            1,
            moved(&["10.2.0.0/16", "10.4.0.0/16"]),
        ))
        .unwrap();
        // One asks while the second part is not done with the change, and is told of all of it.
        tx.send(Gather::Answers(RibQuery::Transitions, answers(), reply))
            .unwrap();
        tx.send(Gather::Counted(
            DONE,
            1,
            moved(&["10.1.0.0/16", "10.3.0.0/16"]),
        ))
        .unwrap();
        // A change after that, of a network that comes before them.
        tx.send(Gather::Counted(DONE, 2, moved(&["10.0.0.0/16"])))
            .unwrap();
        tx.send(Gather::Counted(DONE, 2, vec![])).unwrap();
        drop(tx);
        gather(&rx, 2, &mut |_| ());
        let Ok(RibReply::Transitions(all)) = got.recv() else {
            panic!("no list");
        };
        let nets: Vec<_> = (all.entries.iter())
            .map(|e| e.transition.prefix.to_string())
            .collect();
        assert_eq!(
            nets[..4],
            ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16", "10.4.0.0/16"]
        );
        assert_eq!(nets.get(4).map(String::as_str), Some("10.0.0.0/16"));
    }

    #[test]
    fn the_counts_of_a_neighbor_are_those_of_all_parts() {
        let part = |n| PeerStats {
            received: vec![(V4, n), (V6, 1)],
            advertised: vec![(V6, 2 * n)],
            ..PeerStats::default()
        };
        let mut all = part(3);
        join::Join::join(&mut all, part(4));
        assert_eq!(all.received, [(V4, 7), (V6, 2)]);
        assert_eq!(all.advertised, [(V6, 14)]);
    }

    #[test]
    fn a_table_that_has_to_be_in_one_part_is() {
        let base = "router-id 192.0.2.1; local-as 65000; threads 4;
            policy ANY { term a { action accept; } }";
        let read = |more: &str| bgpfc_config::parse_str("t", &format!("{base} {more}")).unwrap();
        let with = |of: &str| {
            read(&format!(
                "neighbor 192.0.2.2 {{ remote-as 65001; import ANY; export ANY; {of} }}"
            ))
        };
        assert_eq!(alone(&with("")), None);
        assert_eq!(alone(&with("maximum-prefix ipv4-unicast 10;")), None);
        for one in [
            with("maximum-prefix ipv4-unicast 10 action discard;"),
            with("maximum-prefix-out ipv4-unicast 10;"),
            with("families ipv4-unicast ipv4-flowspec;"),
            read("aggregate 10.0.0.0/8;"),
        ] {
            assert!(alone(&one).is_some(), "{one:?}");
        }
    }
}
