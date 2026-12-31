//! When BGP has converged after a start: every neighbor that we connect to
//! has sent its routes, or did not come up in time, and the kernel has what
//! was made of them.
//!
//! bgpfc runs no IGP, and an IGP converges long before a full table is in.
//! RFC 3277 §2 and RFC 6987 §1 have a router keep transit traffic away until
//! then: what bgpfcd adds is the word that it is so, for the IGP daemon
//! (`on-converged`), systemd and `show convergence`.
//!
//! [`Convergence`] is told what the RIB thread sees, with the time, and asks
//! nothing of the clock or a socket; [`Tracker`] is the RIB thread's use of
//! it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::time::{Duration, Instant};

use bgpfc_config::Config;
use bgpfc_rib::{Rib, Startup};
use bgpfc_wire::types::AddressFamily;

use crate::control::CoordMsg;
use crate::fib_queue::FibQueue;
use crate::messages::{FibMsg, RibMsg};

/// How long a neighbor that has not promised an End-of-RIB sends nothing
/// before its routes are taken to be all there. RFC 4724 §2 gives the marker
/// to every speaker, but only one with the capability has to send it.
pub(crate) const QUIET: Duration = Duration::from_secs(10);

/// How often an answer that is still to come is looked for.
const LOOK: Duration = Duration::from_millis(50);

/// What a neighbor is waited for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Awaited {
    /// Its session.
    Session,
    /// The rest of its routes.
    Routes,
}

/// A neighbor whose session is up.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Up {
    /// The families whose End-of-RIB has not come.
    families: Vec<AddressFamily>,
    /// It has the capability that makes the marker a promise.
    promised: bool,
    /// When it came up, or last sent something.
    heard: Instant,
}

/// Where things stand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// Some neighbor, or something in the RIB, is waited for.
    Learning,
    /// The routes are on their way to the kernel.
    Installing,
    /// Done, after this long.
    Converged(Duration),
}

/// What `show convergence` tells.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    /// The stage.
    pub(crate) stage: Stage,
    /// How long bgpfcd has run.
    pub(crate) running: Duration,
    /// How much longer neighbors are waited for, at most.
    pub(crate) left: Duration,
    /// Who is waited for. Once converged: who had not sent everything when
    /// `startup-wait` was over.
    pub(crate) waiting: Vec<(IpAddr, Awaited)>,
}

/// Whether BGP has converged since the start.
#[derive(Clone, Debug)]
pub(crate) struct Convergence {
    started: Instant,
    /// No neighbor is waited for beyond this.
    until: Instant,
    waiting: BTreeMap<IpAddr, Option<Up>>,
    stage: Stage,
    /// When those in `waiting` are to be looked through next though none of them says that it
    /// has sent everything: not after one of them has been silent for long enough. `None` if one
    /// may have done so.
    look: Option<Instant>,
}

impl Convergence {
    /// Wait for `neighbors`, for `limit` from `now` at the most.
    pub(crate) fn new(
        neighbors: impl IntoIterator<Item = IpAddr>,
        limit: Duration,
        now: Instant,
    ) -> Convergence {
        Convergence {
            started: now,
            until: now + limit,
            waiting: neighbors.into_iter().map(|a| (a, None)).collect(),
            stage: Stage::Learning,
            look: None,
        }
    }

    /// The session with `peer` came up; it sends routes of `families`, and
    /// an End-of-RIB for each if it `promised`.
    pub(crate) fn up(
        &mut self,
        peer: IpAddr,
        families: Vec<AddressFamily>,
        promised: bool,
        now: Instant,
    ) {
        self.look = None;
        if let Some(waiting) = self.waiting.get_mut(&peer) {
            *waiting = Some(Up {
                families,
                promised,
                heard: now,
            });
        }
    }

    /// `peer` sent routes.
    pub(crate) fn heard(&mut self, peer: IpAddr, now: Instant) {
        if let Some(Some(up)) = self.waiting.get_mut(&peer) {
            up.heard = now;
        }
    }

    /// `peer` sent its End-of-RIB for `family`.
    pub(crate) fn end_of_rib(&mut self, peer: IpAddr, family: AddressFamily, now: Instant) {
        if let Some(Some(up)) = self.waiting.get_mut(&peer) {
            up.families.retain(|f| *f != family);
            up.heard = now;
            self.look = None;
        }
    }

    /// The session with `peer` ended: all of it is to come again, unless it
    /// had sent everything before, which [`Convergence::advance`] has
    /// recorded.
    pub(crate) fn down(&mut self, peer: IpAddr) {
        if let Some(waiting) = self.waiting.get_mut(&peer) {
            *waiting = None;
            self.look = None;
        }
    }

    /// The configuration has other neighbors now: those gone are not waited
    /// for, and a new one is not a start.
    pub(crate) fn keep(&mut self, neighbors: &[IpAddr]) {
        if self.stage == Stage::Learning {
            self.waiting.retain(|a, _| neighbors.contains(a));
            self.look = None;
        }
    }

    /// Whether the routes are all in: `rib` says that the RIB itself waits
    /// for nothing. From then on they are on their way to the kernel, until
    /// [`Convergence::installed`].
    ///
    /// Time: O(1), and O(n), n the neighbors waited for, if one may have sent all its routes.
    pub(crate) fn advance(&mut self, rib: bool, now: Instant) -> bool {
        if self.stage != Stage::Learning {
            return false;
        }
        if self.look.is_none_or(|at| at <= now) {
            self.waiting.retain(|_, up| {
                up.as_ref().is_none_or(|up| {
                    let quiet = !up.promised && now.saturating_duration_since(up.heard) >= QUIET;
                    !up.families.is_empty() && !quiet
                })
            });
            self.look = Some(self.first_silence());
        }
        let done = now >= self.until || (rib && self.waiting.is_empty());
        if done {
            self.stage = Stage::Installing;
        }
        done
    }

    /// The kernel has the routes.
    pub(crate) fn installed(&mut self, now: Instant) {
        self.stage = Stage::Converged(now.saturating_duration_since(self.started));
    }

    /// When [`Convergence::advance`] may answer something else though nothing
    /// happens.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        if self.stage != Stage::Learning {
            return None;
        }
        Some(self.look.unwrap_or_else(|| self.first_silence()))
    }

    /// When the first of those that promise no marker has been silent for long enough, if none
    /// says anything more; and when nobody is waited for any longer, if that is before.
    fn first_silence(&self) -> Instant {
        let quiet = (self.waiting.values().flatten())
            .filter(|up| !up.promised)
            .map(|up| up.heard + QUIET)
            .min();
        quiet.map_or(self.until, |at| at.min(self.until))
    }

    /// What to show of it.
    pub(crate) fn report(&self, now: Instant) -> Report {
        Report {
            stage: self.stage.clone(),
            running: now.saturating_duration_since(self.started),
            left: self.until.saturating_duration_since(now),
            waiting: (self.waiting.iter())
                .map(|(addr, up)| match up {
                    None => (*addr, Awaited::Session),
                    Some(_) => (*addr, Awaited::Routes),
                })
                .collect(),
        }
    }
}

/// The neighbors of `config` a start waits for: those that we connect to.
/// One that is `passive`, or in a range of `dynamic-neighbors`, may never
/// come.
pub(crate) fn awaited(config: &Config) -> Vec<IpAddr> {
    (config.neighbors.iter())
        .filter(|n| !n.passive && n.range.is_none())
        .map(|n| n.addr)
        .collect()
}

/// The RIB thread's [`Convergence`]: fed by the messages it handles.
#[derive(Debug)]
pub(crate) struct Tracker {
    state: Convergence,
    /// Who is to know.
    coordinator: SyncSender<CoordMsg>,
    /// The FIB thread's answers to questions put after the last route, one for each part of the
    /// table.
    installed: Option<Vec<Receiver<bgpfc_fib::Mode>>>,
    /// The coordinator does not know yet.
    untold: bool,
    /// There has been validation data.
    validated: bool,
}

impl Tracker {
    /// Follow `state`, and tell `coordinator` once it has converged.
    pub(crate) fn new(state: Convergence, coordinator: SyncSender<CoordMsg>) -> Tracker {
        Tracker {
            state,
            coordinator,
            installed: None,
            untold: true,
            validated: false,
        }
    }

    /// Take note of a message the RIB is about to be given.
    pub(crate) fn before(&mut self, msg: &RibMsg, now: Instant) {
        match msg {
            RibMsg::PeerUp { peer, session, .. } => {
                let promised = (session.restart.as_ref()).is_some_and(|r| r.peer.is_some());
                // RFC 4724 §2: the marker comes for what the neighbor exchanges with us. One that
                // we take and it did not advertise it need not even know.
                let families = session.families.clone();
                self.state.up(*peer, families, promised, now);
            }
            RibMsg::Update { peer, .. } => self.state.heard(*peer, now),
            // All of one neighbor.
            RibMsg::Updates(some) => some.iter().take(1).for_each(|u| self.before(u, now)),
            RibMsg::Parts(parts) => {
                let some = parts.iter().flat_map(|(_, some)| some);
                some.take(1).for_each(|u| self.before(u, now));
            }
            RibMsg::EndOfRib { peer, family } => self.state.end_of_rib(*peer, *family, now),
            RibMsg::PeerDown { peer, .. } => self.state.down(*peer),
            RibMsg::Validation(_) => self.validated = true,
            RibMsg::SetAwaited(neighbors) => self.state.keep(neighbors),
            _ => {}
        }
    }

    /// Go on, once what the messages so far made of the RIB is with the FIB
    /// thread.
    pub(crate) fn after(&mut self, rib: &Rib, fib: &FibQueue, now: Instant) {
        let has_chosen = rib.deferred().is_empty();
        self.go_on(has_chosen, rib.startup() == Startup::Accept, now, || {
            let (tx, rx) = sync_channel(1);
            let asked = fib.post(FibMsg::Mode(tx));
            asked.is_ok().then_some(rx).into_iter().collect()
        });
    }

    /// The same, where `has_chosen` says that route selection is not deferred, `accepts` that
    /// `startup` is `accept`, and `ask` puts a question to the FIB thread that it answers in
    /// turn, after every change that comes of the messages so far.
    pub(crate) fn go_on(
        &mut self,
        has_chosen: bool,
        accepts: bool,
        now: Instant,
        ask: impl FnOnce() -> Vec<Receiver<bgpfc_fib::Mode>>,
    ) {
        // RFC 4724 §4.1: the routes of a deferred selection are still to be
        // chosen; and `startup hold` keeps them out until there is
        // validation data.
        let ready = has_chosen && (self.validated || accepts);
        if self.state.advance(ready, now) {
            self.installed = Some(ask());
        }
        if let Some(answers) = &mut self.installed {
            answers.retain(|rx| matches!(rx.try_recv(), Err(TryRecvError::Empty)));
            if answers.is_empty() {
                self.installed = None;
                self.state.installed(now);
            }
        }
        if self.untold && matches!(self.state.stage, Stage::Converged(_)) {
            // Never waits: the coordinator may be waiting for this thread.
            let news = CoordMsg::Converged(self.state.report(now));
            self.untold = matches!(self.coordinator.try_send(news), Err(TrySendError::Full(_)));
        }
    }

    /// When to go on though no message comes.
    pub(crate) fn next_deadline(&self, now: Instant) -> Option<Instant> {
        let told = matches!(self.state.stage, Stage::Converged(_)) && !self.untold;
        (self.state.next_deadline()).or((!told).then(|| now + LOOK))
    }

    /// What to show.
    pub(crate) fn report(&self, now: Instant) -> Report {
        self.state.report(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: AddressFamily = AddressFamily::IPV4_UNICAST;
    const V6: AddressFamily = AddressFamily::IPV6_UNICAST;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Two neighbors: one marks the end of each family, the other makes no
    /// promise and goes quiet. Then the RIB, then the kernel.
    #[test]
    fn converges_when_every_neighbor_has_sent_its_routes() {
        let (a, b, t) = (ip("192.0.2.1"), ip("192.0.2.2"), Instant::now());
        let mut c = Convergence::new([a, b], s(180), t);
        assert!(!c.advance(true, t));
        assert_eq!(c.next_deadline(), Some(t + s(180)));
        c.up(a, vec![V4, V6], true, t + s(5));
        c.up(b, vec![V4], false, t + s(5));
        assert_eq!(c.next_deadline(), Some(t + s(15)));
        // Silence is not the end where the marker is promised.
        c.heard(b, t + s(8));
        c.end_of_rib(a, V4, t + s(9));
        assert!(!c.advance(true, t + s(17)));
        assert_eq!(
            c.report(t + s(17)).waiting,
            [(a, Awaited::Routes), (b, Awaited::Routes)]
        );
        assert!(!c.advance(true, t + s(18)));
        assert_eq!(c.report(t + s(18)).waiting, [(a, Awaited::Routes)]);
        c.end_of_rib(a, V6, t + s(30));
        assert!(!c.advance(false, t + s(30)), "the RIB still waits");
        assert!(c.advance(true, t + s(31)));
        assert_eq!(c.report(t + s(31)).stage, Stage::Installing);
        assert_eq!(c.next_deadline(), None);
        assert!(!c.advance(true, t + s(32)), "said once");
        c.installed(t + s(33));
        let done = c.report(t + s(40));
        assert_eq!(done.stage, Stage::Converged(s(33)));
        assert_eq!(done.waiting, []);
        // What sessions do later changes nothing.
        c.down(a);
        assert_eq!(c.report(t + s(40)), done);
    }

    /// Neighbors that stay away, or that never finish, are waited for no
    /// longer than `startup-wait`; one that finished counts though its
    /// session goes.
    #[test]
    fn waits_no_longer_than_told() {
        let [first, second, third] = ["192.0.2.1", "192.0.2.2", "192.0.2.3"].map(ip);
        let t = Instant::now();
        let mut c = Convergence::new([first, second, third], s(60), t);
        for peer in [first, second] {
            c.up(peer, vec![V4], true, t + s(1));
        }
        c.end_of_rib(first, V4, t + s(2));
        assert!(!c.advance(true, t + s(2)));
        c.down(first);
        c.down(second);
        assert_eq!(
            c.report(t + s(3)).waiting,
            [(second, Awaited::Session), (third, Awaited::Session)]
        );
        // From the start: the marker is due again.
        c.up(second, vec![V4], true, t + s(20));
        assert!(!c.advance(true, t + s(59)));
        assert!(c.advance(false, t + s(60)), "whatever the RIB waits for");
        assert_eq!(
            c.report(t + s(60)).waiting,
            [(second, Awaited::Routes), (third, Awaited::Session)]
        );
    }

    /// A reload that takes the last missing neighbor away ends the wait, as
    /// having none does from the start.
    #[test]
    fn waits_for_no_neighbor_that_is_not_there() {
        let (a, t) = (ip("192.0.2.1"), Instant::now());
        assert!(Convergence::new([], s(60), t).advance(true, t));
        let mut c = Convergence::new([a], s(60), t);
        c.keep(&[a]);
        assert!(!c.advance(true, t));
        c.keep(&[ip("192.0.2.9")]);
        assert!(c.advance(true, t));
    }
}
