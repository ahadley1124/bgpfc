//! UPDATEs that the RIB threads are done with go back to the peer thread that decoded them,
//! to be freed there.
//!
//! An UPDATE is many small pieces of memory, which glibc takes from the heap of the thread that
//! decodes it. What a RIB thread frees, glibc keeps a little of for what that thread asks for
//! next, whichever heap it is of: that would often be something that stays, as a set of
//! attributes. After a table has come, what stays would be all over the heaps of the peer
//! threads, with holes between that nobody has a use for and that cannot go back to the system.
//!
//! What waits here for a peer thread is no more than it has had in the queues of the RIB
//! threads: it frees what there is before it sends them more.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

use bgpfc_wire::update::DecodedUpdate;

use crate::cores::Joint;
use crate::messages::{PeerInput, RibMsg};

/// How many go back together at the most. The list of them is larger (2048 octets) than what
/// glibc keeps for a thread (1032), as it is freed by another thread, too.
const TOGETHER: usize = 128;

/// For fewer than that no peer thread is woken: it frees them after its next input, a KEEPALIVE
/// if nothing else.
const WAKES: usize = 32;

/// How many lists may wait for a peer thread. The RIB thread frees what finds no room itself.
const WAITING: usize = 64;

/// The memory of an UPDATE: where the parts of a table over several cores leave attributes for
/// each other is of the peer thread as well.
pub(crate) type Spent = (Arc<DecodedUpdate>, Option<Arc<bgpfc_rib::Common>>);

/// The way back to a peer thread.
#[derive(Clone, Debug)]
pub(crate) struct WayBack {
    lists: SyncSender<Vec<Spent>>,
    /// What the thread waits for.
    input: SyncSender<PeerInput>,
}

impl WayBack {
    /// The way back to the thread that waits for `input`, and what comes there.
    pub(crate) fn to(input: SyncSender<PeerInput>) -> (WayBack, Receiver<Vec<Spent>>) {
        let (lists, spent) = sync_channel(WAITING);
        (WayBack { lists, input }, spent)
    }

    /// Never waits for the peer thread, which may be gone.
    fn hand(&self, list: Vec<Spent>) {
        let wakes = list.len() >= WAKES;
        if self.lists.try_send(list).is_ok() && wakes {
            // A thread whose queue is full is awake.
            let _ = self.input.try_send(PeerInput::Updates);
        }
    }
}

/// What a RIB thread is done with and has not handed back yet, all of one peer.
#[derive(Debug, Default)]
pub(crate) struct Done {
    peer: Option<IpAddr>,
    list: Vec<Spent>,
}

impl Done {
    /// `msg` is about to be handled, and what came before it has been. If it is an UPDATE it is to
    /// go back after that; if not, a session may come or go with it, and what there is goes
    /// back now.
    ///
    /// Time: O(1).
    pub(crate) fn before(&mut self, msg: &RibMsg, joints: &HashMap<IpAddr, Arc<Joint>>) {
        let RibMsg::Update {
            peer,
            update,
            common,
            ..
        } = msg
        else {
            return self.hand_back(joints);
        };
        if self.peer != Some(*peer) || self.list.len() >= TOGETHER {
            self.hand_back(joints);
            self.peer = Some(*peer);
        }
        if self.list.is_empty() {
            self.list.reserve_exact(TOGETHER);
        }
        self.list.push((Arc::clone(update), common.clone()));
    }

    /// Everything so far has been handled, and there may be no more for a while: hand back what
    /// there is.
    pub(crate) fn hand_back(&mut self, joints: &HashMap<IpAddr, Arc<Joint>>) {
        let list = std::mem::take(&mut self.list);
        let joint = self.peer.and_then(|p| joints.get(&p));
        if let Some(back) = joint.and_then(|j| j.back.as_ref())
            && !list.is_empty()
        {
            back.hand(list);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    const OTHER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2));

    type Way = (Receiver<Vec<Spent>>, Receiver<PeerInput>);

    fn session(peer: IpAddr) -> ((IpAddr, Arc<Joint>), Way) {
        let (tx, input) = sync_channel(1);
        let (back, spent) = WayBack::to(tx);
        ((peer, Arc::new(Joint::of_session(1, back))), (spent, input))
    }

    fn update(peer: IpAddr) -> (RibMsg, Arc<DecodedUpdate>) {
        let update = Arc::new(DecodedUpdate::default());
        let msg = RibMsg::Update {
            peer,
            update: Arc::clone(&update),
            common: Some(Arc::default()),
            #[cfg(feature = "profiling")]
            started: None,
            #[cfg(feature = "profiling")]
            counts: true,
        };
        (msg, update)
    }

    #[test]
    fn updates_go_back_together_to_the_thread_they_are_of() {
        let (one, (spent, input)) = session(PEER);
        let (other, (others, _)) = session(OTHER);
        let joints = HashMap::from([one, other]);
        let mut done = Done::default();
        let mut all = Vec::new();
        for _ in 0..=TOGETHER {
            let (msg, update) = update(PEER);
            done.before(&msg, &joints);
            all.push(update);
        }
        let list = spent.try_recv().unwrap();
        assert_eq!(list.len(), TOGETHER);
        assert!(list.iter().zip(&all).all(|(s, u)| Arc::ptr_eq(&s.0, u)));
        assert_matches!(input.try_recv(), Ok(PeerInput::Updates));
        // The thread that drops this list is the one that frees them: nobody else has any.
        all.iter()
            .take(TOGETHER)
            .for_each(|u| assert_eq!(Arc::strong_count(u), 2));
        assert!(
            list.iter()
                .all(|s| Arc::strong_count(s.1.as_ref().unwrap()) == 1)
        );
        // The last one goes before one of another peer comes, and wakes nobody.
        let (msg, _) = update(OTHER);
        done.before(&msg, &joints);
        drop(msg);
        assert_eq!(spent.try_recv().unwrap().len(), 1);
        assert!(input.try_recv().is_err());
        assert!(others.try_recv().is_err());
        // So does this one before anything else is done, which may be the end of its session.
        done.before(&RibMsg::Room, &joints);
        assert_eq!(others.try_recv().unwrap().len(), 1);
        // Nothing is left to hand back.
        done.hand_back(&joints);
        assert!(others.try_recv().is_err() && spent.try_recv().is_err());
    }

    #[test]
    fn a_list_is_not_what_glibc_keeps_for_a_thread() {
        let mut done = Done::default();
        done.before(&update(PEER).0, &HashMap::new());
        assert!(done.list.capacity() * size_of::<Spent>() > 1032);
    }

    #[test]
    fn updates_are_freed_here_when_the_peer_thread_is_slow_or_gone() {
        let (one, (spent, input)) = session(PEER);
        let joints = HashMap::from([one]);
        let mut done = Done::default();
        let mut hand = |joints: &_| {
            let (msg, update) = update(PEER);
            done.before(&msg, joints);
            drop(msg);
            done.hand_back(joints);
            Arc::strong_count(&update) - 1
        };
        for _ in 0..WAITING {
            assert_eq!(hand(&joints), 1);
        }
        // There is no room, and no waiting for any.
        assert_eq!(hand(&joints), 0);
        assert_eq!(spent.try_iter().count(), WAITING);
        assert_eq!(hand(&joints), 1);
        drop((spent, input));
        assert_eq!(hand(&joints), 0);
        // The session is over, or was never up.
        assert_eq!(hand(&HashMap::new()), 0);
    }
}
