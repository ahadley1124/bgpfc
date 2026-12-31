//! Where a [`Peer`] sits while its thread runs, so that whoever has something for it does that
//! itself: to wake a thread for it takes longer (`docs/PROFILING.md`, "Where the time of one
//! change goes").
//!
//! A peer is worked on by one thread at a time, which has the lock:
//!
//! - its own thread, for its timers and for what others leave in its queue;
//! - the reader thread of a connection, with what it has read, but for a table;
//! - a RIB thread, that writes an UPDATE or two. It never waits: if somebody else has the peer,
//!   or there is more to do than to write, its thread is woken.
//!
//! What belongs to a session comes in the order it was read, from one reader. The routes in the
//! RIB are not here, and have no lock.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::messages::{PeerInput, Turn};
use crate::peer::{Course, Peer};

/// How long the thread of a peer that waits for nothing sleeps.
const IDLE: Duration = Duration::from_secs(60);

/// The place of one peer.
#[derive(Default)]
pub(crate) struct Seat {
    /// Had while waiting for `peer`: a thread that lets go of that and wants it again at once,
    /// as a reader in the middle of a table does, comes after one that waits already.
    next: Mutex<()>,
    /// `None` before the thread has begun, and after its end.
    peer: Mutex<Option<Box<Peer>>>,
}

impl std::fmt::Debug for Seat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Seat").finish_non_exhaustive()
    }
}

impl Seat {
    fn lock(&self) -> MutexGuard<'_, Option<Box<Peer>>> {
        let _next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
        self.peer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Serve `peer`, whose queue is `rx`, until it is over.
    pub(crate) fn serve(&self, peer: Peer, rx: &Receiver<PeerInput>) {
        *self.lock() = Some(Box::new(peer));
        let mut input = None;
        loop {
            let wait = {
                let mut seat = self.lock();
                let Some(peer) = seat.as_mut() else { return };
                turn(peer, input.take());
                if peer.is_over() {
                    *seat = None;
                    return;
                }
                let now = Instant::now();
                let until = peer.next_deadline().unwrap_or(now + IDLE);
                peer.sleeps_until = until;
                until.saturating_duration_since(now)
            };
            match rx.recv_timeout(wait) {
                Ok(i) => input = Some(i),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    /// Have the peer deal with `input`, on the thread that calls. If no peer sits here, `input`
    /// goes to its queue, `tx`. Whether there is anyone to hear it.
    fn hear(&self, input: PeerInput, tx: &SyncSender<PeerInput>) -> bool {
        let mut seat = self.lock();
        let Some(peer) = seat.as_mut() else {
            drop(seat);
            return tx.send(input).is_ok();
        };
        turn(peer, Some(input));
        if peer.is_over() || peer.wakes_early() {
            // A thread whose queue is full is awake.
            let _ = tx.try_send(PeerInput::Updates);
        }
        true
    }

    /// Write what is in the outbox, if that can be done now, and say whether there is nothing
    /// else to do for the peer. Never waits, and tells the RIB thread nothing: it may be the
    /// one that calls.
    pub(crate) fn write_at_once(&self) -> bool {
        let Ok(mut seat) = self.peer.try_lock() else {
            return false;
        };
        let Some(peer) = seat.as_mut().filter(|p| !p.signs()) else {
            return false;
        };
        let write = AssertUnwindSafe(|| peer.write_outbox(Instant::now()));
        if catch_unwind(write).is_err() && peer.course == Course::On {
            peer.course = Course::Broken;
        }
        !peer.wakes_early()
    }
}

/// How the reader thread of one connection has its peer deal with what it reads.
#[derive(Debug)]
pub(crate) struct Ear {
    seat: Arc<Seat>,
    tx: SyncSender<PeerInput>,
    /// What of it waits in the queue.
    waiting: Arc<AtomicUsize>,
}

impl Ear {
    pub(crate) fn new(seat: Arc<Seat>, tx: SyncSender<PeerInput>) -> Ear {
        let waiting = Arc::default();
        Ear { seat, tx, waiting }
    }

    /// Have the peer deal with `input`, on this thread. But if there is `more` to read, or
    /// something waits that was read before, it goes to the peer's thread: a table comes sooner
    /// where one reads while the other takes apart what was read. Whether anyone hears it.
    pub(crate) fn hear(&self, input: PeerInput, more: bool) -> bool {
        if more || self.waiting.load(Ordering::SeqCst) > 0 {
            let turn = Turn::of(&self.waiting);
            return (self.tx.send(PeerInput::InTurn(Box::new(input), turn))).is_ok();
        }
        self.seat.hear(input, &self.tx)
    }
}

/// Have `peer` deal with `input` and its timers. A panic, which only a bug of ours can cause,
/// costs this session and no other.
fn turn(peer: &mut Peer, input: Option<PeerInput>) {
    let was_broken = peer.course == Course::Broken;
    if was_broken {
        peer.course = Course::On;
    }
    if was_broken || catch_unwind(AssertUnwindSafe(|| peer.turn(input))).is_err() {
        peer.recover(Instant::now());
    }
}
