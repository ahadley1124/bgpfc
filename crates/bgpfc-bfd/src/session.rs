//! One BFD session: the state machine and the timers of RFC 5880 §6.8, in
//! asynchronous mode, without a clock.

use std::num::{NonZeroU8, NonZeroU32};
use std::time::{Duration, Instant};

use crate::auth::{Auth, Numbered};
use crate::packet::{Diag, Flags, Packet, State};

/// §6.8.3: the least Desired Min TX Interval of a session that is not Up,
/// in microseconds.
const SLOW: u32 = 1_000_000;

/// What the operator sets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Params {
    /// Desired Min TX Interval in microseconds, while the session is Up.
    pub min_tx: NonZeroU32,
    /// The same while it is not Up; a second is the least there is (§6.8.3).
    pub idle_tx: u32,
    /// Required Min RX Interval in microseconds.
    pub min_rx: NonZeroU32,
    /// Detect Mult: how many packets missing in a row fail the session.
    pub multiplier: NonZeroU8,
    /// The passive role (§6.1): nothing is sent before a packet has come.
    pub passive: bool,
    /// How the packets are authenticated, in both directions.
    pub auth: Option<Auth>,
}

/// A change of the state of a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    /// The state before.
    pub from: State,
    /// The state now.
    pub to: State,
    /// Why (`bfd.LocalDiag`).
    pub diag: Diag,
    /// The neighbor's state, as it last reported it.
    pub remote: State,
}

impl Change {
    /// Whether the path has failed. RFC 5882 §4.2: a session that leaves Up
    /// because either side is `AdminDown` says nothing of the path, and
    /// "clients SHOULD NOT take any control protocol action"; and one that
    /// was not Up fails nothing by not coming up (§3.3).
    #[must_use]
    pub fn is_failure(&self) -> bool {
        self.from == State::Up && self.to == State::Down && self.remote != State::AdminDown
    }
}

/// A session for display.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    /// The state.
    pub state: State,
    /// Since when.
    pub since: Instant,
    /// Why the state last changed.
    pub diag: Diag,
    /// The neighbor's state, as it last reported it.
    pub remote: State,
    /// Why the neighbor's last changed, by its word.
    pub remote_diag: Diag,
    /// The interval between packets sent, before jitter.
    pub tx_interval: Duration,
    /// How long nothing may come before the session fails; `None` before
    /// the first packet.
    pub detection_time: Option<Duration>,
    /// How often the session has failed ([`Change::is_failure`]).
    pub failures: u64,
    /// When the next packet is due, if one is.
    pub sends_at: Option<Instant>,
    /// When the session fails unless a packet comes.
    pub fails_at: Option<Instant>,
    /// What our packets say.
    pub ours: End,
    /// And what the neighbor's say.
    pub theirs: End,
}

/// What one end of a session says in its packets; of a neighbor that has not said anything,
/// zeros.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    /// My Discriminator.
    pub discr: u32,
    /// Desired Min TX Interval, in microseconds.
    pub min_tx: u32,
    /// Required Min RX Interval, in microseconds.
    pub min_rx: u32,
    /// The D bit.
    pub demand: bool,
    /// Detect Mult.
    pub multiplier: u8,
}

/// A Poll Sequence (§6.5) of ours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Poll {
    /// None.
    Idle,
    /// Our packets have the P bit until one with the F bit comes.
    Active,
    /// The same, and a parameter has changed since it began: the F bit will
    /// not say which values it answers, so another follows (§6.8.3).
    Outdated,
    /// That other begins once a packet without the F bit has come (§6.8.3,
    /// the third choice).
    Next,
}

/// What a neighbor has told in its packets.
#[derive(Clone, Copy, Debug)]
struct Remote {
    /// `bfd.RemoteDiscr`.
    discr: Option<NonZeroU32>,
    /// `bfd.RemoteSessionState`.
    state: State,
    diag: Diag,
    /// `bfd.RemoteMinRxInterval`.
    min_rx: u32,
    min_tx: u32,
    /// Detect Mult; `None` before the first packet.
    multiplier: Option<NonZeroU8>,
    /// `bfd.RemoteDemandMode`.
    demand: bool,
    /// When its last packet came, until that is a Detection Time ago.
    heard: Option<Instant>,
}

/// "the received packet MUST be discarded".
struct Discard;

#[derive(Debug)]
pub(crate) struct Session {
    params: Params,
    /// `bfd.LocalDiscr`.
    discr: NonZeroU32,
    /// `bfd.SessionState`.
    state: State,
    since: Instant,
    /// `bfd.LocalDiag`.
    diag: Diag,
    remote: Remote,
    poll: Poll,
    /// The Desired Min TX Interval we send by. It follows an increase only
    /// when the neighbor has answered a Poll (§6.8.3).
    tx_in_use: u32,
    /// The Required Min RX Interval we judge the neighbor by. It follows a
    /// decrease only when the neighbor has answered a Poll (§6.8.3).
    rx_in_use: u32,
    /// The Desired Min TX Interval of our last packets.
    advertised_tx: u32,
    /// When the last packet left, and the next periodic one is due.
    sent: Option<Instant>,
    next: Option<Instant>,
    /// `bfd.XmitAuthSeq`.
    sequence: u32,
    /// `bfd.RcvAuthSeq`, while `bfd.AuthSeqKnown`, and when it is forgotten.
    received_sequence: Option<(u32, Instant)>,
    /// The last packet without its Poll and Final bits, for the Sequence
    /// Number of Keyed SHA1.
    last_sent: Option<Packet>,
    /// The time on the wall, in seconds since 1970, at a time of ours: what keys go by.
    pub(crate) wall: Option<(Instant, u64)>,
    /// No key was for the time of the last packet, and whether that is news.
    unsigned: Option<bool>,
    failures: u64,
    rng: Xorshift,
}

impl Session {
    /// A session in Down, which sends its first packet at once, unless its role is the passive
    /// one (§6.1). `seed` is random.
    pub(crate) fn new(params: Params, discr: NonZeroU32, seed: u64, now: Instant) -> Session {
        let mut rng = Xorshift::new(seed);
        let slow = params.min_tx.get().max(params.idle_tx).max(SLOW);
        let first = (!params.passive).then_some(now);
        let rx = params.min_rx.get();
        Session {
            params,
            discr,
            state: State::Down,
            since: now,
            diag: Diag::None,
            remote: Remote {
                discr: None,
                state: State::Down,
                diag: Diag::None,
                min_rx: 1,
                min_tx: 0,
                multiplier: None,
                demand: false,
                heard: None,
            },
            poll: Poll::Idle,
            tx_in_use: slow,
            rx_in_use: rx,
            advertised_tx: slow,
            sent: None,
            next: first,
            // "This variable MUST be initialized to a random 32-bit value."
            sequence: rng.next(),
            received_sequence: None,
            last_sent: None,
            wall: None,
            unsigned: None,
            failures: 0,
            rng,
        }
    }

    pub(crate) fn report(&self) -> Report {
        Report {
            state: self.state,
            since: self.since,
            diag: self.diag,
            remote: self.remote.state,
            remote_diag: self.remote.diag,
            tx_interval: if self.is_waiting() {
                Duration::ZERO
            } else {
                self.tx_interval()
            },
            detection_time: self.detection_time(),
            failures: self.failures,
            sends_at: self.next,
            fails_at: (self.remote.heard.zip(self.detection_time())).map(|(at, time)| at + time),
            ours: End {
                discr: self.discr.get(),
                min_tx: self.advertised_tx,
                min_rx: self.params.min_rx.get(),
                demand: false,
                multiplier: self.params.multiplier.get(),
            },
            theirs: End {
                discr: self.remote.discr.map_or(0, NonZeroU32::get),
                min_tx: self.remote.min_tx,
                min_rx: self.remote.multiplier.map_or(0, |_| self.remote.min_rx),
                demand: self.remote.demand,
                multiplier: self.remote.multiplier.map_or(0, NonZeroU8::get),
            },
        }
    }

    /// Run with other parameters, without leaving the state (§6.8.3,
    /// §6.8.12). A change of the authentication is noticed by the neighbor
    /// (§6.7.1), which fails the session unless it changes within the
    /// Detection Time.
    pub(crate) fn change(&mut self, params: Params, now: Instant) {
        let rx = params.min_rx != self.params.min_rx;
        if params.auth != self.params.auth {
            self.received_sequence = None;
        }
        let role = self.params.passive != params.passive;
        self.params = params;
        let tx = self.advertised_tx != self.desired_tx();
        if rx || tx {
            self.parameters_changed(now);
        } else if role {
            self.schedule(now);
        }
    }

    /// §6.8.16: take the session down for the operator. It goes on sending,
    /// so that the neighbor learns that the path has not failed.
    pub(crate) fn disable(&mut self, now: Instant) -> Option<Vec<u8>> {
        self.set_state(State::AdminDown, Diag::AdministrativelyDown, now);
        (!self.is_waiting()).then(|| self.packet(false, now))
    }

    /// §6.8.7: "A system MUST NOT transmit BFD Control packets if `bfd.RemoteDiscr` is zero and
    /// the system is taking the Passive role."
    fn is_waiting(&self) -> bool {
        self.params.passive && self.remote.discr.is_none()
    }

    /// How long a neighbor may take to notice what a session that is not Up
    /// sends (§6.8.16: "at least a Detection Time after transitioning to
    /// `AdminDown`").
    pub(crate) fn slow_detection_time(&self) -> Duration {
        let interval = micros(self.desired_tx().max(self.remote.min_rx));
        interval * u32::from(self.params.multiplier.get())
    }

    /// `bfd.DesiredMinTxInterval` (§6.8.3).
    fn desired_tx(&self) -> u32 {
        let configured = self.params.min_tx.get();
        if self.state == State::Up {
            configured
        } else {
            configured.max(self.params.idle_tx).max(SLOW)
        }
    }

    /// §6.8.7: "the larger of bfd.DesiredMinTxInterval and
    /// bfd.RemoteMinRxInterval".
    fn tx_interval(&self) -> Duration {
        micros(self.tx_in_use.max(self.remote.min_rx))
    }

    /// §6.8.4, in asynchronous mode; `None` before the first packet.
    fn detection_time(&self) -> Option<Duration> {
        let multiplier = u32::from(self.remote.multiplier?.get());
        Some(micros(self.rx_in_use.max(self.remote.min_tx)) * multiplier)
    }

    /// §6.8.3, after a change of either interval of ours.
    fn parameters_changed(&mut self, now: Instant) {
        self.poll = match self.poll {
            Poll::Idle => Poll::Active,
            _ if self.sent.is_none() => Poll::Active,
            Poll::Active | Poll::Outdated => Poll::Outdated,
            Poll::Next => Poll::Next,
        };
        self.advertised_tx = self.desired_tx();
        let up = self.state == State::Up;
        if !up || self.advertised_tx < self.tx_in_use {
            self.tx_in_use = self.advertised_tx;
        }
        let rx = self.params.min_rx.get();
        if !up || rx > self.rx_in_use {
            self.rx_in_use = rx;
        }
        self.schedule(now);
    }

    fn set_state(&mut self, to: State, diag: Diag, now: Instant) -> Option<Change> {
        let from = self.state;
        if from == to {
            return None;
        }
        self.state = to;
        self.since = now;
        self.diag = diag;
        if self.advertised_tx != self.desired_tx() {
            self.parameters_changed(now);
        }
        let change = Change {
            from,
            to,
            diag,
            remote: self.remote.state,
        };
        self.failures += u64::from(change.is_failure());
        Some(change)
    }

    /// Whether the neighbor is in Demand mode, or wants no periodic packets
    /// at all (§6.8.7). A Poll Sequence ends the silence of the former.
    fn silenced(&self) -> bool {
        let demand =
            self.remote.demand && self.state == State::Up && self.remote.state == State::Up;
        self.remote.min_rx == 0 || (demand && !self.polling())
    }

    fn polling(&self) -> bool {
        matches!(self.poll, Poll::Active | Poll::Outdated)
    }

    /// Set the time of the next periodic packet by the interval of now: a
    /// shorter one is honored at once (§6.8.3).
    fn schedule(&mut self, now: Instant) {
        if self.silenced() || self.is_waiting() {
            self.next = None;
            return;
        }
        // §6.8.7: "the interval MUST be reduced by a random value of 0 to
        // 25%", and by 10% at least when one missing packet is a failure.
        let percent = if self.params.multiplier.get() == 1 {
            self.rng.between(75, 90)
        } else {
            self.rng.between(75, 100)
        };
        let wait = self.tx_interval() * percent / 100;
        self.next = Some(self.sent.map_or(now, |at| at + wait));
    }

    /// §6.8.6 from the authentication on, for a packet that selected this
    /// session. What to send, if anything at once, and the change of state;
    /// `None` for a packet that is discarded.
    pub(crate) fn receive(
        &mut self,
        packet: &Packet,
        octets: &[u8],
        section: Option<&[u8]>,
        now: Instant,
    ) -> Option<(Option<Vec<u8>>, Option<Change>)> {
        let sequence = self.authenticate(packet, octets, section, now).ok()?;

        self.remote = Remote {
            discr: Some(packet.my_discr),
            state: packet.state,
            diag: packet.diag,
            min_rx: packet.required_min_rx,
            min_tx: packet.desired_min_tx,
            multiplier: Some(packet.multiplier),
            demand: packet.flags.has(Flags::DEMAND),
            heard: Some(now),
        };
        self.poll_answered(packet.flags.has(Flags::FINAL));
        // §6.8.1: the number is forgotten "after no packets have been
        // received on this session for at least twice the Detection Time".
        self.received_sequence = sequence.and_then(|s| {
            let forget = now + self.detection_time()? * 2;
            Some((s, forget))
        });
        self.schedule(now);

        if self.state == State::AdminDown {
            return None;
        }
        let (to, diag) = self.next_state(packet.state);
        let change = self.set_state(to, diag, now);
        let answer = packet.flags.has(Flags::POLL);
        // §6.8.7: the answer to a Poll goes out at once, and so does a
        // change of state, "in order to more rapidly communicate" it.
        let reply = (answer || change.is_some()).then(|| self.packet(answer, now));
        if reply.is_none() {
            self.schedule(now);
        }
        Some((reply, change))
    }

    /// The state after a packet from a neighbor in `remote`, and why
    /// (§6.8.6).
    fn next_state(&self, remote: State) -> (State, Diag) {
        let signaled = (State::Down, Diag::NeighborSignaledDown);
        match (self.state, remote) {
            (State::Init | State::Up, State::AdminDown) | (State::Up, State::Down) => signaled,
            (State::Down, State::Down) => (State::Init, Diag::None),
            (State::Down, State::Init) | (State::Init, State::Init | State::Up) => {
                (State::Up, Diag::None)
            }
            (state, _) => (state, self.diag),
        }
    }

    /// §6.8.6 and §6.7.4: the Sequence Number, of a packet that has one.
    fn authenticate(
        &self,
        packet: &Packet,
        octets: &[u8],
        section: Option<&[u8]>,
        now: Instant,
    ) -> Result<Option<u32>, Discard> {
        match (&self.params.auth, section) {
            (None, None) => Ok(None),
            (Some(auth), Some(section)) => {
                let wall = self.wall_at(now);
                let Numbered::By(sequence) = auth.verify(octets, section, wall).ok_or(Discard)?
                else {
                    return Ok(None);
                };
                // NOTE: §6.7.4 takes the number of the first packet before
                // it looks at the hash, which would let a forged packet
                // choose the numbers taken after it. Here the hash is first.
                if let Some((last, until)) = self.received_sequence
                    && now < until
                    && !auth.follows(last, sequence, packet.multiplier)
                {
                    return Err(Discard);
                }
                Ok(Some(sequence))
            }
            _ => Err(Discard),
        }
    }

    /// A packet came, with the F bit or without.
    fn poll_answered(&mut self, last: bool) {
        self.poll = match (self.poll, last) {
            (Poll::Active, true) => {
                self.tx_in_use = self.advertised_tx;
                self.rx_in_use = self.params.min_rx.get();
                Poll::Idle
            }
            (Poll::Outdated, true) => Poll::Next,
            (Poll::Next, false) => Poll::Active,
            (poll, _) => poll,
        };
    }

    /// When [`Session::expire`] has something to do.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        [self.next, self.failure_at()].into_iter().flatten().min()
    }

    /// When the neighbor has been silent for a Detection Time.
    fn failure_at(&self) -> Option<Instant> {
        Some(self.remote.heard? + self.detection_time()?)
    }

    /// The time is `now`: what to send, and the change of state.
    pub(crate) fn expire(&mut self, now: Instant) -> (Option<Vec<u8>>, Option<Change>) {
        let mut change = None;
        if self.failure_at().is_some_and(|at| at <= now) {
            // §6.8.1: "If a period of a Detection Time passes without the
            // receipt of a valid, authenticated BFD packet from the remote
            // system, this variable MUST be set to zero."
            self.remote.heard = None;
            self.remote.discr = None;
            // §6.8.18: "it SHOULD reset bfd.RemoteMinRxInterval to its
            // initial value of 1".
            self.remote.min_rx = 1;
            self.schedule(now);
            // §6.8.4.
            if matches!(self.state, State::Init | State::Up) {
                change = self.set_state(State::Down, Diag::DetectionTimeExpired, now);
            }
        }
        let due = self.next.is_some_and(|at| at <= now);
        let says = (due || change.is_some()) && !self.is_waiting();
        let send = says.then(|| self.packet(false, now));
        (send, change)
    }

    /// The packet to send now (§6.8.7), `answer` with the F bit.
    fn packet(&mut self, answer: bool, now: Instant) -> Vec<u8> {
        let flags = if answer {
            Flags::FINAL
        } else if self.polling() {
            Flags::POLL
        } else {
            Flags::default()
        };
        // The C bit is never set: the sessions run in bgpfcd, and end with
        // it. Demand mode and Echo are not offered.
        let packet = Packet {
            diag: self.diag,
            state: self.state,
            flags: Flags::default(),
            multiplier: self.params.multiplier,
            my_discr: self.discr,
            your_discr: self.remote.discr,
            desired_min_tx: self.advertised_tx,
            required_min_rx: self.params.min_rx.get(),
            required_min_echo_rx: 0,
        };
        self.sent = Some(now);
        self.schedule(now);
        let Some(auth) = &self.params.auth else {
            return Packet { flags, ..packet }.encode();
        };
        // §6.7.3, §6.7.4: what is meticulous numbers every packet; the others
        // "SHOULD" do it when the contents change.
        if auth.meticulous || self.last_sent != Some(packet) {
            self.sequence = self.sequence.wrapping_add(1);
        }
        self.last_sent = Some(packet);
        let packet = Packet { flags, ..packet };
        let signed = auth.sign(&packet, self.sequence, self.wall_at(now));
        // NOTE(interop): without a key for this time it goes out all the same, as with BIRD, and
        // nobody takes it.
        self.unsigned = signed.is_none().then(|| self.unsigned.is_none());
        signed.unwrap_or_else(|| packet.encode())
    }

    fn wall_at(&self, now: Instant) -> u64 {
        let since = |(at, wall): (Instant, u64)| {
            wall.saturating_add(now.saturating_duration_since(at).as_secs())
        };
        self.wall.map_or(0, since)
    }

    /// Whether what goes out now has no key for the first time; asked once.
    pub(crate) fn is_newly_unsigned(&mut self) -> bool {
        self.unsigned.as_mut().is_some_and(std::mem::take)
    }
}

fn micros(n: u32) -> Duration {
    Duration::from_micros(u64::from(n))
}

/// xorshift64* for the jitter: it need not be unpredictable, only differ
/// from session to session.
#[derive(Debug)]
struct Xorshift(u64);

impl Xorshift {
    fn new(seed: u64) -> Xorshift {
        Xorshift(seed.max(1))
    }

    fn next(&mut self) -> u32 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let [a, b, c, d, ..] = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D).to_be_bytes();
        u32::from_be_bytes([a, b, c, d])
    }

    /// `low` to `high`, both included.
    fn between(&mut self, low: u32, high: u32) -> u32 {
        low + self.next() % (high - low + 1)
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
