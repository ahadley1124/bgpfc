//! The transition function: RFC 4271 §8.2.2 state by state, with the
//! RFC 9687 additions.
//!
//! Every arm cites the paragraph it implements. "Releases all BGP
//! resources" is [`Fsm::release_resources`]; "performs peer oscillation
//! damping" is the `damp` argument of [`Fsm::go_idle`], which also applies
//! the RFC 4486 §4 bound on consecutive automatic restarts.

use std::time::{Duration, Instant};

use bgpfc_wire::bgpsec::{SignedFamilies, Support};
use bgpfc_wire::capability::{
    Capability, GracefulRestart as GracefulRestartCapability, GracefulRestartFamily,
    LongLivedFamily, NextHopEncoding, add_path_abilities, filter_abilities, graceful_restart,
    long_lived, next_hop_encodings, roles,
};
use bgpfc_wire::error::{CeaseSubcode, DecodeError, ErrorCode, FsmSubcode, OpenSubcode};
use bgpfc_wire::header::MessageType;
use bgpfc_wire::notification::NotificationMessage;
use bgpfc_wire::open::OpenMessage;
use bgpfc_wire::role::{LocalRole, Role};
use bgpfc_wire::types::{AddressFamily, Afi, Asn, HoldTime};
use bgpfc_wire::update::{Confederation, PeerKind};

use crate::timers::{Jitter, Timer};
use crate::{
    Action, Config, Event, PeerRestart, Restart, RestartAdvert, Retain, RouteRefresh, SendHoldTime,
    Session, SignedPaths, State, TimerKind,
};

/// NOTIFICATION error code "Send Hold Timer Expired" (RFC 9687 §9).
pub const SEND_HOLD_TIMER_EXPIRED: ErrorCode = ErrorCode::Unknown(8);

/// What becomes of what the caller is to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Output {
    /// The peer gets it.
    Flows,
    /// It is queued: the peer takes nothing.
    Waits,
}

/// One peer's session state machine.
#[derive(Clone, Debug)]
pub struct Fsm {
    config: Config,
    state: State,
    connect_retry_counter: u32,
    connect_retry: Timer,
    hold: Timer,
    keepalive: Timer,
    delay_open: Timer,
    idle_hold: Timer,
    send_hold: Timer,
    /// See [`Fsm::sending_waits`].
    output: Output,
    jitter: Jitter,
    /// Current `IdleHoldTime` under damping; doubles on each damped failure.
    idle_hold_time: Duration,
    /// Damped failures in the current run (see [`crate::Damping`]).
    damped_failures: u32,
    /// What an automatic start does first.
    next: First,
    /// The NOTIFICATION that is at hand, if it is one.
    notified: Option<ErrorCode>,
    /// `AllowAutomaticStart` (RFC 4271 §8.1.1): cleared when the run
    /// exceeds the restart limit (RFC 4486 §4), set again by `ManualStart`.
    automatic_start: bool,
    /// When the current session reached Established.
    established_at: Option<Instant>,
    /// Set by `ManualStop`: no automatic restart until `ManualStart`.
    admin_down: bool,
    /// A `ManualStartPassive` asked for one passive attempt.
    passive_once: bool,
    session: Option<Session>,
    /// What the next OPEN says of a restart (RFC 4724 §3).
    restart_advert: RestartAdvert,
    /// The AS our next OPEN names: ours, or `Config::alias` once the peer
    /// refused ours (RFC 7705 §4.2).
    open_as: Asn,
}

/// What a peer does first that is not passive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum First {
    /// Connect.
    Connect,
    /// Wait for a connection, for this long.
    Listen(Duration),
}

/// How an Established session ended, as far as the Graceful Restart
/// procedures care (RFC 4724 §4.2, RFC 8538 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// The TCP connection failed or was closed: RFC 4724 §4.2 keeps the
    /// routes.
    Transport,
    /// The Hold Timer or the Send Hold Timer expired: RFC 8538 §4 has the
    /// routes kept, "subsequently" to the NOTIFICATION.
    Timeout,
    /// A NOTIFICATION was received or sent. RFC 4724 §4 has "the normal
    /// BGP procedures" followed, and RFC 8538 §4 keeps the routes if the
    /// Graceful Notification bit was exchanged, unless it was a Hard Reset.
    Notification {
        /// The NOTIFICATION is a Hard Reset.
        hard_reset: bool,
    },
}

impl Fsm {
    /// A new FSM in Idle. Nothing happens until a start event.
    #[must_use]
    pub fn new(config: Config) -> Fsm {
        let idle_hold_time = config
            .damping
            .map_or(config.connect_retry_time, |d| d.initial);
        let open_as = config.local_as;
        Fsm {
            jitter: Jitter::new(config.jitter_seed),
            idle_hold_time,
            config,
            state: State::Idle,
            connect_retry_counter: 0,
            connect_retry: Timer::default(),
            hold: Timer::default(),
            keepalive: Timer::default(),
            delay_open: Timer::default(),
            idle_hold: Timer::default(),
            send_hold: Timer::default(),
            output: Output::Flows,
            damped_failures: 0,
            next: First::Connect,
            notified: None,
            automatic_start: true,
            established_at: None,
            admin_down: false,
            passive_once: false,
            session: None,
            restart_advert: RestartAdvert::default(),
            open_as,
        }
    }

    /// Current state.
    #[must_use]
    pub const fn state(&self) -> State {
        self.state
    }

    /// The configuration this FSM runs with.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    /// `ConnectRetryCounter` (RFC 4271 §8).
    #[must_use]
    pub const fn connect_retry_counter(&self) -> u32 {
        self.connect_retry_counter
    }

    /// Negotiated session parameters, from the peer's OPEN onwards
    /// (`OpenConfirm` and Established).
    #[must_use]
    pub const fn session(&self) -> Option<&Session> {
        self.session.as_ref()
    }

    /// Whether the operator stopped this peer (RFC 4271 §8.1.2 event 2).
    #[must_use]
    pub const fn is_admin_down(&self) -> bool {
        self.admin_down
    }

    /// Set what the next OPEN says of a restart: the Restart State bit and
    /// the families whose Forwarding State bit is set (RFC 4724 §3, §4.1).
    /// Only has an effect on a configuration with
    /// [`Config::graceful_restart`].
    pub fn set_restart_advert(&mut self, advert: RestartAdvert) {
        self.restart_advert = advert;
    }

    /// `AllowAutomaticStart` (RFC 4271 §8.1.1): false once consecutive
    /// damped failures exceeded the restart limit (RFC 4486 §4), until a
    /// `ManualStart`.
    #[must_use]
    pub const fn automatic_start_allowed(&self) -> bool {
        self.automatic_start
    }

    /// Damped failures in the current run (see [`crate::Damping`]).
    #[must_use]
    pub const fn damped_failures(&self) -> u32 {
        self.damped_failures
    }

    /// The timer of the given kind.
    #[must_use]
    pub const fn timer(&self, kind: TimerKind) -> Timer {
        match kind {
            TimerKind::ConnectRetry => self.connect_retry,
            TimerKind::Hold => self.hold,
            TimerKind::Keepalive => self.keepalive,
            TimerKind::DelayOpen => self.delay_open,
            TimerKind::IdleHold => self.idle_hold,
            TimerKind::SendHold => self.send_hold,
        }
    }

    const ALL_TIMERS: [TimerKind; 6] = [
        TimerKind::ConnectRetry,
        TimerKind::Hold,
        TimerKind::Keepalive,
        TimerKind::DelayOpen,
        TimerKind::IdleHold,
        TimerKind::SendHold,
    ];

    /// Restart `after` this time instead of the one the failure just handled
    /// left the peer in Idle for (RFC 4271 §8.1.1, `IdleHoldTime`): what
    /// ended the session is configured to keep it down that long. Nothing
    /// changes for a peer that does not restart by itself.
    pub fn restart_after(&mut self, after: Duration, now: Instant) {
        if self.state == State::Idle && self.idle_hold.is_running() {
            self.next = First::Connect;
            self.idle_hold.start(now, after);
        }
    }

    /// The earliest running deadline: how long the caller may block.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        Self::ALL_TIMERS
            .iter()
            .filter_map(|k| self.timer(*k).deadline())
            .min()
    }

    /// The expired timer with the earliest deadline, if any. Feed
    /// [`TimerKind::event`] to [`Fsm::handle`] and ask again.
    #[must_use]
    pub fn expired(&self, now: Instant) -> Option<TimerKind> {
        Self::ALL_TIMERS
            .iter()
            .copied()
            .filter(|k| self.timer(*k).has_expired(now))
            .min_by_key(|k| self.timer(*k).deadline())
    }

    /// Whether the timer `kind` runs and has expired.
    #[must_use]
    pub fn has_expired(&self, kind: TimerKind, now: Instant) -> bool {
        self.timer(kind).has_expired(now)
    }

    /// Tell the FSM whether what it has the caller send is only queued, as the peer takes
    /// nothing: the `SendHoldTimer`, which is to expire then, is not started again for a
    /// KEEPALIVE that nobody gets (RFC 9687 §4.3: it is for messages that are sent).
    pub fn sending_waits(&mut self, waits: bool) {
        self.output = if waits { Output::Waits } else { Output::Flows };
    }

    /// Tell the FSM that the caller could not look at what the peer sent for this `long`: the
    /// `HoldTimer` has not run meanwhile. RFC 4271 §6.5 ends the session "If a system does not
    /// receive successive KEEPALIVE, UPDATE, and/or NOTIFICATION messages within the period",
    /// and those may be there.
    pub fn held_up(&mut self, long: Duration) {
        self.hold.put_off(long);
    }

    /// Tell the FSM the caller wrote a message (an UPDATE) on its own:
    /// restarts the `KeepaliveTimer` (RFC 4271 §8.2.2 Established, "each time
    /// the local system sends a KEEPALIVE or UPDATE") and the `SendHoldTimer`
    /// (RFC 9687 §4.3).
    pub fn message_sent(&mut self, now: Instant) {
        if self.state != State::Established {
            return;
        }
        let Some(session) = &self.session else {
            return;
        };
        if session.hold_time.is_zero() {
            return;
        }
        let keepalive = self.jitter.apply(session.keepalive_time);
        self.keepalive.start(now, keepalive);
        self.restart_send_hold(now);
    }

    /// Apply one event (RFC 4271 §8.2.2; RFC 9687 §4.3).
    pub fn handle(&mut self, event: Event, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        self.notified = match &event {
            Event::NotifMsg(n) => Some(n.code),
            _ => None,
        };
        // Its OPEN may have come first, and so this in OpenConfirm.
        if let (State::OpenSent | State::OpenConfirm, Event::NotifMsg(n)) = (self.state, &event) {
            self.refused(n);
        }
        match self.state {
            State::Idle => self.in_idle(&event, now, &mut actions),
            State::Connect => self.in_connect(event, now, &mut actions),
            State::Active => self.in_active(event, now, &mut actions),
            State::OpenSent => self.in_open_sent(event, now, &mut actions),
            State::OpenConfirm => self.in_open_confirm(event, now, &mut actions),
            State::Established => self.in_established(event, now, &mut actions),
        }
        actions
    }

    // ------------------------------------------------------------ Idle

    fn in_idle(&mut self, event: &Event, now: Instant, actions: &mut Vec<Action>) {
        match event {
            // RFC 4271 §8.2.2 Idle: events 1, 3 (and 4, 5–7 via config).
            // A manual start is the "administrative intervention" of
            // RFC 4486 §4: it allows automatic starts again and ends the
            // run of damped failures.
            Event::ManualStart => {
                self.admin_down = false;
                self.automatic_start = true;
                self.reset_damping();
                self.start(now, self.config.passive, actions);
            }
            Event::ManualStartPassive => {
                self.admin_down = false;
                self.automatic_start = true;
                self.reset_damping();
                self.passive_once = true;
                self.start(now, true, actions);
            }
            // RFC 4271 §8.2.2 Idle: event 13 ends the damping hold. Neither
            // it nor events 3 and 5 start a peer the operator stopped, or
            // one whose AllowAutomaticStart the restart limit cleared
            // (RFC 4486 §4), and none of them ends a run of damped
            // failures.
            Event::AutomaticStart | Event::IdleHoldTimerExpires
                if !self.admin_down && self.automatic_start =>
            {
                self.start(now, self.config.passive, actions);
            }
            Event::AutomaticStartPassive if !self.admin_down && self.automatic_start => {
                self.passive_once = true;
                self.start(now, true, actions);
            }
            // RFC 4271 §8.2.2 Idle: ManualStop is ignored for the state, but
            // it must cancel a pending automatic restart.
            Event::ManualStop(_) => {
                self.admin_down = true;
                self.idle_hold.stop();
            }
            // RFC 4271 §8.2.2 Idle: every other event does nothing.
            _ => {}
        }
    }

    /// RFC 4271 §8.2.2 Idle, start events: initialise, zero the counter,
    /// start the `ConnectRetryTimer`, and connect (Connect) or only listen
    /// (Active, with `PassiveTcpEstablishment`).
    fn start(&mut self, now: Instant, passive: bool, actions: &mut Vec<Action>) {
        self.idle_hold.stop();
        self.connect_retry_counter = 0;
        let next = std::mem::replace(&mut self.next, First::Connect);
        let listen = match next {
            First::Listen(d) => d,
            First::Connect => self.config.connect_retry_time,
        };
        self.connect_retry.start(now, self.jitter.apply(listen));
        if passive || next != First::Connect {
            self.state = State::Active;
        } else {
            actions.push(Action::Connect);
            self.state = State::Connect;
        }
    }

    // --------------------------------------------------------- Connect

    fn in_connect(&mut self, event: Event, now: Instant, actions: &mut Vec<Action>) {
        match event {
            // RFC 4271 §8.2.2 Connect: start events are ignored, and event 14
            // (a valid incoming request) just lets the connection proceed.
            Event::ManualStart
            | Event::ManualStartPassive
            | Event::AutomaticStart
            | Event::AutomaticStartPassive
            | Event::TcpConnectionValid => {}
            // RFC 4271 §8.2.2 Connect: ManualStop.
            Event::ManualStop(_) => self.manual_stop(now, actions),
            // RFC 4271 §8.2.2 Connect: ConnectRetryTimer_Expires.
            Event::ConnectRetryTimerExpires => {
                actions.push(Action::DropConnection);
                let retry = self.jitter.apply(self.config.connect_retry_time);
                self.connect_retry.start(now, retry);
                self.delay_open.stop();
                actions.push(Action::Connect);
            }
            // RFC 4271 §8.2.2 Connect: DelayOpenTimer_Expires.
            Event::DelayOpenTimerExpires => self.send_open_and_wait(now, actions),
            // RFC 4271 §8.2.2 Connect: event 15.
            Event::TcpCrInvalid => actions.push(Action::RejectConnection),
            // RFC 4271 §8.2.2 Connect: events 16 and 17.
            Event::TcpCrAcked | Event::TcpConnectionConfirmed => {
                self.tcp_connected(now, actions);
            }
            // RFC 4271 §8.2.2 Connect: TcpConnectionFails.
            Event::TcpConnectionFails => {
                if self.delay_open.is_running() {
                    let retry = self.jitter.apply(self.config.connect_retry_time);
                    self.connect_retry.start(now, retry);
                    self.delay_open.stop();
                    self.state = State::Active;
                } else {
                    self.connect_retry.stop();
                    self.go_idle(now, false, false, actions);
                }
            }
            // RFC 4271 §8.2.2 Connect: event 20.
            Event::BgpOpen(open) if self.delay_open.is_running() => {
                self.open_during_delay(&open, now, actions);
            }
            // RFC 4271 §8.2.2 Connect: events 21 and 22.
            Event::BgpHeaderErr(e) | Event::BgpOpenMsgErr(e) => {
                if self.config.send_notification_without_open {
                    actions.push(Action::SendNotification(
                        NotificationMessage::from_decode_error(e),
                    ));
                }
                self.connect_retry.stop();
                self.go_idle(now, true, true, actions);
            }
            // RFC 4271 §8.2.2 Connect: event 24.
            Event::NotifMsgVerErr => {
                let delayed = self.delay_open.is_running();
                self.connect_retry.stop();
                self.delay_open.stop();
                self.go_idle(now, !delayed, !delayed, actions);
            }
            // RFC 4271 §8.2.2 Connect: any other event (8, 10–11, 13, 19,
            // 23, 25–28, and 29).
            _ => {
                self.connect_retry.stop();
                self.delay_open.stop();
                self.go_idle(now, true, true, actions);
            }
        }
    }

    // ---------------------------------------------------------- Active

    fn in_active(&mut self, event: Event, now: Instant, actions: &mut Vec<Action>) {
        match event {
            // RFC 4271 §8.2.2 Active: start events ignored; event 14 proceeds.
            Event::ManualStart
            | Event::ManualStartPassive
            | Event::AutomaticStart
            | Event::AutomaticStartPassive
            | Event::TcpConnectionValid => {}
            // RFC 4271 §8.2.2 Active: ManualStop, with the optional Cease
            // when an OPEN was being delayed.
            Event::ManualStop(cease) => {
                if self.delay_open.is_running() && self.config.send_notification_without_open {
                    actions.push(Action::SendNotification(cease));
                }
                self.manual_stop(now, actions);
            }
            // RFC 4271 §8.2.2 Active: ConnectRetryTimer_Expires goes to
            // Connect and initiates a connection.
            // NOTE(interop): a PassiveTcpEstablishment peer never initiates
            // (BIRD, FRR "passive"); it restarts the timer and stays Active.
            Event::ConnectRetryTimerExpires => {
                let retry = self.jitter.apply(self.config.connect_retry_time);
                self.connect_retry.start(now, retry);
                if !(self.config.passive || self.passive_once) {
                    actions.push(Action::Connect);
                    self.state = State::Connect;
                }
            }
            // RFC 4271 §8.2.2 Active: DelayOpenTimer_Expires.
            Event::DelayOpenTimerExpires => self.send_open_and_wait(now, actions),
            Event::TcpCrInvalid => actions.push(Action::RejectConnection),
            Event::TcpCrAcked | Event::TcpConnectionConfirmed => {
                self.tcp_connected(now, actions);
            }
            // RFC 4271 §8.2.2 Active: TcpConnectionFails restarts the
            // ConnectRetryTimer and goes to Idle with damping.
            Event::TcpConnectionFails => {
                let retry = self.jitter.apply(self.config.connect_retry_time);
                self.connect_retry.start(now, retry);
                self.delay_open.stop();
                self.go_idle(now, true, true, actions);
            }
            Event::BgpOpen(open) if self.delay_open.is_running() => {
                self.open_during_delay(&open, now, actions);
            }
            Event::BgpHeaderErr(e) | Event::BgpOpenMsgErr(e) => {
                if self.config.send_notification_without_open {
                    actions.push(Action::SendNotification(
                        NotificationMessage::from_decode_error(e),
                    ));
                }
                self.connect_retry.stop();
                self.go_idle(now, true, true, actions);
            }
            Event::NotifMsgVerErr => {
                let delayed = self.delay_open.is_running();
                self.connect_retry.stop();
                self.delay_open.stop();
                self.go_idle(now, !delayed, !delayed, actions);
            }
            // RFC 4271 §8.2.2 Active: any other event.
            _ => {
                self.connect_retry.stop();
                self.go_idle(now, true, true, actions);
            }
        }
    }

    // -------------------------------------------------------- OpenSent

    fn in_open_sent(&mut self, event: Event, now: Instant, actions: &mut Vec<Action>) {
        match event {
            // Start events are ignored; a second TCP connection (events 14,
            // 16, 17) is tracked by the coordinator per §6.8 and an invalid
            // request (15) is ignored.
            Event::ManualStart
            | Event::ManualStartPassive
            | Event::AutomaticStart
            | Event::AutomaticStartPassive
            | Event::TcpConnectionValid
            | Event::TcpCrAcked
            | Event::TcpConnectionConfirmed
            | Event::TcpCrInvalid => {}
            // RFC 4271 §8.2.2 OpenSent: ManualStop sends a Cease.
            Event::ManualStop(cease) => {
                actions.push(Action::SendNotification(cease));
                self.manual_stop(now, actions);
            }
            // RFC 4271 §8.2.2 OpenSent: AutomaticStop sends a Cease.
            Event::AutomaticStop(cease) => {
                actions.push(Action::SendNotification(cease));
                self.connect_retry.stop();
                self.go_idle(now, true, true, actions);
            }
            // RFC 4271 §8.2.2 OpenSent: HoldTimer_Expires.
            Event::HoldTimerExpires => {
                actions.push(Action::SendNotification(
                    NotificationMessage::hold_timer_expired(),
                ));
                self.connect_retry.stop();
                self.go_idle(now, true, true, actions);
            }
            // RFC 4271 §8.2.2 OpenSent: TcpConnectionFails goes to Active.
            Event::TcpConnectionFails => {
                actions.push(Action::DropConnection);
                let retry = self.config.connect_delay;
                let retry = retry.unwrap_or(self.config.connect_retry_time);
                self.connect_retry.start(now, self.jitter.apply(retry));
                self.release_resources();
                self.state = State::Active;
            }
            // RFC 4271 §8.2.2 OpenSent: BGPOpen (event 19).
            Event::BgpOpen(open) => match self.accept_open(&open) {
                Ok(session) => {
                    self.delay_open.stop();
                    self.connect_retry.stop();
                    actions.push(Action::SendKeepalive);
                    self.start_session_timers(&session, now);
                    self.session = Some(session);
                    self.state = State::OpenConfirm;
                }
                // RFC 4271 §8.2.2 OpenSent: an OPEN that fails the §6.2
                // checks is event 22.
                Err(e) => self.open_error(e, now, actions),
            },
            Event::BgpHeaderErr(e) | Event::BgpOpenMsgErr(e) => self.open_error(e, now, actions),
            // RFC 4271 §8.2.2 OpenSent: OpenCollisionDump.
            Event::OpenCollisionDump => self.collision_dump(now, false, actions),
            // RFC 4271 §8.2.2 OpenSent: NotifMsgVerErr, no counter change.
            Event::NotifMsgVerErr => {
                self.connect_retry.stop();
                self.go_idle(now, false, false, actions);
            }
            // NOTE(interop): RFC 4271 §8.2.2 lists NotifMsg (event 25) under
            // "any other event" in OpenSent, which would answer the peer's
            // NOTIFICATION with a Finite State Machine Error NOTIFICATION on
            // a connection the peer is closing. BIRD and FRR drop the
            // connection and go to Idle, as §8.2.2 OpenConfirm does for the
            // same event; so do we.
            Event::NotifMsg(_) => {
                self.connect_retry.stop();
                self.go_idle(now, true, true, actions);
            }
            // RFC 4271 §8.2.2 OpenSent: any other event is an FSM error.
            other => self.fsm_error(
                &other,
                FsmSubcode::UnexpectedInOpenSent,
                now,
                false,
                actions,
            ),
        }
    }

    // ----------------------------------------------------- OpenConfirm

    fn in_open_confirm(&mut self, event: Event, now: Instant, actions: &mut Vec<Action>) {
        match event {
            // Start events are ignored; a second TCP connection (events 14,
            // 16, 17) is tracked by the coordinator per §6.8 and an invalid
            // request (15) is ignored. The OPEN of a second connection, which
            // §8.2.2 has checked for a collision, goes to the coordinator, which
            // answers with OpenCollisionDump if this side loses. So an OPEN
            // here (19) is the second on this connection, which RFC 6608 §4
            // names among the unexpected messages: an FSM error, below.
            Event::ManualStart
            | Event::ManualStartPassive
            | Event::AutomaticStart
            | Event::AutomaticStartPassive
            | Event::TcpConnectionValid
            | Event::TcpCrAcked
            | Event::TcpConnectionConfirmed
            | Event::TcpCrInvalid => {}
            Event::ManualStop(cease) => {
                actions.push(Action::SendNotification(cease));
                self.manual_stop(now, actions);
            }
            Event::AutomaticStop(cease) => {
                actions.push(Action::SendNotification(cease));
                self.connect_retry.stop();
                self.go_idle(now, true, true, actions);
            }
            Event::HoldTimerExpires => {
                actions.push(Action::SendNotification(
                    NotificationMessage::hold_timer_expired(),
                ));
                self.connect_retry.stop();
                self.go_idle(now, true, true, actions);
            }
            // RFC 4271 §8.2.2 OpenConfirm: KeepaliveTimer_Expires.
            Event::KeepaliveTimerExpires => {
                actions.push(Action::SendKeepalive);
                if let Some(s) = &self.session {
                    let k = self.jitter.apply(s.keepalive_time);
                    self.keepalive.start(now, k);
                }
            }
            // RFC 4271 §8.2.2 OpenConfirm: TcpConnectionFails or NotifMsg.
            Event::TcpConnectionFails | Event::NotifMsg(_) => {
                self.connect_retry.stop();
                self.go_idle(now, true, true, actions);
            }
            Event::NotifMsgVerErr => {
                self.connect_retry.stop();
                self.go_idle(now, false, false, actions);
            }
            Event::BgpHeaderErr(e) | Event::BgpOpenMsgErr(e) => self.open_error(e, now, actions),
            Event::OpenCollisionDump => self.collision_dump(now, false, actions),
            // RFC 4271 §8.2.2 OpenConfirm: KeepAliveMsg → Established;
            // RFC 9687 §4.3: also start the SendHoldTimer.
            Event::KeepAliveMsg => {
                let Some(session) = self.session.clone() else {
                    // invariant: OpenConfirm is only entered with a session.
                    return;
                };
                if !session.hold_time.is_zero() {
                    self.hold.start(
                        now,
                        Duration::from_secs(u64::from(session.hold_time.secs())),
                    );
                }
                self.state = State::Established;
                self.restart_send_hold(now);
                // Reaching Established does not end a run of damped
                // failures by itself; see `forget_stable_session`.
                self.established_at = Some(now);
                actions.push(Action::SessionUp(Box::new(session)));
            }
            other => {
                self.fsm_error(
                    &other,
                    FsmSubcode::UnexpectedInOpenConfirm,
                    now,
                    false,
                    actions,
                );
            }
        }
    }

    // ----------------------------------------------------- Established

    fn in_established(&mut self, event: Event, now: Instant, actions: &mut Vec<Action>) {
        match event {
            // RFC 4271 §8.2.2 Established: ManualStop deletes routes too;
            // RFC 8538 §4: the NOTIFICATION's sender "MUST also follow the
            // rules for the Receiving Speaker", unless it is a Hard Reset.
            Event::ManualStop(cease) => {
                let end = End::Notification {
                    hard_reset: cease.is_hard_reset(),
                };
                actions.push(Action::SendNotification(cease));
                actions.push(self.session_end(end));
                self.manual_stop(now, actions);
            }
            Event::AutomaticStop(cease) => {
                let end = End::Notification {
                    hard_reset: cease.is_hard_reset(),
                };
                actions.push(Action::SendNotification(cease));
                self.session_down(now, true, end, actions);
            }
            Event::HoldTimerExpires => {
                actions.push(Action::SendNotification(
                    NotificationMessage::hold_timer_expired(),
                ));
                self.session_down(now, true, End::Timeout, actions);
            }
            // RFC 4271 §8.2.2 Established: KeepaliveTimer_Expires, restart
            // unless the negotiated Hold Time is zero.
            Event::KeepaliveTimerExpires => {
                actions.push(Action::SendKeepalive);
                self.message_sent(now);
            }
            Event::OpenCollisionDump if self.config.collision_detect_established => {
                self.collision_dump(now, true, actions);
            }
            // RFC 4724 §4.2, §5: a connection from a peer whose Graceful
            // Restart capability listed families, while the session is
            // established, "MUST" be treated "as an indication of the
            // termination of the old TCP session": the routes are kept, the
            // old connection is dropped without a NOTIFICATION, and the FSM
            // goes to Connect with the new one to follow as event 17. This
            // replaces the §6.8 tracking of a second connection.
            Event::TcpCrAcked | Event::TcpConnectionConfirmed if self.restart_session() => {
                actions.push(self.session_end(End::Transport));
                actions.push(Action::DropConnection);
                self.release_resources();
                self.connect_retry_counter = 0;
                let retry = self.jitter.apply(self.config.connect_retry_time);
                self.connect_retry.start(now, retry);
                self.state = State::Connect;
            }
            // Start events are ignored; a second TCP connection (events 14,
            // 16, 17) is tracked by the coordinator per §6.8 and an invalid
            // request (15) is ignored. So is a collision without
            // CollisionDetectEstablishedState (§8.1.5). The coordinator has the
            // OPEN of another connection: one here (19) is the second on
            // this, and an FSM error, below (RFC 6608 §4: "e.g., OPEN message").
            Event::ManualStart
            | Event::ManualStartPassive
            | Event::AutomaticStart
            | Event::AutomaticStartPassive
            | Event::TcpConnectionValid
            | Event::TcpCrAcked
            | Event::TcpConnectionConfirmed
            | Event::TcpCrInvalid
            | Event::OpenCollisionDump
            | Event::RouteRefreshMsg => {}
            // RFC 4271 §8.2.2 Established: NOTIFICATION or TCP failure; no
            // damping named. RFC 4486 §4 RECOMMENDS damping after some
            // received Cease subcodes, though.
            Event::NotifMsg(n) => {
                let end = End::Notification {
                    hard_reset: n.is_hard_reset(),
                };
                self.session_down(now, damped_cease(&n), end, actions);
            }
            Event::NotifMsgVerErr => {
                let end = End::Notification { hard_reset: false };
                self.session_down(now, false, end, actions);
            }
            // RFC 4724 §5: a TCP failure keeps the routes of a peer that
            // listed families in its capability.
            Event::TcpConnectionFails => {
                self.session_down(now, false, End::Transport, actions);
            }
            // RFC 4271 §8.2.2 Established: KEEPALIVE / UPDATE restart the
            // HoldTimer when the negotiated Hold Time is non-zero.
            Event::KeepAliveMsg | Event::UpdateMsg => {
                if let Some(s) = &self.session
                    && !s.hold_time.is_zero()
                {
                    self.hold
                        .start(now, Duration::from_secs(u64::from(s.hold_time.secs())));
                }
            }
            // RFC 4271 §8.2.2 Established: UpdateMsgErr sends the UPDATE error.
            // RFC 4271 §6.1: a header error carries its own NOTIFICATION.
            // NOTE(interop): §8.2.2 lists event 21 under "FSM error" for
            // Established, but §6.1 is a MUST and what BIRD and FRR send.
            Event::UpdateMsgErr(e) | Event::BgpHeaderErr(e) => {
                actions.push(Action::SendNotification(
                    NotificationMessage::from_decode_error(e),
                ));
                let end = End::Notification { hard_reset: false };
                self.session_down(now, true, end, actions);
            }
            // RFC 9687 §4.3: SendHoldTimer_Expires.
            Event::SendHoldTimerExpires => {
                actions.push(Action::SendNotification(NotificationMessage {
                    code: SEND_HOLD_TIMER_EXPIRED,
                    subcode: 0,
                    data: Vec::new(),
                }));
                actions.push(Action::LogError("send hold timer expired"));
                // RFC 9687 says nothing of Graceful Restart. The session
                // is lost to a peer that stopped reading, which is a
                // failure of the transport as a Hold Timer expiry is, and
                // is handled as one (RFC 8538 §4).
                self.session_down(now, true, End::Timeout, actions);
            }
            // RFC 4271 §8.2.2 Established: any other event (9, 12–13, 22).
            other => {
                self.fsm_error(
                    &other,
                    FsmSubcode::UnexpectedInEstablished,
                    now,
                    true,
                    actions,
                );
            }
        }
    }

    // --------------------------------------------------------- helpers

    /// RFC 4271 §8.2.2 Connect/Active, events 16 and 17.
    fn tcp_connected(&mut self, now: Instant, actions: &mut Vec<Action>) {
        self.connect_retry.stop();
        if let Some(delay) = self.config.delay_open {
            self.delay_open.start(now, delay);
        } else {
            self.send_open_and_wait(now, actions);
        }
    }

    /// Send our OPEN, set the `HoldTimer` to the large value, go to `OpenSent`
    /// (RFC 4271 §8.2.2 Connect/Active).
    fn send_open_and_wait(&mut self, now: Instant, actions: &mut Vec<Action>) {
        self.connect_retry.stop();
        self.delay_open.stop();
        actions.push(Action::SendOpen(self.build_open()));
        self.hold.start(now, self.config.open_hold_time);
        self.state = State::OpenSent;
    }

    /// RFC 4271 §8.2.2 Connect/Active, event 20: the peer's OPEN arrived
    /// while ours was delayed. Answer with OPEN and KEEPALIVE and go
    /// straight to `OpenConfirm`.
    fn open_during_delay(&mut self, open: &OpenMessage, now: Instant, actions: &mut Vec<Action>) {
        self.connect_retry.stop();
        self.delay_open.stop();
        match self.accept_open(open) {
            Ok(session) => {
                actions.push(Action::SendOpen(self.build_open()));
                actions.push(Action::SendKeepalive);
                self.start_session_timers(&session, now);
                self.session = Some(session);
                self.state = State::OpenConfirm;
            }
            Err(e) => {
                if self.config.send_notification_without_open {
                    actions.push(Action::SendNotification(
                        NotificationMessage::from_decode_error(e),
                    ));
                }
                self.go_idle(now, true, true, actions);
            }
        }
    }

    /// Our OPEN (RFC 4271 §4.2; RFC 6793 §3 adds the Four-octet AS
    /// capability and `AS_TRANS`; RFC 7607 §2 never AS 0, which the config
    /// type cannot express; RFC 9234 §4.1 adds the BGP Role; RFC 4724 §3
    /// the Graceful Restart capability).
    fn build_open(&self) -> OpenMessage {
        let mut capabilities = self.config.capabilities.clone();
        // RFC 4724 §3: "A BGP speaker MUST NOT include more than one
        // instance of the Graceful Restart Capability".
        if let Some(gr) = &self.config.graceful_restart
            && !capabilities
                .iter()
                .any(|c| matches!(c, Capability::GracefulRestart(_)))
        {
            capabilities.push(Capability::GracefulRestart(GracefulRestartCapability {
                restarting: self.restart_advert.restarting,
                // RFC 8538 §2: "A BGP speaker indicates support for the
                // procedures in this document by advertising a Graceful
                // Restart Capability with its "N" bit set".
                notification: true,
                restart_time: gr.restart_time,
                // RFC 4724 §3: a tuple for each family we support
                // Graceful Restart for, and §4: every family we exchange.
                // None if only the neighbor's routes are kept (§4.2 without §4.1).
                families: advertised_families(&self.config.capabilities)
                    .into_iter()
                    .filter(|_| !gr.aware)
                    .map(|family| GracefulRestartFamily {
                        family,
                        forwarding: self.restart_advert.forwarding.contains(&family),
                    })
                    .collect(),
            }));
        }
        // RFC 9494 §4: with the same bit for each family, as §5 has the F bit
        // set only where the one of Graceful Restart is.
        if self.config.graceful_restart.is_some() && !self.config.long_lived.is_empty() {
            let families = self.config.long_lived.iter().map(|&(family, stale_time)| {
                let forwarding = self.restart_advert.forwarding.contains(&family);
                LongLivedFamily {
                    family,
                    forwarding,
                    stale_time,
                }
            });
            capabilities.push(Capability::LongLived(families.collect()));
        }
        // RFC 9234 §4.1: "If the BGP Role is locally configured, the eBGP
        // speaker MUST advertise the BGP Role Capability" and "MUST NOT
        // advertise multiple versions of" it.
        if let Some(local) = self.ebgp_role()
            && !capabilities
                .iter()
                .any(|c| matches!(c, Capability::Role(_)))
        {
            capabilities.push(Capability::Role(local.role));
        }
        OpenMessage::new(
            self.local_as(),
            self.config.hold_time,
            self.config.router_id,
            capabilities,
        )
    }

    /// The AS our next OPEN names, or the last one did: ours, or the alias
    /// once the peer refused ours.
    #[must_use]
    pub fn local_as(&self) -> Asn {
        self.open_as
    }

    /// RFC 7705 §4.2: "the speaker SHOULD send BGP OPEN using the globally
    /// configured ASN first, and only send a BGP OPEN using the locally
    /// configured ASN as a fallback if the remote neighbor responds with the
    /// BGP error "Bad Peer AS"."
    ///
    /// NOTE(interop): the AS the peer took stays the one tried first until
    /// the peer refuses it, so that a session that fails does not cost
    /// another failure before it is back.
    fn refused(&mut self, notification: &NotificationMessage) {
        if notification.code == ErrorCode::Open
            && notification.subcode == OpenSubcode::BadPeerAs as u8
        {
            let other = self.config.alias.filter(|alias| *alias != self.open_as);
            self.open_as = other
                .filter(|_| self.config.is_internal())
                .unwrap_or(self.config.local_as);
        }
    }

    /// The configured BGP Role if the session is external. RFC 9234 §4
    /// gives Roles to eBGP sessions; the peer's AS is `remote_as` once its
    /// OPEN passed the Bad Peer AS check, so this is the same before and
    /// after it.
    fn ebgp_role(&self) -> Option<LocalRole> {
        // RFC 9234 §5: within a confederation the procedures are "NOT
        // RECOMMENDED".
        self.config.role.filter(|_| {
            !self.config.is_internal() && self.config.confederation == Confederation::Outside
        })
    }

    /// RFC 9234 §4.2: the Role the session runs with, or the Role Mismatch
    /// to answer. The role is the locally configured one (`None` where none
    /// is, or on an internal session), whatever the peer sent.
    fn negotiate_role(&self, open: &OpenMessage) -> Result<Option<Role>, DecodeError> {
        if self.config.is_internal() {
            return Ok(None);
        }
        let mismatch = || DecodeError::open(OpenSubcode::RoleMismatch, Vec::new());
        // RFC 9234 §4.2: "multiple but identical BGP Role Capabilities" are
        // "a single BGP Role Capability"; "If multiple BGP Role
        // Capabilities are received and not all of them have the same
        // value", the connection is rejected. Asked of every eBGP session,
        // for it is about what was received, not about what we sent.
        let mut received = roles(&open.capabilities);
        let theirs = received.next();
        if let Some(first) = theirs
            && received.any(|r| r != first)
        {
            return Err(mismatch());
        }
        let Some(LocalRole { role: ours, strict }) = self.ebgp_role() else {
            return Ok(None);
        };
        match theirs {
            // RFC 9234 §4.2: "If the BGP Role Capability is advertised, and
            // one is also received from the peer, the Roles MUST correspond
            // to the relationships in Table 2."
            Some(theirs) if ours.pairs_with(theirs) => Ok(Some(ours)),
            Some(_) => Err(mismatch()),
            // RFC 9234 §4.2 strict mode: sent but not received is rejected.
            None if strict => Err(mismatch()),
            // RFC 9234 §4.2: "the BGP Speaker SHOULD ignore the absence of
            // the BGP Role Capability and proceed with session
            // establishment. The locally configured BGP Role is used for
            // the procedures described in Section 5."
            None => Ok(Some(ours)),
        }
    }

    /// The families whose routes come, and go, with signed paths (RFC 8205 §2.2), or why there is
    /// no session without them.
    fn negotiate_signed(
        &self,
        open: &OpenMessage,
        families: &[AddressFamily],
        four_octet_as: bool,
    ) -> Result<(SignedFamilies, SignedFamilies), DecodeError> {
        let (ours, theirs) = (&self.config.capabilities, &open.capabilities);
        if self.config.signed_paths == SignedPaths::Required
            && !signed_as_ours(ours, theirs, families, four_octet_as)
        {
            return Err(unsupported(ours, |c| matches!(c, Capability::Bgpsec(_))));
        }
        let signed = |from: &[Capability], to: &[Capability]| {
            signed_families(from, to, families, four_octet_as)
        };
        Ok((signed(theirs, ours), signed(ours, theirs)))
    }

    /// What the operator demands of a peer beside what RFC 4271 does: a Hold Time that is long
    /// enough, and capabilities.
    fn check_demands(&self, open: &OpenMessage) -> Result<(), DecodeError> {
        let asked = open.hold_time.secs();
        if asked > 0 && asked < self.config.min_hold_time {
            return Err(short_hold_time(open));
        }
        // RFC 5492 §3: "If a BGP speaker that supports a certain capability determines that
        // its peer doesn't support this capability, the speaker MAY send a NOTIFICATION message
        // to the peer and terminate peering".
        let lacks = |c: &&Capability| match c {
            Capability::Multiprotocol(_) => !open.has(c),
            _ => !open.capabilities.iter().any(|o| o.code() == c.code()),
        };
        let missing: Vec<&Capability> = self.config.required.iter().filter(lacks).collect();
        if missing.is_empty() {
            return Ok(());
        }
        Err(unsupported(&self.config.required, |c| missing.contains(&c)))
    }

    /// How often we say that we are here on a session with `hold_time`.
    fn keepalive_time(
        &self,
        hold_time: HoldTime,
        open: &OpenMessage,
    ) -> Result<Duration, DecodeError> {
        if hold_time.is_zero() {
            return Ok(Duration::ZERO);
        }
        // RFC 4271 §10: KeepaliveTime one third of the Hold Time unless
        // configured smaller.
        let third = Duration::from_secs(u64::from(hold_time.secs()) / 3);
        let time = self.config.keepalive_time.map_or(third, |k| k.min(third));
        if time < Duration::from_secs(self.config.min_keepalive_time.into()) {
            return Err(short_hold_time(open));
        }
        Ok(time)
    }

    /// The §6.2 checks the codec cannot do, and capability negotiation.
    fn accept_open(&self, open: &OpenMessage) -> Result<Session, DecodeError> {
        // RFC 4271 §6.2: an unacceptable AS is Bad Peer AS; here that is any
        // AS but the configured one.
        let peer_as = open.asn();
        if !self.config.accepts(peer_as) {
            return Err(DecodeError::open(OpenSubcode::BadPeerAs, Vec::new()));
        }
        // RFC 6286 §2.2: "if it is the same as the BGP Identifier of the
        // local BGP speaker and the message is from an internal peer, then
        // the Error Subcode is set to "Bad BGP Identifier"". Between ASes
        // the identifiers may be equal (§2.1).
        if self.config.is_internal() && open.router_id == self.config.router_id {
            return Err(DecodeError::open(OpenSubcode::BadBgpIdentifier, Vec::new()));
        }
        self.check_demands(open)?;
        // RFC 4271 §4.2: the Hold Timer is the smaller of the two.
        let secs = self.config.hold_time.secs().min(open.hold_time.secs());
        // invariant: the minimum of two valid Hold Times is valid.
        let hold_time = HoldTime::new(secs).unwrap_or(open.hold_time);
        let keepalive_time = self.keepalive_time(hold_time, open)?;
        // RFC 6793 §3 / RFC 8654 §4: both sides must advertise.
        let ours = &self.config.capabilities;
        let four_octet_as = open.has(&Capability::FourOctetAs(peer_as))
            || open
                .capabilities
                .iter()
                .any(|c| matches!(c, Capability::FourOctetAs(_)));
        let extended_messages =
            ours.contains(&Capability::ExtendedMessage) && open.has(&Capability::ExtendedMessage);
        // RFC 2918 §4: send ROUTE-REFRESH only if the peer advertised it.
        // RFC 7313 §4: "The following procedures are applicable only if a
        // BGP speaker has received the Enhanced Route Refresh Capability
        // from a peer", and a peer applies them only to a speaker it
        // received the capability from, so both must have advertised it.
        // The procedures refresh a Route Refresh (RFC 7313 §1), so they
        // ride on the plain capability too.
        // NOTE(interop): BIRD and FRR advertise the two together.
        let route_refresh = if !open.has(&Capability::RouteRefresh) {
            RouteRefresh::Unsupported
        } else if ours.contains(&Capability::EnhancedRouteRefresh)
            && open.has(&Capability::EnhancedRouteRefresh)
        {
            RouteRefresh::Enhanced
        } else {
            RouteRefresh::Supported
        };
        let role = self.negotiate_role(open)?;
        let families = negotiate_families(ours, &open.capabilities);
        // RFC 4760 §8 asks both sides to advertise a family only for "a
        // bi-directional exchange"; a sender may use a capability its
        // receiver advertised (RFC 5492 §3), so the peer may send us routes
        // of every family we advertised, whether it advertised it or not.
        let receive_families = advertised_families(ours);
        // RFC 8950 §4: each triple "indicates that the NLRI of <NLRI AFI /
        // NLRI SAFI> may be advertised with a next-hop address belonging to
        // the network-layer protocol of Nexthop AFI", to the speaker that
        // listed it. The capability works one way: ours tells the peer it
        // may send us an IPv6 next hop for IPv4 unicast, the peer's tells us
        // we may send it one. It says nothing about whether the family is
        // used; the Multiprotocol capability alone decides that (RFC 4760
        // §8), hence the checks against the families.
        let via_ipv6 = |caps: &[Capability], f: &AddressFamily| {
            next_hop_encodings(caps).any(|t| t == NextHopEncoding::via_ipv6(*f))
        };
        let extended_next_hop_receive: Vec<AddressFamily> = (receive_families.iter())
            .filter(|f| f.afi == Afi::Ipv4 && via_ipv6(ours, f))
            .copied()
            .collect();
        // RFC 8950 §4: "A BGP speaker MUST only advertise the IPv4 ... NLRI
        // with an IPv6 next hop to a BGP peer if the BGP speaker has first
        // ascertained via the BGP Capability Advertisement that the BGP
        // peer supports the Extended Next Hop Encoding capability". Only
        // where we advertised it too, so that the configuration turns the
        // extension on or off as a whole.
        let extended_next_hop_send = (extended_next_hop_receive.iter())
            .filter(|f| families.contains(f) && via_ipv6(&open.capabilities, f))
            .copied()
            .collect();
        let (add_path_receive, add_path_send) =
            negotiate_add_path(ours, &open.capabilities, &families);
        // RFC 5291 §6: in each direction, where the one side has filters and
        // the other takes them.
        let one_way = |from: &[Capability], to: &[Capability]| -> Vec<AddressFamily> {
            let agreed =
                |f: &&AddressFamily| filter_abilities(from, **f).1 && filter_abilities(to, **f).0;
            families.iter().filter(agreed).copied().collect()
        };
        let filters_receive = one_way(&open.capabilities, ours);
        let filters_send = one_way(ours, &open.capabilities);
        let restart = self.negotiate_restart(&open.capabilities, &receive_families);
        if families.is_empty() {
            return Err(unsupported(ours, |c| {
                matches!(c, Capability::Multiprotocol(_))
            }));
        }
        let (signed_receive, signed_send) =
            self.negotiate_signed(open, &families, four_octet_as)?;
        Ok(Session {
            peer_as,
            peer_router_id: open.router_id,
            // RFC 4271 §8.2.2: same AS means an internal connection.
            peer: if self.config.is_internal() {
                PeerKind::Internal
            } else if self.config.confederation == Confederation::Member {
                PeerKind::Confederation
            } else {
                PeerKind::External
            },
            hold_time,
            keepalive_time,
            four_octet_as,
            extended_messages,
            route_refresh,
            families,
            receive_families,
            extended_next_hop_receive,
            extended_next_hop_send,
            add_path_receive,
            add_path_send,
            filters_receive,
            filters_send,
            signed_receive,
            signed_send,
            role,
            restart,
            peer_capabilities: open.capabilities.clone(),
        })
    }

    /// RFC 4724 §4.2 and RFC 8538 §4: what the peer's Graceful Restart
    /// capability makes of the session, if ours is on too. Without ours
    /// the Receiving Speaker procedures are not followed, and the routes of
    /// the peer are deleted when the session ends, as RFC 4271 has it.
    fn negotiate_restart(
        &self,
        theirs: &[Capability],
        receive_families: &[AddressFamily],
    ) -> Option<Box<Restart>> {
        self.config.graceful_restart?;
        let listed = long_lived(theirs);
        // RFC 4724 §3: only the last instance counts.
        let peer = graceful_restart(theirs).map(|theirs| PeerRestart {
            restart_time: theirs.restart_time,
            restarting: theirs.restarting,
            // RFC 8538 §2, §4: the bit is exchanged when both sides set it;
            // ours is set whenever the capability is advertised.
            notification: theirs.notification,
            // Families we take no routes of have none to keep.
            families: theirs
                .families
                .iter()
                .filter(|f| receive_families.contains(&f.family))
                .map(|f| (f.family, f.forwarding))
                .collect(),
            takes_long_lived: listed.is_some(),
            long_lived: long_lived_families(
                &self.config.long_lived,
                listed.unwrap_or_default(),
                receive_families,
            ),
        });
        Some(Box::new(Restart { peer }))
    }

    /// RFC 4271 §8.2.2 `OpenSent` event 19: start the `KeepaliveTimer` and set
    /// the `HoldTimer` to the negotiated value, or neither when it is zero.
    fn start_session_timers(&mut self, session: &Session, now: Instant) {
        if session.hold_time.is_zero() {
            self.keepalive.stop();
            self.hold.stop();
        } else {
            let k = self.jitter.apply(session.keepalive_time);
            self.keepalive.start(now, k);
            self.hold.start(
                now,
                Duration::from_secs(u64::from(session.hold_time.secs())),
            );
        }
    }

    /// RFC 9687 §4.3: restart the `SendHoldTimer` on every message sent,
    /// unless `SendHoldTime` or the negotiated Hold Time is zero.
    fn restart_send_hold(&mut self, now: Instant) {
        let Some(session) = &self.session else {
            return;
        };
        if session.hold_time.is_zero() {
            self.send_hold.stop();
            return;
        }
        if self.output == Output::Waits && self.send_hold.is_running() {
            return;
        }
        let hold = Duration::from_secs(u64::from(session.hold_time.secs()));
        // RFC 9687 §6: the greater of 8 minutes and twice the Hold Time;
        // §4.4: a configured value must exceed the Hold Time.
        let default = Duration::from_mins(8).max(hold * 2);
        let after = match self.config.send_hold_time {
            SendHoldTime::Disabled => {
                self.send_hold.stop();
                return;
            }
            SendHoldTime::Fixed(d) if d > hold => d,
            SendHoldTime::Twice => hold * 2,
            SendHoldTime::Fixed(_) | SendHoldTime::Default => default,
        };
        self.send_hold.start(now, after);
    }

    /// RFC 4271 §8.2.2 `OpenSent`/`OpenConfirm`, events 21 and 22: send the
    /// NOTIFICATION and go to Idle with damping.
    fn open_error(&mut self, e: DecodeError, now: Instant, actions: &mut Vec<Action>) {
        actions.push(Action::SendNotification(
            NotificationMessage::from_decode_error(e),
        ));
        self.connect_retry.stop();
        self.go_idle(now, true, true, actions);
    }

    /// RFC 4271 §8.2.2 event 23: Cease / Connection Collision Resolution
    /// (RFC 4486 §4). The damping RFC 4271 §8.2.2 makes optional here is
    /// left out: this FSM runs one connection at a time, and the
    /// coordinator goes on at once with the connection that won
    /// ([`Event::AutomaticStartPassive`]), so the losing one is no failure
    /// of the peer. Counting it would end the session against the RFC
    /// 4486 §4 restart limit for a collision the peer cannot avoid.
    fn collision_dump(&mut self, now: Instant, established: bool, actions: &mut Vec<Action>) {
        actions.push(Action::SendNotification(NotificationMessage::cease(
            CeaseSubcode::ConnectionCollisionResolution,
        )));
        if established {
            let end = End::Notification { hard_reset: false };
            self.session_down(now, false, end, actions);
        } else {
            self.connect_retry.stop();
            self.go_idle(now, true, false, actions);
        }
    }

    /// RFC 4271 §8.2.2 "any other event" in `OpenSent`, `OpenConfirm` and
    /// Established: NOTIFICATION with Finite State Machine Error, using the
    /// RFC 6608 §4 subcode and message type for an unexpected message.
    fn fsm_error(
        &mut self,
        event: &Event,
        subcode: FsmSubcode,
        now: Instant,
        established: bool,
        actions: &mut Vec<Action>,
    ) {
        let kind = match event {
            Event::BgpOpen(_) | Event::BgpOpenMsgErr(_) => Some(MessageType::Open),
            Event::UpdateMsg | Event::UpdateMsgErr(_) => Some(MessageType::Update),
            Event::NotifMsg(_) => Some(MessageType::Notification),
            Event::KeepAliveMsg => Some(MessageType::Keepalive),
            Event::RouteRefreshMsg => Some(MessageType::RouteRefresh),
            _ => None,
        };
        let notification = match kind {
            Some(t) => NotificationMessage::fsm(subcode, vec![t as u8]),
            // A timer that should not have been running: no message type.
            None => NotificationMessage::fsm(FsmSubcode::Unspecified, Vec::new()),
        };
        actions.push(Action::SendNotification(notification));
        actions.push(Action::LogError("unexpected event for state"));
        if established {
            let end = End::Notification { hard_reset: false };
            self.session_down(now, true, end, actions);
        } else {
            self.connect_retry.stop();
            self.go_idle(now, true, true, actions);
        }
    }

    /// Leave Established: tell the RIB what became of the routes, then the
    /// common Idle path.
    fn session_down(&mut self, now: Instant, damp: bool, end: End, actions: &mut Vec<Action>) {
        actions.push(self.session_end(end));
        self.connect_retry.stop();
        self.forget_stable_session(now);
        self.go_idle(now, true, damp, actions);
    }

    /// The action that ends the session, with the routes to keep, if any
    /// (RFC 4724 §4.2, RFC 8538 §4.1).
    fn session_end(&self, end: End) -> Action {
        Action::SessionDown {
            retain: self.retain(end),
        }
    }

    /// Whether the routes of the session that ended as `end` are kept as
    /// stale ones. That needs the Receiving Speaker procedures to be on
    /// (ours is advertised and the peer's received), the peer to have
    /// listed a family ("with one or more AFIs/SAFIs", RFC 4724 §4.2 and
    /// §5), and the end to be one they cover.
    fn retain(&self, end: End) -> Option<Retain> {
        let restart = self.session.as_ref()?.peer_restart()?;
        if restart.families.is_empty() && restart.long_lived.is_empty() {
            return None;
        }
        let graceful = match end {
            // RFC 4724 §5: "TcpConnectionFails ... Graceful Restart
            // Capability with one or more AFIs/SAFIs has been received".
            // RFC 8538 §4: "When a BGP speaker resets its session due to a
            // HOLDTIME expiry, it should generate the relevant BGP
            // NOTIFICATION message ... but subsequently MUST follow the
            // rules for the Receiving Speaker".
            //
            // NOTE(interop): the Hold Timer sentence of RFC 8538 §4 does
            // not mention the N bit, and it is read so: the routes are
            // kept after a Hold Timer or Send Hold Timer expiry also when
            // the peer sent no N bit, as long as it advertised the
            // capability with a family. RFC 4724 §4, which the sentence
            // updates, leaves a session that ends with a NOTIFICATION, as
            // this one does, to the normal procedures.
            End::Transport | End::Timeout => true,
            // RFC 4724 §4: "the normal BGP procedures MUST be followed
            // when the TCP session terminates due to the sending or
            // receiving of a BGP NOTIFICATION message", which RFC 8538 §4
            // changes for the peers that exchanged the N bit, for "a
            // BGP NOTIFICATION message other than a Hard Reset", received
            // or sent.
            End::Notification { hard_reset } => restart.notification && !hard_reset,
        };
        graceful.then(|| Retain {
            families: restart.families.iter().map(|(f, _)| *f).collect(),
            restart_time: restart.restart_time,
            long_lived: restart.long_lived.iter().map(|l| (l.0, l.2)).collect(),
            notification: restart.notification,
        })
    }

    /// Whether a TCP connection from the peer, while the session is
    /// Established, ends it and keeps its routes (RFC 4724 §4.2, §5): the
    /// peer has restarted without our knowing. The FSM then drops the old
    /// connection and goes to Connect, and the caller gives it the event of
    /// the new connection again, which Connect takes.
    #[must_use]
    pub fn takes_over_on_connection(&self) -> bool {
        self.state == State::Established && self.restart_session()
    }

    /// Whether the session was set up with a peer whose Graceful Restart
    /// capability listed a family (RFC 4724 §5).
    fn restart_session(&self) -> bool {
        self.session
            .as_ref()
            .and_then(Session::peer_restart)
            .is_some_and(|r| !r.families.is_empty() || !r.long_lived.is_empty())
    }

    /// A session that stayed Established for `forget_after` ends the run
    /// of damped failures before it went down: whatever ended it starts a
    /// new run. A shorter session leaves the run as it was, so that a
    /// peer that keeps getting to Established and being torn down again
    /// (by a prefix limit, say) is damped and bounded like any other
    /// oscillation (RFC 4486 §4).
    fn forget_stable_session(&mut self, now: Instant) {
        if let (Some(d), Some(at)) = (self.config.damping, self.established_at)
            && now.saturating_duration_since(at) >= d.forget_after
        {
            self.reset_damping();
        }
    }

    /// RFC 4271 §8.2.2 `ManualStop` (all non-Idle states): no NOTIFICATION
    /// here, the caller adds one where the state requires it; counter to
    /// zero; no automatic restart.
    fn manual_stop(&mut self, now: Instant, actions: &mut Vec<Action>) {
        self.admin_down = true;
        self.connect_retry.stop();
        self.go_idle(now, false, false, actions);
        self.connect_retry_counter = 0;
    }

    /// "Releases all BGP resources": every timer but `ConnectRetry` and
    /// `IdleHold`, and the negotiated session.
    fn release_resources(&mut self) {
        self.hold.stop();
        self.keepalive.stop();
        self.delay_open.stop();
        self.send_hold.stop();
        self.output = Output::Flows;
        self.session = None;
        self.established_at = None;
    }

    /// The common tail of every transition to Idle: drop the connection,
    /// release resources, bump the counter, damp, and schedule the
    /// automatic restart unless the operator stopped the peer or the run
    /// of damped failures exceeded the restart limit.
    fn go_idle(&mut self, now: Instant, increment: bool, damp: bool, actions: &mut Vec<Action>) {
        actions.push(Action::DropConnection);
        self.release_resources();
        if increment {
            self.connect_retry_counter += 1;
        }
        self.state = State::Idle;
        self.passive_once = false;
        if self.admin_down {
            self.idle_hold.stop();
            return;
        }
        let is_error =
            |a: &Action| matches!(a, Action::SendNotification(n) if n.code != ErrorCode::Cease);
        let damp = match self.config.connect_delay {
            Some(_) => {
                self.notified.is_some_and(|c| c != ErrorCode::Cease) || actions.iter().any(is_error)
            }
            None => damp,
        };
        let damping = if damp { self.config.damping } else { None };
        if let Some(d) = damping {
            self.damped_failures = self.damped_failures.saturating_add(1);
            // RFC 4486 §4: "An implementation SHOULD impose an upper bound
            // on the number of consecutive automatic retries. Once this
            // bound is reached, the implementation would stop re-trying
            // any BGP connections until some administrative intervention,
            // i.e., set the AllowAutomaticStart attribute [BGP-4] to
            // FALSE."
            if d.restart_limit.is_some_and(|l| self.damped_failures > l) {
                self.idle_hold.stop();
                self.automatic_start = false;
                actions.push(Action::RestartLimitReached {
                    failures: self.damped_failures,
                });
                return;
            }
        }
        // RFC 4271 §8.1.1 group 1: hold the peer in Idle for IdleHoldTime
        // before an automatic restart; damping lengthens that hold.
        // One that only did not come about waits no longer than the operator has it wait for
        // a connection.
        let hold = match (damping, self.config.connect_delay) {
            (Some(_), _) => self.idle_hold_time,
            (None, Some(delay)) => {
                self.next = First::Listen(delay);
                Duration::ZERO
            }
            (None, None) => self.idle_hold_time.min(self.config.connect_retry_time),
        };
        let wait = self.jitter.apply(hold);
        self.idle_hold.start(now, wait);
        if let Some(d) = damping {
            self.idle_hold_time = (self.idle_hold_time * 2).min(d.max);
        }
    }

    /// A manual start, or the end of a session that stayed up long
    /// enough, ends a run of damped failures: the escalation and the
    /// count start over.
    fn reset_damping(&mut self) {
        self.idle_hold_time = self
            .config
            .damping
            .map_or(self.config.connect_retry_time, |d| d.initial);
        self.damped_failures = 0;
    }
}

/// RFC 4271 §6.2: Unacceptable Hold Time, with the one that `open` asks for.
///
/// NOTE(interop): the RFC names no data for it; BIRD sends the value too.
fn short_hold_time(open: &OpenMessage) -> DecodeError {
    let asked = open.hold_time.secs().to_be_bytes();
    DecodeError::open(OpenSubcode::UnacceptableHoldTime, asked.to_vec())
}

/// RFC 5492 §5: Unsupported Capability, with those of our capabilities that we require, encoded
/// as in the OPEN.
fn unsupported(ours: &[Capability], required: impl Fn(&Capability) -> bool) -> DecodeError {
    let mut data = Vec::new();
    for c in ours.iter().filter(|c| required(c)) {
        // Our own capabilities encoded once already; an encode error here is impossible for
        // known variants.
        let _ = c.encode(&mut data);
    }
    DecodeError::open(OpenSubcode::UnsupportedCapability, data)
}

/// Whether `all` say that signed paths of `afi` are sent, or taken, in the version that there
/// is. RFC 8205 §2.1.
fn says(all: &[Capability], sends: bool, afi: Afi) -> bool {
    (all.iter()).any(|c| {
        matches!(c, Capability::Bgpsec(s)
            if s.version == 0 && s.sends == sends && s.afi == afi)
    })
}

/// The families of `families` that signed paths go of, `from` who sends them `to` who takes them.
/// RFC 8205 §2.2: with four-octet AS numbers on both sides, or not at all.
fn signed_families(
    from: &[Capability],
    to: &[Capability],
    families: &[AddressFamily],
    four_octet_as: bool,
) -> SignedFamilies {
    let of = |family: AddressFamily| {
        let agreed = says(from, true, family.afi) && says(to, false, family.afi);
        four_octet_as && families.contains(&family) && agreed
    };
    SignedFamilies {
        ipv4: of(AddressFamily::IPV4_UNICAST),
        ipv6: of(AddressFamily::IPV6_UNICAST),
    }
}

/// Whether signed paths go each way that `ours` have it, of the families of the session.
fn signed_as_ours(
    ours: &[Capability],
    theirs: &[Capability],
    families: &[AddressFamily],
    four_octet_as: bool,
) -> bool {
    let answered = |s: &Support| says(theirs, !s.sends, s.afi);
    let used = |s: &Support| (families.iter()).any(|f| f.is_unicast() && f.afi == s.afi);
    let mut all = ours.iter().filter_map(|c| match c {
        Capability::Bgpsec(s) => Some(s),
        _ => None,
    });
    four_octet_as && all.all(|s| !used(s) || answered(s))
}

/// Whether a received NOTIFICATION is a Cease after which the retry is
/// damped.
// RFC 4486 §4: "It is RECOMMENDED that a BGP speaker behave as though the
// DampPeerOscillations attribute [BGP-4] were true for this peer when
// re-trying a BGP connection after the speaker receives a Cease
// NOTIFICATION message with a subcode of "Administrative Shutdown", "Peer
// De-configured", "Connection Rejected", or "Out of Resources"."
fn damped_cease(n: &NotificationMessage) -> bool {
    // RFC 8538 §3.1: a Hard Reset carries the NOTIFICATION that says why,
    // which is the one RFC 4486 §4 judges.
    // That one alone: another Hard Reset in it says nothing more, and a
    // neighbor may send thousands, one in the other.
    let (code, subcode) = n.reason();
    code == ErrorCode::Cease
        && [
            CeaseSubcode::AdministrativeShutdown,
            CeaseSubcode::PeerDeconfigured,
            CeaseSubcode::ConnectionRejected,
            CeaseSubcode::OutOfResources,
        ]
        .iter()
        .any(|s| *s as u8 == subcode)
}

/// The families a speaker advertised with the Multiprotocol capability
/// (RFC 4760 §8), sorted. A speaker with none at all is an
/// IPv4-unicast-only speaker.
fn advertised_families(caps: &[Capability]) -> Vec<AddressFamily> {
    let mut v: Vec<AddressFamily> = caps
        .iter()
        .filter_map(|c| match c {
            Capability::Multiprotocol(f) => Some(*f),
            _ => None,
        })
        .collect();
    if v.is_empty() {
        v.push(AddressFamily::IPV4_UNICAST);
    }
    v.sort();
    v.dedup();
    v
}

/// RFC 4760 §8: "To have a bi-directional exchange of routing information
/// for a particular <AFI, SAFI> between a pair of BGP speakers, each such
/// speaker MUST advertise to the other" the capability for it.
fn negotiate_families(ours: &[Capability], theirs: &[Capability]) -> Vec<AddressFamily> {
    let theirs = advertised_families(theirs);
    advertised_families(ours)
        .into_iter()
        .filter(|f| theirs.contains(f))
        .collect()
}

/// RFC 7911 §5, for each family of the session: "For a BGP speaker to be
/// able to send multiple paths to its peer, that BGP speaker MUST
/// advertise the ADD-PATH Capability with the Send/Receive field set to
/// either 2 or 3, and MUST receive from its peer the ADD-PATH Capability
/// with the Send/Receive field set to either 1 or 3, for the
/// corresponding <AFI, SAFI>." Without both, "the BGP speaker MUST follow
/// the procedures defined in [RFC4271]" for the family, in that direction.
/// Returns the families we receive with Path Identifiers and those we send
/// with them.
fn negotiate_add_path(
    ours: &[Capability],
    theirs: &[Capability],
    families: &[AddressFamily],
) -> (Vec<AddressFamily>, Vec<AddressFamily>) {
    let (mut receive, mut send) = (Vec::new(), Vec::new());
    for family in families {
        let (our_receive, our_send) = add_path_abilities(ours, *family);
        let (their_receive, their_send) = add_path_abilities(theirs, *family);
        if our_receive && their_send {
            receive.push(*family);
        }
        if our_send && their_receive {
            send.push(*family);
        }
    }
    (receive, send)
}

/// The families of `ours` that `theirs` lists with a time and we take routes
/// of, each with the peer's F bit and the lower of the two times (RFC 9494
/// §4.2).
fn long_lived_families(
    ours: &[(AddressFamily, u32)],
    theirs: &[LongLivedFamily],
    receive: &[AddressFamily],
) -> Vec<(AddressFamily, bool, u32)> {
    ours.iter()
        .filter(|(family, _)| receive.contains(family))
        .filter_map(|&(family, most)| {
            let t = theirs.iter().find(|t| t.family == family)?;
            let time = t.stale_time.min(most);
            (time > 0).then_some((family, t.forwarding, time))
        })
        .collect()
}

#[cfg(test)]
mod tests;
