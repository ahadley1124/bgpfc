//! The sessions, and which of them a packet is for (RFC 5880 §6.3, §6.8.6).

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::time::Instant;

use crate::TTL;
use crate::packet::{DecodeError, Packet, State};
use crate::session::{Change, Params, Report, Session};

/// What a session watches. There is one session between two addresses for
/// each kind (RFC 5883 §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Path {
    /// Our address.
    pub local: IpAddr,
    /// The neighbor's.
    pub remote: IpAddr,
    /// Over routers (RFC 5883), or a single hop (RFC 5881).
    pub multihop: bool,
}

/// A UDP datagram that came to [`PORT`](crate::PORT) or
/// [`MULTIHOP_PORT`](crate::MULTIHOP_PORT).
#[derive(Clone, Copy, Debug)]
pub struct Arrival<'a> {
    /// Where from, where to and to which port.
    pub path: Path,
    /// The TTL or hop limit it came with, where known.
    pub ttl: Option<u8>,
    /// Its payload.
    pub payload: &'a [u8],
}

/// What the caller has to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// Send this from the local to the remote address, with
    /// [`TTL`](crate::TTL).
    Send(Path, Vec<u8>),
    /// The session has changed its state.
    Changed(Path, Change),
    /// None of its keys is for the time on the wall, and no neighbor takes what is sent.
    NoKey(Path),
}

#[derive(Debug)]
struct Entry {
    path: Path,
    session: Session,
    /// Its deadline in [`Table::deadlines`].
    deadline: Option<Instant>,
    /// Since it was disabled: when it is forgotten.
    ends: Option<Instant>,
}

/// All sessions.
#[derive(Debug, Default)]
pub struct Table {
    /// By My Discriminator, "used to demultiplex multiple BFD sessions".
    sessions: HashMap<NonZeroU32, Entry>,
    paths: HashMap<Path, NonZeroU32>,
    deadlines: BTreeSet<(Instant, NonZeroU32)>,
    /// The time on the wall at a time of ours.
    wall: Option<(Instant, u64)>,
    /// What [`Table::forgotten`] gives.
    gone: Vec<Path>,
}

impl Table {
    /// The clock on the wall says `wall`, in seconds since 1970, at `now`: what keys with times go
    /// by.
    pub fn set_wall(&mut self, now: Instant, wall: u64) {
        self.wall = Some((now, wall));
    }

    /// Watch `path`, or go on watching it with other `params`. `random` is
    /// asked for a discriminator, which "SHOULD be set to a random (but
    /// still unique) value to improve security" (RFC 5880 §6.8.1), and for
    /// the seed of the jitter.
    pub fn watch(
        &mut self,
        path: Path,
        params: Params,
        mut random: impl FnMut() -> u64,
        now: Instant,
    ) {
        if let Some(discr) = self.paths.get(&path).copied()
            && let Some(entry) = self.sessions.get_mut(&discr)
            && entry.ends.is_none()
        {
            entry.session.wall = self.wall;
            entry.session.change(params, now);
            self.settle(discr);
            return;
        }
        // One that was being taken down makes room.
        self.forget(path);
        let discr = loop {
            let [a, b, c, d, ..] = random().to_be_bytes();
            if let Some(discr) = NonZeroU32::new(u32::from_be_bytes([a, b, c, d]))
                && !self.sessions.contains_key(&discr)
            {
                break discr;
            }
        };
        let mut session = Session::new(params, discr, random(), now);
        session.wall = self.wall;
        self.sessions.insert(
            discr,
            Entry {
                path,
                session,
                deadline: None,
                ends: None,
            },
        );
        self.paths.insert(path, discr);
        self.settle(discr);
    }

    /// Stop watching `path`: the neighbor is told that the session is
    /// `AdminDown` for a Detection Time (RFC 5880 §6.8.16), so that it does
    /// not take the silence after it for a failure.
    pub fn unwatch(&mut self, path: Path, now: Instant) -> Vec<Output> {
        let Some(discr) = self.paths.get(&path).copied() else {
            return Vec::new();
        };
        let Some(entry) = self.sessions.get_mut(&discr) else {
            return Vec::new();
        };
        if entry.ends.is_some() {
            return Vec::new();
        }
        entry.session.wall = self.wall;
        let packet = entry.session.disable(now);
        entry.ends = Some(now + entry.session.slow_detection_time());
        self.settle(discr);
        packet.map(|p| Output::Send(path, p)).into_iter().collect()
    }

    fn forget(&mut self, path: Path) {
        if let Some(discr) = self.paths.remove(&path)
            && let Some(entry) = self.sessions.remove(&discr)
        {
            if let Some(at) = entry.deadline {
                self.deadlines.remove(&(at, discr));
            }
            self.gone.push(path);
        }
    }

    /// The paths of which nothing is left, since this was asked last. One may be watched again.
    pub fn forgotten(&mut self) -> Vec<Path> {
        std::mem::take(&mut self.gone)
    }

    /// The paths watched.
    pub fn paths(&self) -> impl Iterator<Item = Path> + '_ {
        self.sessions
            .values()
            .filter(|e| e.ends.is_none())
            .map(|e| e.path)
    }

    /// Whether anything is left of a session for `path`, watched or being
    /// taken down.
    #[must_use]
    pub fn has(&self, path: Path) -> bool {
        self.paths.contains_key(&path)
    }

    /// The session that watches `path`.
    #[must_use]
    pub fn report(&self, path: Path) -> Option<Report> {
        let entry = self.sessions.get(self.paths.get(&path)?)?;
        entry.ends.is_none().then(|| entry.session.report())
    }

    /// Take a packet in.
    ///
    /// # Errors
    /// Why it is no BFD Control packet. One that is and is discarded, for
    /// want of a session, for its TTL or for its authentication, gives no
    /// output.
    pub fn receive(
        &mut self,
        arrival: Arrival<'_>,
        now: Instant,
    ) -> Result<Vec<Output>, DecodeError> {
        let (packet, section) = Packet::decode(arrival.payload)?;
        // RFC 5880 §6.8.6: Your Discriminator "MUST be used to select the
        // session"; without one, the addresses select it (RFC 5881 §4, RFC
        // 5883 §4.1).
        let discr = match packet.your_discr {
            Some(discr) => discr,
            None => match self.paths.get(&arrival.path) {
                Some(discr) => *discr,
                None => return Ok(Vec::new()),
            },
        };
        let Some(entry) = self.sessions.get_mut(&discr) else {
            return Ok(Vec::new());
        };
        let path = entry.path;
        // RFC 5881 §5: "MUST be discarded if the received TTL or Hop Limit
        // is not equal to 255"; the check goes by the session, so that the
        // multihop port is no way around it.
        if !path.multihop && arrival.ttl != Some(TTL) {
            return Ok(Vec::new());
        }
        entry.session.wall = self.wall;
        let received = entry
            .session
            .receive(&packet, arrival.payload, section, now);
        let no_key = entry.session.is_newly_unsigned();
        self.settle(discr);
        let (send, change) = received.unwrap_or_default();
        Ok(outputs(path, send, change, no_key))
    }

    /// When [`Table::expire`] has something to do.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.deadlines.first().map(|(at, _)| *at)
    }

    /// The time is `now`.
    pub fn expire(&mut self, now: Instant) -> Vec<Output> {
        let mut out = Vec::new();
        while let Some((at, discr)) = self.deadlines.first().copied()
            && at <= now
        {
            let Some(entry) = self.sessions.get_mut(&discr) else {
                self.deadlines.remove(&(at, discr));
                continue;
            };
            let path = entry.path;
            if entry.ends.is_some_and(|end| end <= now) {
                self.forget(path);
                continue;
            }
            entry.session.wall = self.wall;
            let (send, change) = entry.session.expire(now);
            let no_key = entry.session.is_newly_unsigned();
            self.settle(discr);
            out.extend(outputs(path, send, change, no_key));
        }
        out
    }

    /// Keep the deadline of the session `discr` where [`Table::deadline`]
    /// finds it.
    fn settle(&mut self, discr: NonZeroU32) {
        let Some(entry) = self.sessions.get_mut(&discr) else {
            return;
        };
        let deadline = [entry.session.deadline(), entry.ends]
            .into_iter()
            .flatten()
            .min();
        if let Some(at) = entry.deadline {
            self.deadlines.remove(&(at, discr));
        }
        if let Some(at) = deadline {
            self.deadlines.insert((at, discr));
        }
        entry.deadline = deadline;
    }

    /// Whether a session is Up.
    #[must_use]
    pub fn is_up(&self, path: Path) -> bool {
        self.report(path).is_some_and(|r| r.state == State::Up)
    }
}

fn outputs(path: Path, send: Option<Vec<u8>>, change: Option<Change>, no_key: bool) -> Vec<Output> {
    let no_key = no_key.then_some(Output::NoKey(path));
    let send = send.map(|p| Output::Send(path, p));
    let change = change.map(|c| Output::Changed(path, c));
    // The change first: what the caller does about it may be urgent.
    change.into_iter().chain(send).chain(no_key).collect()
}

#[cfg(test)]
#[path = "table_tests.rs"]
mod tests;
