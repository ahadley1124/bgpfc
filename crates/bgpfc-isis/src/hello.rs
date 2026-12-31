//! Who is there: hellos, adjacencies, and who speaks for a LAN.
//!
//! Implements: RFC 1142 §8.2 (links of two), §8.4 (LANs); RFC 5303 §3 (the three-way
//! handshake); RFC 5309 §4 (a LAN with two); RFC 3719 §6 (padding); RFC 1195 §5.2, RFC
//! 5308 §3 and RFC 5120 §2 (what hellos say of IP).

use std::time::{Duration, Instant};

use crate::circuit::{Adjacency, Circuit, PEER, Queue, State, Who};
use crate::engine::{Drop, Event, Isis, Output};
use crate::id::{Level, Levels, Mac, NodeId, SystemId};
use crate::pdu::{Frame, Hello, Kind};
use crate::tlv::{self, ThreeWay};

/// §8.4.3: "at least 1 second has transpired since the last transmission".
const HELLO_GAP: Duration = Duration::from_secs(1);

/// The Adjacency Three-Way State of a neighbor that we do not hear (RFC 5303 §3.1).
const DOWN: u8 = 2;

impl Isis {
    /// Say the hellos that are due on `index`, or, for the last time, `all`.
    pub(crate) fn say_hellos(
        &mut self,
        index: u32,
        all: bool,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        for level in Level::ALL {
            let side = self.circuits.get(&index).map(|c| c.side(level));
            let Some(at) = side.and_then(|s| s.hello_at) else {
                continue;
            };
            if at > now && !all {
                continue;
            }
            let circuit = &self.circuits[&index];
            let packet = self.hello(circuit, level);
            out.push(Output::Send {
                interface: index,
                to: Isis::group(circuit, level),
                packet,
            });
            let every = Duration::from_secs(circuit.config.hello.into());
            // §8.4.3: one who speaks for a LAN says more, so that it is missed sooner.
            let every = if self.speaks_for(circuit, level) {
                every / 3
            } else {
                every
            };
            let next = now + self.jitter(every);
            if let Some(c) = self.circuits.get_mut(&index) {
                let side = c.side_mut(level);
                side.hello_at = Some(next);
                side.hello_sent = Some(now);
            }
        }
    }

    /// Say hello on `index` at `level` as soon as may be: there is news.
    fn hello_soon(&mut self, index: u32, level: Level, now: Instant) {
        let Some(circuit) = self.circuits.get_mut(&index) else {
            return;
        };
        let (lan, side) = (circuit.is_lan(), circuit.side_mut(level));
        let gap = if lan { HELLO_GAP } else { Duration::ZERO };
        let soon = side.hello_sent.map_or(now, |last| (last + gap).max(now));
        side.hello_at = side.hello_at.map(|at| at.min(soon));
    }

    /// Whether it is us who speak for the LAN of `circuit` at `level`.
    pub(crate) fn speaks_for(&self, circuit: &Circuit, level: Level) -> bool {
        circuit.designated(level) == Some(self.lan_of_ours(circuit))
    }

    pub(crate) fn lan_of_ours(&self, circuit: &Circuit) -> NodeId {
        NodeId {
            system: self.config.system,
            lan: circuit.number,
        }
    }

    fn hello(&self, circuit: &Circuit, level: Level) -> Vec<u8> {
        let (c, lan) = (&circuit.config, circuit.is_lan());
        let kind = if lan {
            Kind::LanHello(level)
        } else {
            Kind::P2pHello
        };
        let every = c.hello
            / if self.speaks_for(circuit, level) {
                3
            } else {
                1
            };
        let ours = self.lan_of_ours(circuit);
        let hello = Hello {
            levels: self.levels(c),
            source: self.config.system,
            holding: every.max(1).saturating_mul(c.multiplier),
            priority: c.priority,
            // §8.4.5: ours until somebody else is chosen.
            lan: circuit.designated(level).filter(|_| lan).unwrap_or(ours),
        };
        let mut out = hello.begin(kind);
        c.auth.begin(&mut out);
        tlv::push(&mut out, tlv::PROTOCOLS, &self.protocols());
        let areas: Vec<_> = self.config.areas.iter().map(tlv::area).collect();
        tlv::push_all(&mut out, tlv::AREAS, &[], areas.iter().map(|a| &a[..]));
        if self.config.families.v4 {
            let all: Vec<_> = c.v4.iter().map(|(a, _)| a.octets()).collect();
            tlv::push_all(&mut out, tlv::ADDRESSES_V4, &[], all.iter().map(|a| &a[..]));
        }
        // RFC 5308 §3: "MUST contain only the link-local IPv6 addresses".
        if let Some(a) = c.link_local.filter(|_| self.config.families.v6) {
            tlv::push(&mut out, tlv::ADDRESSES_V6, &a.octets());
        }
        if self.config.multi_topology {
            let all: Vec<u8> = (self.topologies().iter().flat_map(|t| t.to_be_bytes())).collect();
            tlv::push(&mut out, tlv::TOPOLOGIES, &all);
        }
        if lan {
            let heard = circuit.adjacencies.keys().filter(|(l, _)| *l == level);
            let heard: Vec<[u8; 6]> = heard.map(|(_, mac)| mac.0).collect();
            tlv::push_all(&mut out, tlv::HEARD, &[], heard.iter().map(|a| &a[..]));
        } else {
            tlv::push(&mut out, tlv::THREE_WAY, &three_way(circuit));
        }
        // RFC 3719 §6: "SHOULD be padded until the sender declares an adjacency on the
        // link to be in state Up", for a link to show that it takes the largest PDU.
        let mut states = circuit.adjacencies.values().map(|a| a.state).peekable();
        if states.peek().is_none() || states.any(|s| s != State::Up) {
            pad(&mut out, c.mtu.into());
        }
        kind.end(&mut out);
        c.auth.sign(kind, &mut out);
        out
    }

    /// RFC 1195 §5.3.1, RFC 5308 §4.
    pub(crate) fn protocols(&self) -> Vec<u8> {
        let families = self.config.families;
        let v4 = families.v4.then_some(tlv::NLPID_V4);
        v4.into_iter()
            .chain(families.v6.then_some(tlv::NLPID_V6))
            .collect()
    }

    /// The topologies that we take part in. RFC 5120 §7.1: "it has to advertise all the
    /// MTs it participates in, specifically including topology ID #0 also."
    pub(crate) fn topologies(&self) -> Vec<u16> {
        let v6 = self.config.multi_topology && self.config.families.v6;
        let v6 = v6.then_some(tlv::IPV6);
        [tlv::STANDARD].into_iter().chain(v6).collect()
    }

    pub(crate) fn take_hello(
        &mut self,
        index: u32,
        from: Mac,
        frame: &Frame<'_>,
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Result<(), Drop> {
        let circuit = &self.circuits[&index];
        let ours = self.levels(&circuit.config);
        circuit.config.auth.verify(frame).map_err(Drop::Auth)?;
        let hello = frame.hello().map_err(|_| Drop::Malformed)?;
        if hello.source == self.config.system {
            return Err(Drop::SameSystem);
        }
        let areas = frame.tlvs.areas();
        let near = areas.iter().any(|a| self.config.areas.contains(a));
        let (who, levels) = match frame.kind {
            Kind::LanHello(level) => {
                if !ours.has(level) {
                    return Ok(());
                }
                // §8.4.1.2: one of level 1 has to be of our area.
                if level == Level::One && !near {
                    return Err(Drop::Area);
                }
                (
                    (level, from),
                    if level == Level::One {
                        Levels::ONE
                    } else {
                        Levels::TWO
                    },
                )
            }
            // §8.2.4.2: "if they have no area address in common, the adjacency is only
            // valid if both Intermediate systems are Level 2".
            _ => (
                PEER,
                ours.and(hello.levels)
                    .and(if near { Levels::BOTH } else { Levels::TWO }),
            ),
        };
        if levels.is_empty() {
            self.lose(index, who, "no level in common", now, out);
            return Err(if near { Drop::Level } else { Drop::Area });
        }
        let new = Adjacency {
            system: hello.source,
            mac: from,
            levels,
            state: State::Initializing,
            since: now,
            until: now + Duration::from_secs(hello.holding.into()),
            areas,
            priority: hello.priority,
            lan: hello.lan,
            v4: frame.tlvs.addresses_v4(),
            v6: frame.tlvs.addresses_v6(),
            topologies: frame.tlvs.topologies(),
            circuit: None,
        };
        if who == PEER {
            self.peer(index, new, frame, now, out)
        } else {
            // It hears us once it lists our address (§8.4.1.5).
            let mac = circuit.config.mac;
            let state = if tlv::heard(&frame.tlvs).contains(&mac) {
                State::Up
            } else {
                State::Initializing
            };
            self.know(index, who, Adjacency { state, ..new }, "hello", now, out);
            Ok(())
        }
    }

    /// The neighbor on a link of two said hello (RFC 5303 §3.2).
    fn peer(
        &mut self,
        index: u32,
        new: Adjacency,
        frame: &Frame<'_>,
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Result<(), Drop> {
        let old = self.circuits[&index].adjacencies.get(&PEER);
        // RFC 5309 §4.5: "does not match the system ID ... for an established adjacency
        // over a p2p-over-lan circuit, the packet MUST be discarded".
        if old.is_some_and(|a| a.system != new.system && a.until > now) {
            return Err(Drop::OtherSystem);
        }
        let ours = old.map(|a| a.state);
        let said = frame.tlvs.of(tlv::THREE_WAY).next();
        let Some(said) = said else {
            // "If it does not, the link is assumed to be functional in both directions".
            let new = Adjacency {
                state: State::Up,
                ..new
            };
            self.know(index, PEER, new, "hello", now, out);
            return Ok(());
        };
        let said = ThreeWay::read(said).ok_or(Drop::ThreeWay)?;
        // "contains invalid Adjacency Three-Way State, the PDU SHALL be discarded", and so
        // does one that is about somebody else.
        let other = said.heard.is_some_and(|(system, circuit)| {
            system != self.config.system || circuit.is_some_and(|c| c != index)
        });
        if said.state > DOWN || other {
            return Err(Drop::ThreeWay);
        }
        // The table of §3.2.
        let state = match (ours, said.state) {
            (_, DOWN) => State::Initializing,
            (None, 0) => {
                // "Neighbor restarted" was us: it hears of that in our hello.
                self.hello_soon(index, Level::One, now);
                return Ok(());
            }
            _ => State::Up,
        };
        let new = Adjacency {
            state,
            circuit: said.circuit,
            ..new
        };
        self.know(index, PEER, new, "neighbor restarted", now, out);
        Ok(())
    }

    /// `new` is what there is to know of a neighbor now. `why` is for one that was up and
    /// is not.
    fn know(
        &mut self,
        index: u32,
        who: Who,
        new: Adjacency,
        why: &'static str,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let Some(circuit) = self.circuits.get_mut(&index) else {
            return;
        };
        let old = circuit.adjacencies.get(&who);
        // Another router behind the same address, or one of other levels.
        if old.is_some_and(|a| (a.system, a.levels) != (new.system, new.levels)) {
            self.lose(index, who, "neighbor changed", now, out);
            self.know(index, who, new, why, now, out);
            return;
        }
        let was = old.map(|a| a.state);
        let since = old
            .filter(|a| a.state == new.state)
            .map_or(now, |a| a.since);
        let news = old
            .is_none_or(|a| (&a.v4, &a.v6, &a.topologies) != (&new.v4, &new.v6, &new.topologies));
        let again = old.is_none_or(|a| (a.priority, a.lan) != (new.priority, new.lan));
        let (levels, system, state) = (new.levels, new.system, new.state);
        let until = new.until;
        circuit.adjacencies.insert(who, Adjacency { since, ..new });
        circuit.hold_until = Some(circuit.hold_until.map_or(until, |at| at.min(until)));
        if was != Some(state) {
            // It is to hear that we hear it.
            for level in levels
                .iter()
                .filter(|_| who != PEER)
                .chain((who == PEER).then_some(Level::One))
            {
                self.hello_soon(index, level, now);
            }
            if state == State::Up || was == Some(State::Up) {
                out.push(Output::Event(Event::Neighbor {
                    interface: index,
                    levels,
                    system,
                    state: Some(state),
                    why: if state == State::Up { "" } else { why },
                }));
            }
        }
        if was != Some(state) && state == State::Up {
            self.greet(index, levels, now);
        } else if was == Some(State::Up) && state != State::Up {
            self.quiet(index, now);
        }
        if state == State::Up && (was != Some(state) || news) {
            self.changed(now);
            self.spf.request(now);
        }
        if was != Some(state) || again {
            self.elect(index, now, out);
        }
    }

    /// A neighbor is adjacent at `levels`: it gets everything on a link of two, and a list
    /// of it (§7.3.17), and on a LAN the list alone.
    fn greet(&mut self, index: u32, levels: Levels, now: Instant) {
        let Some(circuit) = self.circuits.get_mut(&index) else {
            return;
        };
        let lan = circuit.is_lan();
        for level in levels.iter() {
            let side = circuit.side_mut(level);
            if lan {
                side.list_at = side.list_at.map(|_| now);
                continue;
            }
            side.list_at = Some(now);
            for id in self.domains[level.index()].db.keys() {
                side.send.put(*id, now);
            }
        }
    }

    /// Nothing is sent to where nobody is.
    fn quiet(&mut self, index: u32, now: Instant) {
        let Some(circuit) = self.circuits.get_mut(&index) else {
            return;
        };
        for level in Level::ALL {
            if !circuit.has_up(level) {
                let side = circuit.side_mut(level);
                side.send = Queue::default();
                side.ask.clear();
                (side.ask_at, side.list_at) = (None, None);
            }
        }
        self.changed(now);
        self.spf.request(now);
    }

    /// A neighbor is gone.
    pub(crate) fn lose(
        &mut self,
        index: u32,
        who: Who,
        why: &'static str,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let circuit = self.circuits.get_mut(&index);
        let Some(old) = circuit.and_then(|c| c.adjacencies.remove(&who)) else {
            return;
        };
        if old.state == State::Up {
            out.push(Output::Event(Event::Neighbor {
                interface: index,
                levels: old.levels,
                system: old.system,
                state: None,
                why,
            }));
            self.quiet(index, now);
        }
        self.hello_soon(index, who.0, now);
        self.elect(index, now, out);
    }

    /// Choose who speaks for a LAN (§8.4.4, §8.4.5): "the highest priority Intermediate
    /// system ..., with numerically highest MAC source lANAddress breaking ties".
    pub(crate) fn elect(&mut self, index: u32, now: Instant, out: &mut Vec<Output>) {
        let Some(circuit) = self.circuits.get(&index).filter(|c| c.is_lan()) else {
            return;
        };
        let ours = self.lan_of_ours(circuit);
        let mut chosen = [None; 2];
        for level in Level::ALL {
            let side = circuit.side(level);
            if side.elect_at.is_some_and(|at| at > now) {
                chosen[level.index()] = Some(side.lan);
                continue;
            }
            let us = (circuit.config.priority, circuit.config.mac);
            let best = circuit
                .up(level)
                .map(|(_, a)| (a.priority, a.mac, a))
                .max_by_key(|b| (b.0, b.1));
            // "until it has at least one Up ... adjacency on the circuit".
            chosen[level.index()] = Some(best.and_then(|(priority, mac, a)| {
                if us > (priority, mac) {
                    Some(ours)
                } else {
                    // One that has not chosen itself yet has no LAN to be on.
                    Some(a.lan).filter(|lan| lan.system == a.system && lan.is_lan())
                }
            }));
        }
        for level in Level::ALL {
            let Some(c) = self.circuits.get_mut(&index) else {
                return;
            };
            let side = c.side_mut(level);
            side.elect_at = side.elect_at.filter(|at| *at > now);
            let new = chosen[level.index()].flatten();
            if side.lan == new {
                continue;
            }
            side.lan = new;
            side.list_at = (new == Some(ours)).then_some(now);
            out.push(Output::Event(Event::Designated {
                interface: index,
                level,
                lan: new,
            }));
            self.hello_soon(index, level, now);
            self.changed(now);
            self.spf.request(now);
        }
    }
}

/// What we say of the neighbor on a link of two (RFC 5303 §3.2).
fn three_way(circuit: &Circuit) -> Vec<u8> {
    let peer = circuit.adjacencies.get(&PEER);
    let state = peer.map_or(DOWN, |a| u8::from(a.state != State::Up));
    let mut out = vec![state];
    out.extend(circuit.config.index.to_be_bytes());
    if let Some(Adjacency {
        system: SystemId(system),
        circuit: Some(theirs),
        ..
    }) = peer
    {
        out.extend(system);
        out.extend(theirs.to_be_bytes());
    }
    out
}

/// Make `pdu` as long as `len`, or an octet less.
fn pad(pdu: &mut Vec<u8>, len: usize) {
    while let Some(room) = len.checked_sub(pdu.len() + 2) {
        tlv::push(pdu, tlv::PADDING, &[0; 255][..room.min(255)]);
    }
}
