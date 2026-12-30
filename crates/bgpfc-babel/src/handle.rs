//! What comes in.

use std::net::{IpAddr, Ipv6Addr};
use std::time::Instant;

use bgpfc_wire::prefix::Prefix;

use crate::auth::{Ends, NONCE, Seen, preparse};
use crate::engine::{Babel, Drop, Event, Micros, NEVER, Output, stamp};
use crate::neighbor::NeighborId;
use crate::packet::{INFINITY, NoPacket, RouterId, Split, Tlv, Update, read, split};
use crate::table::{Entry, Path, Telling, is_after};

/// A hundredth of a second, which is what intervals in packets are of (RFC 8966 §4.1.2).
const CENTI: Micros = 10_000;
/// RFC 8967 §4.3.1.1: "initialise the neighbour's challenge expiry timer to 30 seconds".
const CHALLENGE_LIFE: Micros = 30_000_000;
/// §4.3.1.1 and §4.3.1.2: one challenge and one answer to a neighbor "every 300 ms".
const CHALLENGE_PAUSE: Micros = 300_000;

/// How long `interval` of a packet is; one of 0, which there must not be, is the least.
fn interval(centis: u16) -> Micros {
    Micros::from(centis.max(1)) * CENTI
}

impl Babel {
    /// Take a packet that came in on `interface` at `came`, which is what the time that it took is
    /// reckoned from.
    ///
    /// Time: O(n log p), n its TLVs, p the prefixes, and what a link that costs something else
    /// takes.
    pub fn receive(
        &mut self,
        interface: u32,
        ends: Ends,
        packet: &[u8],
        (came, now): (Instant, Instant),
        out: &mut Vec<Output>,
    ) {
        self.enter(now);
        self.came = self.since(came);
        let at = self.position(interface);
        let at = at.filter(|at| {
            let c = &self.interfaces[*at].config;
            c.up && c.source != ends.from
        });
        if let Some(at) = at {
            self.take(at, ends, packet);
        }
        self.leave(out);
    }

    fn take(&mut self, at: usize, ends: Ends, packet: &[u8]) {
        let c = &self.interfaces[at].config;
        let interface = c.index;
        // §4: "A Babel packet MUST be silently ignored unless its source address is either a
        // link-local IPv6 address [...], and its source port is the well-known Babel port."
        if !ends.from.is_unicast_link_local() {
            return self.dropped(interface, ends.from, Drop::Source);
        }
        if ends.from_port != c.port {
            return self.dropped(interface, ends.from, Drop::Port(ends.from_port));
        }
        let packet = match split(packet) {
            Ok(packet) => packet,
            Err(NoPacket::Strange) => return,
            Err(NoPacket::Short) => return self.dropped(interface, ends.from, Drop::Short),
        };
        if !self.is_authentic(at, &ends, &packet) {
            return;
        }
        let body = read(packet.body, ends.from);
        if let Some((kind, at)) = body.malformed {
            self.dropped(interface, ends.from, Drop::Tlv(kind, at));
        }
        // RFC 9616 §3.2: a packet with an IHU has a Hello as well, wherever it is.
        let sent = body.tlvs.iter().find_map(|t| match t {
            Tlv::Hello { sent, .. } => *sent,
            _ => None,
        });
        for tlv in &body.tlvs {
            self.handle(at, ends.from, tlv, sent);
        }
    }

    fn dropped(&mut self, interface: u32, from: Ipv6Addr, why: Drop) {
        self.out.push(Output::Event(Event::Dropped {
            interface,
            from,
            why,
        }));
    }

    /// RFC 8967 §4.3: whether to go on with a packet.
    fn is_authentic(&mut self, at: usize, ends: &Ends, packet: &Split<'_>) -> bool {
        let wall = self.wall();
        let c = &self.interfaces[at].config;
        let interface = c.index;
        let Some(auth) = &c.auth else {
            return true;
        };
        let (permissive, passes) = (auth.permissive, auth.passes(packet, ends, wall));
        // "an entry in the neighbour table MUST NOT be created before the MAC test has passed".
        let why = if passes {
            let to_us = !ends.to.is_multicast();
            let seen = preparse(packet.body, to_us);
            match self.is_fresh(interface, ends.from, &seen, to_us) {
                Ok(()) => return true,
                Err(why) => why,
            }
        } else {
            Some(Drop::Code)
        };
        if let Some(why) = why.filter(|_| !permissive) {
            self.dropped(interface, ends.from, why);
        }
        permissive
    }

    /// Whether a packet with a right code was not sent before; if not, why, if there is anything
    /// wrong with it.
    fn is_fresh(
        &mut self,
        interface: u32,
        from: Ipv6Addr,
        seen: &Seen<'_>,
        to_us: bool,
    ) -> Result<(), Option<Drop>> {
        let id = self.meet(interface, from);
        let nonce: [u8; NONCE] = self.random();
        let now = self.now;
        // invariant: it is there now.
        let Some(n) = self.neighbors.get_mut(&id) else {
            return Err(None);
        };
        if let Some(challenge) = seen.challenge
            && n.counters.next_reply <= now
        {
            n.counters.next_reply = now + CHALLENGE_PAUSE;
            let reply = Tlv::ChallengeReply(challenge.to_vec());
            self.unicast.push((interface, from, reply));
        }
        let Some((counter, index)) = seen.counter else {
            return Err(Some(Drop::NoCounter));
        };
        // §4.3.1.3.
        let ours = n.counters.nonce.filter(|(_, until)| now < *until);
        if ours.is_some_and(|(nonce, _)| seen.replies.contains(&&nonce[..])) {
            n.meet(counter, index);
            n.is_authentic = true;
            return Ok(());
        }
        match n.is_newer(counter, index, to_us) {
            Some(true) => {
                n.is_authentic = true;
                Ok(())
            }
            Some(false) => Err(Some(Drop::Replayed)),
            None => {
                // "then a challenge MUST be sent as described in Section 4.3.1.1, the packet
                // MUST be dropped".
                if n.counters.next_challenge <= now {
                    n.counters.next_challenge = now + CHALLENGE_PAUSE;
                    n.counters.nonce = Some((nonce, now + CHALLENGE_LIFE));
                    let challenge = Tlv::ChallengeRequest(nonce.to_vec());
                    self.unicast.push((interface, from, challenge));
                }
                Err(None)
            }
        }
    }

    /// Take a TLV of a packet that has a Hello which was sent at `sent`.
    fn handle(&mut self, at: usize, from: Ipv6Addr, tlv: &Tlv, sent: Option<u32>) {
        let interface = self.interfaces[at].config.index;
        match *tlv {
            // §3.3: "every Babel speaker MUST be able to reply to such a request", and "MUST be
            // sent to a unicast destination".
            Tlv::AckRequest { opaque, .. } => {
                self.unicast.push((interface, from, Tlv::Ack { opaque }));
            }
            Tlv::Hello {
                unicast,
                seqno,
                interval,
                sent,
            } => self.hello(at, from, (unicast, seqno, interval), sent),
            Tlv::Ihu {
                to,
                rxcost,
                interval,
                heard,
            } => {
                let us = IpAddr::V6(self.interfaces[at].config.source);
                if to.is_none_or(|to| to == us) {
                    self.ihu_from(at, from, (rxcost, interval), sent.zip(heard));
                }
            }
            Tlv::Update(ref u) => {
                if let Some(id) = self.find(interface, from) {
                    self.update(at, id, u);
                }
            }
            Tlv::RouteRequest(prefix) => self.route_request(at, prefix),
            Tlv::SeqnoRequest {
                prefix,
                router,
                seqno,
                hops,
            } => self.seqno_request(at, from, &prefix, (router, seqno), hops),
            // We ask for none; challenges were dealt with before.
            Tlv::Ack { .. } | Tlv::ChallengeRequest(_) | Tlv::ChallengeReply(_) => {}
        }
    }

    /// §3.4.1.
    ///
    /// NOTE(interop): Hellos for one neighbor alone do not count, as with BIRD; whoever sends
    /// them SHOULD send the others too.
    fn hello(
        &mut self,
        at: usize,
        from: Ipv6Addr,
        (unicast, seqno, centis): (bool, u16, u16),
        sent: Option<u32>,
    ) {
        let interface = self.interfaces[at].config.index;
        if unicast && self.find(interface, from).is_none() {
            return;
        }
        let id = self.meet(interface, from);
        let (now, came) = (self.now, stamp(self.came));
        let Some(n) = self.neighbors.get_mut(&id) else {
            return;
        };
        if let Some(sent) = sent {
            n.heard = Some((sent, came));
        }
        if unicast {
            return;
        }
        let is_first = !n.is_heard();
        n.hello(seqno, Micros::from(centis) * CENTI, now);
        self.price(id);
        if !is_first {
            return;
        }
        // It hears of us at once. With the time that packets take there has to be a Hello with
        // it.
        if self.interfaces[at].config.rtt.send {
            self.say_hello(at, None);
        } else if let Some(ihu) = self.ihu(at, id) {
            self.unicast.push((interface, from, ihu));
        }
    }

    /// §3.4.2.
    fn ihu_from(
        &mut self,
        at: usize,
        from: Ipv6Addr,
        (rxcost, centis): (u16, u16),
        times: Option<(u32, (u32, u32))>,
    ) {
        let c = &self.interfaces[at].config;
        let (interface, decay) = (c.index, c.rtt.decay);
        let id = self.meet(interface, from);
        let (now, came) = (self.now, stamp(self.came));
        if let Some(n) = self.neighbors.get_mut(&id) {
            n.txcost = rxcost;
            // §B: "IHU Hold time: 3.5 times the advertised IHU interval".
            n.ihu_expiry = now + interval(centis) * 7 / 2;
            if let Some((sent, heard)) = times {
                n.sample(sent, heard, came, decay);
            }
        }
        self.price(id);
    }

    /// §3.5.3.
    fn update(&mut self, at: usize, id: NeighborId, u: &Update) {
        let Some(prefix) = u.prefix else {
            // §4.6.9: "this Update retracts all of the routes previously advertised by the
            // sending interface".
            return self.retract_all(&[id].into());
        };
        // §C: "At a minimum, they discard routes with a destination prefix in fe80::/64,
        // ff00::/8, 127.0.0.1/32, 0.0.0.0/32, and 224.0.0.0/8."
        let is_wanted = if prefix.addr().is_ipv4() {
            self.config.ipv4
        } else {
            self.config.ipv6
        };
        let is_nobody = prefix.addr().is_unspecified() && prefix == Prefix::host(prefix.addr());
        if !is_wanted || is_nobody || prefix.is_bogus() {
            return;
        }
        let (Some(router), Some(next_hop), false) = (u.router, u.next_hop, u.metric == INFINITY)
        else {
            return self.retract(&prefix, id);
        };
        // RFC 9229 §2.2: routes with such a next hop are not used where they are not wanted.
        if prefix.addr().is_ipv4() && next_hop.is_ipv6() && !self.interfaces[at].config.extended {
            return;
        }
        // One of ours, that comes back, is nearer here than there. What the neighbor told of
        // before is not its route any longer.
        if router == self.config.router {
            return self.retract(&prefix, id);
        }
        self.route(
            &prefix,
            id,
            (router, u.seqno, u.metric),
            next_hop,
            u.interval,
        );
    }

    /// Take a route to `prefix` that the neighbor `id` has.
    fn route(
        &mut self,
        prefix: &Prefix,
        id: NeighborId,
        (router, seqno, advertised): (RouterId, u16, u16),
        next_hop: IpAddr,
        centis: u16,
    ) {
        let now = self.now;
        let cost = self.neighbors.get(&id).map_or(INFINITY, |n| n.cost);
        let metric = advertised.saturating_add(cost);
        let e = (self.entries.entry(*prefix)).or_insert_with(|| Entry::new(now));
        let is_feasible = e.is_feasible(router, seqno, advertised);
        let used = e.selected().map(|p| (p.neighbor == id, p.metric, p.router));
        // §3.8.2.2: for one that is used, or would be: ask who told of it for one that may be.
        let is_nearer = used.is_none_or(|(is_it, best, _)| is_it || metric < best);
        let known = e.source(router).map(|s| s.seqno);
        let ask = known.filter(|_| !is_feasible && metric < INFINITY && is_nearer);
        // §3.5.3: "the entry is currently selected, the update is unfeasible, and the router-id
        // of the update is equal to the router-id of the entry, then the update MAY be ignored".
        let is_ignored = !is_feasible && used.is_some_and(|(is_it, _, r)| is_it && r == router);
        let mut changed = None;
        if !is_ignored {
            // §B: "Route Expiry time: 3.5 times the advertised update interval", and asked for
            // again before that.
            let every = interval(centis);
            let new = Path {
                neighbor: id,
                advertised,
                metric,
                seqno,
                router,
                next_hop,
                refresh: now + every * 5 / 2,
                expires: now + every * 7 / 2,
            };
            if let Some(path) = e.path_mut(id) {
                changed = (!path.is_as(&new)).then_some(id);
                *path = new;
            } else {
                changed = Some(id);
                e.paths.push(new);
            }
        }
        if let Some(seqno) = ask {
            self.ask_newer(prefix, id, (router, seqno.wrapping_add(1)));
        }
        if is_ignored {
            return;
        }
        // §3.8.1.2: "forward the reply (an update with a seqno sufficiently large to satisfy the
        // request) as an urgent TLV".
        let Some(e) = self.entries.get_mut(prefix) else {
            return;
        };
        let before = e.requests.len();
        e.requests
            .retain(|r| r.router != router || is_after(r.seqno, seqno));
        if e.requests.len() < before {
            e.updated = now;
            self.trigger();
        }
        self.select(prefix, changed);
        self.touch(prefix);
    }

    /// Ask the neighbor `id` alone for a newer route, once.
    fn ask_newer(&mut self, prefix: &Prefix, id: NeighborId, (router, seqno): (RouterId, u16)) {
        let request = crate::table::Request {
            router,
            seqno,
            hops: u8::MAX,
            forwarded: None,
            count: 0,
            expires: NEVER,
        };
        self.send_request(prefix, &request, Some(id));
    }

    /// §3.8.1.1.
    fn route_request(&mut self, at: usize, prefix: Option<Prefix>) {
        let Some(prefix) = prefix else {
            // "it SHOULD send a full route table dump. Full route dumps SHOULD be rate-limited".
            self.trigger_on(at);
            self.interfaces[at].wanted = Some(0);
            return;
        };
        let now = self.now;
        let entry = self.entries.get_mut(&prefix);
        if let Some(e) = entry.filter(|e| e.telling != Telling::Nothing) {
            e.updated = now;
            self.trigger_on(at);
        } else {
            // "if such a route does not exist, it MUST send a retraction for that prefix".
            let none = self.retraction(at, Some(prefix));
            self.interfaces[at].queue.push_back(none);
        }
    }

    /// §3.8.1.2.
    fn seqno_request(
        &mut self,
        at: usize,
        from: Ipv6Addr,
        prefix: &Prefix,
        (router, seqno): (RouterId, u16),
        hops: u8,
    ) {
        let interface = self.interfaces[at].config.index;
        let asks = self.find(interface, from);
        let now = self.now;
        let entry = self.entries.get_mut(prefix);
        let is_told = |e: &&mut Entry| e.telling == Telling::Route && e.metric < INFINITY;
        let Some(e) = entry.filter(is_told) else {
            return;
        };
        if e.router != router || !is_after(seqno, e.seqno) {
            e.updated = now;
            return self.trigger_on(at);
        }
        if router == self.config.router {
            // "it increases its sequence number by 1": once for all requests until then.
            self.is_newer_wanted = true;
            return self.trigger();
        }
        // "A request MUST NOT be forwarded if its Hop Count field is 1" (§4.6.11).
        let Some(asks) = asks.filter(|_| hops > 1) else {
            return;
        };
        // "if the node has one or more feasible routes towards the requested prefix with a next
        // hop that is not the requesting node, then the node MUST forward the request to the
        // next hop of one such route", else to another. "it MUST NOT be forwarded to multiple
        // neighbours".
        let others = e.paths.iter().filter(|p| p.neighbor != asks);
        let next = others.min_by_key(|p| (p.metric == INFINITY || !e.may_use(p), p.metric));
        if let Some(next) = next.map(|p| p.neighbor) {
            self.request(prefix, (router, seqno), Some((next, hops - 1)));
        }
    }
}
