//! What is sent without being asked for: Hellos, updates and requests.

use std::net::IpAddr;

use bgpfc_wire::prefix::Prefix;

use crate::engine::{Babel, Interface, Micros, NEVER, PAUSE, centis, micros};
use crate::neighbor::NeighborId;
use crate::packet::{INFINITY, RouterId, Tlv, Update};
use crate::table::{Request, Telling, is_after};

/// How many Hellos go out before each neighbor is told again that it is heard (RFC 8966 §B).
const HELLOS_AN_IHU: u8 = 3;
/// How long what we have told of is remembered.
///
/// NOTE(interop): §B recommends 3 minutes, and BIRD has 5.
const SOURCE_LIFE: Micros = 300_000_000;
/// §B: "Request timeout: initially 2 seconds, doubled every time a request is resent".
const REQUEST_LIFE: Micros = 2_000_000;
/// How often one is sent again.
///
/// NOTE(interop): 3 times are recommended there.
const REPEATS: u8 = 4;
/// How long somebody else's is remembered, and for how long another like it is not handed on.
const FORWARDED_LIFE: Micros = 10_000_000;
const DUPLICATE: Micros = 1_000_000;
/// The hop count of our own requests.
const HOPS: u8 = 255;

impl Interface {
    /// The next hop of our routes to `prefix` on it.
    fn next_hop(&self, prefix: &Prefix) -> Option<IpAddr> {
        let c = &self.config;
        let v6 = IpAddr::V6(c.next_hop_v6);
        if prefix.addr().is_ipv6() {
            return Some(v6);
        }
        // RFC 9229 §2.1: "the sender SHOULD prefer an ordinary IPv4 announcement".
        let v4 = c.next_hop_v4.map(IpAddr::V4);
        v4.filter(|_| !c.prefer_v6 || !c.extended)
            .or(c.extended.then_some(v6))
    }
}

impl Babel {
    /// Say hello on an interface, and to whom of its neighbors we hear it (§3.4). The next
    /// Hello comes after `interval`, or as usual.
    pub(crate) fn say_hello(&mut self, at: usize, interval: Option<u16>) {
        let i = &mut self.interfaces[at];
        let c = &i.config;
        i.queue.push_back(Tlv::Hello {
            unicast: false,
            seqno: i.hello_seqno,
            interval: interval.unwrap_or(centis(c.hello)),
            // The writer has the time.
            sent: c.rtt.send.then_some(0),
        });
        i.hello_seqno = i.hello_seqno.wrapping_add(1);
        let its = self.neighbors.iter().filter(|(_, n)| {
            // Each is counted down with every Hello.
            n.interface == c.index && n.is_heard()
        });
        for id in its.map(|(id, _)| *id).collect::<Vec<_>>() {
            // invariant: it was just there.
            let Some(n) = self.neighbors.get_mut(&id) else {
                continue;
            };
            n.ihu_in = n.ihu_in.saturating_sub(1);
            if n.ihu_in == 0
                && let Some(ihu) = self.ihu(at, id)
            {
                self.interfaces[at].queue.push_back(ihu);
            }
        }
    }

    /// Tell a neighbor that we hear it.
    pub(crate) fn ihu(&mut self, at: usize, id: NeighborId) -> Option<Tlv> {
        let c = &self.interfaces[at].config;
        let n = self.neighbors.get_mut(&id)?;
        n.ihu_in = HELLOS_AN_IHU;
        Some(Tlv::Ihu {
            to: Some(n.address.into()),
            rxcost: n.rxcost,
            // §B: "always 3 times the Multicast Hello interval".
            interval: centis(c.hello * HELLOS_AN_IHU.into()),
            heard: n.heard.filter(|_| c.rtt.send),
        })
    }

    /// Do what is due on an interface.
    pub(crate) fn wake(&mut self, at: usize) {
        let now = self.now;
        let after = |last: Micros, every: Micros| last + every * (1 + (now - last) / every);
        let i = &self.interfaces[at];
        let hello = micros(i.config.hello).max(1);
        let update = micros(i.config.update).max(1);
        if i.next_hello <= now {
            self.interfaces[at].next_hello = after(i.next_hello, hello);
            self.say_hello(at, None);
        }
        let i = &mut self.interfaces[at];
        if i.next_regular <= now {
            i.next_regular = after(i.next_regular, update);
            i.wanted = None;
            self.tell_all(at, 0);
        } else if let Some(since) = i.wanted.filter(|_| i.next_triggered <= now) {
            i.next_triggered = now + PAUSE.min(update / 2);
            i.wanted = None;
            self.tell_all(at, since);
        }
        let i = &mut self.interfaces[at];
        let triggered = i.wanted.map_or(NEVER, |_| i.next_triggered);
        i.wake = i.next_hello.min(i.next_regular).min(triggered);
    }

    /// Tell of every route that changed since `since` on an interface (§3.7).
    ///
    /// Time: O(n), n the prefixes.
    pub(crate) fn tell_all(&mut self, at: usize, since: Micros) {
        if std::mem::take(&mut self.is_newer_wanted) {
            self.seqno = self.seqno.wrapping_add(1);
        }
        let (us, now) = (self.config.router, self.now);
        let i = &mut self.interfaces[at];
        let interval = centis(i.config.update);
        let mut told = Vec::new();
        for (prefix, e) in &mut self.entries {
            if e.telling == Telling::Nothing {
                continue;
            }
            if e.router == us && is_after(self.seqno, e.seqno) {
                (e.seqno, e.updated) = (self.seqno, now);
            }
            if e.updated < since {
                continue;
            }
            let Some(next_hop) = i.next_hop(prefix) else {
                continue;
            };
            told.push(Tlv::Update(Update {
                prefix: Some(*prefix),
                next_hop: Some(next_hop),
                router: Some(e.router),
                seqno: e.seqno,
                metric: e.metric,
                interval,
            }));
            if e.router != us {
                e.told(now + SOURCE_LIFE);
            }
        }
        i.queue.extend(told);
    }

    /// That we have no route to `prefix`, or none at all (§3.5.4).
    pub(crate) fn retraction(&self, at: usize, prefix: Option<Prefix>) -> Tlv {
        let i = &self.interfaces[at];
        Tlv::Update(Update {
            prefix,
            // Which says only how the prefix is written (RFC 9229 §2.1).
            next_hop: prefix.and_then(|p| i.next_hop(&p)),
            router: None,
            seqno: self.seqno,
            metric: INFINITY,
            interval: centis(i.config.update),
        })
    }

    /// Ask for a route to `prefix` that is from this router and has this sequence number at
    /// least: everybody, or, for somebody else, the neighbor given, with the hop count that is
    /// left. One that was asked for already is not again.
    pub(crate) fn request(
        &mut self,
        prefix: &Prefix,
        (router, seqno): (RouterId, u16),
        forward: Option<(NeighborId, u8)>,
    ) {
        let now = self.now;
        let Some(e) = self.entries.get_mut(prefix) else {
            return;
        };
        let mut is_ours = forward.is_none();
        if let Some(known) = e.requests.iter().position(|r| r.router == router) {
            let r = e.requests[known];
            // §3.8.1.2: "avoid forwarding the request if it is redundant".
            let is_recent = r
                .forwarded
                .is_none_or(|until| forward.is_some() && now < until);
            if !is_after(seqno, r.seqno) && is_recent {
                return;
            }
            is_ours |= r.forwarded.is_none();
            e.requests.remove(known);
        }
        let request = Request {
            router,
            seqno,
            hops: forward.map_or(HOPS, |f| f.1),
            forwarded: (!is_ours).then_some(now + DUPLICATE),
            count: 0,
            expires: now
                + if is_ours {
                    REQUEST_LIFE
                } else {
                    FORWARDED_LIFE
                },
        };
        e.requests.push(request);
        self.send_request(prefix, &request, forward.map(|f| f.0));
        self.touch(prefix);
    }

    /// Send a request to a neighbor, or to all on every link: "A simple implementation strategy
    /// is therefore to unconditionally multicast the request over all interfaces" (§3.8.2.1).
    pub(crate) fn send_request(&mut self, prefix: &Prefix, r: &Request, to: Option<NeighborId>) {
        let tlv = Tlv::SeqnoRequest {
            prefix: *prefix,
            router: r.router,
            seqno: r.seqno,
            hops: r.hops,
        };
        let Some(to) = to else {
            for i in self.interfaces.iter_mut().filter(|i| i.config.up) {
                i.queue.push_back(tlv.clone());
            }
            return;
        };
        if let Some(n) = self.neighbors.get(&to) {
            self.unicast.push((n.interface, n.address, tlv));
        }
    }

    /// Send the requests for `prefix` again that nobody has answered, or forget them.
    pub(crate) fn repeat_requests(&mut self, prefix: &Prefix) {
        let now = self.now;
        let Some(e) = self.entries.get_mut(prefix) else {
            return;
        };
        let mut again = Vec::new();
        e.requests.retain_mut(|r| {
            if r.expires > now {
                return true;
            }
            if r.forwarded.is_some() || r.count == REPEATS {
                return false;
            }
            r.count += 1;
            r.expires += REQUEST_LIFE << r.count;
            again.push(*r);
            true
        });
        for r in again {
            self.send_request(prefix, &r, None);
        }
    }
}
