//! The process: when it says what on which interface.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use bgpfc_wire::prefix::Prefix;

use crate::config::{Config, InterfaceConfig, Interval, PrefixInfo, seconds};
use crate::packet::{Advertisement, Opt, Preference, is_solicitation};

/// All hosts on a link (RFC 4291 §2.7.1).
pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
/// All routers there.
pub const ALL_ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);

/// The octets that an advertisement may have.
///
/// NOTE(interop): as BIRD; every link takes 1280 with the headers (RFC 8200 §5).
const ROOM: usize = 1024;
/// `MAX_INITIAL_RTR_ADVERTISEMENTS` and `MAX_INITIAL_RTR_ADVERT_INTERVAL` (RFC 4861 §10).
const INITIAL: u8 = 3;
const INITIAL_INTERVAL: Duration = Duration::from_secs(16);
/// `MAX_RA_DELAY_TIME` (§10), in milliseconds.
const ANSWER: u64 = 500;
/// RFC 4191 §4: "Routers SHOULD NOT send more than 17 Route Information Options".
const MOST_ROUTES: usize = 17;

/// What the process wants done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Output {
    /// Send an advertisement.
    Send {
        /// Out of this interface.
        interface: u32,
        /// To whom.
        to: Ipv6Addr,
        /// The octets after the IPv6 header.
        packet: Vec<u8>,
    },
    /// Something to log.
    Event(Event),
}

/// What is worth a line in a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The router has become a default router, or is none any more, as the trigger says.
    Active(bool),
    /// This host forwards packets, or does not and is no router then.
    Forwards(bool),
    /// There is no room for all that there is to say on this interface.
    Full(u32),
    /// Another router on this interface says something else about this than we do, and hosts go
    /// by whoever spoke last.
    Differs(u32, Ipv6Addr, &'static str),
    /// There are more routes to tell of than hosts may take.
    Routes(usize),
}

/// A packet that came in.
#[derive(Clone, Copy, Debug)]
pub struct Arrived<'a> {
    /// Its sender.
    pub from: Ipv6Addr,
    /// Its hop limit.
    pub hop_limit: Option<u8>,
    /// The octets after the IPv6 header.
    pub octets: &'a [u8],
}

/// A route that hosts are told of (RFC 4191 §2.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Told {
    /// Whether to prefer it, if it says so.
    pub preference: Option<Preference>,
    /// How long it holds, if it says so, in seconds.
    pub lifetime: Option<u32>,
}

/// Something that hosts are told of, and that it is gone for a while after it is.
#[derive(Clone, Copy, Debug)]
struct Known<T> {
    what: T,
    gone: Option<Instant>,
}

impl<T> Known<T> {
    /// Whether it is still to be told of, `linger` seconds after it has gone.
    fn is_told(&self, linger: u32, now: Instant) -> bool {
        self.gone.is_none_or(|at| at + seconds(linger) > now)
    }
}

/// An interface.
#[derive(Clone, Debug)]
pub struct Interface {
    /// What is known of it.
    pub config: InterfaceConfig,
    /// The prefixes, in the order in which they came.
    prefixes: Vec<(Prefix, Known<PrefixInfo>)>,
    /// When the last advertisement went to all.
    last: Option<Instant>,
    /// When the next one does.
    pub(crate) next: Instant,
    /// How many more there are to be soon.
    initial: u8,
    /// Who is to be answered alone, and when.
    asking: BTreeMap<Ipv6Addr, Instant>,
    /// The `Router Lifetime` of the last one.
    lifetime: u16,
    /// Which other routers say something else, and about what.
    differing: BTreeMap<Ipv6Addr, &'static str>,
}

impl Interface {
    /// When the last advertisement went to everybody, and the `Router Lifetime` that it had.
    #[must_use]
    pub fn last(&self) -> (Option<Instant>, u16) {
        (self.last, self.lifetime)
    }

    /// When the next one does.
    #[must_use]
    pub fn next(&self) -> Instant {
        self.next
    }
}

/// A process.
#[derive(Debug)]
pub struct Radv {
    config: Config,
    active: bool,
    forwards: bool,
    interfaces: BTreeMap<u32, Interface>,
    routes: BTreeMap<Prefix, Known<Told>>,
    seed: u64,
}

/// The most senders of solicitations that wait for an answer of their own: whoever comes then is
/// answered with all. And the most routers that something is remembered of.
const WAITING: usize = 64;

impl Radv {
    /// One without interfaces. It is `active` unless it waits for a route to say so. `seed` is
    /// what its times are spread with.
    #[must_use]
    pub fn new(config: Config, active: bool, seed: u64) -> Radv {
        Radv {
            config,
            active,
            forwards: true,
            interfaces: BTreeMap::new(),
            routes: BTreeMap::new(),
            seed,
        }
    }

    /// Whether it is active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Its interfaces, by number.
    pub fn interfaces(&self) -> impl Iterator<Item = &Interface> {
        self.interfaces.values()
    }

    /// Up to `most`, another one each time.
    fn random(&mut self, most: u64) -> u64 {
        // SplitMix64.
        self.seed = self.seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % (most + 1)
    }

    /// Take another configuration, and say so.
    pub fn reconfigure(&mut self, config: Config, now: Instant) {
        self.config = config;
        self.changed(now);
    }

    /// Something that all interfaces tell of has changed.
    fn changed(&mut self, now: Instant) {
        let all: Vec<u32> = self.interfaces.keys().copied().collect();
        for index in all {
            self.renew(index, now);
        }
    }

    /// The route that makes this a default router is there, or no longer.
    pub fn set_active(&mut self, active: bool, now: Instant, out: &mut Vec<Output>) {
        if active != self.active {
            self.active = active;
            out.push(Output::Event(Event::Active(active)));
            self.changed(now);
        }
    }

    /// This host forwards packets, as it does until it is said not to, or does not.
    pub fn set_forwarding(&mut self, forwards: bool, now: Instant, out: &mut Vec<Output>) {
        if forwards != self.forwards {
            self.forwards = forwards;
            out.push(Output::Event(Event::Forwards(forwards)));
            self.changed(now);
        }
    }

    /// Tell hosts of a route, or no longer.
    pub fn tell(
        &mut self,
        prefix: Prefix,
        told: Option<Told>,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        match (told, self.routes.get_mut(&prefix)) {
            (Some(what), Some(r)) if r.gone.is_none() && r.what == what => return,
            (Some(what), _) => {
                self.routes.insert(prefix, Known { what, gone: None });
                // No more are counted than it takes to see that there are more.
                let there = self.routes.values().filter(|r| r.gone.is_none());
                let there = there.take(MOST_ROUTES + 2).count();
                if there == MOST_ROUTES + 1 {
                    out.push(Output::Event(Event::Routes(there)));
                }
            }
            (None, Some(r)) if r.gone.is_none() => r.gone = Some(now),
            (None, _) => return,
        }
        self.changed(now);
    }

    /// Forget every route, as after a change of what is told of.
    pub fn forget_routes(&mut self, now: Instant) {
        let there = self.routes.values_mut().filter(|r| r.gone.is_none());
        there.for_each(|r| r.gone = Some(now));
        self.changed(now);
    }

    /// Use an interface, or go on with what changed about it.
    pub fn interface_up(&mut self, config: InterfaceConfig, now: Instant) {
        let index = config.index;
        let Some(i) = self.interfaces.get_mut(&index) else {
            let new = Interface {
                config,
                prefixes: Vec::new(),
                last: None,
                next: now,
                initial: 0,
                asking: BTreeMap::new(),
                lifetime: 0,
                differing: BTreeMap::new(),
            };
            self.interfaces.insert(index, new);
            self.renew(index, now);
            return;
        };
        if i.config == config {
            return;
        }
        // Without a carrier nobody has to know, and with one again everybody.
        let only_lost = !config.has_carrier && {
            let same = InterfaceConfig {
                has_carrier: i.config.has_carrier,
                ..config.clone()
            };
            i.config == same
        };
        // RFC 4861 §6.2.8 has the old address said to be gone, which it is for this host.
        i.config = config;
        if !only_lost {
            self.renew(index, now);
        }
    }

    /// What an interface tells has changed: RFC 4861 §6.2.4 has a router "transmit up to
    /// `MAX_INITIAL_RTR_ADVERTISEMENTS` unsolicited advertisements" then, soon after each other.
    fn renew(&mut self, index: u32, now: Instant) {
        let Some(i) = self.interfaces.get_mut(&index) else {
            return;
        };
        i.initial = INITIAL;
        let settings = &i.config.settings;
        let mut there = Vec::new();
        for network in &i.config.networks {
            let mut all = settings.prefixes.iter().chain(&self.config.prefixes);
            let found = all.find(|p| p.within.contains(network)).copied();
            let info = found.unwrap_or_else(|| PrefixInfo::usual(*network));
            if info.skip {
                continue;
            }
            there.push(*network);
            let known = Known {
                what: info,
                gone: None,
            };
            match i.prefixes.iter_mut().find(|(p, _)| p == network) {
                Some((_, k)) => *k = known,
                None => i.prefixes.push((*network, known)),
            }
        }
        for (prefix, k) in &mut i.prefixes {
            if k.gone.is_none() && !there.contains(prefix) {
                k.gone = Some(now);
            }
        }
        let delay = seconds(settings.delay);
        i.next = i.last.map_or(now, |last| (last + delay).max(now));
    }

    /// Do not use an interface any more. If it is there still, hosts are told that this router is
    /// none any more (RFC 4861 §6.2.5).
    pub fn interface_down(
        &mut self,
        index: u32,
        is_there: bool,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        if let Some(mut i) = self.interfaces.remove(&index)
            && is_there
        {
            self.advertise(&mut i, false, ALL_NODES, now, out);
        }
    }

    /// Say on every interface that this router is none any more.
    pub fn stop(&mut self, now: Instant, out: &mut Vec<Output>) {
        let all: Vec<u32> = self.interfaces.keys().copied().collect();
        for index in all {
            self.interface_down(index, true, now, out);
        }
    }

    /// Take a packet.
    pub fn receive(
        &mut self,
        interface: u32,
        arrived: &Arrived<'_>,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        // RFC 4861 §6.1.1, §6.1.2: "The IP Hop Limit field has a value of 255, i.e., the packet
        // could not possibly have been forwarded by a router."
        if arrived.hop_limit.is_some_and(|n| n < 255) {
            return;
        }
        if let Ok(other) = Advertisement::decode(arrived.octets) {
            self.compare(interface, arrived.from, &other, now, out);
        }
        if !is_solicitation(arrived.octets, arrived.from) {
            return;
        }
        // §6.2.6: "Router Advertisements sent in response to a Router Solicitation MUST be
        // delayed by a random time between 0 and MAX_RA_DELAY_TIME seconds."
        let after = now + Duration::from_millis(self.random(ANSWER));
        let Some(i) = self.interfaces.get_mut(&interface) else {
            return;
        };
        if arrived.from == i.config.source {
            return;
        }
        let is_known = i.asking.contains_key(&arrived.from);
        if i.config.settings.unicast
            && !arrived.from.is_unspecified()
            && (is_known || i.asking.len() < WAITING)
        {
            // "If a single advertisement is sent in response to multiple solicitations, the delay
            // is relative to the first solicitation."
            i.asking.entry(arrived.from).or_insert(after);
            return;
        }
        // "consecutive Router Advertisements sent to the all-nodes multicast address MUST be rate
        // limited"; and "If the computed value corresponds to a time later than the time the next
        // multicast Router Advertisement is scheduled to be sent, ignore the random delay".
        let delay = seconds(i.config.settings.delay);
        let allowed = i.last.map_or(after, |last| (last + delay).max(after));
        i.next = i.next.min(allowed);
    }

    /// Look at what the router `from` says: RFC 4861 §6.2.7: "Routers SHOULD inspect valid Router
    /// Advertisements sent by other routers and verify that the routers are advertising consistent
    /// information on a link." It is told of once, until it is about something else.
    fn compare(
        &mut self,
        interface: u32,
        from: Ipv6Addr,
        other: &Advertisement,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let Some(i) = self.interfaces.get(&interface) else {
            return;
        };
        // §6.1.2: "IP Source Address is a link-local address."
        if !from.is_unicast_link_local() || from == i.config.source {
            return;
        }
        let what = self.advertisement(i, true, now).0.differs(other);
        let Some(i) = self.interfaces.get_mut(&interface) else {
            return;
        };
        match what {
            None => drop(i.differing.remove(&from)),
            Some(what) if i.differing.get(&from) == Some(&what) => {}
            Some(what) if i.differing.len() < WAITING || i.differing.contains_key(&from) => {
                i.differing.insert(from, what);
                out.push(Output::Event(Event::Differs(interface, from, what)));
            }
            Some(_) => {}
        }
    }

    /// When [`Radv::tick`] has something to do.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        let of = |i: &Interface| {
            let answers = i.asking.values().copied().min();
            answers.map_or(i.next, |at| at.min(i.next))
        };
        self.interfaces.values().map(of).min()
    }

    /// Do what is due.
    pub fn tick(&mut self, now: Instant, out: &mut Vec<Output>) {
        let mut all = std::mem::take(&mut self.interfaces);
        for i in all.values_mut() {
            let due: Vec<Ipv6Addr> = (i.asking.iter())
                .filter(|(_, at)| **at <= now)
                .map(|(a, _)| *a)
                .collect();
            for to in due {
                i.asking.remove(&to);
                self.advertise(i, true, to, now, out);
            }
            if i.next > now {
                continue;
            }
            self.advertise(i, true, ALL_NODES, now, out);
            i.last = Some(now);
            // RFC 4861 §6.2.4: "a uniformly distributed random value between the interface's
            // configured MinRtrAdvInterval and MaxRtrAdvInterval".
            let (least, most) = i.config.settings.interval;
            let spread = u64::from(most.saturating_sub(least)) * 1000;
            let mut wait = seconds(least) + Duration::from_millis(self.random(spread));
            if i.initial > 0 {
                wait = wait.min(INITIAL_INTERVAL);
                i.initial -= 1;
            }
            i.next = now + wait;
        }
        self.interfaces = all;
        let linger = self.interfaces.values();
        let linger = linger.map(|i| i.config.settings.route_linger).max();
        self.routes
            .retain(|_, r| r.is_told(linger.unwrap_or(0), now));
    }

    /// Send an advertisement on `i`, as a router that is `there` or goes.
    fn advertise(
        &self,
        i: &mut Interface,
        there: bool,
        to: Ipv6Addr,
        now: Instant,
        out: &mut Vec<Output>,
    ) {
        let index = i.config.index;
        let linger = i.config.settings.prefix_linger;
        i.prefixes.retain(|(_, k)| k.is_told(linger, now));
        let (packet, is_whole) = self.advertisement(i, there, now);
        i.lifetime = packet.lifetime;
        if !is_whole {
            out.push(Output::Event(Event::Full(index)));
        }
        if i.config.has_carrier || !there {
            out.push(Output::Send {
                interface: index,
                to,
                packet: packet.encode(),
            });
        }
    }

    /// What there is to say on `i`, and whether there was room for all of it.
    fn advertisement(&self, i: &Interface, there: bool, now: Instant) -> (Advertisement, bool) {
        let s = &i.config.settings;
        // RFC 4861 §6.2.5: without forwarding "subsequent Router Advertisements MUST set the
        // Router Lifetime field to zero."
        let is_router = there && self.forwards;
        let lifetime = if is_router {
            u16::try_from(s.lifetime.now(self.active)).unwrap_or(u16::MAX)
        } else {
            0
        };
        let mut a = Advertisement {
            hop_limit: s.hop_limit,
            managed: s.managed,
            other: s.other,
            preference: s.preference,
            lifetime,
            reachable: s.reachable,
            retransmit: s.retransmit,
            options: Vec::new(),
        };
        let mut room = ROOM - Advertisement::HEAD;
        let mut add = |o: Opt| {
            let size = o.size();
            let fits = size <= room;
            if fits {
                room -= size;
                a.options.push(o);
            }
            fits
        };
        let mut all = self.options(i, is_router, now);
        let is_whole = all.all(&mut add);
        drop(all);
        (a, is_whole)
    }

    /// The options, in the order that BIRD has them in.
    fn options<'a>(
        &'a self,
        i: &'a Interface,
        is_router: bool,
        now: Instant,
    ) -> Box<dyn Iterator<Item = Opt> + 'a> {
        let s = &i.config.settings;
        let mtu = (s.mtu != 0).then_some(Opt::Mtu(s.mtu));
        let prefixes = i.prefixes.iter().map(|(prefix, k)| {
            let of = |l: crate::config::Lifetime| match k.gone {
                None => l.now(self.active),
                Some(_) => 0,
            };
            Opt::Prefix {
                prefix: *prefix,
                flags: k.what.flags,
                valid: of(k.what.valid),
                preferred: of(k.what.preferred),
            }
        });
        let longest = s.interval.1;
        let holds = move |i: Interval| match i {
            Interval::Seconds(n) => n,
            Interval::Times(n) => n.saturating_mul(longest),
        };
        let (common, own) = (&self.config.options, &s.options);
        let servers = [
            (!s.own.servers).then_some(&common.servers),
            Some(&own.servers),
        ];
        let servers = servers.into_iter().flatten().flat_map(move |all| {
            // Those that hold alike are together.
            all.chunk_by(|a, b| a.1 == b.1)
                .map(move |some| Opt::Servers {
                    lifetime: holds(some[0].1),
                    servers: some.iter().map(|s| s.0).collect(),
                })
        });
        let domains = [
            (!s.own.domains).then_some(&common.domains),
            Some(&own.domains),
        ];
        let domains = domains.into_iter().flatten().flat_map(move |all| {
            all.chunk_by(|a, b| a.1 == b.1)
                .map(move |some| Opt::Domains {
                    lifetime: holds(some[0].1),
                    domains: some.iter().map(|d| d.0.clone()).collect(),
                })
        });
        let custom = [(!s.own.custom).then_some(&common.custom), Some(&own.custom)];
        let custom = custom.into_iter().flatten().flatten();
        let custom = custom.map(|(kind, octets)| Opt::Other(*kind, octets.clone()));
        let routes = self.routes.iter();
        let routes = routes.filter(move |(_, r)| r.is_told(s.route_linger, now));
        let routes = routes.map(move |(prefix, r)| {
            let is_valid = r.gone.is_none() && is_router;
            let usual = s.route_lifetime;
            let lifetime = match r.what.lifetime {
                _ if !is_valid || !self.active && usual.while_active => 0,
                Some(n) => n,
                None => usual.seconds,
            };
            Opt::Route {
                prefix: *prefix,
                preference: r.what.preference.unwrap_or(s.route_preference),
                lifetime,
            }
        });
        let first = mtu.into_iter().chain(prefixes);
        Box::new(
            first
                .chain(servers)
                .chain(domains)
                .chain(custom)
                .chain(routes),
        )
    }
}

/// Whether hosts may be told of a prefix that an interface has with this address: one that holds
/// beyond the link.
#[must_use]
pub fn is_told(address: IpAddr) -> bool {
    match address {
        IpAddr::V6(a) => !a.is_unicast_link_local() && !a.is_loopback() && !a.is_multicast(),
        IpAddr::V4(_) => false,
    }
}
