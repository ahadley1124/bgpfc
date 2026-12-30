//! What the processes of all protocols have in common: how the daemon speaks to one, the
//! threads that read their packets, and the routes that they take from the kernel.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant};

use bgpfc_config::igp::Redistribute;
use bgpfc_control::igp::{Path, Told};
use bgpfc_fib::interfaces::Interfaces;
use bgpfc_fib::{Hop, Hops, Weighted};
use bgpfc_policy::PrefixList;
use bgpfc_wire::prefix::Prefix;

use crate::daemon::Msg;
use crate::kernel::{KernelRoute, spawn};

/// Prefixes whose routes are to be looked at again.
pub(crate) type Changed = BTreeSet<Prefix>;

/// Whom a packet is from, and for.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Between {
    /// Two addresses of IP, and the TTL or hop limit that the packet came with.
    Ip(IpAddr, IpAddr, Option<u8>),
    /// One, with a port of UDP.
    Udp {
        /// Who sent it.
        from: SocketAddr,
        /// To which address, if that is known.
        to: Option<IpAddr>,
        /// When it came.
        came: Instant,
        /// The TTL or hop limit that it came with.
        ttl: Option<u8>,
        /// Whether it is longer than the interface takes them.
        is_cut: bool,
    },
    /// A neighbor on a LAN.
    Mac([u8; 6]),
}

/// A route of a process.
pub(crate) enum Found {
    /// To a network that we are on, which the kernel has by itself.
    Ours,
    /// One to install.
    Install(Installed),
}

/// What is installed for a route: the hops, its cost, and by which protocol the kernel
/// has it.
pub(crate) struct Installed {
    pub(crate) hops: Hops,
    pub(crate) cost: u32,
    pub(crate) protocol: u8,
}

/// A process of a protocol.
pub(crate) trait Speaker {
    /// A number that no other has, for its packets.
    fn id(&self) -> usize;
    /// How it is called in what is shown and logged, and by the bgpfcd that we run under.
    fn name(&self) -> &str;
    /// When [`Speaker::tick`] has something to do.
    fn deadline(&self) -> Option<Instant>;
    /// When it has other routes, if something changed that they depend on.
    fn routes_due(&self) -> Option<Instant>;
    /// Do what is due.
    fn tick(&mut self, now: Instant, changed: &mut Changed);
    /// Take a packet that came in on `interface`.
    fn receive(
        &mut self,
        interface: u32,
        between: Between,
        payload: &[u8],
        now: Instant,
        changed: &mut Changed,
    );
    /// Bring its interfaces in line with the kernel's.
    fn apply(&mut self, all: &Interfaces, now: Instant, changed: &mut Changed);
    /// Tell of the kernel's routes that a `redistribute` takes, and of a default route.
    fn offer(&mut self, routes: &[KernelRoute], now: Instant, changed: &mut Changed);
    /// Whether a `redistribute` that had left routes out has room again.
    fn has_room(&self) -> bool {
        false
    }
    /// The same with every route of the kernel's there is, for what was left out.
    fn offer_again(&mut self, _all: &[KernelRoute], _now: Instant, _changed: &mut Changed) {}
    /// Have others go around us, or no longer.
    fn stub_router(&mut self, yes: bool, now: Instant, changed: &mut Changed);
    /// When the neighbors hear of it that we go, if not now.
    fn stops_at(&self, _now: Instant) -> Option<Instant> {
        None
    }
    /// Tell the neighbors that we go.
    fn stop(&mut self, now: Instant, changed: &mut Changed);
    /// The route that it has for `prefix`.
    fn route(&self, prefix: &Prefix) -> Option<Found>;
    /// Every prefix that it has a route to.
    fn prefixes(&self) -> Vec<Prefix>;

    // What only those do that run under bgpfcd.

    /// The route for `prefix` as bgpfcd is told of it.
    fn path(&self, _prefix: &Prefix) -> Option<Path> {
        None
    }
    /// Whether some neighbor knows all that it does.
    fn has_neighbors(&self) -> bool {
        true
    }
    /// The neighbors that BFD is to watch: our address, theirs, and the interface.
    fn watched(&self) -> Vec<(IpAddr, IpAddr, u32)> {
        Vec::new()
    }
    /// Tell others of a route as bgpfcd says, or no longer. [`Speaker::settle`] follows.
    fn tell(&mut self, _of: Prefix, _told: Option<Told>, _now: Instant, _changed: &mut Changed) {}
    /// Have what [`Speaker::tell`] changed go out.
    fn settle(&mut self, _now: Instant, _changed: &mut Changed) {}
    /// BFD says that a neighbor cannot be reached.
    fn lost(&mut self, _on: u32, _neighbor: IpAddr, _now: Instant, _changed: &mut Changed) {}
}

/// How often a reader looks whether it is still wanted.
const PATIENCE: Duration = Duration::from_millis(500);

/// A socket that packets are read from.
pub(crate) trait Socket: Send + Sync + 'static {
    /// Wait for a packet for `timeout`: whether there is one.
    fn wait(&self, timeout: Duration) -> std::io::Result<bool>;
    /// The next one, if it is of use.
    fn receive(&self, buf: &mut [u8]) -> std::io::Result<Option<(Between, Vec<u8>)>>;
}

/// What reads and writes the packets of an interface. The thread that reads ends with it.
pub(crate) struct Port<S> {
    pub(crate) socket: Arc<S>,
    stop: Arc<AtomicBool>,
}

impl<S> Drop for Port<S> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl<S: Socket> Port<S> {
    /// Have what comes in on `socket` sent to `tx`, for the process and the interface with
    /// these numbers.
    ///
    /// # Errors
    /// There is no thread for it.
    pub(crate) fn start(
        socket: S,
        name: &str,
        to: (usize, u32),
        tx: SyncSender<Msg>,
    ) -> Result<Port<S>, String> {
        let port = Port {
            socket: Arc::new(socket),
            stop: Arc::new(AtomicBool::new(false)),
        };
        let (socket, stop) = (Arc::clone(&port.socket), Arc::clone(&port.stop));
        spawn(&format!("read-{name}"), move || {
            read(&*socket, &stop, &tx, to);
        })?;
        Ok(port)
    }
}

/// Read packets until nobody wants them.
fn read(
    socket: &impl Socket,
    stop: &AtomicBool,
    tx: &SyncSender<Msg>,
    (process, interface): (usize, u32),
) {
    let mut buf = vec![0; 1 << 16];
    while !stop.load(Ordering::Relaxed) {
        let got = match socket.wait(PATIENCE) {
            Ok(false) => continue,
            Ok(true) => socket.receive(&mut buf),
            Err(e) => Err(e),
        };
        let (between, payload) = match got {
            Ok(Some(packet)) => packet,
            Ok(None) => continue,
            Err(e) => {
                // `ENETDOWN` as the interface goes; whoever follows it says so.
                bgpfc_log::debug!("cannot receive", interface = interface, error = e);
                std::thread::sleep(PATIENCE);
                continue;
            }
        };
        let msg = Msg::Packet {
            process,
            interface,
            between,
            payload,
        };
        if tx.send(msg).is_err() {
            return;
        }
    }
}

/// The kernel's routes that the `redistribute` statements of a process take.
#[derive(Default)]
pub(crate) struct Taken {
    /// Each with the number of the statement.
    routes: BTreeMap<(Prefix, u32), usize>,
    counts: Vec<u32>,
    full: BTreeSet<usize>,
    lists: Vec<(String, PrefixList)>,
}

impl Taken {
    /// None yet, of `rules` statements, with the prefix lists that they name.
    pub(crate) fn new(rules: &[Redistribute], lists: Vec<(String, PrefixList)>) -> Taken {
        Taken {
            counts: vec![0; rules.len()],
            lists,
            ..Taken::default()
        }
    }

    /// The prefixes that there are.
    pub(crate) fn prefixes(&self) -> impl Iterator<Item = Prefix> {
        self.routes.keys().map(|(p, _)| *p)
    }

    /// The prefix list called `name`.
    pub(crate) fn list(&self, name: &str) -> Option<&PrefixList> {
        self.lists.iter().find(|(n, _)| n == name).map(|(_, l)| l)
    }

    /// The statement that takes the route to `prefix` that `by` installed.
    fn rule_for(&self, rules: &[Redistribute], prefix: Prefix, by: u8) -> Option<usize> {
        rules.iter().position(|r| {
            let list = |name: &String| self.list(name).is_some_and(|l| l.matches(prefix));
            r.protocols.contains(&by) && r.prefix_list.as_ref().is_none_or(list)
        })
    }

    /// Take those of `routes` that `rules` name and that `wanted` lets through, and say of
    /// which prefixes something changed.
    pub(crate) fn offer(
        &mut self,
        process: &str,
        rules: &[Redistribute],
        routes: &[KernelRoute],
        wanted: impl Fn(&Prefix) -> bool,
    ) -> Vec<Prefix> {
        let mut changed = Vec::new();
        for (key, by) in routes {
            let by = by.filter(|_| wanted(&key.0));
            let rule = by.and_then(|by| self.rule_for(rules, key.0, by));
            if rule == self.routes.get(key).copied() {
                continue;
            }
            changed.push(key.0);
            if let Some(old) = self.routes.remove(key) {
                self.counts[old] -= 1;
            }
            let Some(rule) = rule else { continue };
            let maximum = rules[rule].maximum;
            if self.counts[rule] < maximum {
                self.routes.insert(*key, rule);
                self.counts[rule] += 1;
            } else if self.full.insert(rule) {
                bgpfc_log::error!(
                    "more routes to redistribute than `maximum`, the others are left out",
                    process = process,
                    maximum = maximum
                );
            }
        }
        changed
    }

    /// Whether one of `rules` that had left routes out has room again.
    pub(crate) fn has_room(&self, rules: &[Redistribute]) -> bool {
        let has_room = |r: &usize| self.counts[*r] < rules[*r].maximum;
        self.full.iter().any(has_room)
    }

    /// All there are have been offered again: those of `rules` that still have room leave none
    /// out.
    pub(crate) fn offered_again(&mut self, rules: &[Redistribute]) {
        self.full.retain(|r| self.counts[*r] >= rules[*r].maximum);
    }

    /// The statement that has the route to `prefix` with the lowest metric.
    pub(crate) fn best(&self, prefix: Prefix) -> Option<usize> {
        let mut all = self.routes.range((prefix, 0)..=(prefix, u32::MAX));
        all.next().map(|(_, rule)| *rule)
    }
}

/// Packets that were dropped, by interface, sender and reason: when that was logged last,
/// and how many came since. A neighbor with a wrong key sends one every few seconds.
#[derive(Debug, Default)]
pub(crate) struct Drops(BTreeMap<(u32, String, String), (Instant, u32)>);

/// How often one kind of dropped packet is logged.
const QUIET: Duration = Duration::from_secs(60);
/// Kinds that are told apart. A sender can make up addresses.
const KINDS: usize = 256;

impl Drops {
    /// Note one, and give back how many there were since the last time that it is to be
    /// logged, if it is now.
    pub(crate) fn note(
        &mut self,
        interface: u32,
        from: &impl Display,
        why: &impl Display,
    ) -> Option<u32> {
        let now = Instant::now();
        let key = (interface, from.to_string(), why.to_string());
        if self.0.len() >= KINDS && !self.0.contains_key(&key) {
            self.0.retain(|_, (at, _)| *at + QUIET > now);
            if self.0.len() >= KINDS {
                return None;
            }
        }
        let again = match self.0.get_mut(&key) {
            Some((at, count)) if *at + QUIET > now => {
                *count += 1;
                return None;
            }
            Some((_, count)) => *count,
            None => 0,
        };
        self.0.insert(key, (now, 0));
        Some(again)
    }
}

/// The address that everybody on the network of `a` takes packets to.
pub(crate) fn broadcast(a: IpAddr, len: u8) -> Option<IpAddr> {
    match a {
        IpAddr::V4(a) if len < 31 => {
            Some(Ipv4Addr::from_bits(a.to_bits() | u32::MAX >> len).into())
        }
        _ => None,
    }
}

/// The one of `all` whose name, by `name_of`, is `name`, or the longest beginning of it
/// with a `*` after it.
pub(crate) fn matching<'a, T>(
    all: impl Iterator<Item = T>,
    name_of: impl Fn(&T) -> &'a str,
    name: &str,
) -> Option<T> {
    all.filter(|x| match name_of(x).strip_suffix('*') {
        Some(beginning) => name.starts_with(beginning),
        None => name_of(x) == name,
    })
    .max_by_key(|x| (!name_of(x).ends_with('*'), name_of(x).len()))
}

/// The cost of an interface whose speed is not known.
const UNKNOWN_COST: u32 = 10;

/// The cost of interface `name` by its speed: how often it goes into `reference`, both
/// in Mbit/s, and 1 at least.
pub(crate) fn cost(name: &str, reference: u32) -> u32 {
    let speed = bgpfc_sys::link_speed(name).ok().flatten();
    speed.map_or(UNKNOWN_COST, |speed| (reference / speed).max(1))
}

/// `hops` as the kernel takes them, with the networks that each interface is on; `None` if
/// the kernel has the route by itself.
pub(crate) fn hops<'a, N>(hops: &[bgpfc_ospf::Hop], networks: impl Fn(u32) -> N) -> Option<Hops>
where
    N: Iterator<Item = (IpAddr, u8)> + 'a,
{
    let on_link = |interface: u32, gateway: IpAddr| {
        gateway.is_ipv6()
            || networks(interface)
                .filter_map(|(a, len)| Prefix::new(a, len))
                .any(|p| p.contains(&Prefix::host(gateway)))
    };
    let one = |h: &bgpfc_ospf::Hop| {
        let gateway = h.gateway?;
        Some(Weighted {
            hop: Hop {
                gateway,
                oif: Some(h.interface),
                // An unnumbered link, whose other end no route leads to.
                onlink: !on_link(h.interface, gateway),
                source: None,
                metric: None,
                encap: bgpfc_wire::encap::Encap::None,
            },
            weight: 1,
        })
    };
    Hops::new(hops.iter().map(one).collect::<Option<Vec<_>>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bgpfc_config::error::Pos;
    use bgpfc_config::igp::Metric;

    #[test]
    fn routes_left_out_are_taken_once_there_is_room() {
        let rules = [Redistribute {
            pos: Pos::default(),
            protocols: vec![4],
            prefix_list: None,
            maximum: 2,
            metric: Metric {
                metric: 1,
                type_2: false,
                tag: 0,
            },
        }];
        let route = |n: u8, by: Option<u8>| -> KernelRoute {
            let prefix = Prefix::new([10, n, 0, 0].into(), 16);
            ((prefix.unwrap(), 0), by)
        };
        let all: Vec<_> = (0..4).map(|n| route(n, Some(4))).collect();
        let mut taken = Taken::new(&rules, Vec::new());
        taken.offer("p", &rules, &all, |_| true);
        assert_eq!(taken.prefixes().count(), 2);
        assert!(!taken.has_room(&rules));
        // One more goes than was left out.
        taken.offer("p", &rules, &[route(0, None)], |_| true);
        assert!(taken.has_room(&rules));
        taken.offer("p", &rules, &all[1..], |_| true);
        taken.offered_again(&rules);
        assert!(!taken.has_room(&rules));
        let now: Vec<_> = taken.prefixes().collect();
        assert_eq!(now, [all[1].0.0, all[2].0.0]);
        // It is not asked for for ever.
        let gone = [route(1, None), route(2, None)];
        taken.offer("p", &rules, &gone, |_| true);
        taken.offer("p", &rules, &all[3..], |_| true);
        taken.offered_again(&rules);
        assert!(!taken.has_room(&rules));
    }
}
