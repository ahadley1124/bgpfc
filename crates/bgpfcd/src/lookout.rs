//! The sessions of BFD that a file in BIRD's language asks for by itself: with the `neighbor`s of
//! its `bfd` protocol, whoever else wants one, and with the routers of static routes that have
//! `bfd`, which are used while the session is up.
//!
//! A neighbor on a link has a session while an interface that is up has an address on its
//! network, from that address. The kernel thread ([`crate::kernel`]) tells of the interfaces and
//! their addresses, and the main thread of the file. What there is to watch goes to the thread of
//! BFD ([`crate::bfd`]), which tells the RIB who answers.
//!
//! Implements: RFC 5881 §3 and §4 (a session for each neighbor on a link, from an address of
//! ours there), RFC 5882 §4.4 (one session for all that want it).

use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bgpfc_bfd::{Params, Path};
use bgpfc_config::Config;
use bgpfc_config::bird::Interface;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::scope;

use crate::bfd::{Bfd, Other, Part, Tell};
use crate::igpd::Links;

/// An address that an interface has, with the network that it is on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) network: Prefix,
    pub(crate) address: IpAddr,
    pub(crate) interface: String,
}

/// Somebody to have a session with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Wanted {
    remote: IpAddr,
    /// On this interface alone.
    interface: Option<Arc<str>>,
    /// From this address of ours.
    local: Option<IpAddr>,
    /// Over several hops, with what it runs with.
    far: Option<Params>,
    /// Whether static routes go by it.
    for_routes: bool,
}

/// Those that `config` asks for.
///
/// # Errors
/// As [`crate::bfd::params`].
pub(crate) fn wanted(config: &Config) -> Result<Vec<Wanted>, String> {
    let bird = config.bird.as_ref();
    let neighbors = bird.iter().flat_map(|b| &b.bfd_neighbors).map(|n| {
        Ok(Wanted {
            remote: n.address,
            interface: n.interface.clone(),
            local: n.local,
            far: n.far.as_ref().map(crate::bfd::params).transpose()?,
            for_routes: false,
        })
    });
    let mut all: Vec<Wanted> = neighbors.collect::<Result<_, String>>()?;
    let planes = bird.iter().flat_map(|b| &b.planes).map(|p| &p.1);
    let mut routers: Vec<(IpAddr, Option<&str>)> = Vec::new();
    for c in std::iter::once(config).chain(planes) {
        let own = c.originate.iter().flat_map(|o| &o.networks);
        let objects = c.bird.iter().flat_map(|b| &b.objects).map(|o| &o.2);
        let ways = own.chain(objects).filter_map(|n| n.way.as_ref());
        routers.extend(ways.flat_map(bgpfc_config::Way::watched));
    }
    routers.sort_unstable();
    routers.dedup();
    all.extend(routers.into_iter().map(|(remote, on)| Wanted {
        remote,
        interface: on.map(Into::into),
        local: None,
        far: None,
        for_routes: true,
    }));
    Ok(all)
}

/// The way to `w` where our interfaces are in `places`, and the interface that it is on; `None` if
/// there is none.
///
/// Time: O(n), n of them.
fn way_to<'p>(w: &Wanted, places: &'p [Place]) -> Option<(Path, &'p str)> {
    let remote = scope::raw(w.remote);
    if let (Some(_), Some(local)) = (&w.far, w.local) {
        let path = Path {
            local,
            remote,
            multihop: true,
        };
        return Some((path, ""));
    }
    let on = scope::interface(w.remote);
    let is_its = |p: &&Place| {
        p.network.covers(remote)
            && p.address != remote
            && on.as_ref().is_none_or(|on| *on == p.interface)
            && w.interface.as_ref().is_none_or(|on| **on == *p.interface)
    };
    let found = places.iter().filter(is_its);
    let found = found.max_by_key(|p| p.network.prefix_len())?;
    let on_it = |a: IpAddr| match a {
        IpAddr::V6(a) => scope::scoped(a, &found.interface).unwrap_or(a).into(),
        IpAddr::V4(_) => a,
    };
    let path = Path {
        local: on_it(w.local.unwrap_or(found.address)),
        remote: on_it(remote),
        multihop: false,
    };
    Some((path, &found.interface))
}

#[derive(Debug, Default)]
struct State {
    wanted: Vec<Wanted>,
    places: Vec<Place>,
    /// Who watches them, and with what on which interfaces.
    bfd: Option<(Bfd, Links)>,
}

/// What the threads that know of it share.
#[derive(Clone, Debug, Default)]
pub(crate) struct Lookout(Arc<Mutex<State>>);

impl Lookout {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Our interfaces are in `places` now.
    pub(crate) fn moved(&self, places: Vec<Place>) {
        let mut s = self.lock();
        if s.places != places {
            s.places = places;
            s.watch();
        }
    }

    /// Have `bfd` watch those that are `wanted`, with `links`, and tell the RIB of all of them
    /// again, which may have tables that are new.
    pub(crate) fn configure(&self, wanted: Vec<Wanted>, bfd: &Bfd, links: Links) {
        let mut s = self.lock();
        s.wanted = wanted;
        s.bfd = Some((bfd.clone(), links));
        s.watch();
    }
}

impl State {
    fn watch(&self) {
        let Some((bfd, links)) = &self.bfd else {
            return;
        };
        let other = |w: &Wanted| {
            let (path, on) = way_to(w, &self.places)?;
            let ours = scope::raw(path.local);
            let of_link = || {
                let mut links = links.iter();
                let its = links.find(|l| Interface::is_among(&l.0, on, ours));
                its.map(|l| l.1.clone())
            };
            Some(Other {
                path,
                params: w.far.clone().or_else(of_link)?,
                on: (!path.multihop).then(|| on.to_owned()),
                tell: if w.for_routes {
                    Tell::Routes(w.remote)
                } else {
                    Tell::Nobody
                },
            })
        };
        bfd.others(Part::File, self.wanted.iter().filter_map(other).collect());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(network: &str, address: &str, interface: &str) -> Place {
        Place {
            network: network.parse().unwrap(),
            address: address.parse().unwrap(),
            interface: interface.to_owned(),
        }
    }

    /// A neighbor is on the longest network of ours that it is in, on the interface that it is
    /// said to be on, and watched from our address there or the one that is given.
    #[test]
    fn neighbors_are_where_our_networks_are() {
        let places = [
            place("10.0.0.0/8", "10.0.0.1", "eth0"),
            place("10.1.0.0/16", "10.1.0.1", "eth1"),
            place("fe80::/64", "fe80::1", "eth0"),
            place("fe80::/64", "fe80::1", "eth1"),
        ];
        let to = |remote: &str, interface: Option<&str>, local: Option<&str>| {
            let w = Wanted {
                remote: scope::parse(remote).unwrap(),
                interface: interface.map(Into::into),
                local: local.map(|l| l.parse().unwrap()),
                far: None,
                for_routes: false,
            };
            let (path, on) = way_to(&w, &places)?;
            let shown = |a: IpAddr| scope::show(&a.to_string()).into_owned();
            assert!(!path.multihop);
            Some((shown(path.local), shown(path.remote), on.to_owned()))
        };
        let is = |local: &str, remote: &str, on: &str| {
            Some((local.to_owned(), remote.to_owned(), on.to_owned()))
        };
        assert_eq!(
            to("10.1.2.3", None, None),
            is("10.1.0.1", "10.1.2.3", "eth1")
        );
        assert_eq!(
            to("10.1.2.3", Some("eth0"), None),
            is("10.0.0.1", "10.1.2.3", "eth0")
        );
        assert_eq!(
            to("10.1.2.3", None, Some("10.1.0.9")),
            is("10.1.0.9", "10.1.2.3", "eth1")
        );
        let six = is("fe80::1%eth1", "fe80::2%eth1", "eth1");
        assert_eq!(to("fe80::2%eth1", None, None), six);
        assert_eq!(to("fe80::2", Some("eth1"), None), six);
        for nowhere in ["192.0.2.1", "10.0.0.1", "fe80::2%eth7"] {
            assert_eq!(to(nowhere, Some("eth0"), None), None, "{nowhere}");
        }
        assert_eq!(to("10.1.2.3", Some("eth2"), None), None);
    }
}
