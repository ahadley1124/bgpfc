//! What goes from the table of one RIB thread to that of another: the routes of the `l3vpn`
//! protocols of a file in BIRD's language, between the tables of VRFs and that of the VPNs
//! ([`bgpfc_rib::crossing`]).
//!
//! Each thread has a place where the others leave what is for its table. Of what is left there for
//! one destination the last counts alone, so that a place holds no more than there are
//! destinations, and nobody ever waits for a thread that may be waiting for him. A thread is told
//! that there is something ([`RibMsg::Crossed`]); if its queue is full it finds out anyway, as it
//! looks after each message.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use bgpfc_config::Config;
use bgpfc_rib::crossing::Crossed;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::vpn::RouteDistinguisher;

use crate::messages::RibMsg;

/// What is one route there.
type Key = (Arc<str>, AddressFamily, RouteDistinguisher, Prefix);

/// Where what is for one table waits.
#[derive(Debug, Default)]
struct Place {
    waiting: Mutex<HashMap<Key, Crossed>>,
    /// Whether there is any.
    any: AtomicBool,
}

/// The way to a RIB thread.
#[derive(Debug)]
struct Door {
    place: Arc<Place>,
    bell: SyncSender<RibMsg>,
}

#[derive(Debug, Default)]
struct Roads {
    /// By the number of the table, 0 being the main ones.
    doors: Vec<Door>,
    /// To which table the routes of a protocol and family go.
    to: HashMap<(Arc<str>, AddressFamily), usize>,
    /// The same before the last change of the configuration, for what goes with that.
    was: HashMap<(Arc<str>, AddressFamily), usize>,
}

/// All places, which all RIB threads share.
#[derive(Clone, Debug, Default)]
pub(crate) struct Crossroads(Arc<RwLock<Roads>>);

impl Crossroads {
    /// Go by `config` from now on, whose main tables are those of the RIB thread that hears
    /// `main`, and the others those that hear `planes`, by the names of their tables.
    pub(crate) fn follow(
        &self,
        config: &Config,
        main: &SyncSender<RibMsg>,
        planes: &[(Arc<str>, SyncSender<RibMsg>)],
    ) {
        let mut roads = self.0.write().unwrap_or_else(PoisonError::into_inner);
        let bells = std::iter::once(main).chain(planes.iter().map(|p| &p.1));
        for bell in bells.skip(roads.doors.len()).cloned().collect::<Vec<_>>() {
            roads.doors.push(Door {
                place: Arc::default(),
                bell,
            });
        }
        roads.was = std::mem::take(&mut roads.to);
        let Some(bird) = config.bird.as_deref() else {
            return;
        };
        // What leaves a table by a family comes to it by the same.
        let mut add = |n: usize, c: &Config| {
            let crossings = c.bird.iter().flat_map(|b| &b.crossings);
            let name = |source: u16| {
                let p = bird.protocols.get(usize::from(source));
                p.map_or_else(Arc::default, |p| Arc::clone(&p.name))
            };
            let its = crossings.map(|c| ((name(c.source), c.export.family), n));
            roads.to.extend(its);
        };
        add(0, config);
        for (name, plane) in &bird.planes {
            if let Some(i) = planes.iter().position(|(table, _)| table == name) {
                add(i + 1, plane);
            }
        }
    }

    /// Leave `route` for the table that it is for, or for the one that it was in if it goes.
    ///
    /// Time: O(1).
    pub(crate) fn put(&self, route: &Crossed) {
        let roads = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let id = (Arc::clone(&route.through), route.family);
        let now = roads.to.get(&id);
        let was = (roads.was.get(&id)).filter(|n| route.route.is_none() && now != Some(n));
        for door in now
            .into_iter()
            .chain(was)
            .filter_map(|n| roads.doors.get(*n))
        {
            let key = (id.0.clone(), route.family, route.rd, route.to);
            let mut waiting = door
                .place
                .waiting
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            waiting.insert(key, route.clone());
            if !door.place.any.swap(true, Ordering::AcqRel) {
                let _ = door.bell.try_send(RibMsg::Crossed);
            }
        }
    }

    /// What waits for the table `n`.
    ///
    /// Time: O(1), and O(w), w what there is.
    pub(crate) fn take(&self, n: usize) -> Vec<Crossed> {
        let roads = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let Some(door) = roads.doors.get(n) else {
            return Vec::new();
        };
        if !door.place.any.load(Ordering::Acquire) {
            return Vec::new();
        }
        let mut waiting = door
            .place
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        door.place.any.store(false, Ordering::Release);
        std::mem::take(&mut *waiting).into_values().collect()
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::mpsc::sync_channel;

    use super::*;

    const FILE: &str = r#"
        router id 192.0.2.1;
        vpn4 table vpns; ipv4 table red; mpls table labels; mpls domain d;
        protocol static { ipv4; }
        protocol l3vpn one {
          vrf "red"; ipv4 { table red; }; vpn4; mpls; rd 65000:1; route target (rt, 65000, 1);
        }
        protocol static { ipv4 { table red; }; vrf "red"; }
    "#;

    #[test]
    fn what_crosses_waits_for_its_table() {
        let config = bgpfc_config::parse_str("bird.conf", FILE).unwrap();
        let (main, main_rx) = sync_channel(1);
        let (red, red_rx) = sync_channel(1);
        let roads = Crossroads::default();
        roads.follow(&config, &main, &[("red".into(), red)]);
        let route = |family, to: &str| Crossed {
            through: "one".into(),
            family,
            to: to.parse().unwrap(),
            rd: RouteDistinguisher::ZERO,
            route: None,
        };
        // One of the VPNs is for the main tables, and one of the VRF for its own.
        roads.put(&route(AddressFamily::IPV4_VPN, "192.0.2.0/24"));
        assert_matches!(main_rx.try_recv(), Ok(RibMsg::Crossed));
        assert!(red_rx.try_recv().is_err());
        assert_eq!((roads.take(0).len(), roads.take(0).len()), (1, 0));
        // It is told once, and of one destination has the last.
        for _ in 0..3 {
            roads.put(&route(AddressFamily::IPV4_UNICAST, "192.0.2.0/24"));
        }
        roads.put(&route(AddressFamily::IPV4_UNICAST, "198.51.100.0/24"));
        assert_matches!(red_rx.try_recv(), Ok(RibMsg::Crossed));
        assert!(red_rx.try_recv().is_err());
        assert_eq!(roads.take(1).len(), 2);
        assert_eq!(roads.take(2).len(), 0);
    }
}
