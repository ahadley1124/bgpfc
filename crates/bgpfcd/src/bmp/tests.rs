use super::*;
use std::assert_matches;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, TcpListener};

use bgpfc_bmp::{Message, Peer, PerPeer, Stat, flag, kind, parse};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn, PathId, RouterId};
use bgpfc_wire::update::{AddPathFamilies, DecodeContext, PeerKind, UpdateMessage};

/// What a route is found by: the peer, or none for the Loc-RIB, the name of
/// the view, the prefix and the Path Identifier.
type Key = (Option<IpAddr>, String, Prefix, PathId);

/// What a station knows, from the messages it got.
#[derive(Default)]
pub(super) struct Mirror {
    /// The attributes of every route.
    pub(super) routes: BTreeMap<Key, String>,
    /// The peers that are up, `None` for the Loc-RIB.
    pub(super) peers: BTreeSet<Option<IpAddr>>,
    /// The End-of-RIB markers, in order.
    pub(super) ends: Vec<(Option<IpAddr>, BmpView, AddressFamily)>,
    /// The peers whose OPENs would say that they send Path Identifiers.
    pub(super) add_path: BTreeSet<IpAddr>,
    /// The last report on each peer.
    pub(super) statistics: BTreeMap<Option<IpAddr>, Vec<Stat>>,
}

fn who(p: &PerPeer) -> Option<IpAddr> {
    match p.peer {
        Peer::Neighbor { addr, .. } => Some(addr),
        Peer::LocRib { .. } => None,
    }
}

fn view(p: &PerPeer) -> BmpView {
    match who(p) {
        None => BmpView::LocRib,
        Some(_) if p.flags & flag::O != 0 => BmpView::AdjRibOut,
        Some(_) if p.flags & flag::L != 0 => BmpView::PostPolicy,
        Some(_) => BmpView::PrePolicy,
    }
}

impl Mirror {
    /// How many routes there are of `peer` in `view`.
    pub(super) fn count(&self, peer: Option<IpAddr>, view: BmpView) -> usize {
        let view = view.to_string();
        (self.routes.keys())
            .filter(|(p, v, ..)| *p == peer && *v == view)
            .count()
    }

    /// The routes one of the two has and the other has not, or has with
    /// other attributes.
    pub(super) fn differences<'a>(&'a self, other: &'a Mirror) -> Vec<(&'a Key, &'a str)> {
        let not_in = |a: &'a Mirror, b: &'a Mirror| {
            (a.routes.iter())
                .filter(|(k, v)| b.routes.get(*k) != Some(*v))
                .map(|(k, v)| (k, v.as_str()))
        };
        not_in(self, other).chain(not_in(other, self)).collect()
    }

    /// Take a whole message.
    pub(super) fn take(&mut self, octets: &[u8]) {
        let (message, len) = parse(octets).unwrap().unwrap();
        assert_eq!(len, octets.len());
        match message {
            Message::PeerUp(p, ..) => assert!(self.peers.insert(who(&p)), "up twice: {p:?}"),
            Message::PeerDown(p, _) => {
                assert!(self.peers.remove(&who(&p)), "down twice: {p:?}");
                self.routes.retain(|(a, ..), _| *a != who(&p));
            }
            Message::RouteMonitoring(p, update) => self.update(&p, update),
            Message::Statistics(p, stats) => {
                self.statistics.insert(who(&p), stats);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    fn update(&mut self, p: &PerPeer, update: &[u8]) {
        let (peer, view) = (who(p), view(p));
        assert!(self.peers.contains(&peer), "not up: {p:?}");
        let with_ids =
            view != BmpView::AdjRibOut && peer.is_some_and(|a| self.add_path.contains(&a));
        let families = [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST];
        let ctx = DecodeContext {
            local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
            signed_paths: bgpfc_wire::bgpsec::SignedFamilies::NONE,
            confederation: bgpfc_wire::update::Confederation::Outside,
            next_hops: bgpfc_wire::update::NextHops::Global,
            four_octet_as: p.flags & flag::A == 0,
            peer: PeerKind::Internal,
            allow_as_set: true,
            extended_next_hop: true,
            add_path: if with_ids {
                AddPathFamilies::of(&families)
            } else {
                AddPathFamilies::NONE
            },
        };
        let update = UpdateMessage::decode(&update[19..], &ctx).unwrap();
        for family in families {
            if update.message == UpdateMessage::end_of_rib(family) {
                self.ends.push((peer, view, family));
                return;
            }
        }
        for (_, prefix, id) in update.withdrawn_paths() {
            self.routes.remove(&(peer, view.to_string(), prefix, id));
        }
        for part in bgpfc_rib::attrs::announced(&update) {
            let (next_hop, prefixes, ids) = (part.next_hop, part.prefixes, part.ids);
            let attrs = format!("{next_hop:?} {:?}", update.message.attributes);
            for (i, prefix) in prefixes.iter().enumerate() {
                let id = ids.get(i).copied().unwrap_or_default();
                let key = (peer, view.to_string(), *prefix, id);
                self.routes.insert(key, attrs.clone());
            }
        }
    }
}

/// A station that listens.
struct Collector {
    listener: TcpListener,
}

/// A session of it.
struct Taken {
    stream: TcpStream,
    octets: Vec<u8>,
}

impl Collector {
    fn new() -> Collector {
        Collector {
            listener: TcpListener::bind("127.0.0.1:0").unwrap(),
        }
    }

    fn config(&self) -> BmpStation {
        BmpStation {
            name: "noc".to_owned(),
            address: self.listener.local_addr().unwrap(),
            monitor: vec![BmpView::PostPolicy, BmpView::LocRib],
            statistics_interval: 1,
        }
    }

    fn accept(&self) -> Taken {
        let (stream, _) = self.listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        Taken {
            stream,
            octets: Vec::new(),
        }
    }
}

impl Taken {
    /// The next message, or `None` at the end.
    fn next(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some((_, len)) = parse(&self.octets).unwrap() {
                return Some(self.octets.drain(..len).collect());
            }
            let mut part = [0; 4096];
            let got = match self.stream.read(&mut part) {
                // A read with a timeout is, when the machine was suspended.
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                got => got.unwrap(),
            };
            match got {
                0 => {
                    assert!(self.octets.is_empty(), "part of a message at the end");
                    return None;
                }
                n => self.octets.extend_from_slice(&part[..n]),
            }
        }
    }

    /// The next message, which is of this type.
    fn expect(&mut self, want: u8) -> Vec<u8> {
        let m = self.next().expect("the end");
        assert_eq!(m[5], want, "{:?}", parse(&m));
        m
    }
}

/// A RIB thread that has nothing, for the stations.
fn rib() -> SyncSender<RibMsg> {
    let (tx, rx) = sync_channel(16);
    let (fib, _) = sync_channel(16);
    crate::rib::spawn(
        bgpfc_rib::Rib::new(Asn(65_000)),
        crate::messages::RibSettings::default(),
        rx,
        Arc::default(),
        fib,
        Arc::default(),
        Feed::new(Asn(65_000), RouterId::new(1).unwrap()),
    );
    tx
}

fn reason(m: &[u8]) -> u16 {
    match parse(m).unwrap().unwrap().0 {
        Message::Termination(code) => code,
        other => panic!("{other:?}"),
    }
}

/// The report of the one station, once `ready` finds it so.
fn wait_for(bmp: &Bmp, ready: impl Fn(&Report) -> bool) -> Report {
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let r = bmp.report().remove(0);
        if ready(&r) {
            return r;
        }
        assert!(Instant::now() < until, "{r:?}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// RFC 7854 §3.3 and §4.5: a session from the Initiation to the
/// Termination.
#[test]
fn a_session_begins_and_ends_as_it_must() {
    let collector = Collector::new();
    let bmp = Bmp::new(rib());
    bmp.configure(&[collector.config()]);
    let mut s = collector.accept();
    let hello = s.expect(kind::INITIATION);
    let Some((Message::Initiation(info), _)) = parse(&hello).unwrap() else {
        panic!("{hello:?}");
    };
    let kinds: Vec<u16> = info.iter().map(|(k, _)| *k).collect();
    assert!(kinds.contains(&1) && kinds.contains(&2), "{info:?}");
    assert!(
        info.iter().any(|(_, v)| v.starts_with("bgpfc ")),
        "{info:?}"
    );
    s.expect(kind::PEER_UP);
    // An empty Loc-RIB ends at once, for either family.
    s.expect(kind::ROUTE_MONITORING);
    s.expect(kind::ROUTE_MONITORING);
    s.expect(kind::STATISTICS);
    // What a station says is thrown away.
    s.stream.write_all(b"hello").unwrap();
    s.expect(kind::STATISTICS);
    let r = wait_for(&bmp, |r| r.messages >= 6);
    assert!(r.connected.is_some() && r.error.is_none() && r.overruns == 0);
    assert!(r.octets > 0);

    // The same again changes nothing; another view, all of it.
    bmp.configure(&[collector.config()]);
    s.expect(kind::STATISTICS);
    let mut changed = collector.config();
    changed.monitor = vec![BmpView::PostPolicy];
    changed.statistics_interval = 0;
    bmp.configure(&[changed]);
    let mut last = s.next().unwrap();
    while last[5] != kind::TERMINATION {
        last = s.next().unwrap();
    }
    assert_eq!(reason(&last), 0);
    assert_eq!(s.next(), None);
    let mut s = collector.accept();
    s.expect(kind::INITIATION);
    // Taken away: this one is for good.
    bmp.configure(&[]);
    assert_eq!(
        reason(&s.expect(kind::TERMINATION)),
        Termination::PermanentlyClosed.code()
    );
    assert_eq!(s.next(), None);
    assert_eq!(bmp.report().len(), 0);
}

#[test]
fn a_stop_says_goodbye() {
    let collector = Collector::new();
    let bmp = Bmp::new(rib());
    let mut config = collector.config();
    config.monitor = vec![BmpView::PostPolicy];
    config.statistics_interval = 0;
    bmp.configure(&[config]);
    let mut s = collector.accept();
    s.expect(kind::INITIATION);
    bmp.stop();
    assert_eq!(
        reason(&s.expect(kind::TERMINATION)),
        Termination::Closed.code()
    );
    assert_eq!(s.next(), None);
}

/// A station that goes away is noticed though nothing is written to it.
#[test]
fn a_station_that_goes_is_reported() {
    let collector = Collector::new();
    let bmp = Bmp::new(rib());
    let mut config = collector.config();
    config.monitor = vec![BmpView::PostPolicy];
    config.statistics_interval = 0;
    bmp.configure(&[config]);
    let mut s = collector.accept();
    s.expect(kind::INITIATION);
    wait_for(&bmp, |r| r.connected.is_some());
    drop(s);
    let r = wait_for(&bmp, |r| r.connected.is_none());
    let error = r.error.unwrap();
    assert!(error.contains("closed"), "{error}");
}

#[test]
fn a_station_that_is_not_there_is_reported() {
    let collector = Collector::new();
    let config = collector.config();
    drop(collector);
    let bmp = Bmp::new(rib());
    bmp.configure(&[config]);
    let r = wait_for(&bmp, |r| r.error.is_some());
    assert!(r.error.unwrap().contains("refused"));
    // It waits for its next attempt, and stops all the same.
    let since = Instant::now();
    bmp.stop();
    assert!(since.elapsed() < Duration::from_secs(1));
}

/// A station that does not read loses its session, and is told why where a
/// message has ended.
#[test]
fn a_station_that_is_too_slow_loses_its_session() {
    let collector = Collector::new();
    let (rib, requests) = sync_channel(4);
    let (_stop, stopped) = sync_channel(1);
    let config = collector.config();
    let report = Arc::new(Mutex::new(Report {
        config: config.clone(),
        connected: None,
        messages: 0,
        octets: 0,
        queued: 0,
        overruns: 0,
        error: None,
    }));
    let station = Station {
        config,
        rib,
        report: Arc::clone(&report),
        stopped,
        limit: 1 << 20,
    };
    let served = thread::spawn(move || station.serve(station.connect().unwrap()));
    let taken = collector.accept();
    let Ok(RibMsg::Bmp(Request::Subscribe { queue, .. })) = requests.recv() else {
        panic!("no subscription");
    };
    let mut octets = Vec::new();
    bgpfc_bmp::initiation(&mut octets, &"x".repeat(60_000), "x");
    let message: Arc<[u8]> = octets.into();
    let until = Instant::now() + Duration::from_secs(60);
    while !queue.overrun() {
        queue.put(&message);
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_micros(100));
    }
    assert_matches!(served.join().unwrap(), End::Overrun);
    assert_eq!(report.lock().unwrap().overruns, 1);
    drop(taken);
}

/// RFC 7854 §3.2: 30 seconds, doubled up to 720, and from the start after a
/// session that lasted.
#[test]
fn the_backoff_doubles() {
    let s = Duration::from_secs;
    let mut wait = None;
    let mut waits = Vec::new();
    for _ in 0..7 {
        wait = Some(backoff(wait, None));
        waits.extend(wait);
    }
    assert_eq!(waits, [30, 60, 120, 240, 480, 720, 720].map(s));
    assert_eq!(backoff(Some(s(120)), Some(s(5))), s(240));
    assert_eq!(backoff(Some(s(120)), Some(s(121))), s(30));
    assert_eq!(backoff(None, Some(s(1))), s(30));
}
