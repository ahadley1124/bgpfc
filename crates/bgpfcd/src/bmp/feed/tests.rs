use super::*;
use std::assert_matches;

use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

use bgpfc_bmp::{Down, Message, parse};
use bgpfc_fsm::PeerKind;
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::update::PathIds;

use super::super::tests::Mirror;
use crate::bmp::Event;
use crate::messages::{FibMsg, NeighborSettings, RibQuery, RibSettings};

const V4: AddressFamily = AddressFamily::IPV4_UNICAST;
const V6: AddressFamily = AddressFamily::IPV6_UNICAST;
const ALL: [BmpView; 4] = [
    BmpView::PrePolicy,
    BmpView::PostPolicy,
    BmpView::AdjRibOut,
    BmpView::LocRib,
];

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// A RIB thread, with nobody behind it.
struct Router {
    tx: SyncSender<RibMsg>,
    /// Takes what goes to the FIB.
    _fib: std::thread::JoinHandle<()>,
    stations: u64,
}

/// A station's end of its queue.
struct Station {
    id: u64,
    events: Receiver<Event>,
    mirror: Mirror,
}

impl Router {
    fn new() -> Router {
        let (tx, rx) = sync_channel(64);
        let (fib, to_fib) = sync_channel::<FibMsg>(64);
        let taker = std::thread::spawn(move || for _ in to_fib {});
        // No pause between two UPDATEs, so that what was sent is all sent
        // once a query is answered.
        let intervals = (1..=9)
            .map(|n| (ip(&format!("192.0.2.{n}")), Some(Duration::ZERO)))
            .collect();
        crate::rib::spawn(
            Rib::new(Asn(65_000)),
            RibSettings {
                intervals,
                ..RibSettings::default()
            },
            rx,
            Arc::default(),
            fib,
            Arc::default(),
            Feed::new(Asn(65_000), RouterId::new(0xc000_02fe).unwrap()),
        );
        Router {
            tx,
            _fib: taker,
            stations: 0,
        }
    }

    fn send(&self, msg: RibMsg) {
        self.tx.send(msg).unwrap();
    }

    /// Wait until everything sent so far was handled. The answer to a query
    /// comes before the stations hear of what was handled with it, so it
    /// takes two.
    fn settle(&self) {
        for _ in 0..2 {
            let (reply, answer) = sync_channel(1);
            self.send(RibMsg::Query(RibQuery::Peers(None), reply));
            answer.recv().unwrap();
        }
    }

    fn up(&self, n: u8, change: impl FnOnce(&mut Session)) {
        let mut session = Session {
            signed_send: bgpfc_wire::bgpsec::SignedFamilies::NONE,
            signed_receive: bgpfc_wire::bgpsec::SignedFamilies::NONE,
            filters_send: Vec::new(),
            filters_receive: Vec::new(),
            peer_as: Asn(65_000 + u32::from(n)),
            peer_router_id: RouterId::new(n.into()).unwrap(),
            peer: PeerKind::External,
            hold_time: HoldTime::new(90).unwrap(),
            keepalive_time: Duration::from_secs(30),
            four_octet_as: true,
            extended_messages: false,
            route_refresh: bgpfc_fsm::RouteRefresh::Supported,
            families: vec![V4, V6],
            receive_families: vec![V4, V6],
            extended_next_hop_receive: Vec::new(),
            extended_next_hop_send: Vec::new(),
            add_path_receive: Vec::new(),
            add_path_send: Vec::new(),
            role: None,
            restart: None,
            peer_capabilities: Vec::new(),
        };
        change(&mut session);
        self.send(RibMsg::PeerUp {
            peer: ip(&format!("192.0.2.{n}")),
            local_addr: ip("192.0.2.254"),
            session: Box::new(session),
            settings: NeighborSettings::default(),
            transport: Box::new(crate::bmp::transport()),
            joint: Arc::default(),
        });
    }

    fn down(&self, n: u8) {
        self.send(RibMsg::PeerDown {
            peer: ip(&format!("192.0.2.{n}")),
            retain: None,
            why: Down::RemoteClosed,
        });
    }

    fn update(&self, n: u8, message: UpdateMessage) {
        self.send(RibMsg::Update {
            peer: ip(&format!("192.0.2.{n}")),
            common: None,
            update: Arc::new(DecodedUpdate {
                message,
                ..Default::default()
            }),
            #[cfg(feature = "profiling")]
            started: None,
            #[cfg(feature = "profiling")]
            counts: true,
        });
    }

    /// `n` announces `prefixes` with a path of `hops` more ASes.
    fn announce(&self, n: u8, prefixes: &[Prefix], hops: usize) {
        self.update(n, message(n, prefixes, hops));
    }

    fn withdraw(&self, n: u8, prefixes: &[Prefix]) {
        self.update(
            n,
            UpdateMessage {
                withdrawn: prefixes.to_vec(),
                ..Default::default()
            },
        );
    }

    fn station(&mut self, views: &[BmpView]) -> Station {
        self.station_with(views, usize::MAX)
    }

    fn station_with(&mut self, views: &[BmpView], limit: usize) -> Station {
        self.stations += 1;
        let (queue, events) = Queue::new(limit);
        self.send(RibMsg::Bmp(Request::Subscribe {
            id: self.stations,
            views: views.to_vec(),
            queue,
        }));
        Station {
            id: self.stations,
            events,
            mirror: Mirror::default(),
        }
    }
}

impl Station {
    /// Take what there is until there is no more.
    fn follow(&mut self, router: &Router) {
        loop {
            router.settle();
            let mut any = false;
            while self.take(router) {
                any = true;
            }
            if !any {
                return;
            }
        }
    }

    /// Take one event, if there is one.
    fn take(&mut self, router: &Router) -> bool {
        match self.events.try_recv() {
            Ok(Event::Message(m)) => self.mirror.take(&m),
            Ok(Event::More) => router.send(RibMsg::Bmp(Request::More(self.id))),
            Err(_) => return false,
        }
        true
    }
}

fn message(n: u8, prefixes: &[Prefix], hops: usize) -> UpdateMessage {
    let mut path = vec![Asn(65_000 + u32::from(n))];
    path.extend(std::iter::repeat_n(Asn(4_200_000_000), hops));
    UpdateMessage {
        nlri: prefixes.to_vec(),
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::sequence(&path)),
            PathAttribute::NextHop(format!("192.0.2.{n}").parse().unwrap()),
        ],
        ..Default::default()
    }
}

/// `count` prefixes from the one numbered `from` on.
fn prefixes(from: u32, count: u32) -> Vec<Prefix> {
    (from..from + count)
        .map(|i| {
            let [_, a, b, c] = i.to_be_bytes();
            format!("10.{a}.{b}.{c}/32").parse().unwrap()
        })
        .collect()
}

/// A station that has followed for a while, through a dump of several pages
/// that changes meanwhile, knows what one knows that has just come.
#[test]
fn the_dump_and_the_changes_give_the_tables_as_they_are() {
    let mut router = Router::new();
    router.up(1, |_| ());
    router.up(2, |s| s.four_octet_as = false);
    let count = u32::try_from(PAGE).unwrap() + 700;
    for chunk in prefixes(0, count).chunks(500) {
        router.announce(1, chunk, 2);
        router.announce(2, &chunk[..100], 1);
    }
    let mut early = router.station(&ALL);
    router.settle();
    // The first page is out, and the second waits for its word. Routes of
    // both change, one that is in neither comes, and a session starts.
    router.withdraw(1, &prefixes(10, 5));
    router.withdraw(1, &prefixes(count - 5, 5));
    router.announce(2, &prefixes(200, 3), 0);
    router.announce(1, &prefixes(count + 10, 2), 0);
    router.up(3, |_| ());
    router.announce(3, &prefixes(3, 2), 0);
    early.follow(&router);
    // And with the dump over.
    router.withdraw(2, &prefixes(0, 50));
    router.announce(1, &prefixes(7, 1), 5);
    early.follow(&router);
    let mut late = router.station(&ALL);
    late.follow(&router);
    assert_eq!(early.mirror.differences(&late.mirror), []);
    assert_eq!(early.mirror.peers, late.mirror.peers);
    let count = usize::try_from(count).unwrap();
    let have = |view| early.mirror.count(Some(ip("192.0.2.1")), view);
    assert_eq!(have(BmpView::PrePolicy), count - 10 + 2);
    assert_eq!(have(BmpView::PostPolicy), count - 10 + 2);
    // The split horizon keeps its own best routes from it.
    assert!(have(BmpView::AdjRibOut) > 0);
    assert_eq!(early.mirror.count(None, BmpView::LocRib), count - 10 + 2);

    // The first session ends: the routes go with it, and those after it
    // that were best through it.
    router.down(1);
    early.follow(&router);
    let mut late = router.station(&ALL);
    late.follow(&router);
    assert_eq!(early.mirror.differences(&late.mirror), []);
    assert_eq!(early.mirror.peers, late.mirror.peers);
    assert_eq!(early.mirror.peers.len(), 3);
    assert_eq!(
        early
            .mirror
            .count(Some(ip("192.0.2.1")), BmpView::PrePolicy),
        0
    );
}

/// RFC 7854 §3.3: Peer Up for every session, then the routes, and an
/// End-of-RIB after each table; and only what was asked for.
#[test]
fn a_station_gets_the_views_it_asked_for() {
    let mut router = Router::new();
    router.up(1, |_| ());
    router.up(2, |s| {
        s.families = vec![V4];
        s.receive_families = vec![V4];
    });
    router.announce(1, &prefixes(0, 3), 0);
    let one = Some(ip("192.0.2.1"));
    let two = Some(ip("192.0.2.2"));
    for (views, want) in [
        (vec![BmpView::PrePolicy], vec![(one, 3)]),
        (vec![BmpView::PostPolicy], vec![(one, 3)]),
        (vec![BmpView::AdjRibOut], vec![(two, 3)]),
        (vec![BmpView::LocRib], vec![(None, 3)]),
    ] {
        let mut s = router.station(&views);
        s.follow(&router);
        let got: Vec<_> = [None, one, two]
            .into_iter()
            .flat_map(|p| ALL.map(|v| (p, v)))
            .filter_map(|(p, v)| Some(((p, v), s.mirror.count(p, v))).filter(|(_, n)| *n > 0))
            .collect();
        let want: Vec<_> = want.iter().map(|(p, n)| ((*p, views[0]), *n)).collect();
        assert_eq!(got, want, "{views:?}");
        // The Loc-RIB is a peer of its own (RFC 9069 §4.1), told of only to
        // those who want it.
        let loc_rib = views[0] == BmpView::LocRib;
        assert_eq!(s.mirror.peers.contains(&None), loc_rib);
        assert!(s.mirror.peers.contains(&one) && s.mirror.peers.contains(&two));
        let ends = if loc_rib {
            vec![(None, BmpView::LocRib, V4), (None, BmpView::LocRib, V6)]
        } else {
            vec![
                (one, views[0], V4),
                (two, views[0], V4),
                (one, views[0], V6),
            ]
        };
        assert_eq!(s.mirror.ends, ends, "{views:?}");
    }
}

/// What the neighbor sent before policy is told of whatever became of it:
/// here a route with our own AS in its path (RFC 4271 §9.1.2).
#[test]
fn routes_before_policy_are_those_the_neighbor_sent() {
    let mut router = Router::new();
    router.up(1, |s| s.receive_families = vec![V4]);
    let mut s = router.station(&ALL);
    let mut looped = message(1, &prefixes(0, 1), 0);
    looped.attributes[1] = PathAttribute::AsPath(AsPath::sequence(&[Asn(65_001), Asn(65_000)]));
    router.update(1, looped);
    router.announce(1, &prefixes(1, 1), 0);
    s.follow(&router);
    let one = Some(ip("192.0.2.1"));
    assert_eq!(s.mirror.count(one, BmpView::PrePolicy), 2);
    assert_eq!(s.mirror.count(one, BmpView::PostPolicy), 1);
    assert_eq!(s.mirror.count(None, BmpView::LocRib), 1);
    router.withdraw(1, &prefixes(0, 2));
    s.follow(&router);
    assert_eq!(s.mirror.routes.len(), 0);
}

/// RFC 7911: every path has its identifier, in the tables of the peers that
/// send or get them.
#[test]
fn paths_keep_their_identifiers() {
    let mut router = Router::new();
    router.up(1, |s| s.add_path_receive = vec![V4]);
    let mut live = router.station(&ALL);
    // The OPENs of `transport` say nothing of ADD-PATH.
    live.mirror.add_path.insert(ip("192.0.2.1"));
    for id in [7, 9] {
        let mut m = message(1, &prefixes(0, 1), 0);
        m.path_ids = Some(Box::new(PathIds {
            nlri: vec![PathId(id)],
            ..PathIds::default()
        }));
        router.update(1, m);
    }
    live.follow(&router);
    let mut late = router.station(&ALL);
    late.mirror.add_path.insert(ip("192.0.2.1"));
    late.follow(&router);
    assert_eq!(live.mirror.differences(&late.mirror), []);
    let one = Some(ip("192.0.2.1"));
    assert_eq!(live.mirror.count(one, BmpView::PrePolicy), 2);
    assert_eq!(live.mirror.count(one, BmpView::PostPolicy), 2);
    assert_eq!(live.mirror.count(None, BmpView::LocRib), 1);
}

/// A station whose queue is full gets nothing more, and keeps nobody
/// waiting.
#[test]
fn a_full_queue_ends_the_session() {
    let mut router = Router::new();
    router.up(1, |_| ());
    let slow = router.station_with(&ALL, 2_000);
    let mut fast = router.station(&ALL);
    for i in 0..40 {
        router.announce(1, &prefixes(i, 1), 0);
    }
    fast.follow(&router);
    assert_eq!(fast.mirror.count(None, BmpView::LocRib), 40);
    let mut waiting = 0;
    while let Ok(e) = slow.events.try_recv() {
        if let Event::Message(m) = e {
            waiting += m.len();
        }
    }
    assert!(waiting > 0 && waiting <= 2_000, "{waiting}");
}

/// RFC 7854 §4.8: a report for each peer, and for the Loc-RIB.
#[test]
fn statistics_are_those_of_the_rib() {
    let mut router = Router::new();
    router.up(1, |_| ());
    let mut s = router.station(&ALL);
    router.announce(1, &prefixes(0, 3), 0);
    router.announce(1, &prefixes(0, 1), 0);
    let m = message(1, &prefixes(5, 2), 0);
    router.send(RibMsg::Update {
        peer: ip("192.0.2.1"),
        common: None,
        update: Arc::new(DecodedUpdate {
            message: m,
            treated_as_withdraw: Some(bgpfc_wire::error::DecodeError::update(
                bgpfc_wire::error::UpdateSubcode::MalformedAttributeList,
                Vec::new(),
            )),
            ..Default::default()
        }),
        #[cfg(feature = "profiling")]
        started: None,
        #[cfg(feature = "profiling")]
        counts: true,
    });
    router.send(RibMsg::Bmp(Request::Statistics(s.id)));
    s.follow(&router);
    let of = |peer: Option<IpAddr>| &s.mirror.statistics[&peer];
    assert!(of(None).contains(&Stat::Gauge(stat::LOC_RIB, 3)));
    assert!(of(None).contains(&Stat::FamilyGauge(stat::LOC_RIB_FAMILY, V4, 3)));
    let one = of(Some(ip("192.0.2.1")));
    for want in [
        Stat::Counter(stat::DUPLICATE_ANNOUNCEMENTS, 1),
        Stat::Gauge(stat::ADJ_RIB_IN, 3),
        Stat::FamilyGauge(stat::ADJ_RIB_IN_FAMILY, V4, 3),
        Stat::Counter(stat::TREATED_AS_WITHDRAW, 1),
        Stat::Counter(stat::PREFIXES_TREATED_AS_WITHDRAW, 2),
    ] {
        assert!(one.contains(&want), "{want:?} in {one:?}");
    }
}

/// RFC 9069 §5.2: the fabricated OPEN has the capabilities the routes need.
#[test]
fn the_loc_rib_comes_up_with_an_open_of_our_own() {
    let feed = Feed::new(Asn(4_200_000_001), RouterId::new(0xc000_02fe).unwrap());
    let Ok(Some((Message::PeerUp(head, session, info), _))) = parse(&feed.me_up) else {
        panic!("no peer up");
    };
    assert_matches!(head.peer, Peer::LocRib { asn, .. } if asn == Asn(4_200_000_001));
    assert_eq!(session.sent_open, session.received_open);
    assert_eq!(info.last().map(|(_, s)| s.as_str()), Some("global"));
    let open = OpenMessage::decode(&session.sent_open[19..]).unwrap();
    assert_eq!(open.asn(), Asn(4_200_000_001));
    for f in FAMILIES {
        assert!(open.capabilities.contains(&Capability::Multiprotocol(f)));
    }
}
