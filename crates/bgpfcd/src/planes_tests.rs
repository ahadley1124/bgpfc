//! Tables and pipes with the threads that there are for them, and without a kernel to write to:
//! what each table has, and what it has after a reload. What they do beside BIRD with the same
//! file is in `interop/tests/bird_config.rs`.

use std::time::Instant;

use bgpfc_rib::nexthop::{KernelChange, KernelRoute, KernelTable, KernelUpdate, Via};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::types::{Asn, HoldTime, RouterId};
use bgpfc_wire::update::{PeerKind, UpdateMessage};

use super::*;
use crate::messages::Which;

const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

fn config(pipe: &str, more: &str) -> Config {
    let text = format!(
        "router id 192.0.2.254; ipv4 table up; {more}
         protocol device {{ }}
         protocol static s {{ ipv4; route 203.0.113.0/24 blackhole; }}
         protocol pipe p {{ table up; peer table master4; {pipe} }}
         protocol bgp a {{ local as 65000; neighbor 192.0.2.1 as 65001;
           ipv4 {{ table up; import where net.len < 25; export all; }}; }}
         protocol bgp b {{ local as 65000; neighbor 192.0.2.2 as 65002;
           ipv4 {{ import all; export all; }}; }}"
    );
    bgpfc_config::parse_str("t.conf", &text).unwrap_or_else(|e| panic!("{e}"))
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn up(peer: &str, peer_as: u32) -> RibMsg {
    let session = bgpfc_fsm::Session {
        signed_send: bgpfc_wire::bgpsec::SignedFamilies::NONE,
        signed_receive: bgpfc_wire::bgpsec::SignedFamilies::NONE,
        filters_send: Vec::new(),
        filters_receive: Vec::new(),
        peer_as: Asn(peer_as),
        peer_router_id: RouterId::new(peer_as).unwrap(),
        peer: PeerKind::External,
        hold_time: HoldTime::new(90).unwrap(),
        keepalive_time: Duration::from_secs(30),
        four_octet_as: true,
        extended_messages: false,
        route_refresh: bgpfc_fsm::RouteRefresh::Unsupported,
        families: vec![V4],
        receive_families: vec![V4],
        extended_next_hop_receive: Vec::new(),
        extended_next_hop_send: Vec::new(),
        add_path_receive: Vec::new(),
        add_path_send: Vec::new(),
        role: None,
        restart: None,
        peer_capabilities: Vec::new(),
    };
    RibMsg::PeerUp {
        peer: ip(peer),
        local_addr: ip("192.0.2.254"),
        session: Box::new(session),
        settings: Box::default(),
        transport: Box::new(bmp::transport()),
        joint: Arc::default(),
    }
}

fn routes(peer: &str, peer_as: u32, prefixes: &[&str]) -> RibMsg {
    let message = UpdateMessage {
        nlri: prefixes.iter().map(|p| p.parse().unwrap()).collect(),
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::sequence(&[Asn(peer_as)])),
            PathAttribute::NextHop(peer.parse().unwrap()),
        ],
        ..UpdateMessage::default()
    };
    RibMsg::Update {
        peer: ip(peer),
        common: None,
        update: Arc::new(DecodedUpdate {
            message,
            ..DecodedUpdate::default()
        }),
        #[cfg(feature = "profiling")]
        started: None,
        #[cfg(feature = "profiling")]
        counts: true,
    }
}

/// The threads of a configuration.
struct Threads {
    main: SyncSender<RibMsg>,
    planes: Planes,
    peers: PeerTable,
    config: Config,
}

/// Both neighbors are on a network of ours.
fn kernel(rib: &mut Rib) {
    let connected = KernelRoute {
        is_shared: false,
        prefix: "192.0.2.0/24".parse().unwrap(),
        metric: 0,
        via: Via::Unicast {
            gateway: None,
            oif: 2,
            onlink: false,
            labels: bgpfc_wire::encap::Stack::default(),
        },
        protocol: 2,
    };
    let update = KernelUpdate::Changes(vec![KernelChange::Route(connected)]);
    rib.kernel_table(KernelTable::Own, update, Instant::now(), &mut Vec::new());
}

impl Threads {
    fn start(config: Config) -> Threads {
        let peers = PeerTable::default();
        let mut planes = Planes::open(&config).unwrap();
        planes.start(&peers, kernel).unwrap();
        let mut rib = wiring::rib(&config, Box::new(engine(&config).unwrap()));
        kernel(&mut rib);
        let (main, rx) = sync_channel(RIB_QUEUE);
        let mut settings = wiring::rib_settings(&config);
        settings.roads = planes.roads(&config, &main);
        let fib = crate::fib_of(&config, &Arc::default()).unwrap().0;
        rib::spawn(
            rib,
            settings,
            rx,
            Arc::clone(&peers),
            fib,
            Arc::default(),
            bmp::Feed::new(wiring::ases(&config), config.router_id),
        );
        main.send(planes.links()).unwrap();
        let own = RibMsg::SetOrigination(Box::new(wiring::origination(&config)));
        main.send(own).unwrap();
        Threads {
            main,
            planes,
            peers,
            config,
        }
    }

    /// Have `new` run, as the coordinator does; the neighbors whose sessions start again for it.
    fn reload(&mut self, new: Config) -> Vec<IpAddr> {
        let next = self.planes.next(&self.config, &new).unwrap();
        let diff = ConfigDiff::between(&self.config, &new);
        let moved = self.planes.moved(&self.config, &new, &next);
        let policies = crate::messages::NewPolicies(vec![Box::new(engine(&new).unwrap())], None);
        let set = RibMsg::SetPolicies {
            policies: Box::new(policies),
            reimport: diff.import_changed.clone(),
            reexport: diff.export_changed.clone(),
        };
        self.main.send(set).unwrap();
        let labelers = RibMsg::SetLabelers(wiring::labelers(&new));
        self.main.send(labelers).unwrap();
        self.main.send(RibMsg::SetHere(reach(&new))).unwrap();
        let peers = Arc::clone(&self.peers);
        let done = (self.planes).follow(next, false, &self.main, |p| p.start(&peers, kernel));
        done.unwrap();
        self.planes.cross(&self.main, (&self.config, &new));
        let of = |c: &Config| reach(c).unwrap_or_default();
        let again = fed((&self.config, &of(&self.config)), (&new, &of(&new)), &diff);
        self.main.send(RibMsg::FeedAgain(0, again)).unwrap();
        self.config = new;
        moved
    }

    /// The routes of a table, each with who it is from, once they are `want`.
    #[track_caller]
    fn has(&self, plane: usize, want: &[(&str, &str)]) {
        self.has_of(V4, plane, want);
    }

    /// The same of `family`.
    #[track_caller]
    fn has_of(&self, family: AddressFamily, plane: usize, want: &[(&str, &str)]) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let (tx, rx) = sync_channel(1);
            let query = RibQuery::Routes {
                family,
                prefix: None,
                after: None,
                which: Which::Every,
            };
            let msg = RibMsg::Query(Box::new(query), tx);
            let msg = match plane {
                0 => msg,
                n => RibMsg::Plane(n, Box::new(msg)),
            };
            self.main.send(msg).unwrap();
            let RibReply::Routes(all) = rx.recv().unwrap() else {
                panic!("another answer")
            };
            let net = |r: &crate::messages::RouteReport| {
                let named = r.name.as_ref();
                let named = named.and_then(|(f, key)| bgpfc_policy::bird::labels::net(*f, key));
                named.map_or_else(|| r.prefix.to_string(), |n| n.to_string())
            };
            let all = all.iter().map(|r| (net(r), r.peer.to_string()));
            let mut all: Vec<_> = all.collect();
            all.sort();
            let mut want = want.to_vec();
            want.sort_unstable();
            let is_it = all
                .iter()
                .map(|(a, b)| (a.as_str(), b.as_str()))
                .eq(want.iter().copied());
            if is_it {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{plane}: {all:?} and not {want:?}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

const OWN: (&str, &str) = ("203.0.113.0/24", "0.0.0.1");
const B: (&str, &str) = ("198.51.100.0/24", "192.0.2.2");
const A8: (&str, &str) = ("10.0.0.0/8", "192.0.2.1");
const A24: (&str, &str) = ("198.51.100.0/24", "192.0.2.1");

#[test]
fn a_pipe_has_one_table_feed_another() {
    let all = "export all; import none;";
    let mut t = Threads::start(config(all, ""));
    for msg in [
        up("192.0.2.1", 65001),
        up("192.0.2.2", 65002),
        routes("192.0.2.1", 65001, &[A8.0, A24.0, "100.64.0.0/25"]),
        routes("192.0.2.2", 65002, &[B.0]),
    ] {
        t.main.send(msg).unwrap();
    }
    // Each has what its filter leaves, and nothing goes the other way.
    t.has(1, &[A8, A24]);
    t.has(0, &[A8, A24, B, OWN]);
    // What a changed filter of the pipe lets through comes from the table, as nobody else can be
    // asked: the neighbors have no route refresh.
    let none = config("export where net.len < 10; import none;", "");
    assert_eq!(t.reload(none), Vec::<IpAddr>::new());
    t.has(0, &[A8, B, OWN]);
    t.reload(config(all, ""));
    t.has(0, &[A8, A24, B, OWN]);
    // The other way as well.
    t.reload(config("export none; import where source = RTS_STATIC;", ""));
    t.has(0, &[B, OWN]);
    t.has(1, &[A8, A24, OWN]);
    // One that is gone, and then there again.
    t.reload(config("disabled;", ""));
    t.has(0, &[B, OWN]);
    t.has(1, &[A8, A24]);
    t.reload(config("import all; export all;", ""));
    t.has(0, &[A8, A24, B, OWN]);
    t.has(1, &[A8, A24, B, OWN]);
    // A session that ends is one of all tables.
    let down = RibMsg::PeerDown {
        peer: ip("192.0.2.1"),
        retain: None,
        why: bgpfc_bmp::Down::RemoteClosed,
    };
    t.main.send(down).unwrap();
    t.has(0, &[B, OWN]);
    t.has(1, &[B, OWN]);
}

#[test]
fn tables_come_and_go_with_a_reload() {
    let pipe = "export all; import none;";
    let mut t = Threads::start(config(pipe, ""));
    t.main.send(up("192.0.2.1", 65001)).unwrap();
    t.main.send(up("192.0.2.2", 65002)).unwrap();
    t.main.send(routes("192.0.2.1", 65001, &[A8.0])).unwrap();
    t.main.send(routes("192.0.2.2", 65002, &[B.0])).unwrap();
    let more = "ipv4 table third; protocol pipe q { table master4; peer table third; \
                export all; import none; }";
    // It has the routes of sessions that came up long before.
    assert_eq!(t.reload(config(pipe, more)), Vec::<IpAddr>::new());
    t.has(2, &[A8, B, OWN]);
    assert_eq!(t.planes.tables().len(), 2);
    t.reload(config(pipe, ""));
    t.has(2, &[]);
    t.has(0, &[A8, B, OWN]);
    // Another table for a neighbor starts its session again.
    let text = more.to_owned()
        + " protocol bgp c { local as 65000; neighbor 192.0.2.3 as 65003; \
                ipv4 { table third; import all; export all; }; }";
    assert_eq!(t.reload(config(pipe, &text)), Vec::<IpAddr>::new());
    let text = text.replace("ipv4 { table third;", "ipv4 { table up;");
    assert_eq!(t.reload(config(pipe, &text)), [ip("192.0.2.3")]);
}

/// A new table of a VRF that is not there is found out before anything has changed.
#[test]
fn a_table_whose_vrf_is_missing_changes_nothing() {
    let pipe = "export all; import none;";
    let t = Threads::start(config(pipe, ""));
    let text = "ipv4 table third; protocol bgp c { vrf \"none-such\"; local as 65000; \
                neighbor 192.0.2.3 as 65003; ipv4 { table third; import all; export all; }; }";
    let new = config(pipe, text);
    let why = t.planes.next(&t.config, &new).err().unwrap();
    assert!(why.contains("none-such"), "{why}");
}

/// A table that the file has no protocol for any more has none of the networks either that a
/// `direct` protocol takes for another.
#[test]
fn a_table_that_is_gone_has_no_networks() {
    let direct = "protocol direct { ipv4; }";
    let pipe = "export all; import all;";
    let old = config(pipe, direct);
    let its = |c: &Config| c.bird.as_ref().unwrap().directs.len();
    let plane = &old.bird.as_ref().unwrap().planes[0].1;
    assert_eq!((its(&old), its(plane)), (1, 1));
    let mut new = config(pipe, direct);
    new.bird.as_mut().unwrap().planes.clear();
    assert_eq!((its(&new), its(&emptied(plane, &new))), (1, 0));
}

/// What OSPF, RIP and Babel have found goes through the changed filters of their protocols into
/// every table.
#[test]
fn filters_of_an_igp_change_what_a_pipe_hands_on() {
    let ospf = bgpfc_policy::OfOspf {
        kind: 0,
        cost: 1,
        external: 0,
        tag: 0,
        router: std::net::Ipv4Addr::new(192, 0, 2, 9),
    };
    let rip = bgpfc_policy::OfRip {
        metric: 1,
        tag: 0,
        from: None,
    };
    let babel = bgpfc_policy::OfBabel {
        metric: 1,
        router: 9,
        seqno: 1,
        from: "fe80::9".parse().unwrap(),
    };
    for (kind, on, own) in [
        ("ospf v2", "area 0 { interface \"x\"; }", ospf.kept()),
        ("rip", "interface \"x\"", rip.kept()),
        (
            "babel",
            "interface \"x\"",
            bgpfc_policy::OfBabel::kept(Some(&babel)),
        ),
    ] {
        filters_change(kind, on, &own);
    }
}

#[track_caller]
fn filters_change(kind: &str, on: &str, own: &[(u32, Box<[u8]>)]) {
    let with = |kept: &str| {
        let text = format!("protocol {kind} f {{ ipv4 {{ import where net = {kept}; }}; {on}; }}");
        config("import all; export none;", &text)
    };
    let mut t = Threads::start(with(A8.0));
    let (tx, _rx) = std::sync::mpsc::channel();
    let tell = |t: &Threads| {
        let names = crate::igpd::protocols(&t.config);
        let msg = IgpMsg::Protocols(names, tx.clone());
        t.main.send(RibMsg::Igp(msg)).unwrap();
    };
    tell(&t);
    let route = |prefix: &str| {
        let route = Learned {
            ways: vec![(Some(ip("192.0.2.9")), 2, 1)],
            cost: 1,
            rank: 1,
            own: own.to_vec(),
        };
        ("f".to_owned(), prefix.parse().unwrap(), Some(route))
    };
    let found = IgpMsg::Found(vec![route(A8.0), route(A24.0)]);
    t.main.send(RibMsg::Igp(found)).unwrap();
    let learned = bgpfc_rib::LocalSource::Learned.addr().to_string();
    t.has(0, &[(A8.0, &learned), OWN]);
    t.has(1, &[(A8.0, &learned), OWN]);
    tell(&t);
    t.reload(with(A24.0));
    t.has(1, &[(A24.0, &learned), OWN]);
}

#[test]
fn a_session_has_the_families_of_its_tables() {
    let c = config("export all; import none;", "");
    let main = reach(&c);
    let plane = Some(reach_of_plane(&c.bird.as_ref().unwrap().planes[0].1));
    let (a, b) = (ip("192.0.2.1"), ip("192.0.2.2"));
    assert!(!sends(&main, a, V4) && sends(&plane, a, V4));
    assert!(sends(&main, b, V4) && !sends(&plane, b, V4));
    // Everything without other tables.
    assert!(sends(&None, a, V4));
    let RibMsg::Update { update, .. } = routes("192.0.2.1", 65001, &[A8.0]) else {
        unreachable!()
    };
    assert!(takes(&main, a, &update) && takes(&plane, a, &update));
    assert!(takes(&main, b, &update) && !takes(&plane, b, &update));
    let RibMsg::PeerUp { session, .. } = up("192.0.2.1", 65001) else {
        unreachable!()
    };
    let mut info = rib::peer_info(a, a, &session, Duration::ZERO);
    // What its filter rejects is held where its table is.
    info.options.rejected = Rejected::Held;
    let mut own = info.clone();
    restrict(&mut own, &plane);
    assert_eq!(
        (own.families, own.options.rejected),
        (vec![V4], Rejected::Held)
    );
    restrict(&mut info, &main);
    assert_eq!((info.families, info.receive_families), (vec![], vec![V4]));
    assert_eq!(info.options.rejected, Rejected::Dropped);
}

/// Two VRFs with a VPN each.
const VPNS: &str = "router id 192.0.2.254; ipv4 table one; ipv4 table two; vpn4 table vpns;
    mpls table labels; mpls domain d; MORE
    protocol device { }
    protocol static s { ipv4 { table one; }; route 203.0.113.0/24 blackhole; }
    protocol bgp a { local as 65000; neighbor 192.0.2.1 as 65001;
      ipv4 { table one; import all; export all; }; }
    protocol l3vpn first { ipv4 { table one; }; vpn4; mpls; rd 65000:1; ONE }
    protocol l3vpn second { ipv4 { table two; }; vpn4; mpls; rd 65000:2; TWO }";

fn parsed(text: &str, more: &str, [one, two]: [&str; 2]) -> Config {
    let text = text
        .replace("MORE", more)
        .replace("ONE", one)
        .replace("TWO", two);
    bgpfc_config::parse_str("t.conf", &text).unwrap_or_else(|e| panic!("{e}"))
}

fn vpns(more: &str, targets: [&str; 2]) -> Config {
    parsed(VPNS, more, targets)
}

#[test]
fn routes_cross_between_vrfs() {
    const VPN: AddressFamily = AddressFamily::IPV4_VPN;
    const CROSSED: &str = "0.0.0.5";
    let first = "route target (rt, 65000, 1);";
    let second = "import target [(rt, 65000, 1..2)]; export target (rt, 65000, 2);";
    let mut t = Threads::start(vpns("", [first, second]));
    t.main.send(up("192.0.2.1", 65001)).unwrap();
    t.main.send(routes("192.0.2.1", 65001, &[A8.0])).unwrap();
    let there = [
        ("65000:1 10.0.0.0/8", CROSSED),
        ("65000:1 203.0.113.0/24", CROSSED),
    ];
    let both = [(A8.0, CROSSED), (OWN.0, CROSSED)];
    // The first of them is with that of the VPNs, and the other has threads of its own.
    t.has(0, &[A8, OWN]);
    t.has_of(VPN, 0, &there);
    // It does not come back to where it is from.
    t.has(1, &both);
    // Each has a label, and there is a route to that.
    let labels = [("1000", "0.0.0.6"), ("1001", "0.0.0.6")];
    t.has_of(AddressFamily::LABELS, 0, &labels);
    // What is not among its targets goes, and with these comes again.
    t.reload(vpns("", [first, "route target (rt, 65000, 2);"]));
    t.has(1, &[]);
    t.has_of(VPN, 0, &there);
    t.reload(vpns("", [first, second]));
    t.has(1, &both);
    // What the filters of either channel leave.
    let filtered = |into: &str, from: &str| {
        let text = format!("ipv4 {{ table two; {into} }}; vpn4 {{ {from} }};");
        let c = VPNS.replace("ipv4 { table two; }; vpn4;", &text);
        assert_ne!(c, VPNS);
        parsed(&c, "", [first, second])
    };
    t.reload(filtered("import where net.len > 8;", ""));
    t.has(1, &both[1..]);
    t.reload(filtered("", "export where net.len < 9;"));
    t.has(1, &both[..1]);
    t.reload(filtered("import all;", "export all;"));
    t.has(1, &both);
    t.has_of(VPN, 0, &there);
    // The places of the protocols in the file change, and nothing else.
    t.reload(vpns(
        "protocol direct { ipv4 { table one; }; }",
        [first, second],
    ));
    t.has_of(VPN, 0, &there);
    t.has(1, &both);
    t.has_of(AddressFamily::LABELS, 0, &labels);
    // The session is that of the table that it is with, and what it had goes everywhere.
    let down = RibMsg::PeerDown {
        peer: ip("192.0.2.1"),
        retain: None,
        why: bgpfc_bmp::Down::RemoteClosed,
    };
    t.main.send(down).unwrap();
    t.has(1, &both[1..]);
    t.has_of(VPN, 0, &there[1..]);
    // A protocol that is no longer there takes its routes with it.
    t.reload(vpns(
        "protocol direct { ipv4 { table one; }; }",
        ["disabled; route target (rt, 65000, 1);", second],
    ));
    t.has(1, &[]);
    t.has_of(VPN, 0, &[]);
    t.has_of(AddressFamily::LABELS, 0, &[]);
}

/// The settings of a session may differ for a table behind a pipe where they do not for the
/// neighbor's own: as the session goes on, its routes are judged again there too.
#[test]
fn a_table_behind_a_pipe_waits_for_no_session_that_goes_on() {
    let of = |channel: &str| {
        let text = format!(
            "router id 192.0.2.254; ipv4 table up; protocol device {{ }}
             protocol pipe p {{ table master4; peer table up; import none;
               export where preference = 100; }}
             protocol bgp a {{ local as 65000; neighbor 192.0.2.1 as 65001;
               ipv4 {{ {channel} import all; export all; }}; }}"
        );
        bgpfc_config::parse_str("t.conf", &text).unwrap_or_else(|e| panic!("{e}"))
    };
    let (other, table) = ("import keep filtered; preference 90;", "import table;");
    assert_eq!(
        ConfigDiff::between(&of(other), &of(table)).reset,
        Vec::<IpAddr>::new()
    );
    let mut t = Threads::start(of(other));
    t.main.send(up("192.0.2.1", 65001)).unwrap();
    t.main.send(routes("192.0.2.1", 65001, &[A8.0])).unwrap();
    t.has(0, &[A8]);
    t.has(1, &[]);
    assert_eq!(t.reload(of(table)), Vec::<IpAddr>::new());
    t.has(1, &[A8]);
    t.reload(of(other));
    t.has(1, &[]);
    t.has(0, &[A8]);
}
