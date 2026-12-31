use std::assert_matches;
use std::num::NonZeroU32;

use bgpfc_bfd::{Flags, Packet};

use super::*;
use crate::peer::PeerHandle;

const OURS: &str = "127.0.0.1";
const THEIRS: &str = "127.0.0.2";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn config(neighbor: &str) -> Config {
    let text = format!(
        "router-id 192.0.2.254;\nlocal-as 65000;\n\
         policy A {{ term t {{ action accept; }} }}\n\
         neighbor {THEIRS} {{ remote-as 65001; import A; export A; {neighbor} }}\n"
    );
    bgpfc_config::parse_str("test.conf", &text).unwrap()
}

fn settings(neighbor: &str) -> AllSettings {
    let config = config(neighbor);
    super::settings(&config.neighbors, &load(&config).unwrap())
}

/// The service, not running, and the handle of its one neighbor.
fn service(neighbor: &str) -> (Service, PeerHandle) {
    let (peer_tx, _) = sync_channel(4);
    let handle = PeerHandle::on(ip(THEIRS), peer_tx);
    let peers = PeerTable::default();
    peers.write().unwrap().insert(ip(THEIRS), handle.clone());
    let (tx, _) = sync_channel(4);
    let service = Service {
        settings: settings(neighbor),
        locals: HashMap::new(),
        table: Table::default(),
        device: None,
        senders: HashMap::new(),
        receivers: HashMap::new(),
        idle: HashMap::new(),
        retry_at: None,
        peers,
        others: BTreeMap::new(),
        strangers: Arc::default(),
        alive: None,
        told: Vec::new(),
        tx,
    };
    (service, handle)
}

impl Service {
    fn up(&mut self) {
        self.message(Msg::Established {
            peer: ip(THEIRS),
            local: ip(OURS),
        });
    }

    /// A packet of the neighbor's, in `state`, to the session `ours`.
    fn hears(&mut self, state: State, ours: Option<NonZeroU32>) {
        let (path, _) = self.path(ip(THEIRS)).unwrap();
        let packet = Packet {
            diag: Diag::None,
            state,
            flags: Flags::default(),
            multiplier: NonZeroU8::new(3).unwrap(),
            my_discr: NonZeroU32::new(7).unwrap(),
            your_discr: ours,
            desired_min_tx: 50_000,
            required_min_rx: 50_000,
            required_min_echo_rx: 0,
        };
        self.message(Msg::Arrived {
            path,
            ttl: Some(255),
            payload: packet.encode(),
        });
    }

    /// Bring the session up from Down; our discriminator, as the neighbor
    /// learns it from our packets.
    fn comes_up(&mut self) -> Option<NonZeroU32> {
        assert_eq!(self.state(), Some(State::Down));
        let sent = self.table.expire(Instant::now() + Duration::from_secs(2));
        let ours = sent.iter().find_map(|o| match o {
            Output::Send(path, octets) if path.remote == ip(THEIRS) => {
                Some(Packet::decode(octets).unwrap().0.my_discr)
            }
            _ => None,
        });
        assert!(ours.is_some());
        self.hears(State::Down, None);
        assert_eq!(self.state(), Some(State::Init));
        self.hears(State::Up, ours);
        assert_eq!(self.state(), Some(State::Up));
        ours
    }

    fn state(&self) -> Option<State> {
        let now = Instant::now();
        let (report, _) = self.report(ip(THEIRS), now)?.session?;
        Some(report.state)
    }
}

#[test]
fn the_settings_follow_the_configuration() {
    assert_eq!(settings("")[&ip(THEIRS)], None);
    assert_eq!(settings("bfd no;")[&ip(THEIRS)], None);
    let one = |n: &str| settings(n)[&ip(THEIRS)].clone().unwrap();
    let s = one("bfd yes;");
    assert_eq!(
        (s.params.min_tx.get(), s.params.min_rx.get()),
        (300_000, 300_000)
    );
    assert_eq!(s.params.multiplier.get(), 3);
    assert_eq!((s.params.auth, s.multihop), (None, false));
    assert!(one("multihop 4; bfd yes;").multihop);
    assert!(!one("multihop 4; bfd { multihop no; }").multihop);
}

#[test]
fn a_key_is_read_and_a_bad_one_stops_the_load() {
    let dir = std::env::temp_dir().join(format!("bgpfcd-bfd-key-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("key");
    let load_it = |content: &str| {
        std::fs::write(&file, content).unwrap();
        load(&config(&format!(
            "bfd {{ password-file {}; password-id 9; }}",
            file.display()
        )))
    };
    let auth = load_it("secret\n").unwrap()[&bgpfc_wire::prefix::Prefix::host(ip(THEIRS))]
        .clone()
        .unwrap()
        .params
        .auth
        .unwrap();
    assert_eq!(
        (auth.keys, auth.meticulous),
        (vec![Key::new(Method::Sha1, 9, b"secret").unwrap()], true)
    );
    let e = load_it("123456789012345678901\n").unwrap_err();
    assert!(e.ends_with("it has more than 20 octets"), "{e}");
    let e = load_it("").unwrap_err();
    assert!(e.ends_with("it is empty"), "{e}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// RFC 5882 §3.2, §4.2 and §10.2.
#[test]
fn a_session_begins_with_bgp_and_its_failure_reaches_the_peer_thread() {
    let (mut s, handle) = service("bfd { interval 50; }");
    assert_eq!(s.state(), None);
    s.up();
    s.comes_up();
    assert_eq!(handle.path_failure(), None);
    // Another BGP session from the same address leaves it alone.
    s.up();
    assert_eq!(s.state(), Some(State::Up));
    // Three intervals of 50 ms with no packet.
    let out = s.table.expire(Instant::now() + Duration::from_millis(200));
    s.act(out);
    assert_eq!(s.state(), Some(State::Down));
    assert_eq!(
        handle.path_failure().as_deref(),
        Some("control detection time expired")
    );
}

/// RFC 5882 §4.2: "`AdminDown`" is no failure, and a neighbor that ends its
/// session on purpose keeps the BGP session.
#[test]
fn a_neighbor_that_turns_bfd_off_keeps_its_bgp_session() {
    let (mut s, handle) = service("bfd yes;");
    s.up();
    let ours = s.comes_up();
    s.hears(State::AdminDown, ours);
    assert_eq!(s.state(), Some(State::Down));
    assert_eq!(handle.path_failure(), None);
}

#[test]
fn a_reload_starts_changes_and_ends_the_session() {
    let (mut s, handle) = service("");
    s.up();
    assert_eq!(s.report(ip(THEIRS), Instant::now()), None);
    // `bfd yes` under a BGP session that is up.
    s.message(Msg::Settings(settings("bfd yes;")));
    s.comes_up();
    // Other timers change the session it is.
    s.message(Msg::Settings(settings("bfd { interval 1000; }")));
    assert_eq!(s.state(), Some(State::Up));
    // Multihop packets are of another session.
    s.message(Msg::Settings(settings("bfd { multihop yes; }")));
    assert_eq!(s.state(), Some(State::Down));
    s.message(Msg::Settings(settings("bfd no;")));
    assert_eq!(s.report(ip(THEIRS), Instant::now()), None);
    // None of which is a failure.
    assert_eq!(handle.path_failure(), None);
    // The address outlives `bfd`, not the neighbor.
    assert_eq!(s.locals.len(), 1);
    s.message(Msg::Settings(AllSettings::new()));
    assert!(s.locals.is_empty());
}

#[test]
fn a_session_sends_from_a_port_of_its_own_in_the_range_of_rfc_5881() {
    let one = open_sender(ip(OURS), None).unwrap();
    let other = open_sender(ip(OURS), None).unwrap();
    let port = |s: &UdpSocket| s.local_addr().unwrap().port();
    assert!(SOURCE_PORTS.contains(&port(&one)) && SOURCE_PORTS.contains(&port(&other)));
    assert_ne!(port(&one), port(&other));
}

#[test]
fn a_socket_that_cannot_be_opened_is_reported_and_tried_again() {
    let (mut s, _) = service("bfd yes;");
    // An address this host does not have.
    s.message(Msg::Established {
        peer: ip(THEIRS),
        local: ip("192.0.2.99"),
    });
    let due = Instant::now() + Duration::from_secs(5);
    let out = s.table.expire(due);
    assert_matches!(out[..], [Output::Send(..), ..]);
    s.act(out);
    let report = s.report(ip(THEIRS), due).unwrap();
    assert!(report.error.is_some(), "{report:?}");
}

/// RFC 5882 §4.4, §10.1: OSPF has a session with a neighbor of its own, or shares that of BGP,
/// and hears of its failure.
#[test]
fn ospf_has_sessions_of_its_own() {
    let (mut service, _peer) = service("bfd yes;");
    let (to, lost) = std::sync::mpsc::channel();
    let other = |remote: &str| {
        let asked = Asked::Lost {
            protocol: "ospf1".to_owned(),
            neighbor: ip(remote),
            interface: 3,
        };
        Other {
            path: Path {
                local: ip(OURS),
                remote: ip(remote),
                multihop: false,
            },
            params: settings("bfd yes;")[&ip(THEIRS)].clone().unwrap().params,
            on: None,
            tell: Tell::Igp(to.clone(), asked),
        }
    };
    let elsewhere = "192.0.2.77";
    service.message(Msg::Others(
        Part::Igp,
        vec![other(THEIRS), other(elsewhere)],
    ));
    assert_eq!(service.table.paths().count(), 2);
    assert!(service.strangers.read().unwrap().contains(&ip(elsewhere)));
    let (tx, reports) = sync_channel(1);
    service.message(Msg::ReportOthers(tx));
    let reports = reports.recv().unwrap();
    assert_eq!(reports.len(), 2);
    assert!(reports.iter().all(|r| r.2.session.is_some()));
    // One session for both, which OSPF goes on with once BGP wants none.
    service.up();
    assert_eq!(service.table.paths().count(), 2);
    let ours = service.comes_up();
    service.hears(State::Down, ours);
    let Ok(Asked::Lost { neighbor, .. }) = lost.try_recv() else {
        panic!("nobody heard of it");
    };
    assert_eq!(neighbor, ip(THEIRS));
    assert!(lost.try_recv().is_err());
    service.message(Msg::Settings(settings("")));
    assert_eq!(service.table.paths().count(), 2);
    service.message(Msg::Others(Part::Igp, Vec::new()));
    assert_eq!(service.table.paths().count(), 0);
}

/// The RIB hears which routers of static routes answer: when that changes, and again whenever the
/// file is read. Those of the file are apart from those of OSPF.
#[test]
fn static_routes_hear_of_their_routers() {
    let (mut service, _peer) = service("bfd yes;");
    let (to, heard) = channel();
    service.alive = Some(to);
    let params = settings("bfd yes;")[&ip(THEIRS)].clone().unwrap().params;
    let other = |remote: &str, tell| Other {
        path: Path {
            local: ip(OURS),
            remote: ip(remote),
            multihop: false,
        },
        params: params.clone(),
        on: None,
        tell,
    };
    let far = "192.0.2.77";
    let of_file = || {
        let routes = |a: &str| other(a, Tell::Routes(ip(a)));
        vec![
            routes(THEIRS),
            routes(far),
            other("192.0.2.78", Tell::Nobody),
        ]
    };
    service.message(Msg::Others(Part::File, of_file()));
    assert_eq!(heard.try_iter().collect::<Vec<_>>(), [Vec::<IpAddr>::new()]);
    service.message(Msg::Others(Part::Igp, Vec::new()));
    assert_eq!(service.table.paths().count(), 3);
    // The one that BGP wants is the same session.
    service.up();
    let ours = service.comes_up();
    assert_eq!(heard.try_iter().collect::<Vec<_>>(), [vec![ip(THEIRS)]]);
    service.message(Msg::Others(Part::File, of_file()));
    assert_eq!(heard.try_iter().collect::<Vec<_>>(), [vec![ip(THEIRS)]]);
    service.hears(State::Up, ours);
    assert_eq!(heard.try_iter().count(), 0);
    service.hears(State::Down, ours);
    assert_eq!(heard.try_iter().collect::<Vec<_>>(), [Vec::<IpAddr>::new()]);
    // The end is no news.
    let ours = service.comes_up();
    assert!(ours.is_some());
    assert_eq!(heard.try_iter().count(), 1);
    service.message(Msg::Stop(sync_channel(1).0));
    assert_eq!(service.table.paths().count(), 0);
    assert_eq!(heard.try_iter().count(), 0);
}

/// A session that ends and comes back finds its socket as it was; one that stays away has
/// it closed after a while.
#[test]
fn a_socket_waits_for_the_next_session() {
    let (mut service, _peer) = service("");
    let kind = Kind {
        multihop: false,
        ipv6: false,
    };
    let socket = Receiving(Arc::default());
    let stopped = Arc::clone(&socket.0);
    service.receivers.insert(kind, Ok(socket));
    let now = Instant::now();
    service.receive(now);
    assert_eq!(service.retry_at, Some(now + LINGER));
    service.receive(now + LINGER / 2);
    assert_eq!(service.retry_at, Some(now + LINGER));
    assert!(!stopped.load(Ordering::Relaxed));
    service.receive(now + LINGER);
    assert!(stopped.load(Ordering::Relaxed));
    assert_eq!((service.retry_at, service.receivers.len()), (None, 0));
}
