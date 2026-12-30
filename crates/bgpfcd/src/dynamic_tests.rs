use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, sync_channel};

use super::*;
use crate::messages::{FibMsg, RibMsg};

const NEIGHBOR: &str = "remote-as 65001; import A; export A;";

fn config(blocks: &str) -> bgpfc_config::Config {
    let base = "router-id 192.0.2.254; local-as 65000;
         policy A { term t { action accept; } }";
    bgpfc_config::parse_str("t", &format!("{base} {blocks}")).unwrap()
}

/// A coordinator for `blocks`, with a thread for each neighbor and none for
/// the RIB, whose queue and the FIB's are returned.
fn with_coordinator(
    blocks: &str,
    test: impl FnOnce(&mut Coordinator<'_>, &Receiver<RibMsg>, &Receiver<FibMsg>),
) {
    let config = config(blocks);
    let opts = crate::args::parse(&["-c".to_owned(), "unused.conf".to_owned()]).unwrap();
    let (rib_tx, rib_rx) = sync_channel(1024);
    let (fib_tx, fib_rx) = sync_channel(1);
    let table = coordinator::PeerTable::default();
    let mut c = Coordinator {
        signing: Arc::default(),
        opts: &opts,
        joined: crate::Joined(None),
        place: crate::Place(None),
        drains: crate::drain::Drains::new(&config),
        auths: crate::auth::Auths::new(),
        watched: crate::bfd::load(&config).unwrap(),
        bfd: crate::bfd::Bfd::start(
            crate::bfd::AllSettings::new(),
            None,
            (Arc::clone(&table), rib_tx.clone()),
        )
        .unwrap(),
        lookout: crate::lookout::Lookout::default(),
        door: coordinator::Door {
            peers: Arc::clone(&table),
            ranges: Arc::default(),
            coord: sync_channel(1).0,
        },
        dynamic: Past::default(),
        listeners: Vec::new(),
        mrt: crate::mrt::Mrt::start(config.router_id, rib_tx.clone()).unwrap(),
        bmp: crate::bmp::Bmp::new(rib_tx.clone()),
        flows: crate::flowspec::Flows::start(rib_tx.clone()).unwrap(),
        igpd: crate::igpd::Igpd::new(rib_tx.clone(), None).unwrap(),
        rpki: crate::rpki::Rpki::start(&config.rpki, config.router_id, rib_tx.clone()).unwrap(),
        restart: Arc::default(),
        systemd: crate::lifecycle::Systemd::default(),
        inbox: sync_channel(1).0,
        stopping: None,
        history: crate::bird::coordinator::History::new(crate::bird::coordinator::Latest::default()),
        config,
        table,
        planes: crate::planes::Planes::default(),
        rib_tx,
        fib_tx,
    };
    test(&mut c, &rib_rx, &fib_rx);
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The two ends of a connection: the neighbor's, and ours.
fn connection() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    near.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    (near, listener.accept().unwrap().0)
}

/// Whether bgpfcd sent an OPEN; it closed the connection otherwise.
fn is_answered(mut near: TcpStream) -> bool {
    std::io::Read::read(&mut near, &mut [0; 19]).is_ok_and(|n| n > 0)
}

fn known(c: &mut Coordinator<'_>) -> Vec<IpAddr> {
    let mut of_table: Vec<IpAddr> = c.table.read().unwrap().keys().copied().collect();
    let mut of_config: Vec<IpAddr> = c.config.neighbors.iter().map(|n| n.addr).collect();
    of_table.sort_unstable();
    of_config.sort_unstable();
    assert_eq!(of_table, of_config);
    // What BIRD's commands are told, asked for anew each time.
    let (tx, rx) = sync_channel(1);
    c.for_bird(crate::bird::coordinator::Ask::View(tx));
    let view = rx.recv().unwrap();
    let mut told: Vec<IpAddr> = view.config.neighbors.iter().map(|n| n.addr).collect();
    told.sort_unstable();
    assert_eq!(told, of_config);
    of_table
}

#[test]
fn an_address_in_a_range_becomes_a_neighbor_up_to_the_limit() {
    let block = format!(
        "dynamic-neighbors 10.0.0.0/8 {{ {NEIGHBOR} limit 2; maximum-prefix ipv4-unicast 9; }}"
    );
    with_coordinator(&block, |c, rib, _| {
        let now = Instant::now();
        assert!(!c.has_dynamic());
        for (from, answered, there) in [
            ("10.0.0.1", true, 1),
            ("192.0.2.1", false, 1),
            ("10.0.0.2", true, 2),
            ("10.0.0.3", false, 2),
        ] {
            let (near, far) = connection();
            c.welcome(far, ip(from), now);
            assert_eq!(is_answered(near), answered, "{from}");
            assert_eq!(known(c).len(), there, "{from}");
        }
        assert!(c.has_dynamic());
        // A second connection, which came while the first was on its way
        // to the coordinator, goes to the same neighbor.
        let (_near, far) = connection();
        c.welcome(far, ip("10.0.0.1"), now);
        assert_eq!(known(c), [ip("10.0.0.1"), ip("10.0.0.2")]);
        let handle = c.table.read().unwrap()[&ip("10.0.0.1")].clone();
        assert_eq!(handle.range, Some("10.0.0.0/8".parse().unwrap()));
        // The RIB knows what it is held to before its session comes up.
        let limits = rib.try_iter().filter_map(|m| match m {
            RibMsg::AddNeighbor(new) => Some((new.addr, new.prefix_limits[0].max)),
            _ => None,
        });
        let both = [(ip("10.0.0.1"), 9), (ip("10.0.0.2"), 9)];
        assert_eq!(limits.collect::<Vec<_>>(), both);
    });
}

#[test]
fn memory_is_returned_once_many_have_gone() {
    let t = Instant::now();
    let mut gone = LetGo::default();
    gone.add(LetGo::WORTH - 1, t);
    assert!(!gone.is_waiting() && !gone.check(t + 2 * LOOK));
    gone.add(1, t + LOOK);
    assert!(gone.is_waiting());
    assert!(!gone.check(t + LOOK), "too soon");
    assert!(gone.check(t + 2 * LOOK));
    assert!(!gone.is_waiting() && !gone.check(t + 3 * LOOK));
}

/// `docs/config.md`, "Neighbors": what `local-address` refuses makes no
/// neighbor either.
#[test]
fn a_connection_that_is_refused_makes_no_neighbor() {
    let block = format!("dynamic-neighbors 10.0.0.0/8 {{ {NEIGHBOR} local-address 10.9.9.9; }}");
    with_coordinator(&block, |c, _, _| {
        let (near, far) = connection();
        c.welcome(far, ip("10.0.0.1"), Instant::now());
        assert!(!is_answered(near));
        assert_eq!(known(c), Vec::<IpAddr>::new());
    });
}

#[test]
fn a_neighbor_without_a_session_goes_and_may_come_again() {
    let block = format!(
        "dynamic-neighbors 10.0.0.0/8 {{ {NEIGHBOR} }} neighbor 10.0.0.9 {{ {NEIGHBOR} passive yes; }}"
    );
    with_coordinator(&block, |c, rib, _| {
        let now = Instant::now();
        for n in c.config.neighbors.clone() {
            prepare_peer(&c.config, &n, None, &c.rib_tx, &c.table, &c.restart).start();
        }
        for from in ["10.0.0.1", "10.0.0.2"] {
            let (near, far) = connection();
            c.welcome(far, ip(from), now);
            assert!(is_answered(near));
        }
        c.retire(now + Duration::from_secs(30));
        assert_eq!(known(c).len(), 3);
        // Shut down by order, 10.0.0.2 stays; what the file names does too.
        let order = crate::drain::Order {
            neighbor: Some(ip("10.0.0.2")),
            action: crate::drain::Action::Begin {
                wait: Duration::from_secs(600),
                message: None,
            },
        };
        c.drains.order(&order, &c.config, now).unwrap();
        for handle in c.table.read().unwrap().values() {
            handle.set_unused(now + Duration::from_secs(60));
        }
        while rib.try_recv().is_ok() {}
        c.retire(now + Duration::from_secs(61));
        assert_eq!(known(c), [ip("10.0.0.2"), ip("10.0.0.9")]);
        let down = rib.try_iter().find_map(|m| match m {
            RibMsg::PeerDown { peer, .. } => Some(peer),
            _ => None,
        });
        assert_eq!(down, Some(ip("10.0.0.1")));
        let (near, far) = connection();
        c.welcome(far, ip("10.0.0.1"), now);
        assert!(is_answered(near));
        assert_eq!(known(c).len(), 3);
    });
}
