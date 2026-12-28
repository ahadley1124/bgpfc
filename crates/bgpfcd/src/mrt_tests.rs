//! The files, read back with the reader of `bgpfc-mrt`.

use std::io::BufReader;

use bgpfc_mrt::{Record, Records, parse_record};
use bgpfc_rib::{PathAttrs, PeerInfo};
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::keepalive::KEEPALIVE;
use bgpfc_wire::mp::NextHop;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{Asn, PathId};
use bgpfc_wire::update::{PeerKind, UpdateMessage};

use super::*;
use crate::messages::{AdjRibsInRoute, AdjRibsInRow};

/// A directory of a test's own.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("bgpfcd-mrt-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).display().to_string()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// 2026-10-03T00:00:00Z.
const DAY: u64 = 1_790_985_600;

#[test]
fn a_name_tells_the_period() {
    let t = DAY + 12 * 3600 + 34 * 60 + 56;
    assert_eq!(
        expand("/a/%Y%m%d.%H%M%S-100%%", t),
        Path::new("/a/20261003.123456-100%")
    );
    assert_eq!(period_start(at(t), 900), DAY + 12 * 3600 + 30 * 60);
    assert_eq!(period_start(at(t), 86_400), DAY);
    assert_eq!(period_end(DAY, 86_400), at(DAY + 86_400));
    // The last period of a day is short where they do not fit it.
    let last = period_start(at(DAY + 86_399), 50_000);
    assert_eq!(last, DAY + 50_000);
    assert_eq!(period_end(last, 50_000), at(DAY + 86_400));
    assert_eq!(period_start(UNIX_EPOCH - Duration::from_secs(5), 60), 0);
}

fn session() -> Session {
    Session {
        peer_as: Asn(65_001),
        local_as: Asn(65_000),
        peer: "192.0.2.2".parse().unwrap(),
        local: Some("192.0.2.1".parse().unwrap()),
    }
}

const MESSAGE: Message<'static> = Message {
    octets: &KEEPALIVE,
    four_octet_as: true,
    add_path: &[],
};

fn change() -> StateChange {
    StateChange {
        session: session(),
        old: 5,
        new: 6,
    }
}

/// How many messages and changes of state are in `path`.
fn count(path: &str) -> (usize, usize) {
    let mut records = Records::new(BufReader::new(File::open(path).unwrap()));
    let mut n = (0, 0);
    while let Some((kind, subtype, body)) = records.next_record().unwrap() {
        match parse_record(kind, subtype, body).unwrap() {
            Record::Message { octets, .. } => {
                assert_eq!(octets, KEEPALIVE);
                n.0 += 1;
            }
            Record::StateChange(c) => {
                assert_eq!(c, change());
                n.1 += 1;
            }
            r => panic!("{r:?}"),
        }
    }
    n
}

fn start() -> (Mrt, Receiver<RibMsg>) {
    let (rib, asked) = sync_channel(4);
    let id = RouterId::new(0xC000_0201).unwrap();
    (Mrt::start(id, rib).unwrap(), asked)
}

fn updates(name: String) -> Block {
    Block {
        updates: Some(MrtFile {
            name,
            period: 86_400,
        }),
        ..Block::default()
    }
}

#[test]
fn updates_are_written_and_appended_to() {
    let dir = Dir::new("updates");
    let path = dir.file("u");
    for run in 1..=2 {
        let (mrt, _rib) = start();
        let log = mrt.log();
        // Not yet asked for.
        assert!(!log.on());
        log.message(&session(), &MESSAGE);
        mrt.configure(&updates(path.clone()));
        log.state(&change());
        log.message(&session(), &MESSAGE);
        log.message(&session(), &MESSAGE);
        mrt.stop();
        assert_eq!(count(&path), (2 * run, run));
        let r = mrt.report();
        assert_eq!((r.written, r.dropped, r.error), (3, 0, None));
        assert_eq!(r.updates, Some(PathBuf::from(&path)));
        assert_eq!(log.queued.load(Ordering::Relaxed), 0);
    }
}

/// Of some neighbors only the messages are wanted, or only their states: by address, and by range.
#[test]
fn some_neighbors_tell_less() {
    let dir = Dir::new("only");
    let host: Prefix = "192.0.2.2/32".parse().unwrap();
    let range: Prefix = "192.0.2.0/24".parse().unwrap();
    let states = |states| Dumps {
        states,
        messages: !states,
    };
    let of = |name: &str, only: &[(Prefix, Dumps)]| {
        let path = dir.file(name);
        let (mrt, _rib) = start();
        mrt.configure(&Block {
            only: only.to_vec(),
            ..updates(path.clone())
        });
        mrt.log().state(&change());
        mrt.log().message(&session(), &MESSAGE);
        mrt.stop();
        count(&path)
    };
    let (yes, no) = (states(true), states(false));
    assert_eq!(of("a", &[(host, yes)]), (0, 1));
    assert_eq!(of("b", &[(range, no)]), (1, 0));
    assert_eq!(of("c", &[(range, no), (host, yes)]), (0, 1));
    let another = "198.51.100.0/24".parse().unwrap();
    assert_eq!(of("d", &[(another, no)]), (1, 1));
}

/// A reload moves to another file at once, and turns the log off.
#[test]
fn a_changed_block_changes_the_file() {
    let dir = Dir::new("reload");
    let (a, b) = (dir.file("a"), dir.file("b"));
    let (mrt, _rib) = start();
    mrt.configure(&updates(a.clone()));
    mrt.log().state(&change());
    mrt.configure(&updates(b.clone()));
    mrt.log().message(&session(), &MESSAGE);
    mrt.configure(&Block::default());
    mrt.log().message(&session(), &MESSAGE);
    mrt.stop();
    assert_eq!((count(&a), count(&b)), ((0, 1), (1, 0)));
    assert_eq!(mrt.report().updates, None);
}

fn writer(name: String, period: u32) -> (Writer, Arc<Log>) {
    let (log, _) = Log::new();
    let mut w = Writer::new(Arc::clone(&log), Arc::default());
    w.config = Some(MrtFile { name, period });
    (w, log)
}

fn record() -> Vec<u8> {
    let mut r = Vec::new();
    bgpfc_mrt::message(&mut r, UNIX_EPOCH, &session(), &MESSAGE);
    r
}

#[test]
fn each_period_has_its_file() {
    let dir = Dir::new("rotate");
    let (mut w, _) = writer(dir.file("%H%M"), 900);
    for t in [0, 899, 900, 3600] {
        w.record(&record(), at(DAY + t));
    }
    w.flush();
    for (name, n) in [("0000", 2), ("0015", 1), ("0100", 1)] {
        assert_eq!(count(&dir.file(name)), (n, 0), "{name}");
    }
}

/// A file that cannot be opened costs the records that come before it can.
#[test]
fn records_are_lost_while_the_file_cannot_be_opened() {
    let dir = Dir::new("missing");
    let path = dir.file("later/u");
    let (mut w, log) = writer(path.clone(), 900);
    w.record(&record(), at(DAY));
    std::fs::create_dir(dir.0.join("later")).unwrap();
    // Not tried again yet.
    w.record(&record(), at(DAY));
    assert_eq!(log.dropped.load(Ordering::Relaxed), 2);
    let error = w.report.lock().unwrap().error.clone().unwrap();
    assert!(error.starts_with(&path), "{error}");
    w.retry = Some(Instant::now());
    w.record(&record(), at(DAY));
    w.flush();
    assert_eq!(count(&path), (1, 0));
    let r = w.report.lock().unwrap().clone();
    assert_eq!((r.error, r.written), (None, 1));
    assert_eq!(w.told, 2);
}

/// A full disk loses whole records, and no octet of one stays behind.
#[test]
fn a_failed_write_is_counted() {
    let (mut w, log) = writer("/dev/full".to_owned(), 900);
    w.record(&record(), at(DAY));
    w.record(&record(), at(DAY));
    w.flush();
    assert_eq!(log.dropped.load(Ordering::Relaxed), 2);
    let r = w.report.lock().unwrap().clone();
    assert_eq!((r.written, r.updates), (0, None));
    assert!(r.error.unwrap().starts_with("/dev/full: "));
}

/// What waits is bounded, whatever becomes of the writer.
#[test]
fn a_full_queue_loses_records() {
    let (log, entries) = Log::new();
    log.on.store(true, Ordering::Relaxed);
    let len = record().len();
    log.queued.store(QUEUE_BYTES - len, Ordering::Relaxed);
    log.message(&session(), &MESSAGE);
    log.message(&session(), &MESSAGE);
    assert_eq!(log.dropped.load(Ordering::Relaxed), 1);
    assert_eq!(log.queued.load(Ordering::Relaxed), QUEUE_BYTES);
    assert_eq!(entries.try_iter().count(), 1);
}

fn attrs(peer: u8, med: u32) -> Arc<AttrSet> {
    let next_hop = NextHop::Ipv4(std::net::Ipv4Addr::new(192, 0, 2, peer));
    let update = UpdateMessage {
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::MultiExitDisc(med),
        ],
        ..UpdateMessage::default()
    };
    PathAttrs::from_update(&update, next_hop).pack()
}

fn peer(host: u8) -> PeerInfo {
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: std::net::Ipv4Addr::new(192, 0, 2, host).into(),
        local_addr: "192.0.2.1".parse().unwrap(),
        remote_as: Asn(65_001),
        router_id: RouterId::new(2).unwrap(),
        kind: PeerKind::External,
        families: vec![AddressFamily::IPV4_UNICAST],
        receive_families: vec![AddressFamily::IPV4_UNICAST],
        four_octet_as: true,
        extended_messages: true,
        route_refresh: true,
        extended_next_hop: Vec::new(),
        advertisement_interval: Duration::ZERO,
        prefix_limits: Vec::new(),
        add_path_receive: Vec::new(),
        add_path_send: Vec::new(),
        role: None,
        restart: None,
        enhanced_refresh: None,
        reflector: None,
        options: bgpfc_rib::SessionOptions::default(),
    }
}

fn dumper() -> (Dumper, Receiver<RibMsg>) {
    let (rib, asked) = sync_channel(1);
    let d = Dumper {
        router_id: RouterId::new(0xC000_0201).unwrap(),
        rib,
        report: Arc::default(),
        config: None,
        next: None,
    };
    (d, asked)
}

/// A RIB thread that has `rows`, all IPv4, in pages of `PAGE`.
fn serve(asked: Receiver<RibMsg>, rows: Vec<AdjRibsInRow>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        for m in asked {
            let RibMsg::Query(q, reply) = m else {
                panic!("not a query");
            };
            let answer = match *q {
                RibQuery::Sources => RibReply::Sources(vec![peer(2)]),
                RibQuery::AdjRibsIn { family, after } => RibReply::AdjRibsIn(
                    rows.iter()
                        .filter(|(p, _)| p.afi() == family.afi)
                        .filter(|(p, _)| after.is_none_or(|a| *p > a))
                        .take(PAGE)
                        .cloned()
                        .collect(),
                ),
                q => panic!("{q:?}"),
            };
            reply.send(answer).unwrap();
        }
    })
}

#[test]
fn a_table_has_every_route_of_every_page() {
    let dir = Dir::new("table");
    let route = |peer: u8, path_id, received: &Arc<AttrSet>| AdjRibsInRoute {
        peer: std::net::Ipv4Addr::new(192, 0, 2, peer).into(),
        path_id,
        received: Arc::clone(received),
    };
    let shared = attrs(2, 7);
    let prefix = |i: usize| -> Prefix {
        let [_, _, a, b] = u32::try_from(i).unwrap().to_be_bytes();
        format!("10.{a}.{b}.0/24").parse().unwrap()
    };
    let mut rows: Vec<AdjRibsInRow> = (0..PAGE + 5)
        .map(|i| (prefix(i), vec![route(2, None, &shared)]))
        .collect();
    // Two paths, and a neighbor that came up after the index was written.
    rows[1].1 = vec![
        route(2, Some(PathId(1)), &shared),
        route(2, Some(PathId(2)), &attrs(2, 8)),
        route(9, None, &attrs(9, 9)),
    ];
    rows[2].1 = vec![route(9, None, &attrs(9, 9))];
    let (d, asked) = dumper();
    let rib = serve(asked, rows);
    let path = dir.0.join("rib");
    let w = d.dump(&path).unwrap();
    assert_eq!((w.peers, w.prefixes, w.routes), (1, PAGE + 4, PAGE + 5));
    assert_eq!(d.report.lock().unwrap().table.as_ref().unwrap().1, Ok(w));
    drop(d);
    rib.join().unwrap();
    assert!(!partial_name(&path).exists());

    let mut records = Records::new(BufReader::new(File::open(&path).unwrap()));
    let (mut seen, mut ids) = (Vec::new(), Vec::new());
    while let Some((kind, subtype, body)) = records.next_record().unwrap() {
        match parse_record(kind, subtype, body).unwrap() {
            Record::PeerIndex(i) => {
                assert_eq!(i.collector.to_string(), "192.0.2.1");
                assert_eq!(i.peers[0].addr.to_string(), "192.0.2.2");
                assert_eq!(seen.len(), 0);
            }
            Record::Rib(r) => {
                assert_eq!(usize::try_from(r.sequence).unwrap(), seen.len());
                ids.extend(r.entries.iter().filter_map(|e| e.path_id));
                seen.push(r.prefix);
            }
            r => panic!("{r:?}"),
        }
    }
    let expected: Vec<Prefix> = (0..PAGE + 5).filter(|i| *i != 2).map(prefix).collect();
    assert_eq!(seen, expected);
    assert_eq!(ids, [PathId(1), PathId(2)]);
}

#[test]
fn a_table_that_fails_leaves_the_last_one() {
    let dir = Dir::new("failed");
    let path = dir.0.join("rib");
    std::fs::write(&path, "before").unwrap();
    let (d, asked) = dumper();
    drop(asked);
    assert_eq!(d.dump(&path), Err("the rib thread is gone".to_owned()));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "before");
    assert!(!partial_name(&path).exists());
    let e = d.dump(Path::new("/nowhere/rib")).unwrap_err();
    assert!(e.starts_with("/nowhere/rib.partial: "), "{e}");
}

/// Tables are due when a period starts: not at once, once each, and again
/// though the clock was set back.
#[test]
fn a_table_is_written_when_a_period_starts() {
    let dir = Dir::new("due");
    let (mut d, asked) = dumper();
    let rib = serve(asked, Vec::new());
    d.config = Some(MrtFile {
        name: dir.file("%H%M"),
        period: 600,
    });
    let files = || {
        let mut names: Vec<String> = std::fs::read_dir(&dir.0)
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    d.due(at(DAY + 5));
    d.due(at(DAY + 599));
    assert_eq!(files(), Vec::<String>::new());
    d.due(at(DAY + 600));
    d.due(at(DAY + 601));
    assert_eq!(files(), ["0010"]);
    // Late: the file is of the period it is written in.
    d.due(at(DAY + 1900));
    assert_eq!(files(), ["0010", "0030"]);
    d.due(at(DAY + 1000));
    assert_eq!(d.next, Some(at(DAY + 1200)));
    drop(d);
    rib.join().unwrap();
}
