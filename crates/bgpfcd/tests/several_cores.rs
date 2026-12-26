//! The route table over several cores: the daemon as a process between stub speakers on
//! localhost, with one thread for its table and with several. It has to answer and to tell its
//! neighbors the same, and to mark the beginning and the end of a table once.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use bgpfc_bench::next_hop::connected_next_hop;
use bgpfc_bench::speaker::read_message;
use bgpfc_control::proto::{Request, Response};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::capability::{Capability, GracefulRestart, GracefulRestartFamily};
use bgpfc_wire::header::{MessageType, frame};
use bgpfc_wire::keepalive::KEEPALIVE;
use bgpfc_wire::open::OpenMessage;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::route_refresh::{RefreshSubtype, RouteRefreshMessage};
use bgpfc_wire::types::{AddressFamily, Asn, HoldTime, RestartTime, RouterId};
use bgpfc_wire::update::{DecodeContext, EncodeContext, PeerKind, UpdateMessage};

const V4: AddressFamily = AddressFamily::IPV4_UNICAST;
const TIMEOUT: Duration = Duration::from_secs(30);

/// The daemon, killed when the test ends.
struct Daemon {
    child: Child,
    dir: PathBuf,
}

/// What the neighbors 127.0.0.1, 127.0.0.3 and 127.0.0.4 have besides policies.
const BLOCKS: [&str; 3] = [
    "remote-as 65001; graceful-restart yes;",
    "remote-as 65002; maximum-prefix ipv4-unicast 2000 warn off;",
    "remote-as 65003; graceful-restart yes;",
];

impl Daemon {
    /// Start it with `threads`, pointed at `stubs`.
    fn start(threads: usize, stubs: &[TcpListener]) -> Daemon {
        let name = format!("bgpfcd-cores-{}-{threads}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut text = format!(
            "router-id 192.0.2.1; local-as 65000; threads {threads}; log {{ level info; }}
             control {{ socket {}; }} rpki {{ mode disabled; }}
             policy ANY {{ term all {{ action accept; }} }}\n",
            dir.join("ctl").display()
        );
        for (stub, block) in stubs.iter().zip(BLOCKS) {
            let at = stub.local_addr().unwrap();
            let _ = write!(
                text,
                "neighbor {} {{ port {}; families ipv4-unicast; import ANY; export ANY;
                   advertisement-interval 0; {block} }}\n",
                at.ip(),
                at.port()
            );
        }
        let conf = dir.join("conf");
        for _ in 0..8 {
            let free = TcpListener::bind("127.0.0.2:0").unwrap();
            let port = free.local_addr().unwrap().port();
            drop(free);
            let listen = format!("listen {{ address 127.0.0.2; port {port}; }}\n");
            fs::write(&conf, listen + &text).unwrap();
            let log = fs::File::create(dir.join("log")).unwrap();
            let mut child = Command::new(env!("CARGO_BIN_EXE_bgpfcd"))
                .arg("-c")
                .arg(&conf)
                .stdout(Stdio::null())
                .stderr(log)
                .spawn()
                .unwrap();
            let until = Instant::now() + TIMEOUT;
            while Instant::now() < until && child.try_wait().unwrap().is_none() {
                if dir.join("ctl").exists() {
                    return Daemon { child, dir };
                }
                thread::sleep(Duration::from_millis(20));
            }
            // Another process took the port.
        }
        panic!("the daemon did not start");
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }

    fn ask(&self, command: &str) -> String {
        let mut s = UnixStream::connect(self.dir.join("ctl")).unwrap();
        let words: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
        s.write_all(Request::format(&words).as_bytes()).unwrap();
        let answer = Response::read_from(&mut BufReader::new(s)).unwrap();
        assert_eq!(answer.status, Ok(()), "{command}: {:?}", answer.lines);
        answer.lines.join("\n")
    }

    fn wait_for(&self, command: &str, done: impl Fn(&str) -> bool) {
        let until = Instant::now() + TIMEOUT;
        loop {
            let answer = self.ask(command);
            if done(&answer) {
                return;
            }
            assert!(
                Instant::now() < until,
                "{command}: {answer}\n{}",
                self.log()
            );
            thread::sleep(Duration::from_millis(30));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// What a neighbor is told, in the order it comes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Told {
    Routes,
    EndOfRib,
    Refresh(RefreshSubtype),
}

struct Stub {
    stream: TcpStream,
    /// The routes it has from the daemon, by the AS each came from.
    routes: BTreeMap<Prefix, u32>,
    told: Vec<Told>,
}

impl Stub {
    fn accept(listener: &TcpListener, asn: u32) -> Stub {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        let restart = GracefulRestart {
            restarting: false,
            notification: false,
            restart_time: RestartTime::new(120).unwrap(),
            families: vec![GracefulRestartFamily {
                family: V4,
                forwarding: false,
            }],
        };
        let open = OpenMessage::new(
            Asn(asn),
            HoldTime::new(90).unwrap(),
            RouterId::new(0xc000_0200 + asn % 100).unwrap(),
            vec![
                Capability::Multiprotocol(V4),
                Capability::RouteRefresh,
                Capability::EnhancedRouteRefresh,
                Capability::GracefulRestart(restart),
            ],
        );
        let open = frame(MessageType::Open, &open.encode().unwrap()).unwrap();
        stream.write_all(&open).unwrap();
        stream.write_all(&KEEPALIVE).unwrap();
        let (kind, _) = read_message(&mut stream, false).unwrap();
        assert_eq!(kind, MessageType::Open);
        Stub {
            stream,
            routes: BTreeMap::new(),
            told: Vec::new(),
        }
    }

    fn send(&mut self, message: &UpdateMessage) {
        let to = EncodeContext {
            four_octet_as: true,
            extended_next_hop: false,
            add_path: bgpfc_wire::update::AddPathFamilies::NONE,
        };
        let body = message.encode(&to).unwrap();
        let framed = frame(MessageType::Update, &body).unwrap();
        self.stream.write_all(&framed).unwrap();
    }

    fn announce(&mut self, prefixes: &[Prefix], path: &[u32]) {
        let path: Vec<Asn> = path.iter().map(|a| Asn(*a)).collect();
        for some in prefixes.chunks(200) {
            self.send(&UpdateMessage {
                nlri: some.to_vec(),
                attributes: vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath::sequence(&path)),
                    PathAttribute::NextHop(connected_next_hop()),
                ],
                ..UpdateMessage::default()
            });
        }
    }

    fn withdraw(&mut self, prefixes: &[Prefix]) {
        for some in prefixes.chunks(200) {
            self.send(&UpdateMessage {
                withdrawn: some.to_vec(),
                ..UpdateMessage::default()
            });
        }
    }

    fn refresh(&mut self, subtype: RefreshSubtype) {
        let message = RouteRefreshMessage {
            family: V4,
            subtype,
        };
        self.stream.write_all(&message.frame()).unwrap();
    }

    /// Read until `done`.
    fn read_until(&mut self, d: &Daemon, done: impl Fn(&Stub) -> bool) {
        let from = DecodeContext {
            local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
            signed_paths: bgpfc_wire::bgpsec::SignedFamilies::NONE,
            confederation: bgpfc_wire::update::Confederation::Outside,
            next_hops: bgpfc_wire::update::NextHops::Global,
            four_octet_as: true,
            peer: PeerKind::External,
            allow_as_set: false,
            extended_next_hop: false,
            add_path: bgpfc_wire::update::AddPathFamilies::NONE,
        };
        while !done(self) {
            let (kind, body) = read_message(&mut self.stream, false)
                .unwrap_or_else(|e| panic!("{e:?}: {} routes\n{}", self.routes.len(), d.log()));
            match kind {
                MessageType::Keepalive => {}
                MessageType::RouteRefresh => {
                    let m = RouteRefreshMessage::decode(&body, None).unwrap();
                    self.told.push(Told::Refresh(m.subtype));
                }
                MessageType::Update => {
                    let u = UpdateMessage::decode(&body, &from).unwrap().message;
                    let is_end = u.end_of_rib_family().is_some();
                    let told = if is_end { Told::EndOfRib } else { Told::Routes };
                    if self.told.last() != Some(&told) || is_end {
                        self.told.push(told);
                    }
                    for p in &u.withdrawn {
                        self.routes.remove(p);
                    }
                    let path = u.attributes.iter().find_map(|a| match a {
                        PathAttribute::AsPath(p) => p.asns().nth(1),
                        _ => None,
                    });
                    for p in &u.nlri {
                        self.routes.insert(*p, path.map_or(0, |a| a.0));
                    }
                }
                other => panic!("{other:?}\n{}", d.log()),
            }
        }
    }
}

/// `n` prefixes over many blocks of addresses, the same every time.
fn prefixes(n: u32) -> Vec<Prefix> {
    let one = |i: u32| {
        let x = i.wrapping_mul(0x9e37_79b1);
        let addr = std::net::Ipv4Addr::from_bits(0x2000_0000 | (x & 0x1fff_ff00));
        Prefix::new(addr.into(), 24 - u8::try_from(x % 5).unwrap()).unwrap()
    };
    let mut all: Vec<Prefix> = (1..=n).map(one).collect();
    all.sort_unstable();
    all.dedup();
    all
}

/// The answers to `commands` but for how long ago things were.
fn answers(d: &Daemon, commands: &[&str]) -> Vec<String> {
    let timeless = |s: String| {
        let words = s.split(' ').map(|w| {
            let is_time = w
                .trim_end_matches(',')
                .strip_suffix('s')
                .is_some_and(|n| n.parse::<u32>().is_ok());
            if is_time { "TIME" } else { w }
        });
        words.collect::<Vec<_>>().join(" ")
    };
    commands.iter().map(|c| timeless(d.ask(c))).collect()
}

/// What a run of a daemon comes to: every answer, and what the third neighbor has and was told.
type Seen = (Vec<String>, Vec<BTreeMap<Prefix, u32>>, Vec<Told>);

fn run(threads: usize) -> Seen {
    let at = |a: &str| TcpListener::bind(format!("{a}:0")).unwrap();
    let stubs = [at("127.0.0.1"), at("127.0.0.3"), at("127.0.0.4")];
    let d = Daemon::start(threads, &stubs);
    let mut a = Stub::accept(&stubs[0], 65_001);
    let mut b = Stub::accept(&stubs[1], 65_002);
    let all = prefixes(3000);
    let (some, half) = (&all[..1200], &all[..all.len() / 2]);
    a.announce(&all, &[65_001, 64_500]);
    a.send(&UpdateMessage::end_of_rib(V4));
    b.announce(some, &[65_002]);
    let count = |n: usize| move |r: &str| r.contains(&format!("routes received {n} "));
    d.wait_for("show neighbor 127.0.0.1", count(all.len()));
    d.wait_for("show neighbor 127.0.0.3", count(some.len()));
    let (mut seen, mut tables) = (Vec::new(), Vec::new());
    let one = format!("show routes {}", all[700]);
    let commands = [
        "show routes",
        "show routes held",
        &one,
        "show status",
        "show neighbors",
        "show fib",
        "show nexthops",
    ];
    // One that comes when all that is there. RFC 4724 §2: one End-of-RIB, after every route.
    let mut c = Stub::accept(&stubs[2], 65_003);
    c.read_until(&d, |c| c.told.contains(&Told::EndOfRib));
    assert_eq!(c.told, [Told::Routes, Told::EndOfRib], "{threads} threads");
    assert_eq!(c.routes.len(), all.len());
    c.send(&UpdateMessage::end_of_rib(V4));
    // What the first two are told of each other's is told by now or soon.
    b.read_until(&d, |b| b.routes.len() == all.len() - some.len());
    a.read_until(&d, |a| a.routes.len() == some.len());
    seen.extend(answers(&d, &commands));
    tables.push(c.routes.clone());
    // It asks for them three times at once. RFC 7313 §4: each time from BoRR to EoRR, and the
    // last time begins after it has asked.
    c.told.clear();
    for _ in 0..3 {
        c.refresh(RefreshSubtype::Request);
    }
    let (begin, end) = (
        Told::Refresh(RefreshSubtype::BeginOfRefresh),
        Told::Refresh(RefreshSubtype::EndOfRefresh),
    );
    let ends = move |c: &Stub| c.told.iter().filter(|t| **t == end).count();
    c.read_until(&d, |c| ends(c) == 2);
    for once in c.told.chunks(3) {
        assert_eq!(
            once,
            [begin, Told::Routes, end],
            "{threads} threads: {:?}",
            c.told
        );
    }
    c.told.clear();
    // Some go, and one neighbor is over its limit: its session ends, and its routes go.
    a.withdraw(half);
    // They are the first ones.
    let last = half[half.len() - 1];
    let left = |c: &Stub| c.routes.range(..=last).count();
    c.read_until(&d, |c| left(c) == some.len());
    b.announce(&all[..2100], &[65_002, 64_501]);
    c.read_until(&d, |c| {
        left(c) == 0 && !c.routes.values().any(|a| *a == 65_002)
    });
    tables.push(c.routes.clone());
    d.wait_for("show neighbor 127.0.0.3", |r| {
        !r.contains("state Established")
    });
    seen.extend(answers(&d, &["show routes", "show status", "show fib"]));
    // With nothing to do, no thread does anything.
    let spent = || {
        let stat = fs::read_to_string(format!("/proc/{}/stat", d.child.id())).unwrap();
        // proc_pid_stat(5): 14 and 15, in clock ticks, after the name in parentheses.
        let after = stat
            .rsplit(") ")
            .next()
            .unwrap()
            .split(' ')
            .skip(11)
            .take(2);
        after.map(|t| t.parse::<u64>().unwrap()).sum::<u64>()
    };
    thread::sleep(Duration::from_millis(1500));
    let before = spent();
    thread::sleep(Duration::from_millis(500));
    assert!(spent() - before < 10, "{threads} threads are busy");
    // Its end is said once, with the routes of all parts.
    let log = d.log();
    let down: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("rib: peer down"))
        .collect();
    assert_eq!(down.len(), 1, "{log}");
    assert_eq!(log.matches("rib: peer up").count(), 3, "{log}");
    assert_eq!(log.matches("prefix limit exceeded").count(), 1, "{log}");
    (seen, tables, c.told)
}

#[test]
fn any_number_of_threads_is_as_one() {
    let one = run(1);
    for threads in [2, 3, 8, 200] {
        let several = run(threads);
        for (a, b) in one.0.iter().zip(&several.0) {
            assert_eq!(a, b, "{threads} threads");
        }
        assert_eq!(one.1, several.1, "{threads} threads");
    }
}
