//! Malformed UPDATEs (RFC 7606 §6) as the operator sees them: what the
//! daemon, as a process, logs and shows of those a stub speaker on
//! localhost sends it, where no privilege is needed.

use std::fmt::Write as _;
use std::fs;
use std::io::{BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use bgpfc_control::proto::{Request, Response};
use bgpfc_wire::capability::Capability;
use bgpfc_wire::header::{MessageType, frame};
use bgpfc_wire::keepalive::KEEPALIVE;
use bgpfc_wire::open::OpenMessage;
use bgpfc_wire::types::{AddressFamily, Asn, HoldTime, RouterId};

mod port;

const TIMEOUT: Duration = Duration::from_secs(30);

/// The daemon, killed when the test ends.
struct Daemon {
    child: Child,
    dir: PathBuf,
    /// The port it listens on, at 127.0.0.6.
    listens: u16,
}

impl Daemon {
    /// Start it with one neighbor, 127.0.0.1 on `port`, which it connects
    /// to. It listens on a loopback address of its own, on a free port.
    fn start(port: u16) -> Daemon {
        let dir =
            std::env::temp_dir().join(format!("bgpfcd-malformed-{}-{port}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let listen = port::free();
        fs::write(
            dir.join("bgpfcd.conf"),
            format!(
                "router-id 192.0.2.1;\nlocal-as 65535;\nlog {{ level warn; }}\n\
                 listen {{ address 127.0.0.6; port {listen}; }}\n\
                 fib {{ mode dry-run; }}\ncontrol {{ socket {}; }}\n\
                 policy ANY {{ term all {{ action accept; }} }}\n\
                 neighbor 127.0.0.1 {{ remote-as 65001; port {port};\n\
                   families ipv4-unicast; import ANY; export ANY; }}\n",
                dir.join("ctl.sock").display()
            ),
        )
        .unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_bgpfcd"))
            .arg("-c")
            .arg(dir.join("bgpfcd.conf"))
            .stdout(Stdio::null())
            .stderr(fs::File::create(dir.join("bgpfcd.log")).unwrap())
            .spawn()
            .unwrap();
        Daemon {
            child,
            dir,
            listens: listen,
        }
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.join("bgpfcd.log")).unwrap_or_default()
    }

    /// The answer to `show neighbor 127.0.0.1` once `done` holds of it.
    fn neighbor(&self, done: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let mut answer = String::new();
            if let Ok(mut s) = UnixStream::connect(self.dir.join("ctl.sock")) {
                let words = ["show", "neighbor", "127.0.0.1"].map(str::to_owned);
                s.write_all(Request::format(&words).as_bytes()).unwrap();
                answer = Response::read_from(&mut BufReader::new(s))
                    .unwrap()
                    .lines
                    .join("\n");
            }
            if done(&answer) {
                return answer;
            }
            assert!(Instant::now() < deadline, "{answer}\n{}", self.log());
            thread::sleep(Duration::from_millis(50));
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

/// Our OPEN.
fn open() -> Vec<u8> {
    let open = OpenMessage::new(
        Asn(65_001),
        HoldTime::new(90).unwrap(),
        RouterId::new(0xc000_0202).unwrap(),
        vec![Capability::Multiprotocol(AddressFamily::IPV4_UNICAST)],
    );
    frame(MessageType::Open, &open.encode().unwrap()).unwrap()
}

/// Wait for the daemon to connect.
fn accept(listener: &TcpListener, d: &Daemon) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    let stream = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("the daemon never connected: {e}\n{}", d.log()),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream
}

/// Wait for the daemon to connect and bring the session up.
fn establish(listener: &TcpListener, d: &Daemon) -> TcpStream {
    let mut stream = accept(listener, d);
    stream.write_all(&open()).unwrap();
    stream.write_all(&KEEPALIVE).unwrap();
    // Its OPEN has come, so the socket works both ways.
    stream.read_exact(&mut [0u8; 19]).unwrap();
    stream
}

/// An UPDATE announcing `third.0/24` of 192.0 along AS 65001, whose ORIGIN
/// has the undefined value 9: treat-as-withdraw (RFC 7606 §7.1).
fn bad_origin(third: u8) -> Vec<u8> {
    let body = [
        0, 0, 0, 20, 0x40, 1, 1, 9, 0x40, 2, 6, 2, 1, 0, 0, 0xfd, 0xe9, 0x40, 3, 4, 127, 0, 0, 1,
        24, 192, 0, third,
    ];
    frame(MessageType::Update, &body).unwrap()
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, b| {
        // Writing to a `String` cannot fail.
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[test]
fn the_log_and_show_neighbor_have_the_routes_and_the_whole_message() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let d = Daemon::start(listener.local_addr().unwrap().port());
    let mut stream = establish(&listener, &d);
    d.neighbor(|a| a.contains("Established"));
    assert!(!d.neighbor(|_| true).contains("malformed"));
    for third in 0..100 {
        stream.write_all(&bad_origin(third)).unwrap();
    }
    let shown = d.neighbor(|a| a.contains("malformed updates 100,"));
    assert!(shown.contains("Established"), "{shown}");
    assert!(
        shown.contains("treat-as-withdraw (Invalid ORIGIN Attribute (3/6))"),
        "{shown}"
    );
    assert!(shown.contains("nlri 192.0.99.0/24"), "{shown}");
    let last = format!("update {}", hex(&bad_origin(99)));
    assert!(shown.contains(&last), "{shown}");
    // The first in the log, whole, and no line for the flood after it.
    let log = d.log();
    let lines: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("msg=\"malformed update\""))
        .collect();
    assert_eq!(lines.len(), 1, "{log}");
    let expected = format!(
        " ERROR msg=\"malformed update\" peer=127.0.0.1 action=treat-as-withdraw \
         error=\"Invalid ORIGIN Attribute (3/6)\" prefixes=1 nlri=192.0.0.0/24 unlogged=0 \
         update={}",
        hex(&bad_origin(0))
    );
    assert!(lines[0].ends_with(&expected), "{}\n{expected}", lines[0]);
    // The configuration's warning (RFC 7300 §5) was logged at the start.
    assert!(
        log.contains("msg=\"configuration\" line=2 warning=\"AS 65535 is reserved"),
        "{log}"
    );
}

/// A second connection waits for an OPEN alone (RFC 4271 §6.8). What says something else is
/// closed, and not only forgotten: each would keep a thread and a file descriptor.
#[test]
fn a_second_connection_that_says_no_open_is_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let d = Daemon::start(listener.local_addr().unwrap().port());
    let mut first = accept(&listener, &d);
    // Its OPEN, which is not answered.
    first.read_exact(&mut [0u8; 19]).unwrap();
    for _ in 0..3 {
        let mut second = TcpStream::connect(("127.0.0.6", d.listens)).unwrap();
        second.set_read_timeout(Some(TIMEOUT)).unwrap();
        second.write_all(&KEEPALIVE).unwrap();
        let end = second.read_to_end(&mut Vec::new());
        assert!(end.is_ok(), "{end:?}\n{}", d.log());
    }
}

/// RFC 6608 §4: "If a BGP speaker receives an unexpected message (e.g., OPEN message) on a session in
/// Established State, it MUST send to the neighbor a NOTIFICATION message".
#[test]
fn a_second_open_ends_the_session() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let d = Daemon::start(listener.local_addr().unwrap().port());
    let mut stream = establish(&listener, &d);
    d.neighbor(|a| a.contains("Established"));
    stream.write_all(&open()).unwrap();
    // What there is until it closes the connection: the last message is the NOTIFICATION.
    let mut all = Vec::new();
    stream.read_to_end(&mut all).unwrap();
    // Finite State Machine Error, Receive Unexpected Message in Established State, an OPEN.
    let last = frame(MessageType::Notification, &[5, 3, 1]).unwrap();
    assert!(all.ends_with(&last), "{all:?}\n{}", d.log());
    d.neighbor(|a| !a.contains("Established"));
}

/// RFC 8538 §3.1: a Hard Reset carries one NOTIFICATION. The longest message, full of Hard Resets
/// within each other, ends the connection and not bgpfcd, which a stack that runs out would: before
/// an OPEN, when we do not know yet who it is, and in a session.
#[test]
fn hard_resets_within_each_other_end_the_connection_alone() {
    let full = frame(MessageType::Notification, &[6, 9].repeat(32_758)).unwrap();
    for established in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut d = Daemon::start(listener.local_addr().unwrap().port());
        let mut stream = if established {
            let stream = establish(&listener, &d);
            d.neighbor(|a| a.contains("Established"));
            stream
        } else {
            let mut stream = accept(&listener, &d);
            // Its OPEN has gone, with which it takes messages as long as this.
            stream.read_exact(&mut [0u8; 19]).unwrap();
            stream
        };
        stream.write_all(&full).unwrap();
        // It closes the connection, or resets it with something of ours unread.
        let _ = stream.read_to_end(&mut Vec::new());
        // It is there to answer.
        d.neighbor(|a| !a.is_empty() && !a.contains("Established"));
        assert!(d.child.try_wait().unwrap().is_none(), "{}", d.log());
        let log = d.log();
        let line = "notification=\"Cease/Hard Reset (Cease/Hard Reset)\"\n";
        assert!(log.contains(line), "{log}");
        assert!(!log.contains("panicked"), "{log}");
    }
}

/// RFC 8654 §4: "An implementation that advertises the BGP Extended Message Capability MUST be
/// capable of receiving a message with a length up to and including 65,535 octets." So also when
/// it comes with the KEEPALIVE that brings the session up, before anyone has seen to that.
/// But not before our OPEN: one may be sent "only if the BGP Extended Message Capability was
/// received from that peer".
#[test]
fn a_long_update_right_behind_the_first_keepalive_is_taken() {
    for _ in 0..20 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let d = Daemon::start(listener.local_addr().unwrap().port());
        let mut stream = accept(&listener, &d);
        stream.read_exact(&mut [0u8; 19]).unwrap();
        let open = OpenMessage::new(
            Asn(65_001),
            HoldTime::new(90).unwrap(),
            RouterId::new(0xc000_0202).unwrap(),
            vec![
                Capability::Multiprotocol(AddressFamily::IPV4_UNICAST),
                Capability::ExtendedMessage,
            ],
        );
        // IGP, along AS 65001, through 192.0.2.9, to 2000 networks.
        let mut body = vec![
            0, 0, 0, 20, 0x40, 1, 1, 0, 0x40, 2, 6, 2, 1, 0, 0, 0xfd, 0xe9, 0x40, 3, 4, 192, 0, 2,
            9,
        ];
        body.extend((0..2000u16).flat_map(|n| {
            let [high, low] = n.to_be_bytes();
            [24, 20 + high, low, 7]
        }));
        let mut all = frame(MessageType::Open, &open.encode().unwrap()).unwrap();
        all.extend(KEEPALIVE);
        all.extend(frame(MessageType::Update, &body).unwrap());
        stream.write_all(&all).unwrap();
        let shown = d.neighbor(|a| a.contains("routes received 2000"));
        assert!(shown.contains("Established"), "{shown}");
    }
}
