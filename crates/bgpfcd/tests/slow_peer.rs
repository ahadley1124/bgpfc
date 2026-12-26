//! A neighbor that stops reading: what is queued for it is bounded, its session ends soon
//! after the queue is full (RFC 4486 §4, Out of Resources), and the others are sent
//! everything meanwhile. The daemon as a process, with neighbors on localhost.

use std::fmt::Write as _;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use bgpfc_bench::next_hop::connected_next_hop;
use bgpfc_wire::capability::Capability;
use bgpfc_wire::header::{MessageType, frame};
use bgpfc_wire::keepalive::KEEPALIVE;
use bgpfc_wire::open::OpenMessage;
use bgpfc_wire::types::{AddressFamily, Asn, HoldTime, RouterId};

const TIMEOUT: Duration = Duration::from_secs(60);

/// More octets than the queue for a neighbor and the buffers of its connection hold.
const UPDATES: u32 = 14_000;
const COMMUNITIES: u16 = 900;

struct Daemon {
    child: Child,
    dir: PathBuf,
}

impl Daemon {
    /// With a neighbor of AS 65000 + n at 127.0.0.n on each of `ports`, n from 1.
    fn start(name: &str, ports: &[u16]) -> Daemon {
        let dir = std::env::temp_dir().join(format!("bgpfcd-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let free = TcpListener::bind("127.0.0.7:0").unwrap();
        let listen = free.local_addr().unwrap().port();
        drop(free);
        let mut conf = format!(
            "router-id 192.0.2.1;\nlocal-as 65535;\nlog {{ level warn; }}\n\
             listen {{ address 127.0.0.7; port {listen}; }}\n\
             fib {{ mode dry-run; }}\ncontrol {{ socket {}; }}\n\
             policy ANY {{ term all {{ action accept; }} }}\n",
            dir.join("ctl.sock").display()
        );
        for (n, port) in (1..).zip(ports) {
            let _ = write!(
                conf,
                "neighbor 127.0.0.{n} {{ remote-as {}; port {port}; import ANY; export ANY;\n\
                 families ipv4-unicast; advertisement-interval 0; next-hop-check no; }}\n",
                65_000 + n
            );
        }
        fs::write(dir.join("bgpfcd.conf"), conf).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_bgpfcd"))
            .arg("-c")
            .arg(dir.join("bgpfcd.conf"))
            .stdout(Stdio::null())
            .stderr(fs::File::create(dir.join("bgpfcd.log")).unwrap())
            .spawn()
            .unwrap();
        Daemon { child, dir }
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.join("bgpfcd.log")).unwrap_or_default()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The session of neighbor `n`, which the daemon connects to.
fn establish(listener: &TcpListener, n: u8, d: &Daemon) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    let mut stream = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("the daemon never connected: {e}\n{}", d.log()),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let open = OpenMessage::new(
        Asn(65_000 + u32::from(n)),
        HoldTime::new(90).unwrap(),
        RouterId::new(0xc000_0200 + u32::from(n)).unwrap(),
        vec![Capability::Multiprotocol(AddressFamily::IPV4_UNICAST)],
    );
    let open = frame(MessageType::Open, &open.encode().unwrap()).unwrap();
    stream.write_all(&open).unwrap();
    stream.write_all(&KEEPALIVE).unwrap();
    // Its OPEN and its first KEEPALIVE.
    while next(&mut stream).unwrap().0 != 4 {}
    stream
}

/// The type and the body of the next message.
fn next(stream: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut header = [0; 19];
    stream.read_exact(&mut header)?;
    let len = usize::from(u16::from_be_bytes([header[16], header[17]]));
    let mut body = vec![0; len - 19];
    stream.read_exact(&mut body)?;
    Ok((header[18], body))
}

/// An UPDATE of nearly 4096 octets from `asn` that announces the /24 number `n` of 11.0.0.0/8.
fn update(n: u32, next_hop: Ipv4Addr, asn: u32) -> Vec<u8> {
    let mut attributes = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
    attributes.extend(asn.to_be_bytes());
    attributes.extend([0x40, 3, 4]);
    attributes.extend(next_hop.octets());
    attributes.extend([0xd0, 8]);
    attributes.extend((4 * COMMUNITIES).to_be_bytes());
    attributes.extend((0..u32::from(COMMUNITIES)).flat_map(|k| (n << 10 | k).to_be_bytes()));
    let len = u16::try_from(attributes.len()).unwrap();
    let mut body = vec![0, 0];
    body.extend(len.to_be_bytes());
    body.extend(attributes);
    body.extend([24, 11]);
    body.extend(&n.to_be_bytes()[2..]);
    frame(MessageType::Update, &body).unwrap()
}

#[test]
fn a_neighbor_that_does_not_read_loses_its_session_and_holds_up_nobody() {
    let next_hop = connected_next_hop();
    let listeners: Vec<TcpListener> = ["127.0.0.1:0", "127.0.0.2:0", "127.0.0.3:0"]
        .map(|a| TcpListener::bind(a).unwrap())
        .into();
    let ports: Vec<u16> = (listeners.iter())
        .map(|l| l.local_addr().unwrap().port())
        .collect();
    let d = Daemon::start("slow", &ports);
    let mut sessions = (1..)
        .zip(&listeners)
        .map(|(n, l)| establish(l, n, &d))
        .collect::<Vec<_>>()
        .into_iter();
    let [mut from, mut slow, mut other] = std::array::from_fn(|_| sessions.next().unwrap());
    let sender = thread::spawn(move || {
        for n in 0..UPDATES {
            from.write_all(&update(n, next_hop, 65_001)).unwrap();
        }
        from
    });
    // The one that reads has all, while the other does not read.
    let mut left = UPDATES;
    while left > 0 {
        match next(&mut other).unwrap_or_else(|e| panic!("{e}, {left} left\n{}", d.log())) {
            (2, body) if body.ends_with(&[0, 0, 0, 0]) && body.len() == 4 => {}
            (2, _) => left -= 1,
            (4, _) => {}
            (kind, body) => panic!("message of type {kind}: {body:?}\n{}", d.log()),
        }
    }
    let reset = "output queue overrun, resetting session";
    let deadline = Instant::now() + Duration::from_secs(5);
    while !d.log().contains(reset) {
        assert!(Instant::now() < deadline, "{}", d.log());
        thread::sleep(Duration::from_millis(50));
    }
    // What was in the buffers of its connection, and then the end of it.
    let mut got = 0;
    while let Ok((kind, _)) = next(&mut slow) {
        got += u32::from(kind == 2);
    }
    assert!(got < UPDATES, "{got}");
    let log = d.log();
    let count = |what: &str| log.lines().filter(|l| l.contains(what)).count();
    assert_eq!(count("rib: peer outbox full"), 1, "{log}");
    assert_eq!(count(reset), 1, "{log}");
    assert!(count("write failed") <= 1, "{log}");
    drop(sender.join().unwrap());
}

/// Two routers that send each other a whole table at the same time, of which one, as bgpfcd
/// itself once did, does not read before it has written: neither waits for the other.
#[test]
fn a_neighbor_that_writes_a_table_before_it_reads_one_is_no_deadlock() {
    // More than the buffers of a connection hold, and less than the queue for a neighbor.
    const UPDATES: u32 = 5_000;
    let next_hop = connected_next_hop();
    let listeners: Vec<TcpListener> = ["127.0.0.1:0", "127.0.0.2:0"]
        .map(|a| TcpListener::bind(a).unwrap())
        .into();
    let ports: Vec<u16> = (listeners.iter())
        .map(|l| l.local_addr().unwrap().port())
        .collect();
    let d = Daemon::start("both", &ports);
    let mut from = establish(&listeners[0], 1, &d);
    let mut stream = establish(&listeners[1], 2, &d);
    for n in 0..UPDATES {
        from.write_all(&update(n, next_hop, 65_001)).unwrap();
    }
    // The daemon's connection is full by now.
    thread::sleep(Duration::from_secs(1));
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
    let start = Instant::now();
    for n in UPDATES..2 * UPDATES {
        if let Err(e) = stream.write_all(&update(n, next_hop, 65_002)) {
            panic!("{e} after {} of {UPDATES}\n{}", n - UPDATES, d.log());
        }
    }
    // A blocked write of the daemon used to end after a minute.
    assert!(start.elapsed() < TIMEOUT / 2, "{:?}", start.elapsed());
    let mut left = UPDATES;
    while left > 0 {
        let (kind, body) =
            next(&mut stream).unwrap_or_else(|e| panic!("{e}, {left} left\n{}", d.log()));
        left -= u32::from(kind == 2 && body.len() > 4);
    }
    // And the daemon has all of it, which it tells the other.
    let mut left = UPDATES;
    from.set_read_timeout(Some(TIMEOUT)).unwrap();
    while left > 0 {
        let (kind, body) =
            next(&mut from).unwrap_or_else(|e| panic!("{e}, {left} left\n{}", d.log()));
        left -= u32::from(kind == 2 && body.len() > 4);
    }
    assert!(!d.log().contains("write failed"), "{}", d.log());
}
