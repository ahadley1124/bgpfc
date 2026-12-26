//! A neighbor that stops reading: what is queued for it is bounded, the others are sent
//! everything meanwhile, and once it reads again it is told of each route as it is then. The
//! daemon as a process, with neighbors on localhost.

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

/// More octets than wait for a neighbor before it counts as behind, with the buffers of its
/// connection.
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
            "router-id 192.0.2.1;\nlocal-as 65535;\nlog {{ level info; }}\n\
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
    version(0, n, next_hop, asn)
}

/// The same, for the `v`th time, which is in every community.
fn version(v: u8, n: u32, next_hop: Ipv4Addr, asn: u32) -> Vec<u8> {
    let first = u32::from(v) << 24 | n << 10;
    let mut attributes = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
    attributes.extend(asn.to_be_bytes());
    attributes.extend([0x40, 3, 4]);
    attributes.extend(next_hop.octets());
    attributes.extend([0xd0, 8]);
    attributes.extend((4 * COMMUNITIES).to_be_bytes());
    attributes.extend((0..u32::from(COMMUNITIES)).flat_map(|k| (first | k).to_be_bytes()));
    let len = u16::try_from(attributes.len()).unwrap();
    let mut body = vec![0, 0];
    body.extend(len.to_be_bytes());
    body.extend(attributes);
    body.extend([24, 11]);
    body.extend(&n.to_be_bytes()[2..]);
    frame(MessageType::Update, &body).unwrap()
}

/// Which of the routes of [`version`] an UPDATE withdraws, and which it announces, for what time.
fn told(body: &[u8]) -> (Vec<u32>, Option<(u32, u8)>) {
    let number = |p: &[u8]| u32::from(p[2]) << 8 | u32::from(p[3]);
    let length = |at: usize| usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
    let withdrawn = &body[2..2 + length(0)];
    let withdrawn = withdrawn.chunks(4).map(number).collect();
    let mut at = 4 + length(0);
    let end = at + length(at - 2);
    let mut v = None;
    while at < end {
        let is_long = body[at] & 0x10 != 0;
        let (from, len) = if is_long {
            (at + 4, length(at + 2))
        } else {
            (at + 3, usize::from(body[at + 2]))
        };
        if body[at + 1] == 8 {
            v = Some(body[from]);
        }
        at = from + len;
    }
    (withdrawn, v.map(|v| (number(&body[end..]), v)))
}

#[test]
fn a_neighbor_that_does_not_read_is_told_the_latest_later_and_holds_up_nobody() {
    /// How often every route is announced, and how many go in the end.
    const TIMES: u8 = 3;
    const GONE: u32 = 100;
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
        for v in 0..TIMES {
            for n in 0..UPDATES {
                from.write_all(&version(v, n, next_hop, 65_001)).unwrap();
            }
        }
        for n in 0..GONE {
            let octets = n.to_be_bytes();
            let body = [0, 4, 24, 11, octets[2], octets[3], 0, 0];
            let gone = frame(MessageType::Update, &body).unwrap();
            from.write_all(&gone).unwrap();
        }
        from
    });
    // What there is in the end, read from `stream`: how many UPDATEs with a route that took.
    let read = |stream: &mut TcpStream| {
        let mut has = vec![None; UPDATES as usize];
        let (mut left, mut messages) = (UPDATES as usize, 0);
        while left > 0 {
            let (kind, body) =
                next(stream).unwrap_or_else(|e| panic!("{e}, {left} left\n{}", d.log()));
            match kind {
                2 => {
                    let (withdrawn, announced) = told(&body);
                    messages += usize::from(announced.is_some());
                    for n in withdrawn {
                        has[n as usize] = None;
                    }
                    if let Some((n, v)) = announced {
                        has[n as usize] = Some(v);
                    }
                    let last = |(n, v): (usize, &Option<u8>)| {
                        let is = (n >= GONE as usize).then_some(TIMES - 1);
                        *v != is
                    };
                    // The whole of it, now and then: it costs more than a message.
                    if messages % 64 == 0 || body.len() < 1000 || messages + 64 > UPDATES as usize {
                        left = has
                            .iter()
                            .enumerate()
                            .filter(|(n, v)| last((*n, v)))
                            .count();
                    }
                }
                4 => {}
                _ => panic!("message of type {kind}: {body:?}\n{}", d.log()),
            }
        }
        messages
    };
    // The one that reads has all, while the other does not read.
    read(&mut other);
    // Of the one that did not read: the other may have been behind for a moment too.
    let count = |what: &str| {
        let is = |l: &&str| l.contains(what) && l.contains("peer=127.0.0.2");
        d.log().lines().filter(is).count()
    };
    assert_eq!(count("a neighbor is behind with reading"), 1, "{}", d.log());
    // What waited, and then each route once, as it is by now.
    let messages = read(&mut slow);
    assert!(messages < 2 * UPDATES as usize, "{messages}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while count("the neighbor has read what waited") == 0 {
        assert!(Instant::now() < deadline, "{}", d.log());
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(count("rib: peer outbox full"), 0, "{}", d.log());
    assert_eq!(count("write failed"), 0, "{}", d.log());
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
