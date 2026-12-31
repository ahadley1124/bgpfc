//! BIRD's commands (`docs/control.md`): what `birdc` is answered over the socket of
//! `control { bird-socket PATH; }`, and what `bgpfcctl` gets over its own. The daemon as a
//! process, with neighbors on localhost. The lines are laid out as those of BIRD 3.4.1,
//! which `interop/` compares with BIRD's own.

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use bgpfc_bench::next_hop::connected_next_hop;
use bgpfc_wire::capability::Capability;
use bgpfc_wire::header::{MessageType, frame};
use bgpfc_wire::keepalive::KEEPALIVE;
use bgpfc_wire::open::OpenMessage;
use bgpfc_wire::types::{AddressFamily, Asn, HoldTime, RouterId};

mod port;

const TIMEOUT: Duration = Duration::from_secs(30);

struct Daemon {
    child: Child,
    dir: PathBuf,
}

impl Daemon {
    /// With the neighbors `bgp1`, 127.0.0.1 of AS 65001 on `port`, and `far`, which is never
    /// there.
    fn start(name: &str, port: u16) -> Daemon {
        let dir = std::env::temp_dir().join(format!("bgpfcd-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let listen = port::free();
        let conf = format!(
            "router-id 192.0.2.1; local-as 65000; log {{ level warn; }}\n\
             listen {{ address 127.0.0.7; port {listen}; }}\n\
             control {{ socket {0}/ctl.sock; bird-socket {0}/bird.ctl; }}\n\
             policy ANY {{ term all {{ action accept; }} }}\n\
             policy OUT {{ term a {{ match community 65001:1; action reject; }} term b {{ action accept; }} }}\n\
             originate {{ 203.0.113.0/24 {{ discard yes; }} }}\n\
             neighbor 127.0.0.1 {{ remote-as 65001; port {port}; import ANY; export ANY;\n\
             families ipv4-unicast; next-hop-check no; }}\n\
             neighbor 127.0.0.3 {{ name far; remote-as 65003; passive yes; import ANY;\n\
             export OUT; families ipv4-unicast; description \"over the hill\"; }}\n",
            dir.display()
        );
        Daemon::run(dir, &conf)
    }

    /// With `conf`, a file in BIRD's language without a `cli`.
    fn as_bird(name: &str, conf: &str) -> Daemon {
        let dir = std::env::temp_dir().join(format!("bgpfcd-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("bird.ctl");
        let conf = format!("{conf}\ncli \"{}\";\n", socket.display());
        Daemon::run(dir, &conf)
    }

    fn run(dir: PathBuf, conf: &str) -> Daemon {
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

    fn ended(&mut self) -> bool {
        let deadline = Instant::now() + TIMEOUT;
        while Instant::now() < deadline {
            if self.child.try_wait().unwrap().is_some() {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        false
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// A client of the socket, as `birdc` is one.
struct Client(BufReader<UnixStream>);

impl Client {
    /// `switch` has the socket of `bgpfcctl` go on as the other.
    fn connect(path: &Path, switch: Option<&str>) -> Client {
        let deadline = Instant::now() + TIMEOUT;
        let stream = loop {
            match UnixStream::connect(path) {
                Ok(s) => break s,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                Err(e) => {
                    let log = path.with_file_name("bgpfcd.log");
                    let log = fs::read_to_string(log).unwrap_or_default();
                    panic!("{}: {e}\n{log}", path.display())
                }
            }
        };
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut c = Client(BufReader::new(stream));
        if let Some(word) = switch {
            c.0.get_mut()
                .write_all(format!("{word}\n").as_bytes())
                .unwrap();
        }
        let hello = c.answer();
        assert!(
            hello.starts_with("0001 BIRD 3.") && hello.contains(" ready"),
            "{hello}"
        );
        c
    }

    fn answer(&mut self) -> String {
        let mut all = String::new();
        loop {
            let from = all.len();
            assert_ne!(self.0.read_line(&mut all).unwrap(), 0, "cut short: {all}");
            let line = &all.as_bytes()[from..];
            let is_last =
                line.len() > 4 && line[..4].iter().all(u8::is_ascii_digit) && line[4] == b' ';
            if is_last {
                return all;
            }
        }
    }

    /// The answer to `command`, with `TIME` for the times.
    fn ask(&mut self, command: &str) -> String {
        let stream = self.0.get_mut();
        stream.write_all(format!("{command}\n").as_bytes()).unwrap();
        let answer = self.answer();
        let is_time = |w: &str| w.len() == 12 && w.as_bytes()[2] == b':' && w.as_bytes()[8] == b'.';
        let even = |line: &str| {
            let words = line.split(' ').map(|w| match w.trim_end_matches(']') {
                t if is_time(t) => w.replace(t, "TIME"),
                _ => w.to_owned(),
            });
            // An empty last line has its blank.
            let line = words.collect::<Vec<_>>().join(" ");
            let end = line.trim_end();
            line[..end.len().max(line.len().min(5))].to_owned()
        };
        answer.lines().map(even).collect::<Vec<_>>().join("\n")
    }
}

/// The session of `bgp1`, which the daemon connects to.
fn establish(listener: &TcpListener, d: &Daemon) -> TcpStream {
    session(listener, d, 0xc000_0202, 50)
}

/// One of the neighbor with the BGP Identifier `id`, whose routes have the MED `med`.
fn session(listener: &TcpListener, d: &Daemon, id: u32, med: u8) -> TcpStream {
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
        Asn(65_001),
        HoldTime::new(90).unwrap(),
        RouterId::new(id).unwrap(),
        vec![Capability::Multiprotocol(AddressFamily::IPV4_UNICAST)],
    );
    let open = frame(MessageType::Open, &open.encode().unwrap()).unwrap();
    stream.write_all(&open).unwrap();
    stream.write_all(&KEEPALIVE).unwrap();
    // 100.64.1.0/24 and 100.65.0.0/16 with the path 65001 64500 {64501 64502}, MED 50, the
    // community 65001:1, a route target and a large community.
    let mut body = vec![0, 0, 0, 0];
    for a in [
        &[0x40, 1, 1, 0][..],
        &[0x40, 2, 20, 2, 2, 0, 0, 0xfd, 0xe9, 0, 0, 0xfb, 0xf4],
        &[2, 2, 0, 0, 0xfb, 0xf5, 0, 0, 0xfb, 0xf6],
        &[0x40, 3, 4],
        &connected_next_hop().octets(),
        &[0x80, 4, 4, 0, 0, 0, med],
        &[0xc0, 8, 4, 0xfd, 0xe9, 0, 1],
        &[0xc0, 16, 8, 0, 2, 0xfd, 0xe9, 0, 0, 0, 7],
        &[0xc0, 32, 12, 0, 0, 0xfd, 0xe9, 0, 0, 0, 2, 0, 0, 0, 3],
    ] {
        body.extend(a);
    }
    let len = u16::try_from(body.len() - 4).unwrap().to_be_bytes();
    body[2..4].copy_from_slice(&len);
    body.extend([24, 100, 64, 1, 16, 100, 65]);
    let update = frame(MessageType::Update, &body).unwrap();
    stream.write_all(&update).unwrap();
    stream
}

fn shows_a_route_in_full(c: &mut Client) {
    let hop = connected_next_hop().to_string();
    let route = c.ask("show route 100.64.1.0/24 all").replace(&hop, "HOP");
    let mut lines: Vec<&str> = route.lines().collect();
    // Which interface that is on is this machine's business.
    assert!(lines.remove(2).starts_with(" \tvia HOP on "), "{route}");
    assert_eq!(
        lines.join("\n"),
        "\
1007-Table master4:
 100.64.1.0/24        unicast [bgp1 TIME from 127.0.0.1] * (100) [AS64502i]
1012-\tpreference: 100
 \tfrom: 127.0.0.1
 \tsource: BGP
 \tbgp_origin: IGP
 \tbgp_path: 65001 64500 64501 64502
 \tbgp_next_hop: HOP
 \tbgp_med: 50
 \tbgp_local_pref: 100
 \tbgp_community: (65001,1)
 \tbgp_ext_community: (rt, 65001, 7)
 \tbgp_large_community: (65001, 2, 3)
1008-\tInternal route handling values: 0L 0G 0S id 0
0000 "
    );
}

#[test]
fn birdc_is_answered_as_by_bird() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut d = Daemon::start("birdc", listener.local_addr().unwrap().port());
    let mut c = Client::connect(&d.dir.join("bird.ctl"), None);
    let mut peer = establish(&listener, &d);
    let deadline = Instant::now() + TIMEOUT;
    while !c.ask("show route count").contains("3 of 3 routes") {
        assert!(Instant::now() < deadline, "{}", d.log());
        thread::sleep(Duration::from_millis(20));
    }
    let head = "2002-Name       Proto      Table      State  Since         Info\n1002-";
    for (name, line) in [
        (
            "\"b*1\"",
            "bgp1       BGP        ---        up     TIME  Established",
        ),
        (
            "far",
            "far        BGP        ---        start  TIME  Passive",
        ),
    ] {
        // The neighbor that is far away begins on a thread of its own.
        let expected = format!("{head}{line}\n0000 ");
        let mut answer = c.ask(&format!("show protocols {name}"));
        while answer != expected && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
            answer = c.ask(&format!("show protocols {name}"));
        }
        assert_eq!(answer, expected);
    }
    shows_a_route_in_full(&mut c);
    for (command, answer) in [
        (
            "show route count",
            "1007-3 of 3 routes for 3 networks in table master4\n \
             0 of 0 routes for 0 networks in table master6\n\
             0014 Total: 3 of 3 routes for 3 networks in 2 tables",
        ),
        ("show route 1.2.3.0/24", "8001 Network not found"),
        (
            "show route where bgp_med = 50 count",
            "1007-2 of 3 routes for 3 networks in table master4\n \
             0 of 0 routes for 0 networks in table master6\n\
             0014 Total: 2 of 3 routes for 3 networks in 2 tables",
        ),
        ("show static", "1009-203.0.113.0/24\tblackhole\n0000 "),
        (
            "show ospf neighbors ospf1",
            "9001 syntax error, unexpected CF_SYM_UNDEFINED, expecting END or CF_SYM_KNOWN or TEXT",
        ),
        ("show ospf neighbors far", "9001 far: Not a OSPF protocol"),
        (
            "mrtdump nosuch off",
            "9001 syntax error, unexpected CF_SYM_UNDEFINED, expecting CF_SYM_KNOWN or TEXT or ALL",
        ),
        ("mrtdump far off", "0000 "),
        (
            "show rip neighbors",
            "9001 There is no RIP protocol running",
        ),
        ("show protocols \"x*\"", "8003 No protocols match"),
        ("eval 2 + 3 * 4", "0023 14"),
        ("configure confirm", "0019 Nothing to do"),
        ("debug far all", "0000 "),
        ("disable far \"back soon\"", "0009-far: disabled\n0000 "),
        ("disable far", "0008-far: already disabled\n0000 "),
        ("enable \"f*\"", "0011-far: enabled\n0000 "),
        ("reload filters far", "0008-far: is not UP\n0000 "),
        (
            "reload bgp out bgp1",
            "0015-bgp1.ipv4: reloading from table by simple refeed\n0000 ",
        ),
        ("reload filters bgp1", "0015-bgp1: reloading\n0000 "),
    ] {
        assert_eq!(c.ask(command), answer, "{command}");
    }
    let all = c.ask("show protocols all bgp1");
    for line in [
        "     Neighbor AS:      65001",
        "     Session:          external AS4",
        "     Routes:         2 imported, 1 exported, 2 preferred",
        "       Import updates:              2          0          0          0          0          0          2",
    ] {
        assert!(all.lines().any(|l| l == line), "{line}\nis not in\n{all}");
    }
    // What a client restricted itself to stays so.
    assert_eq!(c.ask("restrict"), "0016 Access restricted");
    assert_eq!(c.ask("down"), "8007 Access denied");
    // The other socket, and the end of it all, which the neighbor is told of.
    let mut c = Client::connect(&d.dir.join("ctl.sock"), Some("bird"));
    assert_eq!(
        c.ask("disable bgp1 \"for good\""),
        "0009-bgp1: disabled\n0000 "
    );
    let mut said = Vec::new();
    peer.read_to_end(&mut said).unwrap();
    // Cease / Administrative Shutdown with the message (RFC 9003 §2).
    assert!(said.ends_with(b"\x03\x06\x02\x08for good"), "{said:?}");
    assert_eq!(c.ask("down"), "0007 Shutdown requested");
    assert!(d.ended(), "{}", d.log());
}

#[test]
fn a_configuration_nobody_confirms_is_undone() {
    let mut d = Daemon::start("undo", 1);
    let mut c = Client::connect(&d.dir.join("bird.ctl"), None);
    let file = d.dir.join("bgpfcd.conf");
    let other = d.dir.join("other.conf");
    let text = fs::read_to_string(&file).unwrap();
    fs::write(&other, text.replace("name far", "name near")).unwrap();
    let has = |c: &mut Client, name: &str| {
        let answer = c.ask(&format!("show protocols \"{name}\""));
        answer.contains(&format!(" {name} ")) || answer.contains(&format!("-{name} "))
    };
    assert!(has(&mut c, "far"));
    let answer = c.ask(&format!("configure \"{}\" timeout 1", other.display()));
    assert!(answer.contains("0022-Undo scheduled in 1 s"), "{answer}");
    assert!(answer.ends_with("0003 Reconfigured"), "{answer}");
    assert!(has(&mut c, "near"));
    let deadline = Instant::now() + TIMEOUT;
    while !has(&mut c, "far") {
        assert!(Instant::now() < deadline, "{}", d.log());
        thread::sleep(Duration::from_millis(50));
    }
    // This time somebody does.
    c.ask(&format!("configure \"{}\" timeout 1", other.display()));
    assert_eq!(c.ask("configure confirm"), "0018 Reconfiguration confirmed");
    thread::sleep(Duration::from_millis(1500));
    assert!(has(&mut c, "near"));
    assert_eq!(
        c.ask("configure undo"),
        "0021-Undo requested\n0003 Reconfigured"
    );
    assert!(has(&mut c, "far"));
    // What is wrong with a file is said, and nothing changes.
    fs::write(&other, "router-id 1").unwrap();
    let answer = c.ask(&format!("configure \"{}\"", other.display()));
    assert!(answer.contains("8002"), "{answer}");
    let answer = c.ask(&format!("configure check \"{}\"", file.display()));
    assert!(answer.ends_with("0020 Configuration OK"), "{answer}");
    assert!(has(&mut c, "far"));
    assert_eq!(c.ask("graceful restart"), "0025 Graceful restart requested");
    assert!(d.ended(), "{}", d.log());
    assert!(!d.dir.join("bird.ctl").exists());
}

/// A configuration that cannot be gone back to now can be later: here its key is away.
#[test]
fn an_undo_that_fails_can_be_asked_for_again() {
    let d = Daemon::start("undo-again", 1);
    let mut c = Client::connect(&d.dir.join("bird.ctl"), None);
    let (file, key) = (d.dir.join("bgpfcd.conf"), d.dir.join("key"));
    let text = fs::read_to_string(&file).unwrap();
    fs::write(&key, "secret\n").unwrap();
    let mode = std::os::unix::fs::PermissionsExt::from_mode(0o600);
    fs::set_permissions(&key, mode).unwrap();
    let of_key = format!("name far; password-file \"{}\";", key.display());
    let signed = d.dir.join("signed.conf");
    fs::write(&signed, text.replace("name far;", &of_key)).unwrap();
    let mut configure = |file: &Path| c.ask(&format!("configure \"{}\"", file.display()));
    let answer = configure(&signed);
    assert!(answer.ends_with("0003 Reconfigured"), "{answer}");
    let answer = configure(&file);
    assert!(answer.ends_with("0003 Reconfigured"), "{answer}");
    fs::rename(&key, d.dir.join("away")).unwrap();
    let answer = c.ask("configure undo");
    assert!(!answer.contains("0003"), "{answer}");
    fs::rename(d.dir.join("away"), &key).unwrap();
    let done = "0021-Undo requested\n0003 Reconfigured";
    assert_eq!(c.ask("configure undo"), done);
}

/// Commands switch every protocol of a file in BIRD's language, until it is read again.
#[test]
fn commands_switch_protocols_until_the_file_is_read_again() {
    let conf = "router id 192.0.2.1; log stderr { warning, error }; ipv4 table t2;
        protocol device { }
        protocol static s1 { ipv4; route 10.1.0.0/16 blackhole; }
        protocol static s2 { ipv4 { table t2; }; route 10.9.0.0/16 blackhole; }
        protocol pipe pp { table master4; peer table t2; import all; export all; }
        protocol bgp far { passive; local 127.0.0.7 port PORT as 65000;
          neighbor 127.0.0.3 as 65003; strict bind; ipv4 { import all; export all; }; }";
    let d = Daemon::as_bird("switch", &conf.replace("PORT", &port::free().to_string()));
    let mut c = Client::connect(&d.dir.join("bird.ctl"), None);
    // How many routes each table has, once it is so.
    let has = |c: &mut Client, master: usize, t2: usize| {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let answer = c.ask("show route count table all");
            let line = |n: usize, table: &str| {
                answer.contains(&format!(
                    "{n} of {n} routes for {n} networks in table {table}"
                ))
            };
            if line(master, "master4") && line(t2, "t2") {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{master} {t2}: {answer}\n{}",
                d.log()
            );
            thread::sleep(Duration::from_millis(20));
        }
    };
    has(&mut c, 2, 2);
    for (command, answer, master, t2) in [
        ("disable s1", "0009-s1: disabled\n0000 ", 1, 1),
        ("disable s1", "0008-s1: already disabled\n0000 ", 1, 1),
        ("enable s1", "0011-s1: enabled\n0000 ", 2, 2),
        ("enable s1", "0010-s1: already enabled\n0000 ", 2, 2),
        ("disable pp", "0009-pp: disabled\n0000 ", 1, 1),
        ("restart s2", "0012-s2: restarted\n0000 ", 1, 1),
        ("disable far", "0009-far: disabled\n0000 ", 1, 1),
        // The order is that of `show protocols`, and one command leaves what others did.
        (
            "disable \"s*\"",
            "0009-s1: disabled\n s2: disabled\n0000 ",
            0,
            0,
        ),
    ] {
        assert_eq!(c.ask(command), answer, "{command}");
        has(&mut c, master, t2);
    }
    let down = |c: &mut Client| {
        let answer = c.ask("show protocols");
        answer.lines().filter(|l| l.contains(" down ")).count()
    };
    assert_eq!(down(&mut c), 4);
    assert!(c.ask("configure").ends_with("0003 Reconfigured"));
    has(&mut c, 2, 2);
    // The thread of the neighbor hears of it by itself.
    let deadline = Instant::now() + TIMEOUT;
    while down(&mut c) > 0 {
        assert!(Instant::now() < deadline, "{}", d.log());
        thread::sleep(Duration::from_millis(20));
    }
}

/// `birdc` drops a line of 4096 octets, so that a route with hundreds of communities would be
/// shown without them.
#[test]
fn hundreds_of_communities_are_on_several_lines() {
    let each =
        |n: std::ops::Range<u32>, one: &dyn Fn(u32) -> String| -> String { n.map(one).collect() };
    let pairs = each(1..900, &|n| format!("bgp_community.add((65000,{n}));"));
    let large = each(1..500, &|n| {
        format!("bgp_large_community.add((65000,{n},7));")
    });
    let path = each(1..250, &|n| {
        format!("bgp_path.prepend({});", 4_200_000_000 + n)
    });
    let providers = each(65_002..65_300, &|n| format!(", {n}"));
    let conf = format!(
        "router id 192.0.2.1; log stderr {{ warning, error }}; aspa table a;
        protocol static {{ aspa; route aspa 65002 providers 65001{providers}; }}
        protocol static {{ ipv4; route 10.1.0.0/16 blackhole {{ {pairs} {large} {path} }}; }}
        protocol bgp far {{ passive; local 127.0.0.7 port {} as 65000;
          neighbor 127.0.0.3 as 65003; strict bind; ipv4 {{ import none; export none; }}; }}",
        port::free()
    );
    let d = Daemon::as_bird("long-lines", &conf);
    let mut c = Client::connect(&d.dir.join("bird.ctl"), None);
    let answer = c.ask("show route table master4 all") + &c.ask("show route table a all");
    assert!(answer.lines().all(|l| l.len() < 520), "{answer}");
    let (first, last) = ("\tbgp_community: (65000,1) ", "(65000,899)\n");
    assert!(answer.contains(first) && answer.contains(last), "{answer}");
    // 65000, a number up to 899 and 7, in every list once.
    let found = |of: &str| answer.matches(of).count();
    assert_eq!(found("(65000,"), 899 + 499, "{answer}");
    assert_eq!(found("..."), 2, "{answer}");
}

/// ASPA records of the file are in a table that commands show, and expressions may ask it.
#[test]
fn aspas_are_shown_and_asked_for() {
    let conf = "router id 192.0.2.1; log stderr { warning, error }; roa4 table r; aspa table a;
        protocol static as1 { aspa; route aspa 65002 providers 65009, 65001; route aspa 5 transit; }
        protocol static as2 { aspa; route aspa 65002 providers 65003; }
        protocol static { roa4; route 10.1.0.0/16 max 24 as 5; }
        protocol static { ipv4; route 10.1.0.0/16 blackhole { bgp_path.prepend(5); }; }
        protocol bgp far { passive; local 127.0.0.7 port PORT as 65000;
          neighbor 127.0.0.3 as 65003; strict bind; ipv4 { import none; export none; }; }";
    // Without a neighbor it would listen on port 179, which another run of the tests may have.
    let d = Daemon::as_bird("aspas", &conf.replace("PORT", &port::free().to_string()));
    let mut c = Client::connect(&d.dir.join("bird.ctl"), None);
    let answer = c.ask("show route table a all");
    let lines: Vec<&str> = answer.lines().collect();
    assert_eq!(lines.len(), 1 + 3 * 5 + 1, "{answer}");
    for (n, start, end) in [
        (1, "1007-5                     [as1 ", " * (200)"),
        (6, " 65002                 [as1 ", " * (200)"),
        (11, "                       [as2 ", "] (200)"),
    ] {
        let line = lines[n];
        let is_so = |l: &str| l.trim_start_matches("1007-").ends_with(end);
        let start = start.trim_start_matches("1007-").trim_start();
        assert!(line.contains(start) && is_so(line), "{line}\n{answer}");
    }
    for (n, providers) in [(4, "0"), (9, "65009 65001"), (14, "65003")] {
        assert_eq!(lines[n].trim(), format!("aspa_providers: {providers}"));
    }
    let count = c.ask("show route protocol as2 count");
    assert!(
        count.contains("1 of 3 routes for 2 networks in table a"),
        "{count}"
    );
    assert!(c.ask("show route aspa 5").contains("[as1 "));
    assert!(
        c.ask("show route aspa 6")
            .contains("8001 Network not found")
    );
    // All of them, with a line between two.
    let all = c.ask("show static");
    let all: Vec<&str> = all.lines().map(|l| l.trim_start_matches("1009-")).collect();
    let statics = ["65002", " 5", "", " 65002", "", " 10.1.0.0/16-24 AS5", ""];
    let trimmed: Vec<&str> = all.iter().map(|l| l.trim_end()).collect();
    assert_eq!(trimmed[..7], statics, "{all:?}");
    assert!(c.ask("show static as1").starts_with("1009-65002\n 5"));
    let of = |c: &mut Client, e: &str| c.ask(&format!("eval {e}"));
    let path = "+empty+.prepend(65002).prepend(65003)";
    let up = of(&mut c, &format!("aspa_check(a, {path}, true) = ASPA_VALID"));
    assert!(up.contains("TRUE"), "{up}");
    let origin = of(&mut c, "roa_check(r, 10.1.2.0/24, 6) = ROA_INVALID");
    assert!(origin.contains("TRUE"), "{origin}");
    // One of a path that the filter has made.
    let valid = c.ask("show route where roa_check(r, net, 5) = ROA_VALID");
    assert!(valid.contains("10.1.0.0/16"), "{valid}");
    // Filters ask the records themselves too.
    for (of, n) in [
        ("net.asn = 5", 1),
        ("net.maxlen = 23", 0),
        ("net.len = 16 && source = RTS_STATIC", 1),
        ("proto = \"static1\" && preference = 200", 1),
        // They have no path.
        ("roa_check(r, net, bgp_path.last) = ROA_INVALID", 0),
    ] {
        let shown = c.ask(&format!("show route table r where {of}"));
        assert_eq!(shown.matches("AS5 ").count(), n, "{of}: {shown}");
    }
    let of_aspas = c.ask("show route table a where net.asn = 5 count");
    assert!(of_aspas.contains("1 of 3 routes"), "{of_aspas}");
    // What a filter has changed is shown as it is then.
    let changed =
        c.ask("show route table master4 filter { bgp_community.add((1,2)); accept; } all");
    assert!(changed.contains("bgp_community: (1,2)"), "{changed}");
    // What is reloaded has no line for each channel, and what cannot be says so.
    let reloaded = c.ask("reload filters as1");
    assert_eq!(reloaded, "0015-as1: reloading\n0000 ");
    let asked = c.ask("reload bgp as1");
    assert!(asked.starts_with("8006-as1: not reloading"), "{asked}");
}

/// With `deterministic med on` the routes of one neighboring AS are compared first, and one
/// that is worse than the best of them has a mark.
#[test]
fn routes_that_their_neighbors_beat_have_a_mark() {
    let listeners =
        ["127.0.0.1", "127.0.0.2", "127.0.0.3"].map(|a| TcpListener::bind((a, 0)).unwrap());
    let ours = port::free();
    let one = |(n, l): (usize, &TcpListener)| {
        let addr = l.local_addr().unwrap();
        format!(
            "protocol bgp b{n} {{ local 127.0.0.7 port {ours} as 65000; multihop;
               neighbor {} port {} as 65001; deterministic med on;
               ipv4 {{ import all; export none; }}; }}\n",
            addr.ip(),
            addr.port()
        )
    };
    let conf = listeners.iter().enumerate().map(one).collect::<String>();
    let conf = format!("router id 192.0.2.1; log stderr {{ warning, error }}; {conf}");
    let d = Daemon::as_bird("marks", &conf);
    let meds = (1..).zip([50, 50, 60]);
    let sessions = listeners.iter().zip(meds);
    let _open: Vec<TcpStream> = sessions
        .map(|(l, (id, med))| session(l, &d, id, med))
        .collect();
    let mut c = Client::connect(&d.dir.join("bird.ctl"), None);
    let deadline = Instant::now() + TIMEOUT;
    let answer = loop {
        let answer = c.ask("show route 100.65.0.0/16");
        if answer.matches("AS64502i").count() == 3 {
            break answer;
        }
        assert!(Instant::now() < deadline, "{answer}\n{}", d.log());
        thread::sleep(Duration::from_millis(20));
    };
    for (name, mark) in [
        ("b0", "] * (100) ["),
        ("b1", "] (100) ["),
        ("b2", "] (100-) ["),
    ] {
        let line = answer.lines().find(|l| l.contains(&format!("[{name} ")));
        assert!(line.unwrap().contains(mark), "{answer}");
    }
}

/// Every `cli` is listened at, and with `restrict` nothing can be changed there.
#[test]
fn a_restricted_socket_is_for_looking_only() {
    let first = std::env::temp_dir().join(format!("bgpfcd-look-{}.ctl", std::process::id()));
    let conf = format!(
        "router id 192.0.2.1;\nprotocol device {{ }}\nprotocol static s1 {{ ipv4; }}\n\
         cli \"{}\" {{ restrict; }};",
        first.display()
    );
    let d = Daemon::as_bird("restricted", &conf);
    let mut free = Client::connect(&d.dir.join("bird.ctl"), None);
    let mut c = Client::connect(&first, None);
    for command in [
        "disable s1",
        "down",
        "configure",
        "configure \"/etc/passwd\"",
        "debug all all",
    ] {
        assert_eq!(c.ask(command), "8007 Access denied", "{command}");
    }
    assert!(c.ask("show protocols s1").contains(" up "));
    assert_eq!(free.ask("disable s1"), "0009-s1: disabled\n0000 ");
    drop(d);
    let _ = fs::remove_file(first);
}

/// RFC 9003 §2: any UTF-8, which is not to look like lines of ours or to move the cursor.
#[test]
fn a_neighbor_cannot_write_lines_of_ours() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let d = Daemon::start("says", listener.local_addr().unwrap().port());
    let mut stream = establish(&listener, &d);
    let text = b"bye\n  BGP state:          Established\x1b[2J";
    let body = [&[6, 2, u8::try_from(text.len()).unwrap()][..], text].concat();
    let message = frame(MessageType::Notification, &body).unwrap();
    stream.write_all(&message).unwrap();
    let mut c = Client::connect(&d.dir.join("bird.ctl"), None);
    let deadline = Instant::now() + TIMEOUT;
    let shown = loop {
        let shown = c.ask("show protocols all bgp1");
        if shown.contains("Message:") {
            break shown;
        }
        assert!(Instant::now() < deadline, "{shown}\n{}", d.log());
        thread::sleep(Duration::from_millis(50));
    };
    let line = "bye\\n  BGP state:          Established\\u{001b}[2J";
    assert!(shown.contains(line), "{shown}");
    assert_eq!(shown.matches("BGP state:").count(), 2, "{shown}");
    assert!(!shown.contains('\u{1b}'), "{shown}");
}
