//! Options of BIRD's files (`docs/bird.md`), one test each: BIRD and bgpfcd run the same file,
//! one after the other in the same place, through the same events. What `birdc` says and what
//! the kernel has after each of them is the same.
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird` and `birdc` of version 3 on
//! `PATH`, and a built `bgpfcd`.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::time::Duration;

use interop::{Daemon, Lab, RtrStub, bgpfcd_path, wait_for};

/// The two in turn: BIRD's, and bgpfcd by that name.
fn programs(lab: &Lab) -> [PathBuf; 2] {
    let ours = lab.dir.join("bird");
    if !ours.exists() {
        symlink(bgpfcd_path(), &ours).unwrap();
    }
    ["bird".into(), ours]
}

/// One of them, running in a namespace of the lab.
struct Running<'l> {
    lab: &'l Lab,
    daemon: Daemon,
    socket: PathBuf,
    config: PathBuf,
}

impl<'l> Running<'l> {
    fn start(lab: &'l Lab, program: &std::path::Path, text: &str) -> Running<'l> {
        let [socket, config, log] = ["run.ctl", "run.conf", "run.log"].map(|f| lab.dir.join(f));
        let _ = fs::remove_file(&socket);
        fs::write(&config, text).unwrap();
        let mut cmd = lab.exec(&lab.a, program.to_str().unwrap());
        cmd.arg("-f").arg("-c").arg(&config).arg("-s").arg(&socket);
        let daemon = Daemon::start(cmd, log);
        let r = Running {
            lab,
            daemon,
            socket,
            config,
        };
        let is_up = || r.socket.exists() && r.ask("show status").contains("up and running");
        assert!(wait_for(Duration::from_secs(20), is_up), "{}", r.log());
        r
    }

    fn log(&self) -> String {
        self.daemon.log_text()
    }

    fn ask(&self, command: &str) -> String {
        let mut cmd = std::process::Command::new("birdc");
        cmd.arg("-s").arg(&self.socket).args(command.split(' '));
        let out = cmd.output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn configure(&self, text: &str) -> String {
        fs::write(&self.config, text).unwrap();
        self.ask("configure")
    }

    /// Each route or line that `commands` show, without the times, and those of the kernel's
    /// that it has put there.
    fn said(&self, commands: &[&str]) -> Vec<String> {
        let is_time = |w: &str| w.matches(':').count() == 2 && w.contains('.');
        let mut all: Vec<String> = Vec::new();
        for command in commands {
            let mut its: Vec<String> = Vec::new();
            for line in self.ask(command).lines().skip(1) {
                let words = line.split([' ', ']']).filter(|w| is_time(w));
                let line = words.fold(line.to_owned(), |l, w| l.replace(w, "TIME"));
                match its.last_mut() {
                    Some(last) if line.starts_with('\t') => *last += &line,
                    _ => its.push(line),
                }
            }
            its.sort();
            all.extend(its);
        }
        let of_kernel = Daemon::ip_in(self.lab, &self.lab.a, &["route", "show"]);
        let of_kernel = of_kernel.lines().filter(|l| l.contains("proto bird"));
        all.extend(of_kernel.map(|l| l.trim_end().to_owned()));
        all
    }
}

impl Drop for Running<'_> {
    /// It takes its routes away.
    fn drop(&mut self) {
        self.daemon.terminate(Duration::from_secs(20));
    }
}

/// Run `ip` in one of the namespaces.
fn ip(lab: &Lab, ns: &str, args: &str) {
    let status = lab.exec(ns, "ip").args(args.split(' ')).status();
    assert!(status.unwrap().success(), "ip {args}");
}

/// `check link` of `static` and of `direct`: what goes over an interface is gone with its carrier,
/// if the file says so, and with the interface in any case.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn check_link_does_the_same() {
    let lab = Lab::new("bocl", 131);
    let (a, b) = (lab.a_link(), lab.b_link());
    ip(&lab, &lab.a, "link add d0 type veth peer name d1");
    ip(&lab, &lab.a, "link set d1 up");
    ip(&lab, &lab.a, "addr add 10.77.0.1/24 dev d0");
    ip(&lab, &lab.a, "link set d0 up");
    let text = |check: &str| {
        format!(
            "router id {us};\nprotocol device {{ }}\n\
             protocol direct {{ {check} ipv4; }}\n\
             protocol kernel {{ ipv4 {{ export where source = RTS_STATIC; }}; }}\n\
             protocol static first {{ {check} ipv4;\n\
               route 10.1.0.0/24 via {them};\n\
               route 10.1.1.0/24 via \"{a}\";\n\
               route 10.1.2.0/24 via 10.77.0.2 via {them};\n\
               route 10.1.3.0/24 via 10.77.0.2;\n\
               route 10.1.4.0/24 blackhole; }}\n\
             protocol static second {{ ipv4;\n\
               route 10.2.0.0/24 via {them};\n\
               route 10.2.1.0/24 via \"{a}\"; }}\n",
            us = lab.a_addr,
            them = lab.b_addr,
        )
    };
    let commands = ["show route", "show static first", "show static second"];
    let events = [
        (&lab.b, format!("link set {b} down")),
        (&lab.b, format!("link set {b} up")),
        (&lab.a, format!("link set {a} down")),
        (&lab.a, format!("link set {a} up")),
    ];
    for check in ["", "check link;"] {
        let [theirs, ours] = programs(&lab).map(|program| {
            let r = Running::start(&lab, &program, &text(check));
            let settle = || std::thread::sleep(Duration::from_secs(2));
            settle();
            let mut all = vec![r.said(&commands)];
            for (ns, event) in &events {
                ip(&lab, ns, event);
                settle();
                all.push(r.said(&commands));
            }
            all
        });
        for (step, (theirs, ours)) in theirs.iter().zip(&ours).enumerate() {
            assert_eq!(ours, theirs, "`{check}`, after {step} events");
        }
        // The carrier alone, with the option alone.
        let dark = ours[1]
            .iter()
            .any(|l| l.starts_with("10.1.1.0/24 via") || l.contains("dormant"));
        assert_eq!(dark, !check.is_empty(), "{:#?}", ours[1]);
    }
    // BIRD 3.4.1 leaves some of the routes as they were after a `configure` that changes it.
    let r = Running::start(&lab, &programs(&lab)[1], &text(""));
    ip(&lab, &lab.b, &format!("link set {b} down"));
    let has = |net: &str| r.ask(&format!("show route for {net}")).contains(net);
    let nets = ["10.1.0.0/24", "10.1.1.0/24"];
    let all = |there: bool| {
        wait_for(Duration::from_secs(5), || {
            nets.iter().all(|n| has(n) == there)
        })
    };
    assert!(all(true), "{}", r.log());
    for check in ["check link;", "", "check link;"] {
        r.configure(&text(check));
        assert!(all(check.is_empty()), "`{check}`\n{}", r.log());
        assert!(has("10.2.0.0/24"), "{}", r.log());
    }
}

/// A BIRD in B that waits for the session with A's `ours`.
fn other_side(lab: &Lab, ours: &str, options: &str) -> Daemon {
    let conf = format!(
        "router id {them};\nprotocol device {{ }}\n\
         protocol static {{ ipv4; route 192.0.2.0/24 blackhole; }}\n\
         protocol bgp n {{ local {them} as 65001; neighbor {ours} as 65000; {options}\n\
           ipv4 {{ import all; export all; }}; }}\n",
        them = lab.b_addr,
    );
    let path = lab.dir.join("other.conf");
    fs::write(&path, conf).unwrap();
    let mut cmd = lab.exec(&lab.b, "bird");
    cmd.arg("-f").arg("-c").arg(path);
    cmd.arg("-s").arg(lab.dir.join("other.ctl"));
    Daemon::start(cmd, lab.dir.join("other.log"))
}

/// `free bind`: an address that comes later is listened at from the start, and the session runs
/// from it once it is there.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn free_bind_does_the_same() {
    let lab = Lab::new("bofb", 132);
    let late = "10.99.132.77";
    // It is this side that connects.
    let _other = other_side(&lab, late, "connect delay time 1; connect retry time 1;");
    let text = |free: &str| {
        format!(
            "router id {};\nprotocol device {{ }}\n\
             protocol bgp n {{ local {late} as 65000; neighbor {} as 65001; strict bind; {free}\n\
               passive; ipv4 {{ import all; export none; }}; }}\n",
            lab.a_addr, lab.b_addr
        )
    };
    let [theirs, ours] = programs(&lab).map(|program| {
        let r = Running::start(&lab, &program, &text("free bind;"));
        let mut ss = lab.exec(&lab.a, "ss");
        let listens = ss.args(["-Hltn"]).output().unwrap();
        let listens = String::from_utf8_lossy(&listens.stdout).into_owned();
        assert!(listens.contains(&format!("{late}:179")), "{listens}");
        ip(
            &lab,
            &lab.a,
            &format!("addr add {late}/24 dev {}", lab.a_link()),
        );
        let is_up = || r.ask("show protocols").contains("Established");
        assert!(wait_for(Duration::from_secs(30), is_up), "{}", r.log());
        let has = || r.ask("show route").contains("192.0.2.0/24");
        assert!(wait_for(Duration::from_secs(10), has), "{}", r.log());
        let said = r.said(&["show route"]);
        ip(
            &lab,
            &lab.a,
            &format!("addr del {late}/24 dev {}", lab.a_link()),
        );
        said
    });
    assert_eq!(ours, theirs);
}

/// `protocol rpki` with an address of its own, maximum lengths that do not count, and TCP MD5: the
/// cache takes no other address and no other password.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn rpki_options_do_the_same() {
    let lab = Lab::new("borp", 133);
    let ours = lab.add_a_addr(77);
    let vrps = [
        ("192.0.2.0/24", 24, 65_001),
        ("192.0.2.0/24", 26, 65_001),
        ("198.51.100.0/24", 25, 65_002),
    ];
    let bind = format!("{}:323", lab.b_addr);
    let _cache = RtrStub::start_signed(&lab, &lab.b, &bind, &vrps, (ours, "the key"));
    let text = |password: &str, more: &str| {
        format!(
            "router id {us};\nroa4 table r4;\nprotocol device {{ }}\n\
             protocol rpki cache {{ roa4 {{ table r4; }}; remote {them} port 323;\n\
               local address {ours}; retry keep 1; {more}\n\
               transport tcp {{ authentication md5; password \"{password}\"; }}; }}\n",
            us = lab.a_addr,
            them = lab.b_addr,
        )
    };
    let commands = [
        "show route table r4",
        "eval roa_check(r4, 192.0.2.0/28, 65001) = ROA_VALID",
        "eval roa_check(r4, 192.0.2.0/28, 65002) = ROA_INVALID",
    ];
    let [theirs, ours] = programs(&lab).map(|program| {
        let r = Running::start(&lab, &program, &text("another", "ignore max length;"));
        let has = || r.ask("show route table r4").contains("198.51.100.0/24");
        std::thread::sleep(Duration::from_secs(4));
        assert!(!has(), "{}", r.log());
        r.configure(&text("the key", "ignore max length;"));
        assert!(wait_for(Duration::from_secs(20), has), "{}", r.log());
        let loose = r.said(&commands);
        // As the cache has them, after a new session.
        r.configure(&text("the key", ""));
        let as_they_are = || r.ask("show route table r4").contains("198.51.100.0/24-25");
        assert!(
            wait_for(Duration::from_secs(20), as_they_are),
            "{}",
            r.log()
        );
        [loose, r.said(&commands)]
    });
    assert!(
        ours[0]
            .iter()
            .any(|l| l.starts_with("192.0.2.0/24-32 AS65001")),
        "{ours:#?}"
    );
    assert_eq!(ours, theirs);
}

/// `neighbor` of `protocol bfd`, whom no other protocol asks for, and `bfd` of static routes, which
/// are used while the session is up.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn bfd_by_itself_does_the_same() {
    let lab = Lab::new("bobf", 134);
    let (a, b) = (lab.a_link(), lab.b_link());
    let (us, them) = (lab.a_addr, lab.b_addr);
    // Another network on the same link: BIRD has one session for an address and an interface.
    let second = "10.78.0.2";
    ip(&lab, &lab.a, &format!("addr add 10.78.0.1/24 dev {a}"));
    ip(&lab, &lab.b, &format!("addr add {second}/24 dev {b}"));
    ip(&lab, &lab.a, "link add d0 type veth peer name d1");
    ip(&lab, &lab.a, "addr add 10.77.0.1/24 dev d0");
    ip(&lab, &lab.a, "link set d0 up");
    ip(&lab, &lab.a, "link set d1 up");
    let other = |neighbors: &str| {
        let conf = lab.dir.join("other.conf");
        let text = format!(
            "router id {them};\nprotocol device {{ }}\n\
             protocol bfd {{ interface \"*\" {{ interval 100 ms; }}; {neighbors} }}\n"
        );
        fs::write(&conf, text).unwrap();
        let mut cmd = lab.exec(&lab.b, "bird");
        cmd.arg("-f").arg("-c").arg(conf);
        cmd.arg("-s").arg(lab.dir.join("other.ctl"));
        Daemon::start(cmd, lab.dir.join("other.log"))
    };
    let both = format!("neighbor {us}; neighbor 10.78.0.1;");
    let text = |more: &str| {
        format!(
            "router id {us};\nprotocol device {{ }}\n\
             protocol kernel {{ ipv4 {{ export all; }}; }}\n\
             protocol bfd watch {{ interface \"{a}\" {{ interval 100 ms; multiplier 3; }};\n\
               interface \"d*\" {{ min tx interval 300 ms; min rx interval 70 ms; }};\n\
               multihop {{ interval 200 ms; }};\n\
               neighbor {second}; neighbor 10.77.0.7 dev \"d0\"; neighbor 10.77.0.8 dev \"{a}\";\n\
               neighbor 10.77.0.9 local 10.77.0.77; neighbor 192.0.2.1;\n\
               neighbor 192.0.2.2 local {us} multihop; {more} }}\n\
             protocol static s {{ ipv4;\n\
               route 10.1.0.0/24 via {them} bfd;\n\
               route 10.1.1.0/24 via {second} bfd via {them} bfd;\n\
               route 10.1.2.0/24 via 10.77.0.2 bfd;\n\
               route 10.1.3.0/24 via {them};\n\
               route 10.1.4.0/24 via \"{a}\" bfd; }}\n"
        )
    };
    let commands = ["show route", "show static s", "show bfd sessions"];
    let [theirs, ours] = programs(&lab).map(|program| {
        let r = Running::start(&lab, &program, &text(""));
        let up = |n: usize| {
            let said = || r.ask("show bfd sessions");
            let is_up = || said().matches(" Up ").count() == n;
            assert!(
                wait_for(Duration::from_secs(10), is_up),
                "{}\n{}",
                said(),
                r.log()
            );
            // The packets after it say how often there are to be some.
            std::thread::sleep(Duration::from_secs(1));
        };
        let mut all = Vec::new();
        // Nobody is there yet, then one of the two, then both.
        up(0);
        all.push(r.said(&commands));
        let one = other(&format!("neighbor {us};"));
        up(1);
        all.push(r.said(&commands));
        drop(one);
        up(0);
        let _both = other(&both);
        up(2);
        all.push(r.said(&commands));
        ip(&lab, &lab.b, &format!("link set {b} down"));
        up(0);
        all.push(r.said(&commands));
        ip(&lab, &lab.b, &format!("link set {b} up"));
        up(2);
        ip(&lab, &lab.a, &format!("link set {a} down"));
        up(0);
        all.push(r.said(&commands));
        ip(&lab, &lab.a, &format!("link set {a} up"));
        up(2);
        all.push(r.said(&commands));
        // A session more, and those that there are go on.
        r.configure(&text("neighbor 10.77.0.5;"));
        up(2);
        all.push(r.said(&["show bfd sessions"]));
        all
    });
    for (step, (theirs, ours)) in theirs.iter().zip(&ours).enumerate() {
        assert_eq!(ours, theirs, "step {step}");
    }
    assert_eq!(theirs.len(), ours.len());
}

/// Passwords of RIP with BLAKE2, which no RFC has: BIRD and bgpfcd take each other's routes.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn rip_with_blake2_between_the_two() {
    let lab = Lab::new("bobl", 135);
    let text = |us: std::net::Ipv4Addr, own: u8, algorithm: &str| {
        // Longer than a digest of 16 octets.
        format!(
            "router id {us};\nprotocol device {{ }}\n\
             protocol static {{ ipv4; route 10.{own}.0.0/16 blackhole; }}\n\
             protocol rip {{ ipv4 {{ import all; export where source = RTS_STATIC; }};\n\
               interface \"v*\" {{ update time 1; authentication cryptographic;\n\
                 password \"a secret of more than 16\" {{ algorithm {algorithm}; }}; }}; }}\n"
        )
    };
    for algorithm in ["blake2s128", "blake2s256", "blake2b256", "blake2b512"] {
        let conf = lab.dir.join("other.conf");
        fs::write(&conf, text(lab.b_addr, 2, algorithm)).unwrap();
        let mut cmd = lab.exec(&lab.b, "bird");
        let theirs = lab.dir.join("other.ctl");
        cmd.arg("-f").arg("-c").arg(conf).arg("-s").arg(&theirs);
        let _other = Daemon::start(cmd, lab.dir.join("other.log"));
        let program = programs(&lab)[1].clone();
        let r = Running::start(&lab, &program, &text(lab.a_addr, 1, algorithm));
        let has = |socket: &std::path::Path, net: &str| {
            let mut cmd = std::process::Command::new("birdc");
            let out = cmd.arg("-s").arg(socket).args(["show", "route"]).output();
            String::from_utf8_lossy(&out.unwrap().stdout).contains(net)
        };
        let both = || has(&r.socket, "10.2.0.0/16") && has(&theirs, "10.1.0.0/16");
        assert!(
            wait_for(Duration::from_secs(20), both),
            "{algorithm}\n{}",
            r.log()
        );
    }
}

/// `learn all` of `protocol kernel`: the networks of the interfaces come as routes of the kernel's
/// too, beside those of `direct`.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn learn_all_does_the_same() {
    let lab = Lab::new("bole", 136);
    let (a, them) = (lab.a_link(), lab.b_addr);
    ip(&lab, &lab.a, &format!("addr add 10.66.0.1/32 dev {a}"));
    ip(
        &lab,
        &lab.a,
        &format!("addr add 10.67.0.1 peer 10.67.0.2/32 dev {a}"),
    );
    for (net, protocol) in [
        ("default", "static"),
        ("10.50.0.0/16", "unspec"),
        ("10.51.0.0/16", "redirect"),
        ("10.52.0.0/16", "kernel"),
        ("10.53.0.0/16", "boot"),
        ("10.54.0.0/16", "static metric 7"),
    ] {
        ip(
            &lab,
            &lab.a,
            &format!("route add {net} via {them} proto {protocol}"),
        );
    }
    let text = |learn: &str, more: &str| {
        format!(
            "router id {};\nprotocol device {{ }}\n\
             protocol kernel {{ {learn}; ipv4 {{ export none; import filter {{\n\
               if krt_source = 3 then bgp_med = krt_metric + 1;\n\
               if krt_source = 2 && net.len = 24 then preference = 77; accept; }}; }}; }}\n{more}\n",
            lab.a_addr
        )
    };
    let direct = "protocol direct { ipv4 { import where net.len > 16; }; }\n\
                  protocol direct lo { interface \"lo\"; ipv4 { preference 99; }; }";
    let commands = [
        "show route all",
        "show route where source = RTS_DEVICE",
        "show route where source = RTS_INHERIT && krt_source != 2",
        "show route protocol kernel1",
    ];
    // What only the kernel knows, and BIRD's own numbers.
    let is_ours = |l: &str| {
        let only_there = ["krt_scope", "krt_prefsrc", "Internal route"];
        !only_there.iter().any(|w| l.contains(w))
    };
    let whole = |route: &String| {
        let lines = route.split('\t').filter(|l| is_ours(l));
        lines.collect::<Vec<_>>().join("\t")
    };
    for (learn, more) in [("learn", direct), ("learn all", ""), ("learn all", direct)] {
        let [theirs, ours] = programs(&lab).map(|program| {
            let r = Running::start(&lab, &program, &text(learn, more));
            // BIRD looks at the kernel's table once it has begun.
            std::thread::sleep(Duration::from_secs(3));
            let said = r.said(&commands);
            said.iter().map(whole).collect::<Vec<_>>()
        });
        assert_eq!(ours, theirs, "{learn}; {more}");
    }
}

/// `dev` and `onlink` of static routes: a router is on the interface that the file says, and with
/// `onlink` whether one of our networks has it or not.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn routers_on_an_interface_do_the_same() {
    let lab = Lab::new("boon", 137);
    let (a, us, them) = (lab.a_link(), lab.a_addr, lab.b_addr);
    ip(&lab, &lab.a, "link add d0 type veth peer name d1");
    ip(&lab, &lab.a, "addr add 10.77.0.1/24 dev d0");
    ip(&lab, &lab.a, "link set d0 up");
    ip(&lab, &lab.a, "link set d1 up");
    let text = format!(
        "router id {us};\nprotocol device {{ }}\n\
         protocol kernel {{ ipv4 {{ export all; }}; }}\n\
         protocol static first {{ ipv4;\n\
           route 10.1.0.0/24 via 10.44.0.1 dev \"{a}\" onlink;\n\
           route 10.1.1.0/24 via {them} dev \"{a}\";\n\
           route 10.1.2.0/24 via 10.77.0.5 dev \"{a}\";\n\
           route 10.1.3.0/24 via 10.44.0.1 dev \"{a}\";\n\
           route 10.1.4.0/24 via {them} dev \"{a}\" weight 3 via 10.44.0.2%d0 onlink;\n\
           route 10.1.5.0/24 via 10.99.137.9 dev \"{a}\" onlink;\n\
           route 10.1.6.0/24 via 10.44.0.3 dev \"none\" onlink;\n\
           route 0.0.0.0/0 via 10.44.0.1 dev \"{a}\" onlink; }}\n"
    );
    let commands = ["show route", "show static first"];
    let [theirs, ours] = programs(&lab).map(|program| {
        let r = Running::start(&lab, &program, &text);
        let settle = || std::thread::sleep(Duration::from_secs(2));
        settle();
        let mut all = vec![r.said(&commands)];
        for event in [format!("link set {a} down"), format!("link set {a} up")] {
            ip(&lab, &lab.a, &event);
            settle();
            all.push(r.said(&commands));
        }
        all
    });
    for (step, (theirs, ours)) in theirs.iter().zip(&ours).enumerate() {
        assert_eq!(ours, theirs, "after {step} events");
    }
}

/// `rr cluster id` of each client: what the clients and a neighbor that is none are told.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn clients_of_several_clusters_hear_the_same() {
    let lab = Lab::new("bocr", 138);
    let us = lab.a_addr;
    let all = [12, 13, 14, 15].map(|h| lab.add_b_addr(h));
    let _others = all.map(|them| {
        let n = them.octets()[3];
        let conf = format!(
            "router id {them};\nprotocol device {{ }}\n\
             protocol static {{ ipv4; route 192.0.2.{n}/32 blackhole; }}\n\
             protocol bgp n {{ local {them} as 65000; neighbor {us} as 65000; strict bind;\n\
               connect delay time 1; connect retry time 1; error wait time 1, 2;\n\
               ipv4 {{ import all; export where source = RTS_STATIC; }}; }}\n"
        );
        let path = lab.dir.join(format!("{them}.conf"));
        fs::write(&path, conf).unwrap();
        let mut cmd = lab.exec(&lab.b, "bird");
        cmd.arg("-f").arg("-c").arg(path);
        cmd.arg("-s").arg(lab.dir.join(format!("{them}.ctl")));
        Daemon::start(cmd, lab.dir.join(format!("{them}.log")))
    });
    let clusters = [
        "rr client; rr cluster id 1.1.1.1;",
        "rr client; rr cluster id 2.2.2.2;",
        "rr client;",
        "",
    ];
    let neighbors = all.iter().zip(clusters).map(|(them, cluster)| {
        format!(
            "protocol bgp {{ local {us} as 65000; neighbor {them} as 65000; {cluster}\n\
             connect delay time 1; connect retry time 1;\n\
             ipv4 {{ import all; export all; }}; }}\n"
        )
    });
    let neighbors = neighbors.collect::<Vec<_>>().concat();
    let text = format!("router id {us};\nprotocol device {{ }}\n{neighbors}");
    let [theirs, ours] = programs(&lab).map(|program| {
        let r = Running::start(&lab, &program, &text);
        let heard = |them: &std::net::Ipv4Addr| {
            let mut cmd = std::process::Command::new("birdc");
            cmd.arg("-s").arg(lab.dir.join(format!("{them}.ctl")));
            cmd.args(["show", "route", "all", "protocol", "n"]);
            let text = String::from_utf8_lossy(&cmd.output().unwrap().stdout).into_owned();
            let is_wanted = |l: &&str| {
                l.starts_with("192.") || l.contains("cluster_list") || l.contains("originator")
            };
            let lines = text.lines().filter(is_wanted);
            // Without the time.
            let lines = lines.map(|l| l.split(" [").next().unwrap_or_default().to_owned());
            let mut routes: Vec<String> = Vec::new();
            for line in lines {
                match routes.last_mut() {
                    Some(last) if line.starts_with('\t') => *last += &line,
                    _ => routes.push(line),
                }
            }
            routes.sort();
            routes
        };
        let whole = || all.iter().all(|a| heard(a).len() == 3);
        assert!(wait_for(Duration::from_secs(30), whole), "{}", r.log());
        let said = all.iter().map(heard).collect::<Vec<_>>();
        drop(r);
        let gone = || all.iter().all(|a| heard(a).is_empty());
        assert!(wait_for(Duration::from_secs(20), gone));
        said
    });
    assert!(format!("{ours:?}").contains("1.1.1.1 2.2.2.2"), "{ours:#?}");
    assert_eq!(ours, theirs);
}

/// The records in an MRT file of the type `BGP4MP` (RFC 6396 §2, §4.4), each with whether it is a
/// change, and what it is about: the message, or the state left and the one entered.
fn records(file: &std::path::Path) -> Vec<(bool, Vec<u8>)> {
    let octets = fs::read(file).unwrap_or_default();
    let mut rest = &octets[..];
    let mut found = Vec::new();
    while let Some((head, more)) = rest.split_first_chunk::<12>() {
        assert_eq!(head[4..6], [0, 16]);
        let subtype = u16::from_be_bytes([head[6], head[7]]);
        let len = u32::from_be_bytes([head[8], head[9], head[10], head[11]]);
        let (record, next) = more.split_at(usize::try_from(len).unwrap());
        // Two ASes, of two octets in BGP4MP_MESSAGE, an interface, a family and two addresses.
        let about = if subtype == 1 { 16 } else { 20 };
        found.push((subtype == 5, record[about..].to_vec()));
        rest = next;
    }
    found
}

/// `mrtdump`: the messages of a neighbor, its states, or both.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn mrtdump_has_the_same() {
    let lab = Lab::new("bomr", 139);
    let (us, them) = (lab.a_addr, lab.b_addr);
    let file = lab.dir.join("all.mrt");
    for (global, own) in [
        ("all", ""),
        ("off", "mrtdump { messages };"),
        ("all", "mrtdump { states };"),
        ("{ states, messages }", "mrtdump off;"),
    ] {
        let text = format!(
            "router id {us};\nmrtdump \"{}\";\nmrtdump protocols {global};\n\
             protocol device {{ }}\n\
             protocol bgp n {{ local {us} as 65000; neighbor {them} as 65001; {own}\n\
               passive; ipv4 {{ import all; export none; }}; }}\n",
            file.display()
        );
        let [theirs, ours] = programs(&lab).map(|program| {
            let _ = fs::remove_file(&file);
            let r = Running::start(&lab, &program, &text);
            let _other = other_side(&lab, &us.to_string(), "connect delay time 1;");
            let has = || r.ask("show route").contains("192.0.2.0/24");
            assert!(wait_for(Duration::from_secs(20), has), "{}", r.log());
            // The End-of-RIB, and what is written once a second.
            std::thread::sleep(Duration::from_secs(2));
            drop(r);
            let (states, mut messages): (Vec<_>, Vec<_>) =
                records(&file).into_iter().partition(|r| r.0);
            messages.dedup();
            let is_up = states.iter().any(|s| s.1 == [0, 5, 0, 6]);
            assert_eq!(is_up, !states.is_empty(), "{states:?}");
            (messages, is_up)
        });
        assert_eq!(ours, theirs, "{global}; {own}");
    }
}

/// `cost` of a channel: which of two neighbors with routes alike is used.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn the_cost_of_a_neighbor_does_the_same() {
    let lab = Lab::new("boco", 140);
    let us = lab.a_addr;
    let all = [12, 13, 14].map(|h| lab.add_b_addr(h));
    let _others = all.map(|them| {
        let n = them.octets()[3];
        let conf = format!(
            "router id {them};\nprotocol device {{ }}\n\
             protocol static {{ ipv4; route 192.0.2.0/24 blackhole; }}\n\
             protocol bgp n {{ local {them} as 650{n}; neighbor {us} as 65000; strict bind;\n\
               connect delay time 1; connect retry time 1; error wait time 1, 2;\n\
               ipv4 {{ import all; export where source = RTS_STATIC; }}; }}\n"
        );
        let path = lab.dir.join(format!("{them}.conf"));
        fs::write(&path, conf).unwrap();
        let mut cmd = lab.exec(&lab.b, "bird");
        cmd.arg("-f").arg("-c").arg(path);
        cmd.arg("-s").arg(lab.dir.join(format!("{them}.ctl")));
        Daemon::start(cmd, lab.dir.join(format!("{them}.log")))
    });
    let text = |costs: [&str; 3]| {
        let one = |(them, cost): (&std::net::Ipv4Addr, &str)| {
            let n = them.octets()[3];
            format!(
                "protocol bgp n{n} {{ local {us} as 65000; neighbor {them} as 650{n};\n\
                 connect delay time 1; connect retry time 1;\n\
                 ipv4 {{ import all; export none; {cost} }}; }}\n"
            )
        };
        let all: Vec<String> = all.iter().zip(costs).map(one).collect();
        format!("router id {us};\nprotocol device {{ }}\n{}", all.concat())
    };
    for (costs, first) in [
        (["cost 9;", "cost 5;", "cost 7;"], "n13"),
        (["cost 9;", "cost 5;", ""], "n14"),
    ] {
        let [theirs, ours] = programs(&lab).map(|program| {
            let r = Running::start(&lab, &program, &text(costs));
            let has = || r.ask("show route all").matches("bgp_path").count() == 3;
            assert!(wait_for(Duration::from_secs(30), has), "{}", r.log());
            let said = r.said(&["show route all"]);
            // Without BIRD's own numbers; the best is first.
            let routes = said.iter().filter(|l| !l.starts_with("Table"));
            let lines = routes.flat_map(|r| r.split('\t')).map(str::to_owned);
            lines
                .filter(|l| !l.contains("Internal route"))
                .collect::<Vec<_>>()
        });
        let (mut a, mut b) = (ours.clone(), theirs);
        let best = |all: &[String]| {
            all.iter()
                .find(|l| l.contains(") * (") || l.contains("] * ("))
                .cloned()
        };
        assert_eq!(best(&a), best(&b));
        assert!(best(&a).is_some_and(|l| l.contains(first)), "{ours:#?}");
        a.sort();
        b.sort();
        assert_eq!(a, b, "{costs:?}");
    }
}

/// `aigp originate`: what routes of RIP, of OSPF and of interfaces cost goes out with them, but
/// not that of any other, nor where the next hop is somebody else (RFC 7311 §3.4.1).
#[test]
#[ignore = "needs root, bird and iproute2"]
fn aigp_originate_does_the_same() {
    let lab = Lab::new("boai", 141);
    let us = lab.a_addr;
    // One for the protocols, over a link of its own, and two that listen.
    ip(&lab, &lab.a, "link add x0 type veth peer name x1");
    ip(&lab, &lab.a, &format!("link set x1 netns {}", lab.b));
    for (ns, dev, addr) in [(&lab.a, "x0", 1), (&lab.b, "x1", 2)] {
        ip(&lab, ns, &format!("addr add 10.77.0.{addr}/24 dev {dev}"));
        ip(&lab, ns, &format!("link set {dev} up"));
    }
    let start = |name: &str, conf: &str| {
        let path = lab.dir.join(format!("{name}.conf"));
        fs::write(&path, conf).unwrap();
        let mut cmd = lab.exec(&lab.b, "bird");
        cmd.arg("-f").arg("-c").arg(path);
        cmd.arg("-s").arg(lab.dir.join(format!("{name}.ctl")));
        Daemon::start(cmd, lab.dir.join(format!("{name}.log")))
    };
    let _igp = start(
        "igp",
        "router id 10.77.0.2;\nprotocol device { }\n\
         protocol static r { ipv4; route 10.71.0.0/16 blackhole; route 10.72.0.0/16 blackhole; }\n\
         protocol static o { ipv4; route 10.81.0.0/16 blackhole;\n\
           route 10.82.0.0/16 blackhole { ospf_metric1 = 20; }; }\n\
         protocol rip { ipv4 { import none; export where proto = \"r\"; };\n\
           interface \"x1\" { update time 1; }; }\n\
         protocol ospf v2 { ipv4 { import none; export where proto = \"o\"; };\n\
           area 0 { interface \"x1\" { hello 1; dead 3; wait 2; type ptp; cost 13; };\n\
             stubnet 10.91.0.0/16 { cost 5; }; }; }\n",
    );
    let listeners = [(12, 65_000), (13, 65_001)].map(|(h, asn)| (lab.add_b_addr(h), asn));
    let _others = listeners.map(|(them, asn)| {
        let conf = format!(
            "router id {them};\nprotocol device {{ }}\n\
             protocol bgp n {{ local {them} as {asn}; neighbor {us} as 65000; strict bind;\n\
               connect delay time 1; connect retry time 1; error wait time 1, 2;\n\
               ipv4 {{ import all; export none; aigp; }}; }}\n"
        );
        start(&them.to_string(), &conf)
    });
    let neighbors = listeners.map(|(them, asn)| {
        format!(
            "protocol bgp {{ local {us} as 65000; neighbor {them} as {asn};\n\
             connect delay time 1; connect retry time 1;\n\
             ipv4 {{ import all; export all; aigp originate; }}; }}\n"
        )
    });
    let text = format!(
        "router id {us};\nprotocol device {{ }}\nprotocol direct {{ ipv4; }}\n\
         protocol static {{ ipv4; route 192.0.2.0/24 blackhole; }}\n\
         protocol rip {{ ipv4 {{ export none; import filter {{\n\
             if net = 10.72.0.0/16 then rip_metric = 6; accept; }}; }};\n\
           interface \"x0\" {{ update time 1; }}; }}\n\
         protocol ospf v2 {{ ipv4 {{ import all; export none; }};\n\
           area 0 {{ interface \"x0\" {{ hello 1; dead 3; wait 2; type ptp; cost 11; }}; }}; }}\n{}",
        neighbors.concat()
    );
    let [theirs, ours] = programs(&lab).map(|program| {
        let r = Running::start(&lab, &program, &text);
        let heard = |them: std::net::Ipv4Addr| {
            let mut cmd = std::process::Command::new("birdc");
            cmd.arg("-s").arg(lab.dir.join(format!("{them}.ctl")));
            let out = cmd.args(["show", "route", "all"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            let mut routes: Vec<String> = Vec::new();
            for line in text
                .lines()
                .filter(|l| l.contains(" [n ") || l.contains("aigp"))
            {
                match routes.last_mut() {
                    Some(last) if line.starts_with('\t') => *last += line,
                    _ => routes.extend(line.split(' ').next().map(str::to_owned)),
                }
            }
            routes.sort();
            routes
        };
        // Those of OSPF come last.
        let whole = || {
            let all = listeners.iter().map(|l| heard(l.0).concat());
            all.into_iter()
                .all(|t| t.contains("10.91.0.0/16") && t.contains("10.72.0.0/16"))
        };
        assert!(wait_for(Duration::from_secs(60), whole), "{}", r.log());
        std::thread::sleep(Duration::from_secs(2));
        let said = listeners.map(|l| heard(l.0));
        drop(r);
        let gone = || listeners.iter().all(|l| heard(l.0).is_empty());
        assert!(wait_for(Duration::from_secs(20), gone));
        said
    });
    let has = |route: &str| ours[1].iter().any(|r| r == route);
    assert!(
        has("10.72.0.0/16\tbgp_aigp: 6") && has("192.0.2.0/24"),
        "{ours:#?}"
    );
    assert_eq!(ours, theirs);
}
