//! BFD (AGENTS.md §5, `interop/` row; RFC 5880 to 5883) with FRR 8.4's
//! `bfdd` and with BIRD 2.14: a path that fails with every link up ends the
//! BGP session in a fraction of the hold time, and nothing else does.
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird`, `birdc`,
//! FRR's `zebra`, `bfdd`, `bgpd` and `vtysh`, and a built `bgpfcd`. CI runs
//! them with `--include-ignored` under sudo.

use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Daemon, Frr, Lab, NeighborOpts, OtherOpts, bgpfcctl, bgpfcd_config,
    start_bgpfcd, wait_for,
};

const ESTABLISH: Duration = Duration::from_secs(40);

/// Far above the detection times of the tests, 300 ms, and far below their
/// hold time, 30 s.
const SOON: Duration = Duration::from_secs(3);

const FRR_ROUTE: &str = "203.0.113.0/24";
const BIRD_ROUTE: &str = "198.51.100.0/24";

struct Ctl(PathBuf);

impl Ctl {
    fn new(lab: &Lab) -> Ctl {
        Ctl(lab.dir.join("ctl.sock"))
    }

    fn block(&self) -> String {
        format!("control {{ socket {}; }}", self.0.display())
    }

    fn show(&self, addr: impl Into<IpAddr>) -> String {
        bgpfcctl(&self.0, &["show", "neighbor", &addr.into().to_string()]).0
    }

    fn has(&self, addr: impl Into<IpAddr>, what: &str) -> bool {
        self.show(addr).contains(what)
    }

    /// BGP and BFD.
    fn is_up(&self, addr: impl Into<IpAddr>) -> bool {
        let text = self.show(addr);
        text.contains("state Established") && text.contains("  bfd Up for")
    }

    fn has_route(&self, prefix: &str) -> bool {
        let (text, ok) = bgpfcctl(&self.0, &["show", "routes", "ipv4"]);
        assert!(ok, "{text}");
        text.contains(prefix)
    }

    fn reload(&self) -> String {
        let (said, ok) = bgpfcctl(&self.0, &["reload"]);
        assert!(ok, "{said}");
        said
    }
}

/// Seconds the BGP session is up for.
fn up_for(text: &str) -> u64 {
    text.split_once("state Established for ")
        .and_then(|(_, rest)| rest.split_once('s'))
        .and_then(|(n, _)| n.parse().ok())
        .unwrap_or_else(|| panic!("not up: {text}"))
}

fn neighbor(addr: impl Into<IpAddr>, remote_as: u32, extra: &str) -> NeighborOpts {
    NeighborOpts {
        hold_time: 30,
        extra: format!("connect-retry-time 2; {extra}"),
        ..NeighborOpts::new(addr, remote_as)
    }
}

/// FRR in B and BIRD in C, both one hop from bgpfcd in A.
struct OneHop {
    lab: Lab,
    ctl: Ctl,
    opts: BgpfcdOpts,
    bgpfcd: Daemon,
    frr: Frr,
    bird: Bird,
}

impl OneHop {
    fn start() -> OneHop {
        let mut lab = Lab::new("bfd", 78);
        let c = lab.add_c();
        let ctl = Ctl::new(&lab);
        let bfd = "bfd { interval 100; }";
        let opts = BgpfcdOpts {
            local_as: 65_000,
            router_id: lab.a_addr,
            listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
            neighbors: vec![
                neighbor(lab.b_addr, 65_001, bfd),
                neighbor(lab.c_addr, 65_002, bfd),
            ],
            extra: ctl.block(),
            args: Vec::new(),
            from_host: false,
        };
        let frr = Frr::start_with_bfd(
            &lab,
            &lab.b,
            &OtherOpts {
                local_as: 65_001,
                local: lab.b_addr,
                neighbor: lab.a_addr,
                remote_as: 65_000,
                networks: vec![FRR_ROUTE.to_owned()],
            },
            &format!(
                " neighbor {a} bfd 3 100 100\n neighbor {a} timers connect 2\n",
                a = lab.a_addr
            ),
        );
        let bird = Bird::start_with(
            &lab,
            &c,
            &BirdOpts {
                local_as: 65_002,
                local: lab.c_addr,
                local_port: 179,
                neighbor: lab.a2_addr,
                neighbor_port: 179,
                remote_as: 65_000,
                hold_time: 30,
                passive: false,
                statics: vec![BIRD_ROUTE.to_owned()],
                channel: String::new(),
                protocol: "bfd on; error wait time 1, 2; connect delay time 1;".to_owned(),
                export: String::new(),
            },
            "protocol bfd watch { interface \"*\" { interval 100 ms; multiplier 3; }; }",
        );
        let lab_it = OneHop {
            bgpfcd: start_bgpfcd(&lab, &lab.a.clone(), &opts),
            lab,
            ctl,
            opts,
            frr,
            bird,
        };
        lab_it.wait_up();
        lab_it
    }

    fn wait_up(&self) {
        let up = |addr, route| self.ctl.is_up(addr) && self.ctl.has_route(route);
        assert!(
            wait_for(ESTABLISH, || up(self.lab.b_addr, FRR_ROUTE)
                && up(self.lab.c_addr, BIRD_ROUTE)),
            "{}\n{}\n{}\n{}\n{}",
            self.bgpfcd.log_text(),
            self.ctl.show(self.lab.b_addr),
            self.ctl.show(self.lab.c_addr),
            self.frr.daemon.log_text(),
            self.bird.birdc(&self.lab, &["show", "bfd", "sessions"])
        );
    }
}

/// The path to FRR fails while both ends of the link are up.
#[test]
#[ignore = "needs root and network namespaces"]
fn a_cut_path_ends_the_session_and_a_disabled_bfd_does_not() {
    let mut l = OneHop::start();
    let (to_frr, to_bird) = (l.lab.b_addr, l.lab.c_addr);
    let text = l.ctl.show(to_frr);
    assert!(
        text.contains("every 100ms, fails after 300ms, failed 0 times"),
        "{text}"
    );

    // A hundred packets each way, and no false alarm.
    std::thread::sleep(Duration::from_secs(10));
    for addr in [to_frr, to_bird] {
        assert!(l.ctl.has(addr, "failed 0 times"), "{}", l.ctl.show(addr));
    }

    l.lab.cut(l.lab.a_addr, to_frr, true);
    let start = Instant::now();
    assert!(
        wait_for(SOON, || !l.ctl.has_route(FRR_ROUTE)),
        "{}",
        l.bgpfcd.log_text()
    );
    println!("the route is gone after {:?}", start.elapsed());
    let text = l.ctl.show(to_frr);
    assert!(
        text.contains("last error BFD session down: ") && text.contains("failed 1 times"),
        "{text}\n{}",
        l.bgpfcd.log_text()
    );
    assert!(l.ctl.is_up(to_bird), "BIRD's went as well");
    // FRR noticed as fast, by its own.
    assert!(
        wait_for(SOON, || !l
            .frr
            .vtysh(&l.lab, "show bgp neighbors")
            .contains("BGP state = Established")),
        "{}",
        l.frr.vtysh(&l.lab, "show bgp neighbors")
    );
    l.lab.cut(l.lab.a_addr, to_frr, false);
    l.wait_up();

    // BFD off, here: no reset of ours, nor of BIRD's. FRR 8.4 takes the
    // AdminDown it is sent for a failure all the same (against RFC 5882
    // §4.2), and comes back without BFD.
    l.opts.neighbors = vec![
        neighbor(to_frr, 65_001, "bfd no;"),
        neighbor(to_bird, 65_002, ""),
    ];
    let _ = bgpfcd_config(&l.lab, &l.lab.a, &l.opts);
    let said = l.ctl.reload();
    assert!(
        said.contains("reset 0") && said.contains("bfd changed for 2"),
        "{said}"
    );
    std::thread::sleep(SOON);
    for addr in [to_frr, to_bird] {
        assert!(
            wait_for(ESTABLISH, || l.ctl.has(addr, "state Established")),
            "{}\n{}",
            l.ctl.show(addr),
            l.bgpfcd.log_text()
        );
        assert!(!l.ctl.has(addr, "  bfd "), "{}", l.ctl.show(addr));
    }
    assert!(up_for(&l.ctl.show(to_bird)) >= SOON.as_secs());
}

/// RFC 5882 §4.2, between two bgpfcd: turning BFD off at one end is no
/// failure to the other, and neither is stopping it.
#[test]
#[ignore = "needs root and network namespaces"]
fn bfd_turned_off_at_one_end_leaves_the_bgp_session_alone() {
    let lab = Lab::new("bfdoff", 80);
    let sides = [
        (&lab.a, (lab.a_addr, 65_000), (lab.b_addr, 65_001)),
        (&lab.b, (lab.b_addr, 65_001), (lab.a_addr, 65_000)),
    ]
    .map(|(ns, me, peer)| {
        let ctl = Ctl(lab.dir.join(format!("{ns}.sock")));
        let opts = BgpfcdOpts {
            extra: ctl.block(),
            ..BgpfcdOpts::single(me.1, me.0, neighbor(peer.0, peer.1, "bfd yes;"))
        };
        let daemon = start_bgpfcd(&lab, ns, &opts);
        (ctl, opts, daemon, peer)
    });
    let [
        (left, opts, left_daemon, to_right),
        (right, _, mut right_daemon, to_left),
    ] = sides;
    let up = || left.is_up(to_right.0) && right.is_up(to_left.0);
    let logs = |right: &Daemon| format!("{}\n{}", left_daemon.log_text(), right.log_text());
    assert!(wait_for(ESTABLISH, up), "{}", logs(&right_daemon));

    let mut opts = opts;
    opts.neighbors[0] = neighbor(to_right.0, to_right.1, "");
    let _ = bgpfcd_config(&lab, &lab.a, &opts);
    let said = left.reload();
    assert!(
        said.contains("reset 0") && said.contains("bfd changed for 1"),
        "{said}"
    );
    assert!(
        wait_for(SOON, || right.has(to_left.0, "  bfd Down for")),
        "{}",
        right.show(to_left.0)
    );
    std::thread::sleep(SOON);
    let text = right.show(to_left.0);
    assert!(
        up_for(&text) >= 3 && text.contains("failed 0 times"),
        "{text}"
    );
    assert!(!left.has(to_right.0, "  bfd "), "{}", left.show(to_right.0));

    // On again, and the whole of the right one stops: the reason it gives
    // is the one that counts.
    opts.neighbors[0] = neighbor(to_right.0, to_right.1, "bfd yes;");
    let _ = bgpfcd_config(&lab, &lab.a, &opts);
    let _ = left.reload();
    assert!(wait_for(ESTABLISH, up), "{}", logs(&right_daemon));
    assert!(right_daemon.terminate(Duration::from_secs(10)));
    let log = logs(&right_daemon);
    assert!(log.contains("Administrative Shutdown"), "{log}");
    assert!(!log.contains("bfd session failed"), "{log}");
}

/// The two bgpfcd again, over IPv6, whose sockets and packets are others.
#[test]
#[ignore = "needs root and network namespaces"]
fn a_cut_path_ends_a_session_over_ipv6() {
    let lab = Lab::new("bfdv6", 81);
    if !lab.add_ipv6() {
        eprintln!("skipped: this host has no IPv6 (docs/lab.md)");
        return;
    }
    let (a, b): (Ipv6Addr, Ipv6Addr) = (
        "2001:db8:9::1".parse().expect("an address"),
        "2001:db8:9::2".parse().expect("an address"),
    );
    let [(left, left_daemon), (right, right_daemon)] = [
        (&lab.a, lab.a_addr, 65_000, a, b, 65_001),
        (&lab.b, lab.b_addr, 65_001, b, a, 65_000),
    ]
    .map(|(ns, router_id, local_as, me, peer, remote_as)| {
        let ctl = Ctl(lab.dir.join(format!("{ns}.sock")));
        let opts = BgpfcdOpts {
            listen: vec![me.into()],
            extra: ctl.block(),
            ..BgpfcdOpts::single(
                local_as,
                router_id,
                neighbor(peer, remote_as, "bfd { interval 100; }"),
            )
        };
        let daemon = start_bgpfcd(&lab, ns, &opts);
        (ctl, daemon)
    });
    let up = || left.is_up(b) && right.is_up(a);
    assert!(
        wait_for(ESTABLISH, up),
        "{}\n{}",
        left_daemon.log_text(),
        right_daemon.log_text()
    );
    lab.cut(a, b, true);
    assert!(
        wait_for(SOON, || left.has(b, "last error BFD session down: ")),
        "{}\n{}",
        left.show(b),
        left_daemon.log_text()
    );
}

fn write_key(path: &Path, key: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, format!("{key}\n")).expect("key file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("key file mode");
}

/// Two hops, authenticated: BIRD in B and bgpfcd in C, with their sessions
/// over loopbacks through the router A.
#[test]
#[ignore = "needs root and network namespaces"]
fn a_multihop_session_is_authenticated_and_fails_with_the_router_between() {
    let mut lab = Lab::new("bfdmh", 79);
    let c = lab.add_c();
    let lo = lab.route_through_a();
    let ctl = Ctl::new(&lab);
    let key = lab.dir.join("bfd.key");
    write_key(&key, "not the key");
    let bird = Bird::start_with(
        &lab,
        &lab.b,
        &BirdOpts {
            local_as: 65_001,
            local: lo.b,
            local_port: 179,
            neighbor: lo.c,
            neighbor_port: 179,
            remote_as: 65_000,
            hold_time: 30,
            passive: false,
            statics: vec![BIRD_ROUTE.to_owned()],
            channel: String::new(),
            protocol: "multihop 4; bfd on; error wait time 1, 2; connect delay time 1;".to_owned(),
            export: String::new(),
        },
        "protocol bfd watch { multihop { interval 100 ms; multiplier 3;\n\
         authentication meticulous keyed sha1; password \"the key\" { id 7; }; }; }",
    );
    let opts = BgpfcdOpts {
        extra: ctl.block(),
        ..BgpfcdOpts::single(
            65_000,
            lo.c,
            neighbor(
                lo.b,
                65_001,
                &format!(
                    "multihop 4; local-address {}; \
                     bfd {{ interval 100; password-file \"{}\"; password-id 7; }}",
                    lo.c,
                    key.display()
                ),
            ),
        )
    };
    let bgpfcd = start_bgpfcd(&lab, &c, &opts);
    let state = || {
        format!(
            "{}\n{}\n{}\n{}",
            bgpfcd.log_text(),
            ctl.show(lo.b),
            bird.daemon.log_text(),
            bird.birdc(&lab, &["show", "bfd", "sessions"])
        )
    };
    // Another key: no BFD session, which keeps nothing from BGP.
    assert!(
        wait_for(ESTABLISH, || ctl.has(lo.b, "state Established")),
        "{}",
        state()
    );
    std::thread::sleep(SOON);
    assert!(!ctl.is_up(lo.b), "{}", state());
    assert!(ctl.has(lo.b, "multihop, authenticated"), "{}", state());

    write_key(&key, "the key");
    let said = ctl.reload();
    assert!(said.contains("reset 0"), "{said}");
    assert!(
        wait_for(ESTABLISH, || ctl.is_up(lo.b) && ctl.has_route(BIRD_ROUTE)),
        "{}",
        state()
    );

    let forward = |on: &str| {
        let status = lab
            .exec(&lab.a, "sysctl")
            .args(["-qw", &format!("net.ipv4.ip_forward={on}")])
            .status();
        assert!(status.expect("sysctl").success());
    };
    forward("0");
    assert!(wait_for(SOON, || !ctl.has_route(BIRD_ROUTE)), "{}", state());
    assert!(
        ctl.has(lo.b, "last error BFD session down: "),
        "{}",
        state()
    );
    forward("1");
    assert!(wait_for(ESTABLISH, || ctl.is_up(lo.b)), "{}", state());
}

/// bgpfcd in A and BIRD in B, each with a file in BIRD's language.
struct Files {
    lab: Lab,
    daemons: Vec<Daemon>,
}

impl Files {
    fn start(tag: &str, subnet: u8) -> Files {
        let lab = Lab::new(tag, subnet);
        let mut files = Files {
            lab,
            daemons: Vec::new(),
        };
        files.write(["", ""], "");
        let lab = &files.lab;
        let run = |who: &str, space: &str, program: &std::ffi::OsStr| {
            let mut cmd = lab.exec(space, program.to_str().unwrap());
            cmd.arg("-f").arg("-c").arg(files.path(who, "conf"));
            cmd.arg("-s").arg(files.path(who, "ctl"));
            Daemon::start(cmd, files.path(who, "log"))
        };
        // It takes BIRD's arguments by BIRD's name.
        let ours = lab.dir.join("bird");
        std::os::unix::fs::symlink(interop::bgpfcd_path(), &ours).unwrap();
        files.daemons = vec![
            run("a", &lab.a, ours.as_os_str()),
            run("b", &lab.b, "bird".as_ref()),
        ];
        files
    }

    fn path(&self, who: &str, what: &str) -> PathBuf {
        self.lab.dir.join(format!("{who}.{what}"))
    }

    /// Write the files, with these options for the sessions of BFD in each, and `hops` for BGP.
    fn write(&self, options: [&str; 2], hops: &str) {
        let of = |ours, theirs, (own, other): (u32, u32), options: &str| {
            let kind = if hops.is_empty() {
                "interface \"*\""
            } else {
                "multihop"
            };
            format!(
                "router id {ours};\nprotocol device {{ }}\n\
                 protocol bfd {{ {kind} {{ interval 100 ms; multiplier 3; {options} }}; }}\n\
                 protocol bgp x {{ local {ours} as {own}; neighbor {theirs} as {other}; {hops}\n\
                   bfd on; connect delay time 1; ipv4 {{ import all; export all; }}; }}\n"
            )
        };
        let (a, b) = (self.lab.a_addr, self.lab.b_addr);
        let one = of(a, b, (65_000, 65_001), options[0]);
        let two = of(b, a, (65_001, 65_000), options[1]);
        fs::write(self.path("a", "conf"), one).unwrap();
        fs::write(self.path("b", "conf"), two).unwrap();
    }

    /// Have both take the files; one of the two is first, and what comes between fails the session
    /// at times. Then wait until it is up.
    fn configure(&self) {
        let _ = (self.ask("a", "configure"), self.ask("b", "configure"));
        // Longer than it takes to notice that nothing is authentic.
        std::thread::sleep(Duration::from_secs(1));
        self.wait_up();
    }

    fn ask(&self, who: &str, command: &str) -> String {
        let mut cmd = std::process::Command::new("birdc");
        cmd.arg("-s").arg(self.path(who, "ctl"));
        let out = cmd.args(command.split(' ')).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn sessions(&self) -> [String; 2] {
        ["a", "b"].map(|who| self.ask(who, "show bfd sessions"))
    }

    fn wait_up(&self) {
        let is_up = || self.sessions().iter().all(|s| s.contains(" Up "));
        assert!(wait_for(ESTABLISH, is_up), "{}", self.state());
    }

    fn state(&self) -> String {
        let logs: Vec<_> = self.daemons.iter().map(Daemon::log_text).collect();
        format!("{}\n{}", self.sessions().join("\n"), logs.join("\n"))
    }
}

/// Every kind of authentication that BIRD's files have, keys that take over from each other with
/// the session up, and the passive role over several hops.
#[test]
#[ignore = "needs root, bird and network namespaces"]
fn authentication_and_roles_as_in_birds_files() {
    let files = Files::start("bfdau", 88);
    files.wait_up();
    // Of the second password more than the field takes, which both cut.
    for kind in [
        "simple",
        "keyed md5",
        "meticulous keyed md5",
        "keyed sha1",
        "meticulous keyed sha1",
    ] {
        for password in ["\"one\" { id 9; }", "\"1234567890123456789012\""] {
            let with = format!("authentication {kind}; password {password};");
            files.write([&with, &with], "");
            files.configure();
        }
    }
    // The second key takes over; nobody notices.
    let mut date = std::process::Command::new("date");
    date.args(["-u", "-d", "+12 seconds", "+%Y-%m-%d %H:%M:%S"]);
    let then = String::from_utf8(date.output().unwrap().stdout).unwrap();
    let then = then.trim();
    let keys = format!(
        "authentication meticulous keyed sha1; password \"one\" {{ generate to \"{then}\"; }}; \
         password \"two\" {{ generate from \"{then}\"; }};"
    );
    files.write([&keys, &keys], "");
    files.configure();
    let before = files.sessions();
    std::thread::sleep(Duration::from_secs(14));
    assert_eq!(files.sessions(), before, "{}", files.state());

    // Over several hops, with bgpfcd in the passive role.
    files.write(["passive;", ""], "multihop 4;");
    files.configure();
    let is_far = files.sessions().iter().all(|s| s.contains(" --- "));
    assert!(is_far, "{}", files.state());
}
