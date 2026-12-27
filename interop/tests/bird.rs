//! Sessions between `bgpfcd` and BIRD 2 (AGENTS.md §5, `interop/` row).
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird` and
//! `birdc` on `PATH`, and a built `bgpfcd`. CI runs them with
//! `--include-ignored` under sudo.

use std::time::Duration;

use interop::{BgpfcdOpts, Bird, BirdOpts, Lab, NeighborOpts, start_bgpfcd, wait_for};

const BGPFC_AS: u32 = 65_000;
const BIRD_AS: u32 = 65_001;
const ESTABLISH: Duration = Duration::from_secs(40);

fn bird_opts(lab: &Lab, passive: bool, statics: &[&str]) -> BirdOpts {
    BirdOpts {
        local_as: BIRD_AS,
        local: lab.b_addr,
        local_port: 179,
        neighbor: lab.a_addr,
        neighbor_port: 179,
        remote_as: BGPFC_AS,
        hold_time: 30,
        passive,
        statics: statics.iter().map(|s| (*s).to_owned()).collect(),
        channel: String::new(),
        protocol: String::new(),
        export: String::new(),
    }
}

fn bgpfcd_opts(lab: &Lab, passive: bool) -> BgpfcdOpts {
    let mut n = NeighborOpts::new(lab.b_addr, BIRD_AS);
    n.passive = passive;
    BgpfcdOpts::single(BGPFC_AS, lab.a_addr, n)
}

/// Whether bgpfcd logged a line for changes of the FIB (`fib: changes`,
/// at info whatever the level, at most one a second) in `mode` with at
/// least one `op` (`install` or `delete`) and `prefix` among the prefixes
/// it names.
fn fib_change(log: &str, mode: &str, op: &str, prefix: &str) -> bool {
    let count = format!("{op}=");
    log.lines()
        .filter(|l| l.contains("msg=\"fib: changes\""))
        .any(|l| {
            let field = |key: &str| {
                l.split_whitespace()
                    .find_map(|w| w.strip_prefix(key))
                    .unwrap_or_default()
                    .to_owned()
            };
            field("mode=") == mode
                && field(&count).parse::<u32>().is_ok_and(|n| n > 0)
                && field("prefixes=").split(',').any(|p| p == prefix)
        })
}

/// Whether any line of the FIB thread names `prefix`: neither the line of
/// a change nor the debug line of a route.
fn fib_names(log: &str, prefix: &str) -> bool {
    log.lines()
        .any(|l| l.contains("msg=\"fib: ") && l.split([' ', '=', ',']).any(|w| w == prefix))
}

/// Both sides report Established, and BIRD's statics reach bgpfcd's RIB.
fn assert_established(lab: &Lab, bird: &Bird, bgpfcd: &interop::Daemon) {
    let ok = wait_for(ESTABLISH, || {
        bird.peer_status(lab).contains("Established")
            && bgpfcd.log_text().contains("session established")
    });
    assert!(
        ok,
        "no session.\n--- bird ---\n{}\n--- birdc ---\n{}\n--- bgpfcd ---\n{}",
        bird.daemon.log_text(),
        bird.peer_status(lab),
        bgpfcd.log_text()
    );
}

/// `tcpdump` in A, writing what BGP says to `bgp.pcap` from here on.
fn capture(lab: &Lab) -> interop::Daemon {
    let mut cmd = lab.exec(&lab.a, "tcpdump");
    // Room for the longest packet, and no more: its buffer has few of the default length, and
    // those that come at once would be lost.
    cmd.args(["-i", "any", "--immediate-mode", "-s", "5000", "-U", "-w"])
        .arg(lab.dir.join("bgp.pcap"))
        .args(["tcp", "port", "179"]);
    let tcpdump = interop::Daemon::start(cmd, lab.dir.join("bgp.log"));
    let ok = wait_for(Duration::from_secs(10), || {
        tcpdump.log_text().contains("listening on")
    });
    assert!(ok, "{}", tcpdump.log_text());
    tcpdump
}

/// RFC 4271 Appendix E: every segment from A in `bgp.pcap` has DSCP CS6
/// (a TOS octet of 0xc0), its `first` one, a KEEPALIVE and the rest.
fn assert_marked(lab: &Lab, mut tcpdump: interop::Daemon, first: &str) {
    tcpdump.terminate(Duration::from_secs(5));
    let out = std::process::Command::new("tcpdump")
        .args(["-nvr"])
        .arg(lab.dir.join("bgp.pcap"))
        .args(["src", "host", &lab.a_addr.to_string()])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    // One line for the IP header, which names the TOS octet unless it is 0.
    let headers = text.lines().filter(|l| l.contains(" IP (")).count();
    assert!(headers > 3, "{text}");
    assert_eq!(text.matches("(tos 0xc0, ").count(), headers, "{text}");
    let flags = text.lines().find(|l| l.contains("Flags ["));
    assert!(flags.is_some_and(|l| l.contains(first)), "{text}");
    assert!(text.contains("Keepalive Message"), "{text}");
}

#[test]
#[ignore = "needs root, bird, tcpdump and iproute2"]
fn session_with_bird_bgpfcd_connects() {
    let lab = Lab::new("c", 1);
    let tcpdump = capture(&lab);
    // BIRD passive: only bgpfcd's outgoing connection can succeed.
    let bird = Bird::start(
        &lab,
        &lab.b.clone(),
        &bird_opts(&lab, true, &["192.0.2.0/24", "198.51.100.0/24"]),
    );
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &bgpfcd_opts(&lab, false));
    assert_established(&lab, &bird, &bgpfcd);
    // RFC 4271 §4.2: BIRD offered 30, we offered 30.
    assert!(
        bgpfcd.log_text().contains("hold=30s"),
        "{}",
        bgpfcd.log_text()
    );
    // BIRD's two statics arrive as UPDATEs.
    let ok = wait_for(Duration::from_secs(10), || {
        let log = bgpfcd.log_text();
        log.contains("prefix=192.0.2.0/24") && log.contains("prefix=198.51.100.0/24")
    });
    assert!(ok, "statics not received:\n{}", bgpfcd.log_text());
    // BIRD sees our capabilities.
    let status = bird.peer_status(&lab);
    assert!(status.contains("Neighbor AS:      65000"), "{status}");
    assert!(status.contains("ipv4"), "{status}");
    assert_marked(&lab, tcpdump, "Flags [S],");
}

#[test]
#[ignore = "needs root, bird, tcpdump and iproute2"]
fn session_with_bird_bird_connects() {
    let lab = Lab::new("p", 2);
    let tcpdump = capture(&lab);
    // bgpfcd passive: BIRD must connect to us.
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &bgpfcd_opts(&lab, true));
    let bird = Bird::start(
        &lab,
        &lab.b.clone(),
        &bird_opts(&lab, false, &["192.0.2.0/24"]),
    );
    assert_established(&lab, &bird, &bgpfcd);
    let log = bgpfcd.log_text();
    // RFC 4271 §8.2.2: passive start goes to Active and the incoming
    // connection (event 17) carries it to OpenSent.
    assert!(log.contains("from=Idle to=Active event=1"), "{log}");
    assert!(log.contains("from=Active to=OpenSent event=17"), "{log}");
    assert_marked(&lab, tcpdump, "Flags [S.],");
}

#[test]
#[ignore = "needs root, bird and iproute2"]
fn session_survives_simultaneous_connect() {
    let lab = Lab::new("x", 3);
    // Both sides active at once: RFC 4271 §6.8 must leave exactly one
    // session, whichever way the collision is resolved.
    let bird = Bird::start(
        &lab,
        &lab.b.clone(),
        &bird_opts(&lab, false, &["192.0.2.0/24"]),
    );
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &bgpfcd_opts(&lab, false));
    assert_established(&lab, &bird, &bgpfcd);
    // Stay up for a while: no flapping.
    std::thread::sleep(Duration::from_secs(5));
    let status = bird.peer_status(&lab);
    assert!(status.contains("Established"), "{status}");
    let log = bgpfcd.log_text();
    assert_eq!(
        log.matches("session established").count(),
        1,
        "session flapped:\n{log}"
    );
}

#[test]
#[ignore = "needs root, bird and iproute2"]
fn bird_shutdown_sends_cease_and_bgpfcd_retries() {
    let lab = Lab::new("s", 4);
    let mut bird = Bird::start(&lab, &lab.b.clone(), &bird_opts(&lab, true, &[]));
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &bgpfcd_opts(&lab, false));
    assert_established(&lab, &bird, &bgpfcd);
    // `birdc down` makes BIRD send Cease / Administrative Shutdown.
    let _ = bird.birdc(&lab, &["down"]);
    let ok = wait_for(Duration::from_secs(10), || {
        let log = bgpfcd.log_text();
        log.contains("notification received")
            && log.contains("Cease/Administrative Shutdown")
            && log.contains("session down")
    });
    assert!(ok, "cease not seen:\n{}", bgpfcd.log_text());
    bird.daemon.kill();
    // bgpfcd keeps retrying on its own (IdleHoldTimer, then Connect).
    let ok = wait_for(Duration::from_secs(30), || {
        bgpfcd.log_text().contains("from=Idle to=Connect event=13")
    });
    assert!(ok, "no automatic restart:\n{}", bgpfcd.log_text());
}

/// BIRD B's statics go through bgpfcd to a second BIRD on A's loopback:
/// update generation, withdraw and route refresh (AGENTS.md §5, interop
/// row: "prefixes exchanged both ways, withdraw, route refresh").
#[test]
#[ignore = "needs root, bird and iproute2"]
fn routes_are_relayed_withdrawn_and_refreshed() {
    const BIRD2_AS: u32 = 65_002;
    let mut lab = Lab::new("r", 5);
    let ns_c = lab.add_c();
    let bird_b = Bird::start(
        &lab,
        &lab.b.clone(),
        &bird_opts(&lab, true, &["192.0.2.0/24", "198.51.100.0/24"]),
    );
    // A second BIRD in namespace C, receiving only.
    let mut bird2 = Bird::start(
        &lab,
        &ns_c,
        &BirdOpts {
            local_as: BIRD2_AS,
            local: lab.c_addr,
            local_port: 179,
            neighbor: lab.a2_addr,
            neighbor_port: 179,
            remote_as: BGPFC_AS,
            hold_time: 30,
            passive: true,
            statics: Vec::new(),
            channel: String::new(),
            protocol: String::new(),
            export: String::new(),
        },
    );
    // The scenario re-announces the statics seconds after the first
    // advertisement; with the 30 s EBGP default of RFC 4271 §10 that
    // re-announcement would be held past the 15 s wait (§9.2.1.1). An
    // explicit 1 s interval keeps the test quick and still paced; the
    // default itself is unchanged.
    let mut to_bird2 = NeighborOpts::new(lab.c_addr, BIRD2_AS);
    to_bird2.advertisement_interval = Some(1);
    let bgpfcd = start_bgpfcd(
        &lab,
        &lab.a.clone(),
        &BgpfcdOpts {
            listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
            neighbors: vec![NeighborOpts::new(lab.b_addr, BIRD_AS), to_bird2],
            ..bgpfcd_opts(&lab, false)
        },
    );
    assert_established(&lab, &bird_b, &bgpfcd);
    let ok = wait_for(ESTABLISH, || {
        bird2.peer_status(&lab).contains("Established")
    });
    assert!(
        ok,
        "bird2:\n{}\n{}",
        bird2.peer_status(&lab),
        bgpfcd.log_text()
    );

    // Both statics reach BIRD 2 with our AS prepended and our address as
    // next hop (RFC 4271 §5.1.2, §5.1.3).
    let ok = wait_for(Duration::from_secs(15), || {
        let routes = bird2.birdc(&lab, &["show", "route", "all"]);
        routes.contains("192.0.2.0/24") && routes.contains("198.51.100.0/24")
    });
    let routes = bird2.birdc(&lab, &["show", "route", "all"]);
    assert!(ok, "routes not relayed:\n{routes}\n{}", bgpfcd.log_text());
    assert!(routes.contains("BGP.as_path: 65000 65001"), "{routes}");
    assert!(
        routes.contains(&format!("BGP.next_hop: {}", lab.a2_addr)),
        "{routes}"
    );
    // Dry-run: the change is one line at info, the route one at debug.
    let ok = wait_for(Duration::from_secs(5), || {
        fib_change(&bgpfcd.log_text(), "dry-run", "install", "192.0.2.0/24")
    });
    let log = bgpfcd.log_text();
    assert!(ok, "{log}");
    assert!(
        log.contains(&format!("prefix=192.0.2.0/24 gateway={}", lab.b_addr)),
        "{log}"
    );

    // Withdraw: disabling BIRD B's static protocol withdraws both.
    let _ = bird_b.birdc(&lab, &["disable", "static1"]);
    let ok = wait_for(Duration::from_secs(15), || {
        !bird2
            .birdc(&lab, &["show", "route"])
            .contains("192.0.2.0/24")
    });
    assert!(ok, "withdraw not relayed:\n{}", bgpfcd.log_text());
    let ok = wait_for(Duration::from_secs(5), || {
        fib_change(&bgpfcd.log_text(), "dry-run", "delete", "192.0.2.0/24")
    });
    assert!(ok, "{}", bgpfcd.log_text());
    assert!(
        bgpfcd.log_text().contains("op=delete"),
        "{}",
        bgpfcd.log_text()
    );

    // Route refresh: BIRD 2 asks for the Adj-RIB-Out again (RFC 2918).
    let _ = bird_b.birdc(&lab, &["enable", "static1"]);
    let ok = wait_for(Duration::from_secs(15), || {
        bird2
            .birdc(&lab, &["show", "route"])
            .contains("192.0.2.0/24")
    });
    assert!(ok, "re-announce not relayed:\n{}", bgpfcd.log_text());
    let _ = bird2.reload(&lab, "in", "peer");
    let ok = wait_for(Duration::from_secs(10), || {
        bgpfcd.log_text().contains("rib: route refresh")
    });
    assert!(ok, "no route refresh seen:\n{}", bgpfcd.log_text());
    let routes = bird2.birdc(&lab, &["show", "route"]);
    assert!(routes.contains("192.0.2.0/24"), "{routes}");
    bird2.daemon.kill();
}

/// Import and export policies shape what BIRD 2 receives: one static is
/// rejected on import by prefix list, the other gets a prepended AS path
/// and a community on export.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn export_policy_filters_and_sets() {
    const BIRD2_AS: u32 = 65_002;
    let mut lab = Lab::new("f", 6);
    let ns_c = lab.add_c();
    let bird_b = Bird::start(
        &lab,
        &lab.b.clone(),
        &bird_opts(
            &lab,
            true,
            &["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"],
        ),
    );
    let bird2 = Bird::start(
        &lab,
        &ns_c,
        &BirdOpts {
            local_as: BIRD2_AS,
            local: lab.c_addr,
            local_port: 179,
            neighbor: lab.a2_addr,
            neighbor_port: 179,
            remote_as: BGPFC_AS,
            hold_time: 30,
            passive: true,
            statics: Vec::new(),
            channel: String::new(),
            protocol: String::new(),
            export: String::new(),
        },
    );
    let mut to_bird2 = NeighborOpts::new(lab.c_addr, BIRD2_AS);
    to_bird2.export = "OUT".to_owned();
    let mut from_bird_b = NeighborOpts::new(lab.b_addr, BIRD_AS);
    from_bird_b.import = "IN".to_owned();
    let bgpfcd = start_bgpfcd(
        &lab,
        &lab.a.clone(),
        &BgpfcdOpts {
            local_as: BGPFC_AS,
            router_id: lab.a_addr,
            listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
            neighbors: vec![from_bird_b, to_bird2],
            extra: "prefix-list DROP { 198.51.100.0/24; }
                    policy IN {
                        term drop { match prefix-list DROP; action reject; }
                        term rest { match as-path \"^65001$\"; set local-pref 150; action accept; }
                    }
                    policy OUT {
                        term clean { match prefix 203.0.113.0/24; set as-path remove-private all; action accept; }
                        term tag { set med 7; set community add 65000:42; set as-path prepend 65000; action accept; }
                    }"
            .to_owned(),
            args: Vec::new(),
            from_host: false,
        },
    );
    assert_established(&lab, &bird_b, &bgpfcd);
    let ok = wait_for(ESTABLISH, || {
        bird2.peer_status(&lab).contains("Established")
    });
    assert!(
        ok,
        "bird2:\n{}\n{}",
        bird2.peer_status(&lab),
        bgpfcd.log_text()
    );
    let ok = wait_for(Duration::from_secs(15), || {
        bird2
            .birdc(&lab, &["show", "route", "all"])
            .contains("192.0.2.0/24")
            && bird2
                .birdc(&lab, &["show", "route", "all"])
                .contains("203.0.113.0/24")
    });
    let routes = bird2.birdc(&lab, &["show", "route", "all"]);
    assert!(ok, "route not relayed:\n{routes}\n{}", bgpfcd.log_text());
    // Rejected on import: never reaches BIRD 2, nor the FIB, whose lines
    // name the accepted route and never the rejected one.
    assert!(!routes.contains("198.51.100.0/24"), "{routes}");
    let ok = wait_for(Duration::from_secs(5), || {
        fib_names(&bgpfcd.log_text(), "192.0.2.0/24")
    });
    let log = bgpfcd.log_text();
    assert!(ok, "{log}");
    assert!(!fib_names(&log, "198.51.100.0/24"), "{log}");
    // Export set actions, then our AS prepended by the session rules.
    assert!(
        routes.contains("BGP.as_path: 65000 65000 65001"),
        "{routes}"
    );
    assert!(routes.contains("(65000,42)"), "{routes}");
    // RFC 6996 §4: BIRD's private AS is gone from the path of the other
    // route, and ours, put on after policy, is not.
    assert!(routes.contains("BGP.as_path: 65000\n"), "{routes}");
    // RFC 4271 §5.1.4: a MED of our own policy reaches another AS.
    assert!(routes.contains("BGP.med: 7"), "{routes}");
}

/// Install mode: relayed routes land in the kernel table of bgpfcd's
/// namespace with our protocol number, leave with the withdraw, and are
/// all removed on SIGTERM, which also sends BIRD a Cease.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn fib_install_and_clean_shutdown() {
    let lab = Lab::new("k", 7);
    let bird = Bird::start(
        &lab,
        &lab.b.clone(),
        &bird_opts(&lab, true, &["192.0.2.0/24", "198.51.100.0/24"]),
    );
    let mut opts = bgpfcd_opts(&lab, false);
    opts.extra = "fib { mode install; }".to_owned();
    let mut bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts);
    assert_established(&lab, &bird, &bgpfcd);
    let ns_a = lab.a.clone();
    let routes = |lab: &Lab| interop::Daemon::ip_in(lab, &ns_a, &["route", "show", "proto", "186"]);
    let ok = wait_for(Duration::from_secs(15), || {
        let r = routes(&lab);
        r.contains("192.0.2.0/24") && r.contains("198.51.100.0/24")
    });
    let r = routes(&lab);
    assert!(ok, "routes not installed:\n{r}\n{}", bgpfcd.log_text());
    assert!(r.contains(&format!("via {}", lab.b_addr)), "{r}");
    assert!(r.contains("metric 20"), "{r}");
    // The lines of the two installs: at once, or for the second, should
    // it come within a second of the first, a second after it.
    let ok = wait_for(Duration::from_secs(5), || {
        let log = bgpfcd.log_text();
        fib_change(&log, "install", "install", "192.0.2.0/24")
            && fib_change(&log, "install", "install", "198.51.100.0/24")
    });
    let log = bgpfcd.log_text();
    assert!(ok, "{log}");
    assert!(log.contains("msg=\"fib: applied\" op=install"), "{log}");

    // Withdraw one: only the other stays.
    let _ = bird.birdc(&lab, &["disable", "static1"]);
    let ok = wait_for(Duration::from_secs(15), || {
        !routes(&lab).contains("192.0.2.0/24")
    });
    assert!(
        ok,
        "route not removed:\n{}\n{}",
        routes(&lab),
        bgpfcd.log_text()
    );
    let _ = bird.birdc(&lab, &["enable", "static1"]);
    let ok = wait_for(Duration::from_secs(15), || {
        routes(&lab).contains("192.0.2.0/24")
    });
    assert!(ok, "route not reinstalled:\n{}", bgpfcd.log_text());
    assert_lost_routes_are_repaired(&lab, &bgpfcd);

    // SIGTERM: Cease to BIRD, routes gone, process exits.
    assert!(
        bgpfcd.terminate(Duration::from_secs(10)),
        "did not exit:\n{}",
        bgpfcd.log_text()
    );
    let r = routes(&lab);
    assert!(
        r.trim().is_empty(),
        "routes left behind:\n{r}\n{}",
        bgpfcd.log_text()
    );
    let ok = wait_for(Duration::from_secs(10), || {
        let s = bird.peer_status(&lab);
        s.contains("Received: Cease") || !s.contains("Established")
    });
    assert!(ok, "bird still up:\n{}", bird.peer_status(&lab));
    assert!(
        bird.daemon
            .log_text()
            .contains("Received: Administrative shutdown"),
        "{}",
        bird.daemon.log_text()
    );
}

/// A's address on its link to B removed and added again at once: IPv4
/// removes the routes through the interface without a notification each,
/// and the connected route is back before the kernel thread reads the
/// table, so that the RIB sees no change; the FIB's check after that read
/// finds both routes lost and installs them again (RFC 4271 §9.1.2.1 2)
/// row of COMPLIANCE.md). The link stays up, so BIRD keeps the session,
/// as it would not were the link to go down.
fn assert_lost_routes_are_repaired(lab: &Lab, bgpfcd: &interop::Daemon) {
    let routes = || interop::Daemon::ip_in(lab, &lab.a, &["route", "show", "proto", "186"]);
    let batch = lab.dir.join("readdress.batch");
    let (link, addr) = (lab.a_link(), format!("{}/24", lab.a_addr));
    std::fs::write(
        &batch,
        format!("address del {addr} dev {link}\naddress add {addr} dev {link}\n"),
    )
    .expect("batch file");
    let before = bgpfcd.log_text().len();
    let out = lab
        .exec(&lab.a, "ip")
        .args(["-batch", &batch.display().to_string()])
        .output()
        .expect("ip");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let repaired =
        |log: &str| log.contains("msg=\"fib: kernel routes differ, repairing\" missing=2");
    let ok = wait_for(Duration::from_secs(15), || {
        let r = routes();
        r.contains("192.0.2.0/24")
            && r.contains("198.51.100.0/24")
            && repaired(bgpfcd.log_text().get(before..).unwrap_or_default())
    });
    let log = bgpfcd.log_text();
    let after = log.get(before..).unwrap_or_default();
    assert!(ok, "routes not repaired:\n{}\n{after}", routes());
    assert!(!after.contains("session down"), "{after}");
}

/// The control plane end to end: bgpfcctl over the Unix socket, the HTTP
/// API with curl inside the namespace, a soft reset that makes BIRD send
/// its routes again, a FIB mode switch, and a reload that changes an
/// import policy.
#[test]
#[ignore = "needs root, bird, curl and iproute2"]
fn control_plane_commands() {
    use std::fs;
    let lab = Lab::new("m", 8);
    let bird = Bird::start(
        &lab,
        &lab.b.clone(),
        &bird_opts(&lab, true, &["192.0.2.0/24", "198.51.100.0/24"]),
    );
    let socket = lab.dir.join("ctl.sock");
    let token_file = lab.dir.join("token");
    fs::write(&token_file, "s3cret\n").unwrap();
    let mut opts = bgpfcd_opts(&lab, false);
    opts.extra = format!(
        "control {{ socket {}; http {{ listen 127.0.0.1:8179; writes yes; token-file {}; }} }}",
        socket.display(),
        token_file.display()
    );
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts);
    assert_established(&lab, &bird, &bgpfcd);
    let ctl = |args: &[&str]| interop::bgpfcctl(&socket, args);

    let (out, ok) = ctl(&["show", "neighbors"]);
    assert!(ok && out.contains("Established"), "{out}");
    let (out, ok) = ctl(&["show", "neighbor", &lab.b_addr.to_string()]);
    assert!(ok && out.contains("route-refresh=true"), "{out}");
    let ok = wait_for(Duration::from_secs(10), || {
        ctl(&["show", "routes"]).0.contains("192.0.2.0/24")
    });
    assert!(ok, "{}", ctl(&["show", "routes"]).0);
    let (out, ok) = ctl(&["show", "routes", "192.0.2.0/24"]);
    assert!(
        ok && out.contains("*192.0.2.0/24") && out.contains("65001"),
        "{out}"
    );
    // No validation source: the route is not validated (issue #52).
    assert!(out.contains(" disabled "), "{out}");
    let (out, ok) = ctl(&["show", "fib"]);
    assert!(ok && out.starts_with("mode dry-run"), "{out}");
    let (out, ok) = ctl(&["show", "status"]);
    assert!(
        ok && out.contains("established 1") && out.contains("\nrpki disabled, validation off\n"),
        "{out}"
    );
    let (out, ok) = ctl(&["bogus"]);
    assert!(!ok && out.contains("unknown command"), "{out}");

    // HTTP, from inside the namespace.
    let curl = |args: &[&str]| {
        let mut cmd = lab.exec(&lab.a, "curl");
        cmd.args(["-s", "-i", "--max-time", "5"]).args(args);
        let out = cmd.output().expect("curl");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let r = curl(&["http://127.0.0.1:8179/v1/status"]);
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");
    let auth = "Authorization: Bearer s3cret";
    let r = curl(&["-H", auth, "http://127.0.0.1:8179/v1/status"]);
    assert!(
        r.starts_with("HTTP/1.1 200")
            && r.contains("\"established\":1")
            && r.contains("\"rpki\":{\"mode\":\"disabled\",\"validation\":\"off\"},\"alarms\":[]}"),
        "{r}"
    );
    let r = curl(&["-H", auth, "http://127.0.0.1:8179/v1/neighbors"]);
    assert!(r.contains("\"state\":\"Established\""), "{r}");
    let r = curl(&["-H", auth, "http://127.0.0.1:8179/v1/routes?family=ipv4"]);
    assert!(
        r.contains("\"prefix\":\"192.0.2.0/24\"")
            && r.contains("\"as_path\":[65001]")
            && r.contains("\"rov\":\"disabled\""),
        "{r}"
    );
    let r = curl(&["-H", auth, "http://127.0.0.1:8179/v1/nope"]);
    assert!(r.starts_with("HTTP/1.1 404"), "{r}");

    // Soft reset: a ROUTE-REFRESH goes to BIRD, which answers with its
    // routes again.
    let before = bgpfcd.log_text().matches("rib: update").count();
    let (out, ok) = ctl(&["clear", "neighbor", &lab.b_addr.to_string(), "soft"]);
    assert!(ok, "{out}");
    let ok = wait_for(Duration::from_secs(10), || {
        let log = bgpfcd.log_text();
        log.contains("route refresh sent") && log.matches("rib: update").count() > before
    });
    assert!(ok, "no refresh:\n{}", bgpfcd.log_text());

    // FIB mode switch over HTTP: routes get installed.
    let r = curl(&[
        "-X",
        "POST",
        "-H",
        auth,
        "http://127.0.0.1:8179/v1/fib/mode/install",
    ]);
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    let ns_a = lab.a.clone();
    let ok = wait_for(Duration::from_secs(10), || {
        interop::Daemon::ip_in(&lab, &ns_a, &["route", "show", "proto", "186"])
            .contains("192.0.2.0/24")
    });
    assert!(ok, "{}", bgpfcd.log_text());
    let (out, ok) = ctl(&["show", "fib"]);
    assert!(ok && out.contains("installed"), "{out}");
}

/// Import and export policies for `control_plane_reload_and_reset`.
const IMPORT_ALL: &str = "policy IN { term all { action accept; } }";
const IMPORT_DROP: &str = "policy IN { term drop { match prefix 198.51.100.0/24; action reject; } term all { action accept; } }";
const EXPORT_ALL: &str = "policy OUT { term all { action accept; } }";
const EXPORT_MED: &str = "policy OUT { term all { set med 5; action accept; } }";

/// Reloads with policy changes, refusal of a broken file, and a hard
/// reset carrying a shutdown communication. A new import policy applies at
/// once to the routes bgpfcd kept, with no ROUTE-REFRESH (RFC 4271 §3);
/// a new export policy needs none either; the next import change, after
/// an import policy dropped a route, which bgpfcd did not keep, asks BIRD
/// for the whole family again with ROUTE-REFRESH (RFC 2918 §4), and the
/// route comes back.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn control_plane_reload_and_reset() {
    use std::fs;
    let lab = Lab::new("n", 9);
    let bird = Bird::start(
        &lab,
        &lab.b.clone(),
        &bird_opts(&lab, true, &["192.0.2.0/24", "198.51.100.0/24"]),
    );
    let socket = lab.dir.join("ctl.sock");
    let mut opts = bgpfcd_opts(&lab, false);
    opts.neighbors[0].import = "IN".to_owned();
    opts.neighbors[0].export = "OUT".to_owned();
    opts.extra = format!(
        "{IMPORT_ALL} {EXPORT_ALL} control {{ socket {}; }} fib {{ mode install; }}",
        socket.display()
    );
    // The hard reset below reconnects at once (RFC 4271 §8.2.2 Idle,
    // ManualStart), often before the passive BIRD has finished closing the
    // old session; BIRD then resets the new connection, and bgpfcd waits
    // ConnectRetryTime in Active before it tries again. Keep that wait
    // well inside the test's, as `extended_next_hop_with_bird` does.
    opts.neighbors[0].extra = "connect-retry-time 5;".to_owned();
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts);
    assert_established(&lab, &bird, &bgpfcd);
    let ctl = |args: &[&str]| interop::bgpfcctl(&socket, args);
    let ns_a = lab.a.clone();
    let ok = wait_for(Duration::from_secs(10), || {
        interop::Daemon::ip_in(&lab, &ns_a, &["route", "show", "proto", "186"])
            .contains("198.51.100.0/24")
    });
    assert!(ok, "{}", bgpfcd.log_text());

    policy_reloads(&lab, &socket, &bgpfcd);
    // A broken file is refused and the running configuration kept.
    let cfg_path = lab.dir.join(format!("bgpfcd-{}.conf", lab.a));
    fs::write(&cfg_path, "router-id 192.0.2.1;").unwrap();
    let (out, ok) = ctl(&["reload"]);
    assert!(!ok && out.contains("local-as"), "{out}");
    let (out, ok) = ctl(&["show", "status"]);
    assert!(ok && out.contains("established 1"), "{out}");

    // Hard reset with a shutdown communication reaches BIRD.
    let (out, ok) = ctl(&["clear", "neighbor", &lab.b_addr.to_string(), "maintenance"]);
    assert!(ok, "{out}");
    let ok = wait_for(Duration::from_secs(10), || {
        bird.daemon.log_text().contains("maintenance")
    });
    assert!(ok, "no communication seen:\n{}", bird.daemon.log_text());
    let ok = wait_for(ESTABLISH, || {
        bgpfcd.log_text().matches("session established").count() >= 2
    });
    assert!(ok, "no reconnect:\n{}", bgpfcd.log_text());
}

/// The policy reloads of `control_plane_reload_and_reset`, on the lab's
/// bgpfcd with its control socket at `socket`, which takes BIRD's two
/// routes under `IMPORT_ALL` and `EXPORT_ALL`.
fn policy_reloads(lab: &Lab, socket: &std::path::Path, bgpfcd: &interop::Daemon) {
    use std::fs;
    let ctl = |args: &[&str]| interop::bgpfcctl(socket, args);
    let ns_a = lab.a.clone();
    // Rewrite one policy of the file and reload: one neighbor's policy
    // changed, and nothing else.
    let cfg_path = lab.dir.join(format!("bgpfcd-{}.conf", lab.a));
    let reload = |from: &str, to: &str| {
        let cfg = fs::read_to_string(&cfg_path).unwrap();
        assert!(cfg.contains(from), "{cfg}");
        fs::write(&cfg_path, cfg.replace(from, to)).unwrap();
        let (out, ok) = ctl(&["reload"]);
        assert!(ok && out.contains("reset 0 policy 1"), "{out}");
    };
    let in_kernel = |prefix: &str| {
        interop::Daemon::ip_in(lab, &ns_a, &["route", "show", "proto", "186"]).contains(prefix)
    };
    let refreshes = || {
        bgpfcd
            .log_text()
            .matches("msg=\"route refresh sent\"")
            .count()
    };
    let reimports = || {
        bgpfcd
            .log_text()
            .lines()
            .filter(|l| l.contains("msg=\"rib: re-import\""))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };

    // An import policy that drops one prefix: it leaves the RIB and the
    // kernel at once, from the routes bgpfcd kept, with no session reset
    // and no ROUTE-REFRESH.
    reload(IMPORT_ALL, IMPORT_DROP);
    let ok = wait_for(Duration::from_secs(10), || {
        !ctl(&["show", "routes"]).0.contains("198.51.100.0/24") && !in_kernel("198.51.100.0/24")
    });
    assert!(ok, "{}\n{}", ctl(&["show", "routes"]).0, bgpfcd.log_text());
    let lines = reimports();
    assert_eq!(lines.len(), 1, "{}", bgpfcd.log_text());
    assert!(
        lines[0].contains("routes=2 ") && lines[0].contains("dropped=1 "),
        "{}",
        lines[0]
    );
    assert!(lines[0].ends_with("refresh=none"), "{}", lines[0]);
    assert_eq!(refreshes(), 0, "{}", bgpfcd.log_text());
    // Nor is anything exported again: the export policy is the same.
    assert!(
        !bgpfcd.log_text().contains("msg=\"rib: re-export\""),
        "{}",
        bgpfcd.log_text()
    );

    // An export policy alone: BIRD is sent the difference, nothing is
    // imported again, and no ROUTE-REFRESH goes out.
    reload(EXPORT_ALL, EXPORT_MED);
    let ok = wait_for(Duration::from_secs(10), || {
        bgpfcd.log_text().contains("msg=\"rib: re-export\"")
    });
    assert!(ok, "{}", bgpfcd.log_text());
    assert_eq!(reimports().len(), 1, "{}", bgpfcd.log_text());
    assert_eq!(refreshes(), 0, "{}", bgpfcd.log_text());

    // Back to taking every route: the dropped one was not kept, so BIRD
    // is asked for IPv4 again (RFC 2918 §4), and the route returns.
    reload(IMPORT_DROP, IMPORT_ALL);
    let ok = wait_for(Duration::from_secs(10), || {
        ctl(&["show", "routes"]).0.contains("198.51.100.0/24") && in_kernel("198.51.100.0/24")
    });
    assert!(ok, "{}\n{}", ctl(&["show", "routes"]).0, bgpfcd.log_text());
    let lines = reimports();
    assert_eq!(lines.len(), 2, "{}", bgpfcd.log_text());
    let asked = format!("refresh=ipv4-unicast@{}", lab.b_addr);
    assert!(lines[1].ends_with(&asked), "{}", lines[1]);
    assert_eq!(refreshes(), 1, "{}", bgpfcd.log_text());
    assert!(
        bgpfcd
            .log_text()
            .lines()
            .any(|l| l.contains("msg=\"route refresh sent\"") && l.contains("family=ipv4-unicast")),
        "{}",
        bgpfcd.log_text()
    );
    assert_eq!(bgpfcd.log_text().matches("session established").count(), 1);
}

/// RFC 8950 with BIRD on both sides of bgpfcd, over IPv4 sessions. The
/// test hosts may run without IPv6 (one boots with `ipv6.disable=1`), so
/// the IPv6 next hop is BIRD's configured `next hop address`, not a session
/// address. BIRD in B (external) originates 192.0.2.0/24 with the IPv6 next
/// hop; bgpfcd passes it unchanged to BIRD in C (internal, §5), and sends
/// C's 203.0.113.0/24 to B with its own IPv4 address on that session (§5).
/// A reload then turns the capability off towards C: the session resets
/// and C no longer gets the route (§4).
///
/// The IPv6 next hop must resolve in A's routing table for the route to be
/// used (RFC 4271 §9.1.2): A gets an IPv6 network on its link to B where
/// the host runs IPv6. Where it does not, nothing can resolve it, and the
/// route is held in the Adj-RIB-In, `next hop unresolvable`, neither
/// installed nor sent on to C.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn extended_next_hop_with_bird() {
    let mut lab = Lab::new("e", 13);
    let resolves = ipv6_on_link_to_b(&lab);
    let (bird_b, bird_c, bgpfcd, socket) = start_extended_next_hop_lab(&mut lab);
    let ctl = |args: &[&str]| interop::bgpfcctl(&socket, args);
    let ok = wait_for(ESTABLISH, || {
        bgpfcd.log_text().matches("session established").count() == 2
    });
    assert!(ok, "{}", bgpfcd.log_text());
    // RFC 8950 §4: both sides list <1, 1, 2> on both sessions, so IPv6
    // next hops may go either way.
    let ok = wait_for(Duration::from_secs(5), || {
        bgpfcd
            .log_text()
            .matches("extended_next_hop_send=ipv4-unicast")
            .count()
            == 2
    });
    assert!(ok, "{}", bgpfcd.log_text());
    for addr in [lab.b_addr, lab.c_addr] {
        let (out, ok) = ctl(&["show", "neighbor", &addr.to_string()]);
        assert!(
            ok && out.contains("extended-next-hop receive ipv4-unicast send ipv4-unicast"),
            "{out}"
        );
    }
    let status = bird_b.peer_status(&lab);
    assert!(status.contains("IPv6 nexthop: ipv4"), "{status}");

    // RFC 8950 §3: BIRD's IPv6 next hop is decoded and kept in the RIB,
    // and, where it resolves, the FIB (dry-run here) is asked for an IPv4
    // route via it.
    let ok = wait_for(Duration::from_secs(15), || {
        ctl(&["show", "routes", "192.0.2.0/24"])
            .0
            .contains("2001:db8::1")
    });
    assert!(ok, "{}\n{}", ctl(&["show", "routes"]).0, bgpfcd.log_text());
    let route_c = || bird_c.birdc(&lab, &["show", "route", "all", "192.0.2.0/24"]);
    if resolves {
        let (out, ok) = ctl(&["show", "fib"]);
        assert!(ok && out.contains("2001:db8::1"), "{out}");

        // §5: passed on unchanged to the internal peer, encoding included.
        let ok = wait_for(Duration::from_secs(15), || {
            route_c().contains("BGP.next_hop: 2001:db8::1")
        });
        assert!(ok, "{}\n{}", route_c(), bgpfcd.log_text());
        assert!(route_c().contains("BGP.as_path: 65001"), "{}", route_c());
    } else {
        assert_unresolvable_next_hop_held(&ctl);
    }

    // §5: our own next hop towards B is of the session's protocol, IPv4.
    // The 30 s RFC 4271 §10 interval may hold it behind C's first route.
    let route_b = || bird_b.birdc(&lab, &["show", "route", "all", "203.0.113.0/24"]);
    let ok = wait_for(Duration::from_secs(40), || {
        route_b().contains(&format!("BGP.next_hop: {}", lab.a_addr))
    });
    assert!(ok, "{}\n{}", route_b(), bgpfcd.log_text());
    // Held, the route never reached C, in all that time.
    if !resolves {
        assert!(!route_c().contains("192.0.2.0/24"), "{}", route_c());
    }

    assert_extended_next_hop_off_towards_c(&lab, &bird_c, &bgpfcd, &socket);
}

/// Give A an IPv6 network on its link to B, `2001:db8::/64`, so that the
/// IPv6 next hop BIRD in B sends, `2001:db8::1`, resolves in A (RFC 4271
/// §9.1.2). False where the host runs no IPv6, and nothing can.
fn ipv6_on_link_to_b(lab: &Lab) -> bool {
    std::process::Command::new("ip")
        .args(["-n", &lab.a, "-6", "addr", "add", "2001:db8::2/64"])
        .args(["dev", &lab.a_link(), "nodad"])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// RFC 4271 §9.1.2: BIRD's route, whose IPv6 next hop nothing resolves,
/// is held in the Adj-RIB-In and said to be so, its next hop is listed
/// unresolved, and the FIB is asked for nothing.
fn assert_unresolvable_next_hop_held(ctl: &impl Fn(&[&str]) -> (String, bool)) {
    let (out, ok) = ctl(&["show", "routes", "192.0.2.0/24"]);
    assert!(ok && out.contains("next hop unresolvable"), "{out}");
    let (out, ok) = ctl(&["show", "nexthops"]);
    assert!(
        ok && out
            .lines()
            .any(|l| l.starts_with("2001:db8::1 ") && l.contains(" unresolved ")),
        "{out}"
    );
    let (out, ok) = ctl(&["show", "fib"]);
    assert!(ok && !out.contains("192.0.2.0/24"), "{out}");
}

/// B, C and bgpfcd for `extended_next_hop_with_bird`, all three with
/// RFC 8950 on, and bgpfcd's control socket.
fn start_extended_next_hop_lab(lab: &mut Lab) -> (Bird, Bird, interop::Daemon, std::path::PathBuf) {
    let ns_c = lab.add_c();
    let bird_b = Bird::start(
        lab,
        &lab.b.clone(),
        &BirdOpts {
            channel: "extended next hop on; next hop address 2001:db8::1;".to_owned(),
            protocol: String::new(),
            ..bird_opts(lab, true, &["192.0.2.0/24"])
        },
    );
    let bird_c = Bird::start(
        lab,
        &ns_c,
        &BirdOpts {
            local_as: BGPFC_AS,
            local: lab.c_addr,
            local_port: 179,
            neighbor: lab.a2_addr,
            neighbor_port: 179,
            remote_as: BGPFC_AS,
            hold_time: 30,
            passive: true,
            statics: vec!["203.0.113.0/24".to_owned()],
            channel: "extended next hop on;".to_owned(),
            protocol: String::new(),
            export: String::new(),
        },
    );
    let socket = lab.dir.join("ctl.sock");
    let to_b = NeighborOpts {
        extra: "extended-next-hop yes;".to_owned(),
        ..NeighborOpts::new(lab.b_addr, BIRD_AS)
    };
    // A short ConnectRetryTime, so that the reset in the test reconnects
    // quickly even if BIRD refuses the first attempt.
    let to_c = NeighborOpts {
        extra: "connect-retry-time 5; extended-next-hop yes;".to_owned(),
        ..NeighborOpts::new(lab.c_addr, BGPFC_AS)
    };
    let bgpfcd = start_bgpfcd(
        lab,
        &lab.a.clone(),
        &BgpfcdOpts {
            local_as: BGPFC_AS,
            router_id: lab.a_addr,
            listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
            neighbors: vec![to_b, to_c],
            extra: format!("control {{ socket {}; }}", socket.display()),
            args: Vec::new(),
            from_host: false,
        },
    );
    (bird_b, bird_c, bgpfcd, socket)
}

/// Reload bgpfcd with `extended-next-hop` off towards C: the session resets
/// (the OPEN changes), comes back without the capability, and C loses the
/// route with the IPv6 next hop, or never had it where the next hop does
/// not resolve, while bgpfcd keeps it (RFC 8950 §4, §5).
fn assert_extended_next_hop_off_towards_c(
    lab: &Lab,
    bird_c: &Bird,
    bgpfcd: &interop::Daemon,
    socket: &std::path::Path,
) {
    use std::fs;
    let ctl = |args: &[&str]| interop::bgpfcctl(socket, args);
    let cfg_path = lab.dir.join(format!("bgpfcd-{}.conf", lab.a));
    let cfg = fs::read_to_string(&cfg_path).unwrap().replace(
        "connect-retry-time 5; extended-next-hop yes;",
        "connect-retry-time 5;",
    );
    fs::write(&cfg_path, cfg).unwrap();
    let (out, ok) = ctl(&["reload"]);
    assert!(ok && out.contains("reset 1"), "{out}");
    let ok = wait_for(ESTABLISH, || {
        bgpfcd.log_text().matches("session established").count() >= 3
    });
    assert!(ok, "no reconnect:\n{}", bgpfcd.log_text());
    let c = lab.c_addr.to_string();
    let ok = wait_for(Duration::from_secs(15), || {
        let (out, _) = ctl(&["show", "neighbor", &c]);
        out.contains("Established") && out.contains("routes received 1 held 0 advertised 0")
    });
    let (out, _) = ctl(&["show", "neighbor", &c]);
    assert!(ok, "{out}\n{}", bgpfcd.log_text());
    assert!(!out.contains("extended-next-hop"), "{out}");
    let route_c = || bird_c.birdc(lab, &["show", "route", "all", "192.0.2.0/24"]);
    let ok = wait_for(Duration::from_secs(10), || {
        !route_c().contains("192.0.2.0/24")
    });
    assert!(ok, "{}\n{}", route_c(), bgpfcd.log_text());
    let (out, _) = ctl(&["show", "routes", "192.0.2.0/24"]);
    assert!(out.contains("2001:db8::1"), "{out}");
}

/// RFC 4271 §6.7 and RFC 4486 §4 against BIRD: BIRD sends three routes to
/// a neighbor whose `maximum-prefix` is two. bgpfcd ends the session with
/// Cease / Maximum Number of Prefixes Reached carrying AFI 1, SAFI 1 and
/// the limit, keeps none of BIRD's routes, retries once (`restart-limit
/// 1`) and then stays Idle. A reload raising the limit applies without a
/// reset, and `bgpfcctl clear neighbor` is the manual start that brings
/// the session back for good.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn prefix_limit_and_restart_limit_with_bird() {
    use std::fs;
    let lab = Lab::new("l", 14);
    let mut b = bird_opts(
        &lab,
        true,
        &["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"],
    );
    // BIRD refuses connections for its `error wait time` (60 s at first)
    // after a session ends in an error; keep its retries quick.
    b.protocol = "error wait time 1, 2;".to_owned();
    let bird = Bird::start(&lab, &lab.b.clone(), &b);
    let socket = lab.dir.join("ctl.sock");
    let mut opts = bgpfcd_opts(&lab, false);
    opts.neighbors[0].extra =
        "connect-retry-time 5; maximum-prefix ipv4-unicast 2; restart-limit 1;".to_owned();
    opts.extra = format!("control {{ socket {}; }}", socket.display());
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts);
    let ctl = |args: &[&str]| interop::bgpfcctl(&socket, args);
    let b_addr = lab.b_addr.to_string();

    // Over the limit: the Cease, logged on both sides.
    let ok = wait_for(ESTABLISH, || {
        bgpfcd.log_text().contains("maximum prefixes reached")
    });
    assert!(ok, "no prefix limit:\n{}", bgpfcd.log_text());
    let log = bgpfcd.log_text();
    assert!(log.contains("family=ipv4-unicast limit=2"), "{log}");
    assert!(
        log.contains("Cease/Maximum Number of Prefixes Reached"),
        "{log}"
    );
    // RFC 4486 §4 Figure 1 as BIRD logs the data: AFI, SAFI, upper bound.
    let ok = wait_for(Duration::from_secs(10), || {
        bird.daemon
            .log_text()
            .contains("Received: Maximum number of prefixes reached: 00010100000002")
    });
    assert!(ok, "bird log:\n{}", bird.daemon.log_text());

    // RFC 4486 §4: one automatic retry, which fails the same way, then no
    // more until the operator acts.
    let ok = wait_for(Duration::from_secs(60), || {
        bgpfcd.log_text().contains("restart limit reached")
    });
    assert!(ok, "no restart limit:\n{}", bgpfcd.log_text());
    let log = bgpfcd.log_text();
    assert_eq!(log.matches("maximum prefixes reached").count(), 2, "{log}");
    assert!(log.contains("damped_failures=2 restart_limit=1"), "{log}");
    let (out, ok) = ctl(&["show", "neighbor", &b_addr]);
    assert!(ok && out.contains("state Idle"), "{out}");
    assert!(out.contains("restart limit reached"), "{out}");
    let (out, _) = ctl(&["show", "routes"]);
    assert!(!out.contains("192.0.2.0/24"), "{out}");
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(
        bgpfcd.log_text().matches("session established").count(),
        2,
        "{}",
        bgpfcd.log_text()
    );

    // A higher limit applies without a reset; the clear starts the peer.
    let cfg_path = lab.dir.join(format!("bgpfcd-{}.conf", lab.a));
    let cfg = fs::read_to_string(&cfg_path).unwrap().replace(
        "maximum-prefix ipv4-unicast 2;",
        "maximum-prefix ipv4-unicast 10;",
    );
    fs::write(&cfg_path, cfg).unwrap();
    let (out, ok) = ctl(&["reload"]);
    assert!(
        ok && out.contains("reset 0") && out.contains("limit 1"),
        "{out}"
    );
    let (out, ok) = ctl(&["clear", "neighbor", &b_addr]);
    assert!(ok, "{out}");
    let ok = wait_for(ESTABLISH, || {
        let (out, _) = ctl(&["show", "neighbor", &b_addr]);
        out.contains("ipv4-unicast received 3 held 0 advertised 0 maximum-prefix 10")
    });
    let (out, _) = ctl(&["show", "neighbor", &b_addr]);
    assert!(ok, "{out}\n{}", bgpfcd.log_text());
    assert!(!out.contains("restart limit reached"), "{out}");
    let (out, _) = ctl(&["show", "routes"]);
    assert!(out.contains("203.0.113.0/24"), "{out}");
}

/// The AS paths in `birdc show route all` output, one per route, in the
/// order BIRD lists them.
fn as_paths(routes: &str) -> Vec<String> {
    routes
        .lines()
        .filter_map(|l| l.trim().strip_prefix("BGP.as_path: "))
        .map(str::to_owned)
        .collect()
}

/// The AS of the BIRD that sends several paths in `add_path_with_bird`.
const BIRD_C_AS: u32 = 65_002;

/// bgpfcd between BIRD in C, which sends it three paths to one prefix, and
/// BIRD in B, which takes them.
struct PathLab {
    bird_b: Bird,
    bird_c: Bird,
    bgpfcd: interop::Daemon,
    socket: std::path::PathBuf,
    /// Last, so that the namespaces go after the daemons in them.
    lab: Lab,
}

/// What BIRD in B has for the prefix when it has all three paths: bgpfcd's
/// AS in front of each.
const ALL_THREE: [&str; 3] = [
    "65000 65002",
    "65000 65002 64999",
    "65000 65002 64999 64998",
];

impl PathLab {
    /// Start the three and wait for both sessions.
    fn start(tag: &str, subnet: u8) -> PathLab {
        let mut lab = Lab::new(tag, subnet);
        let ns_c = lab.add_c();
        let bird_c = Bird::three_paths(&lab, &ns_c, BIRD_C_AS);
        let bird_b = Bird::start(
            &lab,
            &lab.b.clone(),
            &BirdOpts {
                channel: "add paths rx;".to_owned(),
                ..bird_opts(&lab, true, &[])
            },
        );
        let socket = lab.dir.join("ctl.sock");
        let to_b = NeighborOpts {
            advertisement_interval: Some(1),
            extra: "add-path send ipv4-unicast all;".to_owned(),
            ..NeighborOpts::new(lab.b_addr, BIRD_AS)
        };
        let to_c = NeighborOpts {
            extra: "add-path receive ipv4-unicast yes;".to_owned(),
            ..NeighborOpts::new(lab.c_addr, BIRD_C_AS)
        };
        let bgpfcd = start_bgpfcd(
            &lab,
            &lab.a.clone(),
            &BgpfcdOpts {
                local_as: BGPFC_AS,
                router_id: lab.a_addr,
                listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
                neighbors: vec![to_b, to_c],
                extra: format!("control {{ socket {}; }}", socket.display()),
                args: Vec::new(),
                from_host: false,
            },
        );
        let ok = wait_for(ESTABLISH, || {
            bgpfcd.log_text().matches("session established").count() == 2
        });
        assert!(ok, "{}", bgpfcd.log_text());
        PathLab {
            bird_b,
            bird_c,
            bgpfcd,
            socket,
            lab,
        }
    }

    fn ctl(&self, args: &[&str]) -> (String, bool) {
        interop::bgpfcctl(&self.socket, args)
    }

    /// bgpfcd's candidate routes to the prefix.
    fn candidates(&self) -> String {
        self.ctl(&["show", "routes", "192.0.2.0/24"]).0
    }

    /// The AS paths BIRD in B has for the prefix, sorted.
    fn paths_b(&self) -> Vec<String> {
        let mut v = as_paths(
            &self
                .bird_b
                .birdc(&self.lab, &["show", "route", "all", "192.0.2.0/24"]),
        );
        v.sort();
        v
    }

    /// Wait until BIRD in B has exactly the paths `want`.
    fn wait_for_paths_b(&self, want: &[&str]) {
        let mut want: Vec<String> = want.iter().map(|p| (*p).to_owned()).collect();
        want.sort();
        let ok = wait_for(Duration::from_secs(30), || self.paths_b() == want);
        assert!(
            ok,
            "wanted {want:?}, has {:?}\n{}\n{}",
            self.paths_b(),
            self.bird_b.birdc(&self.lab, &["show", "route", "all"]),
            self.bgpfcd.log_text()
        );
    }

    /// Change `add-path send ipv4-unicast OLD;` to `NEW` in the file and
    /// reload: no session resets.
    fn reload_send(&self, old: &str, new: &str) {
        let cfg_path = self.lab.dir.join(format!("bgpfcd-{}.conf", self.lab.a));
        let cfg = std::fs::read_to_string(&cfg_path).unwrap();
        let from = format!("add-path send ipv4-unicast {old};");
        assert!(cfg.contains(&from), "{cfg}");
        let to = format!("add-path send ipv4-unicast {new};");
        std::fs::write(&cfg_path, cfg.replace(&from, &to)).unwrap();
        let (out, ok) = self.ctl(&["reload"]);
        assert!(ok && out.contains("paths 1"), "{out}");
        let log = self.bgpfcd.log_text();
        assert_eq!(log.matches("session established").count(), 2, "{log}");
    }
}

/// RFC 7911 with BIRD in both directions, over one prefix with three
/// paths. BIRD in C sends bgpfcd all three (`add paths tx`; bgpfcd has
/// `add-path receive`), and bgpfcd sends them on to BIRD in B (`add paths
/// rx`; bgpfcd has `add-path send all`). The FIB still gets one route. A
/// path BIRD withdraws is withdrawn from B by the identifier bgpfcd gave
/// it, and a reload to `add-path send 1`, then `2`, leaves B with the best
/// path, then the best two.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn add_path_with_bird_in_both_directions() {
    let t = PathLab::start("a", 21);
    let to_b = t.lab.b_addr.to_string();

    // RFC 7911 §4, §5: both capabilities were exchanged, in the direction
    // each needs.
    let (out, ok) = t.ctl(&["show", "neighbor", &t.lab.c_addr.to_string()]);
    assert!(
        ok && out.contains("add-path receive ipv4-unicast send none"),
        "{out}"
    );
    let (out, ok) = t.ctl(&["show", "neighbor", &to_b]);
    assert!(
        ok && out.contains("add-path receive none send ipv4-unicast=all"),
        "{out}"
    );

    // BIRD C -> bgpfcd: all three paths are kept, each under the
    // identifier BIRD sent it with (§3), and one is best.
    let ok = wait_for(Duration::from_secs(20), || {
        t.candidates().matches(" id ").count() == 3
    });
    assert!(
        ok,
        "{}\n--- bird c ---\n{}\n{}",
        t.candidates(),
        t.bird_c.peer_status(&t.lab),
        t.bgpfcd.log_text()
    );
    let routes = t.candidates();
    assert_eq!(routes.matches("*192.0.2.0/24").count(), 1, "{routes}");
    // The best is the shortest AS path (RFC 4271 §9.1.2.2 a).
    let best = routes.lines().find(|l| l.starts_with('*')).unwrap();
    assert!(best.contains(" 65002 via "), "{routes}");
    // The kernel gets one route, whatever the number of paths.
    let (fib, ok) = t.ctl(&["show", "fib"]);
    assert!(ok && fib.matches("192.0.2.0/24").count() == 1, "{fib}");

    // bgpfcd -> BIRD B: all three.
    t.wait_for_paths_b(&ALL_THREE);
    let (out, ok) = t.ctl(&["show", "neighbor", &to_b]);
    assert!(
        ok && out.contains("ipv4-unicast received 0 held 0 advertised 3"),
        "{out}"
    );

    // BIRD C withdraws the middle path: bgpfcd withdraws that path from B
    // by the identifier it gave it (§5), and B keeps the other two.
    let _ = t.bird_c.birdc(&t.lab, &["disable", "long"]);
    t.wait_for_paths_b(&["65000 65002", "65000 65002 64999 64998"]);
    let ok = wait_for(Duration::from_secs(10), || {
        t.candidates().matches(" id ").count() == 2
    });
    assert!(ok, "{}", t.candidates());
    // It comes back as a path of its own.
    let _ = t.bird_c.birdc(&t.lab, &["enable", "long"]);
    t.wait_for_paths_b(&ALL_THREE);

    // A reload that sends the best path alone applies at once, without a
    // reset, and withdraws the other two from B; then two of the three.
    t.reload_send("all", "1");
    t.wait_for_paths_b(&["65000 65002"]);
    let (out, ok) = t.ctl(&["show", "neighbor", &to_b]);
    assert!(ok && out.contains("send ipv4-unicast=1"), "{out}");
    t.reload_send("1", "2");
    t.wait_for_paths_b(&["65000 65002", "65000 65002 64999"]);
}

/// RFC 7947 §2.2.2.1, §2.2.2.2: BIRD as a route server leaves its AS out of
/// the path, which bgpfcd takes from it once told that it may.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn a_route_server_leaves_its_as_out() {
    let lab = Lab::new("rs", 18);
    let bird = Bird::start(
        &lab,
        &lab.b.clone(),
        &BirdOpts {
            local_as: 65_001,
            local: lab.b_addr,
            local_port: 179,
            neighbor: lab.a_addr,
            neighbor_port: 179,
            remote_as: 65_000,
            hold_time: 30,
            passive: true,
            statics: vec!["192.0.2.0/24".to_owned()],
            channel: String::new(),
            protocol: "rs client; error wait time 1, 2;".to_owned(),
            export: "filter { bgp_path.prepend(65009); accept; }".to_owned(),
        },
    );
    let socket = lab.dir.join("ctl.sock");
    let opts = |extra: &str| {
        let mut to_b = NeighborOpts::new(lab.b_addr, 65_001);
        to_b.extra = format!("connect-retry-time 5; {extra}");
        let mut opts = BgpfcdOpts::single(65_000, lab.a_addr, to_b);
        opts.extra = format!("control {{ socket {}; }}\n", socket.display());
        opts
    };
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts("enforce-first-as yes;"));
    let wait = Duration::from_secs(40);
    let ok = wait_for(wait, || bgpfcd.log_text().contains("rib: end-of-rib"));
    assert!(ok, "{}\n{}", bird.peer_status(&lab), bgpfcd.log_text());
    let routes = || interop::bgpfcctl(&socket, &["show", "routes", "ipv4"]).0;
    assert!(!routes().contains("192.0.2.0/24"), "{}", routes());
    let _ = interop::bgpfcd_config(&lab, &lab.a, &opts(""));
    bgpfcd.reload();
    let ok = wait_for(wait, || routes().contains("192.0.2.0/24"));
    assert!(ok, "{}\n{}", routes(), bgpfcd.log_text());
    assert!(routes().contains(" 65009 "), "{}", routes());
}

/// RFC 9774 §6.2: B, whose routes make the aggregate, does not get it, and C
/// gets it alone, until a route of its own contributes too: then it gets the
/// more specific routes instead.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn an_aggregate_goes_to_those_who_do_not_contribute() {
    const NET: &str = "192.0.2.0/24";
    let mut lab = Lab::new("ag", 22);
    let ns_c = lab.add_c();
    let bird = |ns: &str, local, neighbor, local_as, statics: &[&str]| {
        let opts = BirdOpts {
            local_as,
            local,
            local_port: 179,
            neighbor,
            neighbor_port: 179,
            remote_as: 65_000,
            hold_time: 30,
            passive: true,
            statics: statics.iter().map(|s| (*s).to_owned()).collect(),
            channel: String::new(),
            protocol: String::new(),
            export: String::new(),
        };
        Bird::start(&lab, ns, &opts)
    };
    let halves = ["192.0.2.0/25", "192.0.2.128/25"];
    let b = bird(&lab.b, lab.b_addr, lab.a_addr, 65_001, &halves);
    let c = bird(&ns_c, lab.c_addr, lab.a2_addr, 65_002, &["203.0.113.0/24"]);
    let neighbor = |addr, asn| {
        let mut n = NeighborOpts::new(addr, asn);
        n.extra = "advertisement-interval 0;".to_owned();
        n
    };
    let opts = BgpfcdOpts {
        local_as: 65_000,
        router_id: lab.a_addr,
        listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
        neighbors: vec![neighbor(lab.b_addr, 65_001), neighbor(lab.c_addr, 65_002)],
        extra: format!("fib {{ mode install; }} aggregate {NET} {{ summary-only yes; }}\n"),
        args: Vec::new(),
        from_host: false,
    };
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts);
    // The routes each has from bgpfcd.
    let has = |bird: &Bird| -> Vec<String> {
        let mut nets: Vec<String> = (bird.birdc(&lab, &["show", "route", "protocol", "peer"]))
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .filter(|w| w.contains('/'))
            .map(str::to_owned)
            .collect();
        nets.sort_unstable();
        nets
    };
    let settled = |bird: &Bird, want: &[&str]| {
        let ok = wait_for(Duration::from_secs(40), || has(bird) == want);
        assert!(ok, "{:?}, not {want:?}\n{}", has(bird), bgpfcd.log_text());
    };
    settled(&c, &[NET]);
    settled(&b, &["203.0.113.0/24"]);
    let shown = c.birdc(&lab, &["show", "route", "all", NET]);
    for line in [
        "BGP.as_path: 65000\n",
        "BGP.atomic_aggr:",
        &format!("BGP.aggregator: {} AS65000", lab.a_addr),
    ] {
        assert!(shown.contains(line), "{line}:\n{shown}");
    }
    let table = lab.exec(&lab.a, "ip").arg("route").output().expect("ip");
    let table = String::from_utf8_lossy(&table.stdout).into_owned();
    assert!(
        table.contains(&format!("blackhole {NET} proto bgp")),
        "{table}"
    );
    // C contributes too.
    let conf = lab.dir.join(format!("bird-{ns_c}.conf"));
    let text = std::fs::read_to_string(&conf).unwrap();
    let more = "    route 203.0.113.0/24 blackhole;\n    route 192.0.2.64/26 blackhole;\n";
    std::fs::write(
        &conf,
        text.replace("    route 203.0.113.0/24 blackhole;\n", more),
    )
    .unwrap();
    let _ = c.birdc(&lab, &["configure"]);
    settled(&c, &halves);
    settled(&b, &["192.0.2.64/26", "203.0.113.0/24"]);
}
