//! Graceful shutdown of sessions (RFC 8326 §4.2) with BIRD and FRR as the
//! neighbors that are told, on sessions both of which use TTL security (RFC
//! 5082 §3): BIRD's `ttl security` and FRR's `ttl-security hops`. Every
//! test is `#[ignore]`: needs root, `iproute2`, BIRD and FRR.

use std::path::PathBuf;
use std::time::Duration;

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Daemon, Frr, Lab, NeighborOpts, OtherOpts, bgpfcd_config,
    start_bgpfcd, wait_for,
};

const BGPFC_AS: u32 = 65_000;
const BIRD_AS: u32 = 65_001;
const FRR_AS: u32 = 65_002;
/// BIRD's prefix, which bgpfcd passes on to FRR.
const FROM_BIRD: &str = "198.51.100.0/24";
/// FRR's prefix, which bgpfcd passes on to BIRD.
const FROM_FRR: &str = "192.0.2.0/24";
/// The prefix both have; BIRD's address is the lower, so its route is the
/// best (RFC 4271 §9.1.2.2 f).
const FROM_BOTH: &str = "203.0.113.0/24";
const SOON: Duration = Duration::from_secs(15);

struct Scenario {
    bird: Bird,
    frr: Frr,
    bgpfcd: Daemon,
    opts: BgpfcdOpts,
    socket: PathBuf,
    lab: Lab,
}

impl Scenario {
    /// bgpfcd in A between BIRD in B and FRR in C, both sessions up, in a
    /// lab named by `tag`.
    fn start(tag: &str) -> Scenario {
        let mut lab = Lab::new(tag, 54);
        let ns_c = lab.add_c();
        let bird = Bird::start(
            &lab,
            &lab.b.clone(),
            &BirdOpts {
                local_as: BIRD_AS,
                local: lab.b_addr,
                local_port: 179,
                neighbor: lab.a_addr,
                neighbor_port: 179,
                remote_as: BGPFC_AS,
                hold_time: 30,
                passive: false,
                statics: vec![FROM_BIRD.to_owned(), FROM_BOTH.to_owned()],
                channel: String::new(),
                protocol: "ttl security on;\n    connect delay time 1;\n    connect retry time \
                           2;\n    error wait time 1, 2;"
                    .to_owned(),
                export: "all".to_owned(),
            },
        );
        let frr = Frr::start_with(
            &lab,
            &ns_c,
            &OtherOpts {
                local_as: FRR_AS,
                local: lab.c_addr,
                neighbor: lab.a2_addr,
                remote_as: BGPFC_AS,
                networks: vec![FROM_FRR.to_owned(), FROM_BOTH.to_owned()],
            },
            &format!(" neighbor {} ttl-security hops 1\n", lab.a2_addr),
            "",
        );
        let socket = lab.dir.join("ctl.sock");
        let neighbor = |addr, remote_as| NeighborOpts {
            advertisement_interval: Some(0),
            extra: "connect-retry-time 5; ttl-security;".to_owned(),
            ..NeighborOpts::new(addr, remote_as)
        };
        let opts = BgpfcdOpts {
            local_as: BGPFC_AS,
            router_id: lab.a_addr,
            listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
            neighbors: vec![neighbor(lab.b_addr, BIRD_AS), neighbor(lab.c_addr, FRR_AS)],
            extra: format!("control {{ socket {}; }}", socket.display()),
            args: Vec::new(),
            from_host: false,
        };
        let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts);
        let s = Scenario {
            bird,
            frr,
            bgpfcd,
            opts,
            socket,
            lab,
        };
        s.eventually("both sessions and their routes", || {
            s.bird_has(FROM_FRR, "65000 65002") && s.frr_has(FROM_BIRD, "65000 65001")
        });
        s
    }

    fn ctl(&self, args: &[&str]) -> (String, bool) {
        interop::bgpfcctl(&self.socket, args)
    }

    /// `bgpfcctl <args>`, which must succeed.
    fn ok(&self, args: &[&str]) -> String {
        let (out, ok) = self.ctl(args);
        assert!(ok, "{args:?}: {out}\n{}", self.bgpfcd.log_text());
        out
    }

    /// Whether BIRD's route to `prefix` shows `what`.
    fn bird_has(&self, prefix: &str, what: &str) -> bool {
        self.bird
            .birdc(&self.lab, &["show", "route", prefix, "all"])
            .contains(what)
    }

    /// Whether FRR's route to `prefix` shows `what`.
    fn frr_has(&self, prefix: &str, what: &str) -> bool {
        self.frr
            .vtysh(&self.lab, &format!("show bgp ipv4 unicast {prefix}"))
            .contains(what)
    }

    /// `show neighbor` of the BIRD side.
    fn bird_neighbor(&self) -> String {
        self.ok(&["show", "neighbor", &self.lab.b_addr.to_string()])
    }

    /// Set whether FRR's neighbor block says `graceful-shutdown yes`, and
    /// reload.
    fn configure_frr(&mut self, extra: &str) {
        self.opts.neighbors[1].extra = format!("connect-retry-time 5; ttl-security; {extra}");
        let _ = bgpfcd_config(&self.lab, &self.lab.a, &self.opts);
        let out = self.ok(&["reload"]);
        assert!(out.contains("reset 0 "), "{out}");
    }

    fn eventually(&self, what: &str, check: impl FnMut() -> bool) {
        assert!(
            wait_for(Duration::from_secs(40), check),
            "not seen: {what}\n--- bird ---\n{}\n{}\n--- frr ---\n{}\n--- bgpfcd ---\n{}",
            self.bird.birdc(&self.lab, &["show", "route", "all"]),
            self.bird.daemon.log_text(),
            self.frr.vtysh(&self.lab, "show bgp ipv4 unicast"),
            self.bgpfcd.log_text()
        );
    }
}

/// `bgpfcctl graceful-shutdown` of the session with BIRD: BIRD gets
/// FRR's prefix again with `GRACEFUL_SHUTDOWN`, FRR BIRD's, and where both
/// have a prefix FRR's route takes over, all while the session is up. Then
/// the session closes with the message, and neither BIRD, `clear neighbor`
/// nor a reload brings it back before `cancel` does.
#[test]
#[ignore = "needs root, bird, frr and iproute2"]
fn a_session_is_drained_closed_and_brought_back() {
    let s = Scenario::start("gs");
    let bird = s.lab.b_addr.to_string();
    let n = s.bird_neighbor();
    assert!(
        n.contains("  ttl 255, ttl-security takes 255 or more\n"),
        "{n}"
    );
    let best = |s: &Scenario| s.ok(&["show", "routes", FROM_BOTH]);
    assert!(best(&s).contains(&bird), "{}", best(&s));
    assert!(!s.bird_has(FROM_FRR, "(65535,0)"));

    let out = s.ok(&[
        "graceful-shutdown",
        &bird,
        "wait",
        "8",
        "message",
        "fibre works",
    ]);
    assert!(out.contains("closing in 8s"), "{out}");
    let drained = wait_for(Duration::from_secs(6), || {
        s.bird_has(FROM_FRR, "(65535,0)") && s.frr_has(FROM_BIRD, "graceful-shutdown")
    });
    let n = s.bird_neighbor();
    assert!(drained, "{n}\n{}", s.bgpfcd.log_text());
    assert!(n.contains("state Established"), "{n}");
    assert!(
        n.contains("  graceful shutdown: draining, closing in "),
        "{n}"
    );
    // bgpfcd uses FRR's route now, and BIRD gets it.
    assert!(s.bird_has(FROM_BOTH, "65000 65002"));

    s.eventually("the session closed with the message", || {
        s.bird.daemon.log_text().contains("fibre works")
    });
    s.eventually("BIRD's prefix gone from FRR", || {
        !s.frr_has(FROM_BIRD, "65000 65001")
    });
    let (out, cleared) = s.ctl(&["clear", "neighbor", &bird]);
    assert!(!cleared && out.contains("is shut down"), "{out}");
    let _ = s.ok(&["reload"]);
    // BIRD opens connections every two seconds; bgpfcd takes none.
    let back = wait_for(Duration::from_secs(10), || {
        s.bird_neighbor().contains("state Established")
            || s.bird.peer_status(&s.lab).contains("Established")
    });
    assert!(!back, "{}", s.bgpfcd.log_text());
    let n = s.bird_neighbor();
    assert!(n.contains("  graceful shutdown: down until "), "{n}");

    let out = s.ok(&["graceful-shutdown", &bird, "cancel"]);
    assert!(out.contains("cancelled"), "{out}");
    s.eventually("the session back, with nothing marked", || {
        s.bird_has(FROM_FRR, "65000 65002") && s.frr_has(FROM_BIRD, "65000 65001")
    });
    assert!(!s.bird_has(FROM_FRR, "(65535,0)"));
    assert!(!s.frr_has(FROM_BIRD, "graceful-shutdown"));
    // FRR's session saw none of it.
    let established = format!("msg=\"session established\" peer={} ", s.lab.c_addr);
    let log = s.bgpfcd.log_text();
    assert_eq!(log.matches(&established).count(), 1, "{log}");
}

/// `graceful-shutdown yes` in the file: a reload marks the routes, both
/// ways, on the running session, which stays up; another takes the marks
/// off.
#[test]
#[ignore = "needs root, bird, frr and iproute2"]
fn the_file_drains_a_session_without_closing_it() {
    let mut s = Scenario::start("gt");
    // Two, or more if connections of both sides met while they came up (RFC 4271 §6.8).
    let sessions = |s: &Scenario| {
        let log = s.bgpfcd.log_text();
        log.matches("msg=\"session established\"").count()
    };
    let before = sessions(&s);
    s.configure_frr("graceful-shutdown yes;");
    let marked = wait_for(SOON, || {
        s.frr_has(FROM_BIRD, "graceful-shutdown") && s.bird_has(FROM_FRR, "(65535,0)")
    });
    assert!(marked, "{}", s.bgpfcd.log_text());
    let frr = s.lab.c_addr.to_string();
    let (out, cancelled) = s.ctl(&["graceful-shutdown", &frr, "cancel"]);
    assert!(!cancelled, "{out}");
    s.configure_frr("");
    let unmarked = wait_for(SOON, || {
        !s.frr_has(FROM_BIRD, "graceful-shutdown")
            && s.frr_has(FROM_BIRD, "65000 65001")
            && s.bird_has(FROM_FRR, "65000 65002")
            && !s.bird_has(FROM_FRR, "(65535,0)")
    });
    assert!(unmarked, "{}", s.bgpfcd.log_text());
    assert_eq!(sessions(&s), before, "{}", s.bgpfcd.log_text());
}
