//! Long-Lived Graceful Restart (RFC 9494) with BIRD and FRR, `bgpfcd` on
//! either side of it.
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird` or FRR's
//! `bgpd`, and a built `bgpfcd`.

use std::time::Duration;

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Daemon, Frr, Lab, NeighborOpts, OtherOpts, bgpfcctl, start_bgpfcd,
    wait_for,
};

const WAIT: Duration = Duration::from_secs(40);
const NET: &str = "203.0.113.0/24";
const KEPT: &str = "192.0.2.0/24";
const OURS: &str = "198.51.100.0/24";
/// A Restart Time that is over soon, and a day after it.
const BIRD_LONG: &str = "graceful restart on; graceful restart time 2;
    long lived graceful restart on; long lived stale time 86400;";
/// `LLGR_STALE` as BIRD writes it.
const STALE: &str = "(65535,6)";

fn neighbor(addr: std::net::Ipv4Addr, asn: u32, extra: &str) -> NeighborOpts {
    NeighborOpts {
        advertisement_interval: Some(0),
        extra: format!("connect-retry-time 5; {extra}"),
        ..NeighborOpts::new(addr, asn)
    }
}

fn bird(
    asn: u32,
    (local, to): (std::net::Ipv4Addr, std::net::Ipv4Addr),
    statics: &[&str],
    protocol: &str,
) -> BirdOpts {
    BirdOpts {
        local_as: asn,
        local,
        local_port: 179,
        neighbor: to,
        neighbor_port: 179,
        remote_as: 65_000,
        hold_time: 30,
        passive: true,
        statics: statics.iter().map(|s| (*s).to_owned()).collect(),
        channel: String::new(),
        protocol: protocol.to_owned(),
        export: String::new(),
    }
}

const LONG: &str = "graceful-restart yes; restart-time 2;
    long-lived-graceful-restart ipv4-unicast 86400;";

/// B, a BIRD, goes away for longer than its Restart Time. bgpfcd keeps its
/// routes, but the one with `NO_LLGR`, and passes them on with `LLGR_STALE` to C
/// while C, another BIRD, says that it knows what that means, and not to one
/// that does not. B comes back, and they are routes like any other.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn routes_outlive_the_restart_time_of_a_bird() {
    let mut lab = Lab::new("ll", 28);
    let ns_c = lab.add_c();
    let mut b_opts = bird(65_001, (lab.b_addr, lab.a_addr), &[NET, KEPT], BIRD_LONG);
    b_opts.export = format!(
        "filter {{ if source != RTS_STATIC then reject;
            if net = {NET} then bgp_community.add((65535,7)); accept; }}"
    );
    let mut b = Bird::start(&lab, &lab.b.clone(), &b_opts);
    let c_opts = |protocol| bird(65_002, (lab.c_addr, lab.a2_addr), &[], protocol);
    let c = Bird::start(&lab, &ns_c, &c_opts("long lived graceful restart aware;"));

    let socket = lab.dir.join("ctl.sock");
    let bgpfcd = start_bgpfcd(
        &lab,
        &lab.a.clone(),
        &BgpfcdOpts {
            listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
            neighbors: vec![
                neighbor(lab.b_addr, 65_001, LONG),
                neighbor(lab.c_addr, 65_002, ""),
            ],
            extra: format!("control {{ socket {}; }}", socket.display()),
            ..BgpfcdOpts::single(65_000, lab.a_addr, neighbor(lab.b_addr, 65_001, ""))
        },
    );
    let at = |c: &Bird, net: &str| c.birdc(&lab, &["show", "route", "all", net]);
    assert!(
        wait_for(WAIT, || at(&c, NET).contains(NET)
            && at(&c, KEPT).contains(KEPT)),
        "{}\n{}",
        c.peer_status(&lab),
        bgpfcd.log_text()
    );
    let detail = || bgpfcctl(&socket, &["show", "neighbor", &lab.b_addr.to_string()]).0;
    assert!(
        detail().contains("long-lived ipv4-unicast 86400s"),
        "{}",
        detail()
    );

    b.daemon.kill();
    assert!(
        wait_for(WAIT, || at(&c, KEPT).contains(STALE)),
        "{}\n{}",
        at(&c, KEPT),
        bgpfcd.log_text()
    );
    assert!(!at(&c, NET).contains("unicast"), "{}", at(&c, NET));
    assert!(
        detail().contains("ipv4-unicast long-lived for 86"),
        "{}",
        detail()
    );

    // One that does not know the community gets nothing of it.
    drop(c);
    let c = Bird::start(&lab, &ns_c, &c_opts("long lived graceful restart off;"));
    assert!(wait_for(WAIT, || c
        .peer_status(&lab)
        .contains("Established")));
    std::thread::sleep(Duration::from_secs(2));
    assert!(!at(&c, KEPT).contains("unicast"), "{}", at(&c, KEPT));

    let _b = Bird::start(&lab, &lab.b.clone(), &b_opts);
    assert!(
        wait_for(WAIT, || at(&c, KEPT).contains("unicast")
            && at(&c, NET).contains("unicast")),
        "{}",
        bgpfcd.log_text()
    );
    assert!(!at(&c, KEPT).contains(STALE));
}

/// bgpfcd goes away, and `shows` says what the neighbor has of its route
/// long after the Restart Time of 2 seconds.
fn a_neighbor_keeps_ours(
    lab: &Lab,
    established: impl Fn() -> bool,
    shows: impl Fn() -> String,
    stale: &str,
) {
    let socket = lab.dir.join("ctl.sock");
    let mut opts = BgpfcdOpts::single(65_000, lab.a_addr, neighbor(lab.b_addr, 65_001, LONG));
    opts.extra = format!(
        "control {{ socket {}; }}\noriginate {{ policy ANY; {OURS}; }}",
        socket.display()
    );
    let mut bgpfcd: Daemon = start_bgpfcd(lab, &lab.a.clone(), &opts);
    let ok = wait_for(WAIT, || established() && shows().contains(OURS));
    assert!(ok, "{}\n{}", shows(), bgpfcd.log_text());
    assert!(!shows().contains(stale), "{}", shows());
    bgpfcd.kill();
    assert!(wait_for(WAIT, || shows().contains(stale)), "{}", shows());
}

#[test]
#[ignore = "needs root, bird and iproute2"]
fn a_bird_keeps_the_routes_of_a_bgpfcd_that_is_gone() {
    let lab = Lab::new("lm", 29);
    let b_opts = bird(65_001, (lab.b_addr, lab.a_addr), &[], BIRD_LONG);
    let b = Bird::start(&lab, &lab.b.clone(), &b_opts);
    a_neighbor_keeps_ours(
        &lab,
        || b.peer_status(&lab).contains("Established"),
        || b.birdc(&lab, &["show", "route", "all", OURS]),
        STALE,
    );
}

#[test]
#[ignore = "needs root, frr and iproute2"]
fn an_frr_keeps_the_routes_of_a_bgpfcd_that_is_gone() {
    let lab = Lab::new("ln", 30);
    let opts = OtherOpts {
        local_as: 65_001,
        local: lab.b_addr,
        neighbor: lab.a_addr,
        remote_as: 65_000,
        networks: Vec::new(),
    };
    let global = " bgp graceful-restart\n bgp graceful-restart restart-time 2\n \
                  bgp long-lived-graceful-restart stale-time 86400\n";
    let frr = Frr::start_with(&lab, &lab.b.clone(), &opts, global, "");
    a_neighbor_keeps_ours(
        &lab,
        || true,
        || frr.vtysh(&lab, &format!("show bgp ipv4 unicast {OURS}")),
        "llgr-stale",
    );
}
