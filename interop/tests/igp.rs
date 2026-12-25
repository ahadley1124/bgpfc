//! bgpfcd beside an IGP (`docs/config.md`, "Working with an IGP"): BIRD runs
//! OSPF in the namespace of bgpfcd and puts its routes in the kernel, which
//! is where bgpfcd resolves its next hops and has their costs from (RFC 4271
//! §9.1.2.2 e)). Every test is `#[ignore]`: needs root, `iproute2` and BIRD.

use std::fmt::Write as _;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Lab, NeighborOpts, bgpfcctl, bgpfcd_config, start_bgpfcd, wait_for,
};

const AS: u32 = 65_000;
const WAIT: Duration = Duration::from_secs(40);
/// What both exits have a route to.
const DST: &str = "203.0.113.0/24";
/// The loopbacks of the exits, their next hops, which OSPF alone knows.
const EXITS: [&str; 2] = ["192.0.2.1", "192.0.2.2"];

/// OSPF on every interface, those of A at the costs given to B and C.
fn ospf(costs: &[(&str, u32)], install: bool) -> String {
    let mut interfaces = String::new();
    for (dev, cost) in costs {
        let _ = write!(
            interfaces,
            "interface \"{dev}\" {{ cost {cost}; hello 1; dead 4; wait 2; type ptp; }};"
        );
    }
    // The settings that `docs/config.md` asks for.
    let kernel = if install {
        "protocol kernel { metric 0; ipv4 { import none; export filter {
            if source = RTS_OSPF then { krt_metric = ospf_metric1; accept; } reject; }; }; }"
    } else {
        ""
    };
    format!(
        "protocol ospf v2 {{ ipv4 {{ import all; export none; }};
            area 0 {{ {interfaces} interface \"lo\" {{ stub; }}; }}; }}
         {kernel}"
    )
}

/// An exit of the AS in `ns`: a route to [`DST`] through its loopback
/// `next_hop`, for bgpfcd at `neighbor`.
fn exit(lab: &Lab, ns: &str, local: Ipv4Addr, neighbor: Ipv4Addr, next_hop: &str) -> Bird {
    let done = lab
        .exec(ns, "ip")
        .args(["addr", "add", &format!("{next_hop}/32"), "dev", "lo"])
        .status()
        .expect("ip");
    assert!(done.success());
    let export = format!(
        "filter {{ if source != RTS_STATIC then reject; bgp_next_hop = {next_hop}; accept; }}"
    );
    let opts = BirdOpts {
        local_as: AS,
        local,
        local_port: 179,
        neighbor,
        neighbor_port: 179,
        remote_as: AS,
        hold_time: 30,
        passive: true,
        statics: vec![DST.to_owned()],
        channel: String::new(),
        protocol: "direct;".to_owned(),
        export,
    };
    Bird::start_with(lab, ns, &opts, &ospf(&[("v*", 10)], false))
}

/// The IGP daemon beside bgpfcd in A: no BGP but the session, with nobody,
/// that the harness always configures.
fn igp_daemon(lab: &Lab, costs: &[(&str, u32)]) -> Bird {
    let nobody = Ipv4Addr::from(u32::from(lab.a_addr) + 200);
    let opts = BirdOpts {
        local_as: 64_999,
        local: lab.a_addr,
        local_port: 1790,
        neighbor: nobody,
        neighbor_port: 1790,
        remote_as: 64_998,
        hold_time: 30,
        passive: true,
        statics: Vec::new(),
        channel: String::new(),
        protocol: String::new(),
        export: String::new(),
    };
    Bird::start_with(lab, &lab.a, &opts, &ospf(costs, true))
}

/// Two exits, B and C, whose routes to one destination are level through
/// step d). A takes the one that OSPF has nearer, whatever the BGP
/// Identifiers say, and the other once the cost of a link changes, with no
/// UPDATE.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn the_nearest_exit_by_ospf() {
    let mut lab = Lab::new("ig", 19);
    let ns_c = lab.add_c();
    let (to_b, to_c) = (lab.a_link(), lab.a2_link());
    let _b = exit(&lab, &lab.b, lab.b_addr, lab.a_addr, EXITS[0]);
    let _c = exit(&lab, &ns_c, lab.c_addr, lab.a2_addr, EXITS[1]);
    let igp = igp_daemon(&lab, &[(&to_b, 30), (&to_c, 20)]);
    let socket = lab.dir.join("ctl.sock");
    let opts = |global: &str| BgpfcdOpts {
        local_as: AS,
        router_id: lab.a_addr,
        listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
        neighbors: vec![
            NeighborOpts::new(lab.b_addr, AS),
            NeighborOpts::new(lab.c_addr, AS),
        ],
        extra: format!("{global} control {{ socket {}; }}\n", socket.display()),
        args: Vec::new(),
        from_host: false,
    };
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts("igp-cost kernel-metric;"));
    let show = |what: &[&str]| bgpfcctl(&socket, &[&["show"], what].concat()).0;
    let nearest = |exit: usize| {
        let best = || {
            (show(&["routes", DST]).lines())
                .any(|l| l.starts_with(&format!("*{DST}")) && l.contains(EXITS[exit]))
        };
        let both = || show(&["routes", DST]).matches(DST).count() == 2;
        assert!(
            wait_for(WAIT, || both() && best()),
            "not {}\n{}\n{}\n{}",
            EXITS[exit],
            show(&["routes", DST]),
            show(&["nexthops"]),
            igp.birdc(&lab, &["show", "route"])
        );
    };
    nearest(1);
    let updates = || bgpfcd.log_text().matches("msg=\"rib: update\"").count();
    let before = updates();
    // B's link becomes the faster one: OSPF, and so bgpfcd, turns to B.
    // NOTE(interop): not C's the slower one, as BIRD 2.14 leaves the kernel
    // route with the old metric beside the new one, and the kernel uses the
    // lower.
    let conf: PathBuf = lab.dir.join(format!("bird-{}.conf", lab.a));
    let text = fs::read_to_string(&conf).unwrap();
    fs::write(&conf, text.replace("cost 30;", "cost 5;")).unwrap();
    let _ = igp.birdc(&lab, &["configure"]);
    nearest(0);
    assert_eq!(updates(), before, "{}", bgpfcd.log_text());
    // Without the costs the lower BGP Identifier has it: that of C, whose
    // link is 10.98.0.0/16.
    let _ = bgpfcd_config(&lab, &lab.a, &opts(""));
    bgpfcd.reload();
    nearest(1);
}
