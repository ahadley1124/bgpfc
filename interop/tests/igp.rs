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
            if source ~ [RTS_OSPF, RTS_OSPF_EXT1, RTS_OSPF_EXT2]
            then { krt_metric = ospf_metric1; accept; } reject; }; }; }"
    } else {
        ""
    };
    format!(
        "protocol ospf v2 {{ ipv4 {{ import all; export where source = RTS_STATIC; }};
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

/// RFC 4271 §9.4: what OSPF brings and a network of our own go to an
/// external neighbor, as ours, the first as long as the kernel has it, and
/// only what policy takes of it. The network's traffic that goes nowhere
/// else is dropped here.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn igp_routes_and_a_network_of_our_own_are_announced() {
    let mut lab = Lab::new("ir", 21);
    let ns_c = lab.add_c();
    let (to_b, to_c) = (lab.a_link(), lab.a2_link());
    let bird = |ns: &str, addrs: (Ipv4Addr, Ipv4Addr), statics: &[&str], extra: &str| {
        let opts = BirdOpts {
            local_as: 65_002,
            local: addrs.0,
            local_port: 179,
            neighbor: addrs.1,
            neighbor_port: 179,
            remote_as: AS,
            hold_time: 30,
            passive: true,
            statics: statics.iter().map(|s| (*s).to_owned()).collect(),
            channel: String::new(),
            protocol: String::new(),
            export: "none".to_owned(),
        };
        Bird::start_with(&lab, ns, &opts, extra)
    };
    // B has OSPF alone; its BGP session is with nobody.
    let nobody = Ipv4Addr::from(u32::from(lab.b_addr) + 200);
    let inside = ["10.80.1.0/24", "10.80.2.0/24", "172.16.0.0/16"];
    let b = bird(
        &lab.b,
        (lab.b_addr, nobody),
        &inside,
        &ospf(&[("v*", 10)], false),
    );
    let c = bird(&ns_c, (lab.c_addr, lab.a2_addr), &[], "");
    let igp = igp_daemon(&lab, &[(&to_b, 30), (&to_c, 20)]);
    let mut opts = BgpfcdOpts::single(AS, lab.a2_addr, NeighborOpts::new(lab.c_addr, 65_002));
    let socket = lab.dir.join("ctl.sock");
    opts.extra = format!(
        "fib {{ mode install; }}
         control {{ socket {}; }}
         policy INSIDE {{ term t {{ match prefix 10.0.0.0/8 le 24; action accept; }} }}
         originate {{ 192.0.2.0/24 {{ discard yes; }} }}
         redistribute kernel {{ protocol bird; policy INSIDE; }}\n",
        socket.display()
    );
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts);
    let at_c = || c.birdc(&lab, &["show", "route", "all"]);
    let has = |all: &str, net: &str| all.contains(&format!("{net} "));
    let settled = |want: &[&str]| {
        let ok = wait_for(WAIT, || {
            let all = at_c();
            ["10.80.1.0/24", "10.80.2.0/24", "192.0.2.0/24"]
                .iter()
                .all(|net| has(&all, net) == want.contains(net))
        });
        assert!(
            ok,
            "{}\n{}\n{}",
            at_c(),
            igp.birdc(&lab, &["show", "route"]),
            bgpfcd.log_text()
        );
    };
    settled(&["10.80.1.0/24", "10.80.2.0/24", "192.0.2.0/24"]);
    let all = at_c();
    assert!(!has(&all, "172.16.0.0/16"), "{all}");
    assert_eq!(all.matches("BGP.as_path: 65000\n").count(), 3, "{all}");
    assert_eq!(all.matches("BGP.origin: Incomplete\n").count(), 2, "{all}");
    let (routes, _) = bgpfcctl(&socket, &["show", "routes", "ipv4"]);
    assert_eq!(routes.matches(" via redistributed").count(), 2, "{routes}");
    assert_eq!(routes.matches(" via originated").count(), 1, "{routes}");
    let kernel = || {
        let out = lab.exec(&lab.a, "ip").arg("route").output().expect("ip");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let table = kernel();
    assert!(
        table.contains("blackhole 192.0.2.0/24 proto bgp"),
        "{table}"
    );
    assert_eq!(table.matches(" proto bgp").count(), 1, "{table}");
    // B loses one of them.
    let conf = lab.dir.join(format!("bird-{}.conf", lab.b));
    let text = fs::read_to_string(&conf).unwrap();
    let route = "    route 10.80.1.0/24 blackhole;\n";
    assert!(text.contains(route), "{text}");
    fs::write(&conf, text.replace(route, "")).unwrap();
    let _ = b.birdc(&lab, &["configure"]);
    settled(&["10.80.2.0/24", "192.0.2.0/24"]);
}
