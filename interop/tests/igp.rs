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
    BgpfcdOpts, Bird, BirdOpts, Daemon, Lab, NeighborOpts, bgpfcctl, bgpfcd_config, start_bgpfcd,
    wait_for,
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
        "protocol ospf v2 {{ ipv4 {{ import all; export where source = RTS_STATIC && net != {DST}; }};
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
    Bird::start_with(lab, ns, &opts, &ospf(&[("v*", 10), ("w*", 100)], false))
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

/// RFC 7311: the cost of an OSPF route goes with it to another AS, follows
/// OSPF, and the metric that comes from there is taken and shown.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn the_nearest_exit_across_two_ases() {
    let mut lab = Lab::new("ai", 26);
    let ns_c = lab.add_c();
    let (to_b, to_c) = (lab.a_link(), lab.a2_link());
    let nobody = |local: Ipv4Addr| Ipv4Addr::from(u32::from(local) + 200);
    let bird = |ns: &str, local, neighbor, statics: &str, channel: &str, extra: &str| {
        let opts = BirdOpts {
            local_as: 65_002,
            local,
            local_port: 179,
            neighbor,
            neighbor_port: 179,
            remote_as: AS,
            hold_time: 30,
            passive: true,
            statics: vec![statics.to_owned()],
            channel: channel.to_owned(),
            protocol: String::new(),
            export: "filter { if source != RTS_STATIC then reject;
                igp_metric = 77; accept; }"
                .to_owned(),
        };
        Bird::start_with(&lab, ns, &opts, extra)
    };
    let ospf_b = ospf(&[("v*", 10)], false);
    let _b = bird(
        &lab.b,
        lab.b_addr,
        nobody(lab.b_addr),
        "10.80.1.0/24",
        "",
        &ospf_b,
    );
    let aigp = "aigp originate;";
    let c = bird(&ns_c, lab.c_addr, lab.a2_addr, "10.90.1.0/24", aigp, "");
    let igp = igp_daemon(&lab, &[(&to_b, 30), (&to_c, 20)]);
    let mut neighbor = NeighborOpts::new(lab.c_addr, 65_002);
    neighbor.extra = "aigp yes; advertisement-interval 0;".to_owned();
    let mut opts = BgpfcdOpts::single(AS, lab.a2_addr, neighbor);
    let socket = lab.dir.join("ctl.sock");
    opts.extra = format!(
        "control {{ socket {}; }} igp-cost kernel-metric;
         policy OSPF {{ term t {{ match prefix 10.80.0.0/16 le 24;
             set aigp kernel-metric; action accept; }} }}
         redistribute kernel {{ protocol bird; policy OSPF; }}\n",
        socket.display()
    );
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts);
    let kernel_metric = || {
        let out = Daemon::ip_in(&lab, &lab.a, &["route", "show", "10.80.1.0/24"]);
        out.split("metric ")
            .nth(1)?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    };
    let same = |not: Option<u64>| {
        let found = wait_for(WAIT, || {
            let metric = kernel_metric();
            let all = c.birdc(&lab, &["show", "route", "all", "10.80.1.0/24"]);
            metric != not && metric.is_some_and(|m| all.contains(&format!("BGP.aigp: {m}\n")))
        });
        let all = c.birdc(&lab, &["show", "route", "all"]);
        assert!(found, "{:?}\n{all}\n{}", kernel_metric(), bgpfcd.log_text());
        kernel_metric()
    };
    let before = same(None);
    let conf: PathBuf = lab.dir.join(format!("bird-{}.conf", lab.a));
    let text = fs::read_to_string(&conf).unwrap();
    fs::write(&conf, text.replace("cost 30;", "cost 5;")).unwrap();
    let _ = igp.birdc(&lab, &["configure"]);
    same(before);
    let routes = || bgpfcctl(&socket, &["show", "routes", "10.90.1.0/24"]).0;
    assert!(
        wait_for(WAIT, || routes().contains(" aigp 77")),
        "{}",
        routes()
    );
}

/// RFC 6987 and RFC 3277: B reaches C through A, which is nearer than the
/// link between them. While bgpfcd in A is stopped and started, A knows no
/// way to [`DST`]. With the hooks of `convergence` OSPF keeps the traffic
/// off A for as long, and nothing is lost; without them it is.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn a_restart_loses_nothing_with_the_hooks() {
    let lost = [false, true].map(restart_under_traffic);
    assert!(lost[0] > 0, "the lab shows nothing: {lost:?}");
    assert_eq!(lost[1], 0, "{lost:?}");
}

/// A link between B and C beside those to A, in `w` interfaces; and
/// [`DST`] in C.
fn detour(lab: &Lab, ns_c: &str) {
    let ip = |ns: &str, args: &[&str]| {
        assert!(
            lab.exec(ns, "ip")
                .args(args)
                .status()
                .expect("ip")
                .success()
        );
    };
    let ran = |ns: &str, args: &[&str]| lab.exec(ns, "sysctl").args(args).status().expect("sysctl");
    assert!(ran(&lab.a, &["-qw", "net.ipv4.ip_forward=1"]).success());
    // The long way round.
    let (vb, vc) = (
        format!("w{}", &lab.b_link()[1..]),
        format!("w{}", &lab.a2_link()[1..]),
    );
    ip(
        &lab.b,
        &[
            "link", "add", &vb, "type", "veth", "peer", "name", &vc, "netns", ns_c,
        ],
    );
    for (ns, dev, addr) in [
        (&lab.b[..], &vb, "10.97.0.2/24"),
        (ns_c, &vc, "10.97.0.3/24"),
    ] {
        ip(ns, &["addr", "add", addr, "dev", dev]);
        ip(ns, &["link", "set", dev, "up"]);
    }
    // C answers for it with no address that OSPF would tell of.
    ip(ns_c, &["route", "add", "local", DST, "dev", "lo"]);
    // Answers take the link that stays.
    let to_b = format!("{}/32", lab.b_addr);
    ip(ns_c, &["route", "add", &to_b, "via", "10.97.0.2"]);
}

/// B, which sends to [`DST`], has the route from elsewhere, with C's
/// loopback as its next hop.
fn feeder(lab: &Lab) -> Bird {
    let nobody = |local: Ipv4Addr| BirdOpts {
        local_as: 64_999,
        local,
        local_port: 1790,
        neighbor: Ipv4Addr::from(u32::from(local) + 200),
        neighbor_port: 1790,
        remote_as: 64_998,
        hold_time: 30,
        passive: true,
        statics: Vec::new(),
        channel: String::new(),
        protocol: String::new(),
        export: String::new(),
    };
    let extra = ospf(&[("v*", 10), ("w*", 100)], true)
        .replace("RTS_OSPF_EXT2]", "RTS_OSPF_EXT2, RTS_STATIC]")
        .replace("krt_metric = ospf_metric1;", "krt_metric = 32;");
    let extra = format!(
        "{extra} protocol static {{ ipv4 {{ import all; }};
            route {DST} recursive {}; }}",
        EXITS[1]
    );
    Bird::start_with(lab, &lab.b, &nobody(lab.b_addr), &extra)
}

/// The programs that move the traffic, for a bgpfcd that is `nobody`, and
/// the block that names them.
fn programs(lab: &Lab, igp: &Bird) -> String {
    let conf = lab.dir.join(format!("bird-{}.conf", lab.a));
    let text = fs::read_to_string(&conf).unwrap();
    let away = lab.dir.join("away.conf");
    fs::write(
        &away,
        text.replace("protocol ospf v2 {", "protocol ospf v2 { stub router yes;"),
    )
    .unwrap();
    let ctl = igp.socket().to_path_buf();
    assert!(wait_for(WAIT, || ctl.exists()), "no socket");
    for (event, file) in [("converged", &conf), ("stopping", &away)] {
        let script = lab.dir.join(event);
        let body = format!(
            "#!/bin/sh\n[ \"$BGPFC_EVENT\" = {event} ] || exit 1\n\
                 exec birdc -s {} configure '\"{}\"'\n",
            ctl.display(),
            file.display()
        );
        fs::write(&script, body).unwrap();
        for path in [&script, &ctl, file] {
            let all = std::os::unix::fs::PermissionsExt::from_mode(0o777);
            fs::set_permissions(path, all).unwrap();
        }
    }
    format!(
        "convergence {{ on-converged {0}/converged; on-stopping {0}/stopping; }}",
        lab.dir.display()
    )
}

/// Restart bgpfcd in A while B sends to [`DST`]; how many attempts failed.
fn restart_under_traffic(hooks: bool) -> usize {
    let mut lab = Lab::new(if hooks { "ch" } else { "cn" }, 23 + u8::from(hooks));
    let ns_c = lab.add_c();
    detour(&lab, &ns_c);
    let _c = exit(&lab, &ns_c, lab.c_addr, lab.a2_addr, EXITS[1]);
    let b = feeder(&lab);
    let igp = igp_daemon(&lab, &[(&lab.a_link(), 10), (&lab.a2_link(), 10)]);

    let block = if hooks {
        programs(&lab, &igp)
    } else {
        String::new()
    };
    let opts = BgpfcdOpts {
        local_as: AS,
        router_id: lab.a_addr,
        listen: vec![lab.a2_addr.into()],
        neighbors: vec![NeighborOpts::new(lab.c_addr, AS)],
        extra: format!("fib {{ mode install; }} {block}\n"),
        args: ["--user", "nobody"].map(str::to_owned).to_vec(),
        from_host: false,
    };
    let mut bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts);
    let route = |ns: &str| {
        let out = lab
            .exec(ns, "ip")
            .args(["route", "get", "203.0.113.1"])
            .output();
        String::from_utf8_lossy(&out.expect("ip").stdout).into_owned()
    };
    let through_a = || route(&lab.b).contains(&lab.a_addr.to_string());
    let ready = || route(&lab.a).contains(&lab.c_addr.to_string()) && through_a();
    assert!(
        wait_for(WAIT, ready),
        "{}\n{}\n{}",
        route(&lab.a),
        b.birdc(&lab, &["show", "route"]),
        bgpfcd.log_text()
    );
    // A refused connection has been there and back.
    let count = lab.dir.join("lost");
    let probe = format!(
        "while :; do if timeout 0.5 bash -c 'exec 3<>/dev/tcp/203.0.113.1/9' 2>&1 \
         | grep -q refused; then echo ok; else echo lost; fi; sleep 0.02; done >{}",
        count.display()
    );
    let mut traffic = lab
        .exec(&lab.b, "bash")
        .args(["-c", &probe])
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(1));
    assert!(bgpfcd.terminate(WAIT), "{}", bgpfcd.log_text());
    std::thread::sleep(Duration::from_secs(2));
    let away = !through_a();
    let again = start_bgpfcd(&lab, &lab.a.clone(), &opts);
    let converged = || again.log_text().contains("msg=\"bgp converged\"");
    let back = wait_for(WAIT, || converged() && ready());
    std::thread::sleep(Duration::from_secs(2));
    let _ = traffic.kill();
    let _ = traffic.wait();
    assert_eq!(away, hooks, "{}", igp.birdc(&lab, &["show", "ospf"]));
    assert!(back, "{}", again.log_text());
    let said = fs::read_to_string(&count).unwrap();
    assert!(said.matches("ok").count() > 20, "{said}");
    said.matches("lost").count()
}
