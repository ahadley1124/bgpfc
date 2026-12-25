//! An AS confederation (RFC 5065) of `bgpfcd` in Member-AS 65001 and BIRD or
//! FRR in 65002, with a BIRD outside that knows them as AS 64500.
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird` and FRR's
//! `bgpd`, and a built `bgpfcd`.

use std::process::Command;
use std::time::Duration;

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Frr, Lab, NeighborOpts, OtherOpts, bgpfcctl, start_bgpfcd, wait_for,
};

const WAIT: Duration = Duration::from_secs(40);
const FROM_MEMBER: &str = "192.0.2.0/24";
const FROM_OUTSIDE: &str = "203.0.113.0/24";

/// `ours` starts the other member in `lab.b` and returns how to ask it for a
/// route; `path` is how it writes what it is sent of the outside route.
fn paths_in_and_out<T>(
    (tag, subnet): (&str, u8),
    start: impl Fn(&Lab) -> T,
    show: impl Fn(&T, &Lab, &str) -> String,
    path: &str,
) {
    let mut lab = Lab::new(tag, subnet);
    let ns_c = lab.add_c();
    let member = start(&lab);
    let outside = Bird::start(
        &lab,
        &ns_c,
        &BirdOpts {
            local_as: 64_510,
            local: lab.c_addr,
            local_port: 179,
            neighbor: lab.a2_addr,
            neighbor_port: 179,
            remote_as: 64_500,
            hold_time: 30,
            passive: true,
            statics: vec![FROM_OUTSIDE.to_owned()],
            channel: String::new(),
            protocol: String::new(),
            export: String::new(),
        },
    );
    let socket = lab.dir.join("ctl.sock");
    let neighbor = |addr, asn| NeighborOpts {
        advertisement_interval: Some(0),
        extra: "connect-retry-time 5;".to_owned(),
        ..NeighborOpts::new(addr, asn)
    };
    let bgpfcd = start_bgpfcd(
        &lab,
        &lab.a.clone(),
        &BgpfcdOpts {
            listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
            neighbors: vec![neighbor(lab.b_addr, 65_002), neighbor(lab.c_addr, 64_510)],
            extra: format!(
                "control {{ socket {}; }}
                 confederation {{ identifier 64500; members 65002; }}",
                socket.display()
            ),
            ..BgpfcdOpts::single(65_001, lab.a_addr, neighbor(lab.b_addr, 65_002))
        },
    );
    let at_member = || show(&member, &lab, FROM_OUTSIDE);
    let at_outside = || outside.birdc(&lab, &["show", "route", "all", FROM_MEMBER]);
    // To the other member with ours in a confederation segment, and outside
    // as the one AS that is known there.
    let ok = wait_for(WAIT, || {
        at_member().contains(path) && at_outside().contains("BGP.as_path: 64500\n")
    });
    let (ours, _) = bgpfcctl(&socket, &["show", "routes"]);
    assert!(
        ok,
        "{}\n{}\n{ours}\n{}",
        at_member(),
        at_outside(),
        bgpfcd.log_text()
    );
    assert!(ours.contains("(65002)"), "{ours}");
}

#[test]
#[ignore = "needs root, bird and iproute2"]
fn a_confederation_with_bird() {
    paths_in_and_out(
        ("cf", 31),
        |lab| {
            let opts = BirdOpts {
                local_as: 65_002,
                local: lab.b_addr,
                local_port: 179,
                neighbor: lab.a_addr,
                neighbor_port: 179,
                remote_as: 65_001,
                hold_time: 30,
                passive: true,
                statics: vec![FROM_MEMBER.to_owned()],
                // The next hop is that of the neighbor outside, which A leads to.
                channel: "gateway recursive;".to_owned(),
                protocol: "confederation 64500; confederation member yes;".to_owned(),
                export: String::new(),
            };
            let to = format!("{}/32", lab.c_addr);
            let route = ["route", "add", &to, "via", &lab.a_addr.to_string()];
            Command::new("ip")
                .args(["-n", &lab.b])
                .args(route)
                .status()
                .unwrap();
            Bird::start(lab, &lab.b.clone(), &opts)
        },
        |bird, lab, net| bird.birdc(lab, &["show", "route", "all", net]),
        "BGP.as_path: (65001) 64510",
    );
}

#[test]
#[ignore = "needs root, bird, frr and iproute2"]
fn a_confederation_with_frr() {
    paths_in_and_out(
        ("cg", 32),
        |lab| {
            let opts = OtherOpts {
                local_as: 65_002,
                local: lab.b_addr,
                neighbor: lab.a_addr,
                remote_as: 65_001,
                networks: vec![FROM_MEMBER.to_owned()],
            };
            let global = " bgp confederation identifier 64500\n bgp confederation peers 65001\n";
            Frr::start_with(lab, &lab.b.clone(), &opts, global, "")
        },
        |frr, lab, net| frr.vtysh(lab, &format!("show bgp ipv4 unicast {net}")),
        "(65001) 64510",
    );
}
