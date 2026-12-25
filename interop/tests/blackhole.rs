//! A route that drops its traffic (RFC 7999; `docs/config.md`,
//! "Blackhole"), with BIRD as the customer that asks for it and as another
//! neighbor. Every test is `#[ignore]`: needs root, `iproute2` and BIRD.

use std::net::Ipv4Addr;
use std::time::Duration;

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Lab, NeighborOpts, bgpfcctl, bgpfcd_config, start_bgpfcd, wait_for,
};

const WAIT: Duration = Duration::from_secs(40);
/// The customer's network, and the host in it that is attacked.
const NET: &str = "192.0.2.0/24";
const VICTIM: &str = "192.0.2.66";
/// Another host of the customer's.
const OTHER: &str = "192.0.2.67";

fn bird(lab: &Lab, ns: &str, addrs: (Ipv4Addr, Ipv4Addr), asn: u32, routes: &[&str]) -> Bird {
    let opts = BirdOpts {
        local_as: asn,
        local: addrs.0,
        local_port: 179,
        neighbor: addrs.1,
        neighbor_port: 179,
        remote_as: 65_000,
        hold_time: 30,
        passive: true,
        statics: routes.iter().map(|r| (*r).to_owned()).collect(),
        channel: String::new(),
        protocol: "error wait time 1, 2;".to_owned(),
        // RFC 7999 §3.1: the community on the route to the victim.
        export: format!(
            "filter {{ if net = {VICTIM}/32 then bgp_community.add((65535, 666)); accept; }}"
        ),
    };
    Bird::start(lab, ns, &opts)
}

/// The policy of `docs/config.md` drops the traffic to the victim and to
/// nothing else, says so to no other neighbor, and lets go when the customer
/// withdraws the route or the policy goes.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn a_customer_has_the_traffic_to_a_host_dropped() {
    let mut lab = Lab::new("bh", 20);
    let ns_c = lab.add_c();
    for host in [VICTIM, OTHER] {
        let done = lab
            .exec(&lab.b, "ip")
            .args(["addr", "add", &format!("{host}/32"), "dev", "lo"])
            .status();
        assert!(done.expect("ip").success());
    }
    let victim = format!("{VICTIM}/32");
    let customer = bird(
        &lab,
        &lab.b,
        (lab.b_addr, lab.a_addr),
        65_001,
        &[NET, &victim],
    );
    let other = bird(&lab, &ns_c, (lab.c_addr, lab.a2_addr), 65_002, &[]);
    let socket = lab.dir.join("ctl.sock");
    let opts = |import: &str| {
        let mut from_customer = NeighborOpts::new(lab.b_addr, 65_001);
        from_customer.import = import.to_owned();
        from_customer.extra = "connect-retry-time 5;".to_owned();
        BgpfcdOpts {
            local_as: 65_000,
            router_id: lab.a_addr,
            listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
            neighbors: vec![from_customer, NeighborOpts::new(lab.c_addr, 65_002)],
            extra: format!(
                "fib {{ mode install; }}
                 control {{ socket {}; }}
                 prefix-list customer {{ {NET} le 32; }}
                 prefix-list routes {{ {NET}; }}
                 policy BLACKHOLE {{
                     term blackhole {{
                         match prefix-list customer;
                         match community blackhole;
                         set community add no-export;
                         set next-hop blackhole;
                         action accept;
                     }}
                     term routes {{ match prefix-list routes; action accept; }}
                 }}
                 policy PLAIN {{
                     term routes {{ match prefix-list routes; action accept; }}
                 }}\n",
                socket.display()
            ),
            args: Vec::new(),
            from_host: false,
        }
    };
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts("BLACKHOLE"));
    // A host that is reached refuses the connection.
    let reaches = |host: &str| {
        let out = lab
            .exec(&lab.a, "timeout")
            .args(["2", "bash", "-c", &format!("exec 3<>/dev/tcp/{host}/9")])
            .output()
            .expect("bash");
        String::from_utf8_lossy(&out.stderr).contains("refused")
    };
    let kernel = || {
        let out = lab.exec(&lab.a, "ip").args(["route"]).output().expect("ip");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let dropped = || kernel().contains(&format!("blackhole {VICTIM} proto bgp"));
    let report = || {
        let (routes, _) = bgpfcctl(&socket, &["show", "routes", "ipv4"]);
        format!("{routes}\n{}\n{}", kernel(), bgpfcd.log_text())
    };
    assert!(
        wait_for(WAIT, || dropped() && reaches(OTHER)),
        "{}",
        report()
    );
    assert!(!reaches(VICTIM));
    let (routes, _) = bgpfcctl(&socket, &["show", "routes", "ipv4"]);
    let line = (routes.lines()).find(|l| l.contains(&victim)).unwrap_or("");
    assert!(line.contains(" blackhole "), "{routes}");
    // The other neighbor has the network, and nothing of the victim.
    let has = |what: &str| other.birdc(&lab, &["show", "route"]).contains(what);
    assert!(wait_for(WAIT, || has(NET)), "{}", report());
    assert!(!has(VICTIM));
    // The attack is over.
    let _ = customer.birdc(&lab, &["disable", "static1"]);
    let _ = customer.birdc(&lab, &["disable", "peer"]);
    assert!(wait_for(WAIT, || !dropped()), "{}", report());
    let _ = customer.birdc(&lab, &["enable", "static1"]);
    let _ = customer.birdc(&lab, &["enable", "peer"]);
    assert!(wait_for(WAIT, dropped), "{}", report());
    // RFC 7999 §4: without the operator's word nothing is dropped.
    let _ = bgpfcd_config(&lab, &lab.a, &opts("PLAIN"));
    bgpfcd.reload();
    assert!(
        wait_for(WAIT, || !dropped() && reaches(VICTIM)),
        "{}",
        report()
    );
}
