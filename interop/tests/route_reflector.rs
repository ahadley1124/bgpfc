//! Route reflection (RFC 4456) between `bgpfcd`, FRR 8.4 and BIRD 2.14 in
//! one AS (AGENTS.md §5, `interop/` row).
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird`, `birdc`,
//! FRR's `bgpd` and `vtysh`, and a built `bgpfcd`. CI runs them with
//! `--include-ignored` under sudo.
//!
//! bgpfcd is in A, FRR in B and BIRD in C, all in AS 65000. A forwards
//! between the links, and B and C have a route to each other's, so that
//! the next hop of a reflected route, which stays the border router's
//! (RFC 4456 §10), is one its receiver can use.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Daemon, Frr, Lab, NeighborOpts, OtherOpts, bgpfcd_config,
    start_bgpfcd, wait_for,
};

const AS: u32 = 65_000;
const ESTABLISH: Duration = Duration::from_secs(40);
/// What FRR in B and BIRD in C originate.
const FROM_B: &str = "198.51.100.0/24";
const FROM_C: &str = "203.0.113.0/24";

struct Setup {
    lab: Lab,
    c: String,
    frr: Frr,
    bird: Bird,
    bgpfcd: Daemon,
    socket: PathBuf,
}

/// The two neighbors of bgpfcd with `b` and `c` in their blocks, and
/// `global` at the top of the file.
fn options(lab: &Lab, global: &str, b: &str, c: &str) -> BgpfcdOpts {
    let neighbor = |addr: Ipv4Addr, extra: &str| NeighborOpts {
        advertisement_interval: Some(0),
        extra: format!("connect-retry-time 5; {extra}"),
        ..NeighborOpts::new(addr, AS)
    };
    BgpfcdOpts {
        local_as: AS,
        router_id: lab.a_addr,
        listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
        neighbors: vec![neighbor(lab.b_addr, b), neighbor(lab.c_addr, c)],
        extra: format!(
            "control {{ socket {}; }} {global}",
            lab.dir.join("ctl.sock").display()
        ),
        args: Vec::new(),
        from_host: false,
    }
}

impl Setup {
    /// `frr` is for FRR's `router bgp`, `frr_family` for its address
    /// family, and `bird` is a further protocol for BIRD.
    fn start(
        tag: &str,
        subnet: u8,
        ours: (&str, &str, &str),
        theirs: impl Fn(&Lab) -> (String, String, String),
    ) -> Setup {
        let mut lab = Lab::new(tag, subnet);
        let c = lab.add_c();
        let network = |a: Ipv4Addr| {
            let [x, y, z, _] = a.octets();
            format!("{x}.{y}.{z}.0/24")
        };
        for (ns, to, via) in [
            (&lab.b, network(lab.c_addr), lab.a_addr),
            (&c, network(lab.b_addr), lab.a2_addr),
        ] {
            let ok = Command::new("ip")
                .args(["-n", ns, "route", "add", &to, "via", &via.to_string()])
                .status();
            assert!(ok.expect("ip").success());
        }
        let ok = lab
            .exec(&lab.a, "sysctl")
            .args(["-qw", "net.ipv4.ip_forward=1"])
            .status();
        assert!(ok.expect("sysctl").success());
        let (global, family, extra) = theirs(&lab);
        let frr = Frr::start_with(
            &lab,
            &lab.b.clone(),
            &OtherOpts {
                local_as: AS,
                local: lab.b_addr,
                neighbor: lab.a_addr,
                remote_as: AS,
                networks: vec![FROM_B.to_owned()],
            },
            &global,
            &family,
        );
        let bird = Bird::start_with(
            &lab,
            &c,
            &BirdOpts {
                local_as: AS,
                local: lab.c_addr,
                local_port: 179,
                neighbor: lab.a2_addr,
                neighbor_port: 179,
                remote_as: AS,
                hold_time: 30,
                passive: true,
                statics: vec![FROM_C.to_owned()],
                channel: String::new(),
                protocol: String::new(),
                export: String::new(),
            },
            &extra,
        );
        let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &options(&lab, ours.0, ours.1, ours.2));
        let socket = lab.dir.join("ctl.sock");
        Setup {
            lab,
            c,
            frr,
            bird,
            bgpfcd,
            socket,
        }
    }

    fn ctl(&self, args: &[&str]) -> String {
        interop::bgpfcctl(&self.socket, args).0
    }

    /// Everything worth reading when a test fails.
    fn report(&self) -> String {
        format!(
            "--- bgpfcd ---\n{}\n{}\n--- frr ---\n{}\n{}\n--- bird in {} ---\n{}\n{}",
            self.bgpfcd.log_text(),
            self.ctl(&["show", "routes"]),
            self.frr.summary(&self.lab),
            self.frr.vtysh(&self.lab, "show bgp ipv4 unicast"),
            self.c,
            self.bird.daemon.log_text(),
            self.bird.birdc(&self.lab, &["show", "route", "all"]),
        )
    }

    fn wait(&self, what: &str, check: impl FnMut() -> bool) {
        assert!(wait_for(ESTABLISH, check), "{what}\n{}", self.report());
    }

    /// What FRR has for BIRD's prefix, and BIRD for FRR's.
    fn frr_route(&self) -> String {
        self.frr
            .vtysh(&self.lab, &format!("show bgp ipv4 unicast {FROM_C}"))
    }

    fn bird_route(&self) -> String {
        self.bird
            .birdc(&self.lab, &["show", "route", "all", FROM_B])
    }

    fn reload(&self, global: &str, b: &str, c: &str) {
        let _ = bgpfcd_config(&self.lab, &self.lab.a, &options(&self.lab, global, b, c));
        let out = self.ctl(&["reload"]);
        assert!(!out.contains("error"), "{out}");
    }

    /// How many sessions bgpfcd says came up since it started.
    fn sessions(&self) -> usize {
        self.bgpfcd
            .log_text()
            .matches("session established")
            .count()
    }
}

const CLIENT: &str = "route-reflector-client yes;";

#[test]
#[ignore = "needs root, bird, frr and iproute2"]
fn clients_get_each_others_routes() {
    let s = Setup::start("rrcli", 70, ("", CLIENT, CLIENT), |_| Default::default());
    let (us, frr, bird) = (s.lab.a_addr, s.lab.b_addr, s.lab.c_addr);
    // RFC 4456 §8: the originator is the client the route came from, the
    // cluster our router-id; §10: the next hop is the client's still.
    s.wait("FRR has BIRD's route", || {
        let r = s.frr_route();
        r.contains(&format!("Originator: {bird}, Cluster list: {us}"))
            && r.contains(&format!("    {bird} "))
            && r.contains("localpref 100")
    });
    s.wait("BIRD has FRR's route", || {
        let r = s.bird_route();
        r.contains(&format!("BGP.originator_id: {frr}"))
            && r.contains(&format!("BGP.cluster_list: {us}"))
            && r.contains(&format!("BGP.next_hop: {frr}"))
    });
    // A route goes to "the Client peers", but not back to its own: each
    // has the one route it did not originate from us.
    for (addr, prefix) in [(frr, FROM_B), (bird, FROM_C)] {
        let detail = s.ctl(&["show", "neighbor", &addr.to_string()]);
        assert!(detail.contains("  route-reflector client\n"), "{detail}");
        let routes = s.ctl(&["show", "routes", prefix]);
        assert!(
            routes.contains(&format!("via {addr} originator {addr}")),
            "{routes}"
        );
        assert_eq!(routes.matches(prefix).count(), 1, "{routes}");
    }
    // Withdrawn by one, it goes from the other.
    let out = s.frr.vtysh(
        &s.lab,
        &format!(
            "configure terminal\nrouter bgp {AS}\naddress-family ipv4 unicast\n\
             no network {FROM_B}"
        ),
    );
    s.wait(&format!("FRR's route is gone from BIRD: {out}"), || {
        s.bird_route().contains("Network not found")
    });
}

#[test]
#[ignore = "needs root, bird, frr and iproute2"]
fn a_reload_makes_a_reflector_and_unmakes_it() {
    let s = Setup::start("rrrel", 71, ("", "", ""), |_| Default::default());
    s.wait("both sessions", || s.sessions() >= 2);
    s.wait("both routes", || {
        let r = s.ctl(&["show", "routes"]);
        r.contains(FROM_B) && r.contains(FROM_C)
    });
    // RFC 4271 §9.2: no reflector, so neither hears of the other's.
    std::thread::sleep(Duration::from_secs(2));
    assert!(!s.frr_route().contains("Originator"), "{}", s.report());
    assert!(!s.bird_route().contains("originator_id"), "{}", s.report());
    // One client is enough for both directions (RFC 4456 §6), and the
    // reload resets both sessions for it.
    s.reload("cluster-id 192.0.2.200;", CLIENT, "");
    s.wait("both sessions again", || s.sessions() >= 4);
    s.wait("FRR, the client, has the non-client's route", || {
        s.frr_route().contains("Cluster list: 192.0.2.200")
    });
    s.wait("BIRD, the non-client, has the client's", || {
        s.bird_route().contains("BGP.cluster_list: 192.0.2.200")
    });
    let detail = s.ctl(&["show", "neighbor", &s.lab.c_addr.to_string()]);
    assert!(
        detail.contains("  route-reflector non-client\n"),
        "{detail}"
    );
    // Clients that are meshed hear of each other's routes themselves.
    s.reload("client-to-client-reflection no;", CLIENT, CLIENT);
    s.wait("both sessions a third time", || s.sessions() >= 6);
    s.wait("both routes a third time", || {
        let r = s.ctl(&["show", "routes"]);
        r.contains(FROM_B) && r.contains(FROM_C)
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(!s.frr_route().contains("Originator"), "{}", s.report());
    assert!(!s.bird_route().contains("originator_id"), "{}", s.report());
}

/// FRR as the second reflector of BIRD, which peers with both: FRR's lines
/// for `router bgp` and its address family, with `cluster` as its
/// `CLUSTER_ID`, and BIRD's second protocol.
fn second_reflector(lab: &Lab, cluster: Ipv4Addr) -> (String, String, String) {
    let (b, c) = (lab.b_addr, lab.c_addr);
    (
        format!(
            " bgp cluster-id {cluster}\n neighbor {c} remote-as {AS}\n neighbor {c} timers 10 30\n"
        ),
        format!("  neighbor {c} activate\n  neighbor {c} route-reflector-client\n"),
        format!(
            "protocol bgp second {{ local {c} port 179 as {AS}; neighbor {b} port 179 as {AS}; \
             hold time 30; ipv4 {{ import all; export all; }}; }}"
        ),
    )
}

#[test]
#[ignore = "needs root, bird, frr and iproute2"]
fn two_reflectors_of_one_cluster_use_each_others_routes() {
    // RFC 4456 §7: "all RRs in the same cluster can be configured with a
    // 4-byte CLUSTER_ID so that an RR can discard routes from other RRs in
    // the same cluster." NOTE(interop): FRR does; we use them, as BIRD does, and
    // keep them from the clients.
    let cluster = Ipv4Addr::new(192, 0, 2, 200);
    let s = Setup::start(
        "rrsame",
        72,
        (&format!("cluster-id {cluster};"), "", CLIENT),
        |lab| second_reflector(lab, cluster),
    );
    let (b, c) = (s.lab.b_addr, s.lab.c_addr);
    // FRR has BIRD's route from BIRD, so it reflected it to us, and we
    // reflected FRR's own to BIRD.
    s.wait("BIRD's session to FRR", || {
        s.sessions() >= 2 && s.frr_route().contains(&format!("{c} from {c}"))
    });
    s.wait("FRR sent us BIRD's route", || {
        s.frr
            .vtysh(
                &s.lab,
                &format!(
                    "show bgp ipv4 unicast neighbors {} advertised-routes",
                    s.lab.a_addr
                ),
            )
            .contains("203.0.113.0")
    });
    s.wait("both paths", || {
        s.ctl(&["show", "routes", FROM_C]).matches(" via ").count() == 2
    });
    // BIRD's own is the best, as it has no CLUSTER_LIST (§9).
    let routes = s.ctl(&["show", "routes", FROM_C]);
    let line = |via: Ipv4Addr| {
        routes
            .lines()
            .find(|l| l.contains(&format!(" via {via} ")))
            .unwrap_or_else(|| panic!("{routes}"))
    };
    assert!(line(c).starts_with('*'), "{routes}");
    assert!(
        line(b).ends_with(&format!("originator {c} clusters {cluster}")),
        "{routes}"
    );
}

#[test]
#[ignore = "needs root, bird, frr and iproute2"]
fn two_clusters_prefer_the_route_reflected_less() {
    // RFC 4456 §9: the same route twice, from its originator and through
    // FRR's cluster, ties up to the CLUSTER_LIST length, since the
    // ORIGINATOR_ID stands in for FRR's identifier, the lower of the two.
    let s = Setup::start("rrtwo", 73, ("", "", CLIENT), |lab| {
        second_reflector(lab, lab.b_addr)
    });
    let (b, c) = (s.lab.b_addr, s.lab.c_addr);
    s.wait("both paths", || {
        s.ctl(&["show", "routes", FROM_C]).matches(" via ").count() == 2
    });
    let routes = s.ctl(&["show", "routes", FROM_C]);
    let line = |via: Ipv4Addr| {
        routes
            .lines()
            .find(|l| l.contains(&format!(" via {via} ")))
            .unwrap_or_else(|| panic!("{routes}"))
    };
    assert!(line(c).starts_with('*'), "{routes}");
    assert!(line(c).ends_with(&format!("originator {c}")), "{routes}");
    assert!(
        line(b).ends_with(&format!("originator {c} clusters {b}")),
        "{routes}"
    );
}
