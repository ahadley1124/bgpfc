//! Several routes to a destination in the kernel at once (`maximum-paths`,
//! RFC 4271 §9.1.2.2, RFC 10005) with FRR 8.4 and BIRD 2.14 as the ways
//! there (AGENTS.md §5, `interop/` row).
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird`, `birdc`,
//! FRR's `bgpd` and `vtysh`, and a built `bgpfcd`. CI runs them with
//! `--include-ignored` under sudo.
//!
//! bgpfcd is in A and installs routes, FRR and a first BIRD are in B, on
//! one link, and a second BIRD is in C, on another. All originate the same
//! prefix. The kernel's own answers say what became of it.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Daemon, Frr, Lab, NeighborOpts, OtherOpts, bgpfcd_config,
    start_bgpfcd, wait_for,
};

const AS: u32 = 65_000;
const ESTABLISH: Duration = Duration::from_secs(40);
const PREFIX: &str = "198.51.100.0/24";

struct Setup {
    lab: Lab,
    /// The first BIRD's address, in B.
    b2: Ipv4Addr,
    ases: [u32; 3],
    frr: Frr,
    birds: [Bird; 2],
    bgpfcd: Daemon,
    socket: PathBuf,
}

/// bgpfcd's configuration: `global` at the top of the file, and the
/// neighbors FRR, the first and the second BIRD, of `ases`, the last with
/// import policy `c_import`.
fn options(lab: &Lab, b2: Ipv4Addr, ases: [u32; 3], global: &str, c_import: &str) -> BgpfcdOpts {
    let neighbor = |addr: Ipv4Addr, asn: u32| NeighborOpts {
        extra: "connect-retry-time 5;".to_owned(),
        ..NeighborOpts::new(addr, asn)
    };
    BgpfcdOpts {
        local_as: AS,
        router_id: lab.a_addr,
        listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
        neighbors: vec![
            neighbor(lab.b_addr, ases[0]),
            neighbor(b2, ases[1]),
            NeighborOpts {
                import: c_import.to_owned(),
                ..neighbor(lab.c_addr, ases[2])
            },
        ],
        extra: format!(
            "control {{ socket {}; }} fib {{ mode install; }} {global}",
            lab.dir.join("ctl.sock").display()
        ),
        args: Vec::new(),
        from_host: false,
    }
}

impl Setup {
    /// `frr` is for FRR's `router bgp` and `frr_family` for its address
    /// family.
    fn start(
        tag: &str,
        subnet: u8,
        ases: [u32; 3],
        (global, c_import): (&str, &str),
        (frr, frr_family): (&str, &str),
    ) -> Setup {
        let mut lab = Lab::new(tag, subnet);
        let c = lab.add_c();
        let b2 = lab.add_b_addr(3);
        let frr = Frr::start_with(
            &lab,
            &lab.b.clone(),
            &OtherOpts {
                local_as: ases[0],
                local: lab.b_addr,
                neighbor: lab.a_addr,
                remote_as: AS,
                networks: vec![PREFIX.to_owned()],
            },
            frr,
            frr_family,
        );
        let bird = |ns: &str, local, neighbor, local_as| {
            let opts = BirdOpts {
                local_as,
                local,
                local_port: 179,
                neighbor,
                neighbor_port: 179,
                remote_as: AS,
                hold_time: 30,
                passive: true,
                statics: vec![PREFIX.to_owned()],
                channel: String::new(),
                // FRR has port 179 of another address in the namespace.
                protocol: "strict bind yes;".to_owned(),
                export: String::new(),
            };
            Bird::start(&lab, ns, &opts)
        };
        let birds = [
            bird(&lab.b, b2, lab.a_addr, ases[1]),
            bird(&c, lab.c_addr, lab.a2_addr, ases[2]),
        ];
        let opts = options(&lab, b2, ases, global, c_import);
        let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts);
        let socket = lab.dir.join("ctl.sock");
        Setup {
            lab,
            b2,
            ases,
            frr,
            birds,
            bgpfcd,
            socket,
        }
    }

    fn ctl(&self, args: &[&str]) -> String {
        interop::bgpfcctl(&self.socket, args).0
    }

    /// What `ip -n A ARGS` prints.
    fn ip(&self, args: &[&str]) -> String {
        let out = self.lab.exec(&self.lab.a, "ip").args(args).output();
        String::from_utf8_lossy(&out.expect("ip").stdout).into_owned()
    }

    /// The kernel's ways to [`PREFIX`], each gateway with its weight, in
    /// address order; a route with one has no weight, 0 here.
    fn ways(&self) -> Vec<(Ipv4Addr, u32)> {
        let text = self.ip(&["route", "show", PREFIX]);
        let words: Vec<&str> = text.split_whitespace().collect();
        let mut ways = Vec::new();
        for (i, w) in words.iter().enumerate() {
            match *w {
                "via" => ways.push((words[i + 1].parse().expect("gateway"), 0)),
                "weight" => {
                    let way = ways.last_mut().expect("a gateway first");
                    way.1 = words[i + 1].parse().expect("weight");
                }
                _ => {}
            }
        }
        ways.sort_unstable();
        ways
    }

    /// Wait until the kernel has exactly `ways`.
    fn wait_ways(&self, what: &str, ways: &[(Ipv4Addr, u32)]) {
        let mut ways = ways.to_vec();
        ways.sort_unstable();
        assert!(
            wait_for(ESTABLISH, || self.ways() == ways),
            "{what}: {ways:?}\n{}",
            self.report()
        );
    }

    /// Everything worth reading when a test fails.
    fn report(&self) -> String {
        format!(
            "--- kernel ---\n{}\n--- bgpfcd ---\n{}\n{}\n{}\n--- frr ---\n{}\n--- birds ---\n{}\n{}",
            self.ip(&["route", "show"]),
            self.bgpfcd.log_text(),
            self.ctl(&["show", "routes", PREFIX]),
            self.ctl(&["show", "fib"]),
            self.frr.summary(&self.lab),
            self.birds[0].daemon.log_text(),
            self.birds[1].daemon.log_text(),
        )
    }

    fn reload(&self, global: &str, c_import: &str) -> String {
        let opts = options(&self.lab, self.b2, self.ases, global, c_import);
        let _ = bgpfcd_config(&self.lab, &self.lab.a, &opts);
        let out = self.ctl(&["reload"]);
        assert!(!out.contains("error"), "{out}");
        out
    }

    /// How many sessions bgpfcd says came up since it started.
    fn sessions(&self) -> usize {
        self.bgpfcd
            .log_text()
            .matches("session established")
            .count()
    }
}

#[test]
#[ignore = "needs root, bird, frr and iproute2"]
fn three_ways_share_the_traffic_until_one_goes() {
    let four = "maximum-paths external 4;";
    let mut s = Setup::start("mpath", 74, [65_001; 3], (four, "ANY"), ("", ""));
    let (b, b2, c) = (s.lab.b_addr, s.b2, s.lab.c_addr);
    s.wait_ways("three ways", &[(b, 1), (b2, 1), (c, 1)]);
    let fib = s.ctl(&["show", "fib"]);
    assert_eq!(fib.matches(" installed weight 1\n").count(), 3, "{fib}");
    let routes = s.ctl(&["show", "routes", PREFIX]);
    assert_eq!(routes.matches(" multipath\n").count(), 3, "{routes}");
    // The kernel does spread flows over all three.
    let mut used: Vec<Ipv4Addr> = (1..=60)
        .map(|host| {
            let got = s.ip(&["route", "get", &format!("198.51.100.{host}")]);
            let via = got.split_whitespace().skip_while(|w| *w != "via").nth(1);
            via.expect("a gateway").parse().expect("an address")
        })
        .collect();
    used.sort_unstable();
    used.dedup();
    let mut all = vec![b, b2, c];
    all.sort_unstable();
    assert_eq!(used, all);
    // A limit below three, by reload: no session notices.
    let out = s.reload("maximum-paths external 1;", "ANY");
    assert!(out.contains("maximum-paths external 1 internal 1"), "{out}");
    assert!(
        wait_for(ESTABLISH, || s.ways().len() == 1),
        "{}",
        s.report()
    );
    s.reload(four, "ANY");
    s.wait_ways("three ways again", &[(b, 1), (b2, 1), (c, 1)]);
    assert_eq!(s.sessions(), 3, "{}", s.report());
    // One goes: the two left have the traffic.
    s.birds[0].daemon.terminate(Duration::from_secs(5));
    s.wait_ways("two ways", &[(b, 1), (c, 1)]);
}

#[test]
#[ignore = "needs root, bird, frr and iproute2"]
fn bandwidths_weigh_the_ways() {
    // FRR sends its route with a bandwidth of 1 Gbit/s; import policy gives
    // BIRD's in C one of 4 Gbit/s, 5e8 bytes a second as a single. The
    // BIRD in B is of another AS than those two.
    let wide = "policy WIDE { term all { set ext-community add as2:4:65000:1307470632; \
                action accept; } }";
    let global = format!("{wide} maximum-paths external 4;");
    let s = Setup::start(
        "mpbw",
        75,
        [65_001, 65_002, 65_001],
        (&global, "WIDE"),
        (
            "",
            "  neighbor 10.99.75.1 route-map WIDTH out\n exit-address-family\n!\n\
             route-map WIDTH permit 10\n set extcommunity bandwidth 1000\n",
        ),
    );
    let (b, b2, c) = (s.lab.b_addr, s.b2, s.lab.c_addr);
    s.wait_ways("weights by bandwidth, one AS", &[(b, 1), (c, 4)]);
    // Every neighboring AS: the route with no bandwidth among them makes
    // the shares equal (RFC 10005 §4).
    s.reload(&format!("{global} multipath-relax yes;"), "WIDE");
    s.wait_ways("equal shares", &[(b, 1), (b2, 1), (c, 1)]);
    assert_eq!(s.sessions(), 3, "{}", s.report());
}
