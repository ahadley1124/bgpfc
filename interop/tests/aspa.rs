//! ASPA path verification in `bgpfcd`
//! (draft-ietf-sidrops-aspa-verification-29) with records over RTR version
//! 2 (draft-ietf-sidrops-8210bis-32) from this crate's `rtr-stub`, for
//! routes from two BIRDs (AGENTS.md §5, `interop/` row). `routinator.rs`
//! takes records from the real Routinator; `StayRTR` 0.5.1 cannot serve
//! them, as it lays the ASPA PDU out as an earlier draft did.
//!
//! The lab, a route leak: both BIRDs are customers of bgpfcd (`role
//! provider`). BIRD in B sends 192.0.2.0/24 of AS 64999 with the path
//! `65001 65010 64999`: AS 65010 is a provider of AS 64999 and, like
//! bgpfcd, of AS 65001, which passes a route from one provider to the
//! other. BIRD in C sends it over the longer path `65002 65003 65004
//! 64999`, each AS a provider of the one after it. BIRD in B also sends
//! 198.51.100.0/24 of AS 64700, which attests nothing.
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird` and a
//! built `bgpfcd`. CI runs them with `--include-ignored` under sudo.

use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Daemon, Lab, NeighborOpts, RtrStub, start_bgpfcd, wait_for,
};

const BGPFC_AS: u32 = 65_000;
const B_AS: u32 = 65_001;
const C_AS: u32 = 65_002;
const ESTABLISH: Duration = Duration::from_secs(40);
/// How long a reload may take to show in the routes.
const RELOAD: Duration = Duration::from_secs(10);
/// The cache, on the router's own loopback (RFC 8210 §9).
const CACHE: &str = "127.0.0.1:3323";

/// The ASPA records: every AS of the two paths attests its providers, and
/// AS 65001 is none of AS 65010's.
const ASPAS: [(u32, &[u32]); 6] = [
    (64_999, &[65_004, 65_010]),
    (65_010, &[64_900]),
    (65_004, &[65_003]),
    (65_003, &[65_002]),
    (65_002, &[BGPFC_AS]),
    (65_001, &[BGPFC_AS, 65_010]),
];

/// What the lab runs.
struct Setup {
    bgpfcd: Daemon,
    _birds: [Bird; 2],
    stub: RtrStub,
    socket: PathBuf,
    /// Last, so that the namespaces go after the daemons in them.
    lab: Lab,
}

/// A static route to `prefix` whose path is `path` when the BIRD that has
/// it adds its own AS, as a `static` protocol called `name`.
fn route(name: &str, prefix: &str, path: &[u32]) -> String {
    let prepends: Vec<String> = path
        .iter()
        .rev()
        .map(|asn| format!("bgp_path.prepend({asn});"))
        .collect();
    let prepends = prepends.join(" ");
    format!(
        "protocol static {name} {{\n    ipv4 {{ import filter {{ {prepends} accept; }}; }};\n    \
         route {prefix} blackhole;\n}}\n"
    )
}

/// The BIRD of AS `local_as` in `ns`, a customer of bgpfcd.
fn start_bird(
    lab: &Lab,
    ns: &str,
    (local, neighbor): (Ipv4Addr, Ipv4Addr),
    local_as: u32,
    routes: &str,
) -> Bird {
    let opts = BirdOpts {
        local_as,
        local,
        local_port: 179,
        neighbor,
        neighbor_port: 179,
        remote_as: BGPFC_AS,
        hold_time: 30,
        passive: true,
        statics: Vec::new(),
        channel: String::new(),
        protocol: "local role customer;".to_owned(),
        export: String::new(),
    };
    Bird::start_with(lab, ns, &opts, routes)
}

impl Setup {
    /// Start the lab with `aspa MODE` and a cache that speaks no RTR
    /// version above `max_version`, if given.
    fn start(tag: &str, subnet: u8, mode: &str, max_version: Option<u8>) -> Setup {
        let mut lab = Lab::new(tag, subnet);
        let ns_c = lab.add_c();
        let (ns_a, ns_b) = (lab.a.clone(), lab.b.clone());
        let stub = RtrStub::start_with_aspa(&lab, &ns_a, CACHE, 1, &[], &ASPAS, max_version);
        let leak = route("leak", "192.0.2.0/24", &[65_010, 64_999])
            + &route("plain", "198.51.100.0/24", &[64_700]);
        let b = start_bird(&lab, &ns_b, (lab.b_addr, lab.a_addr), B_AS, &leak);
        let good = route("good", "192.0.2.0/24", &[65_003, 65_004, 64_999]);
        let c = start_bird(&lab, &ns_c, (lab.c_addr, lab.a2_addr), C_AS, &good);
        let socket = lab.dir.join("ctl.sock");
        let customer = |addr: Ipv4Addr, remote_as| NeighborOpts {
            extra: "role provider;".to_owned(),
            ..NeighborOpts::new(addr, remote_as)
        };
        let opts = BgpfcdOpts {
            local_as: BGPFC_AS,
            router_id: lab.a_addr,
            listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
            neighbors: vec![customer(lab.b_addr, B_AS), customer(lab.c_addr, C_AS)],
            extra: format!(
                "control {{ socket {}; }}\n\
                 rpki {{ mode external; cache 127.0.0.1 port 3323; backoff 1 1; aspa {mode}; }}",
                socket.display()
            ),
            args: Vec::new(),
            from_host: false,
        };
        let bgpfcd = start_bgpfcd(&lab, &ns_a, &opts);
        Setup {
            bgpfcd,
            _birds: [b, c],
            stub,
            socket,
            lab,
        }
    }

    fn ctl(&self, args: &[&str]) -> String {
        interop::bgpfcctl(&self.socket, args).0
    }

    /// Everything a failed assertion needs.
    fn report(&self) -> String {
        format!(
            "{}\n{}\n--- bgpfcd ---\n{}\n--- cache ---\n{}",
            self.ctl(&["show", "rpki"]),
            self.leaked(),
            self.bgpfcd.log_text(),
            self.stub.daemon.log_text()
        )
    }

    /// `show routes 192.0.2.0/24`: the two routes to the leaked prefix.
    fn leaked(&self) -> String {
        self.ctl(&["show", "routes", "192.0.2.0/24"])
    }

    /// Wait until the routes from B and C to the leaked prefix read as
    /// given: the mark in front, and what follows the peer.
    fn wait_for_routes(&self, timeout: Duration, b: (char, &str), c: (char, &str)) {
        let (via_b, via_c) = (self.lab.b_addr, self.lab.c_addr);
        let reads = |out: &str, (mark, rest): (char, &str), peer: Ipv4Addr| {
            out.lines()
                .any(|l| l.starts_with(mark) && l.ends_with(&format!(" via {peer}{rest}")))
        };
        assert!(
            wait_for(timeout, || {
                let out = self.leaked();
                reads(&out, b, via_b) && reads(&out, c, via_c)
            }),
            "not {b:?}, {c:?}:\n{}",
            self.report()
        );
    }

    /// Reload with `aspa TO` in place of `aspa FROM`; what the reload says.
    fn reload(&self, from: &str, to: &str) -> String {
        let path = self.lab.dir.join(format!("bgpfcd-{}.conf", self.lab.a));
        let text = fs::read_to_string(&path).expect("bgpfcd config");
        let (from, to) = (format!(" aspa {from};"), format!(" aspa {to};"));
        assert!(text.contains(&from), "{text}");
        fs::write(&path, text.replace(&from, &to)).expect("bgpfcd config");
        self.ctl(&["reload"])
    }
}

/// Issue #81's synthetic leak, through each mode: `monitor` shows the
/// verdict and leaves the choice alone, so the leak wins with its shorter
/// path; `deprefer-invalid` ranks it last, and the longer path that is
/// Valid wins; `drop-invalid` holds it; `off` forgets the verdicts. A path
/// without attestations is Unknown, and used in every mode. Between modes
/// that verify, a reload leaves the RTR client alone.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn a_route_leak_is_seen_depreferred_and_dropped() {
    let s = Setup::start("va", 47, "monitor", None);
    s.wait_for_routes(ESTABLISH, ('*', " aspa invalid"), (' ', " aspa valid"));
    let unknown = |mode: &str| {
        let out = s.ctl(&["show", "routes", "198.51.100.0/24"]);
        assert!(
            out.lines()
                .any(|l| l.starts_with('*') && l.ends_with(" aspa unknown")),
            "{mode}: {out}"
        );
    };
    unknown("monitor");
    let rpki = s.ctl(&["show", "rpki"]);
    for line in [
        "aspa monitor\n",
        "state idle, connected, version 2\n",
        "aspas 6\n",
    ] {
        assert!(rpki.contains(line), "{line}: {rpki}");
    }
    assert_eq!(
        s.ctl(&["show", "rpki", "aspa", "AS64999"]).trim_end(),
        "AS64999: providers AS65004 AS65010"
    );
    assert_eq!(
        s.ctl(&["show", "rpki", "aspa", "64700"]).trim_end(),
        "AS64700: no ASPA"
    );
    let queries = |s: &Setup| s.stub.daemon.log_text().matches("Query v2").count();
    let asked = queries(&s);

    let done = s.reload("monitor", "deprefer-invalid");
    assert!(done.contains("rpki aspa deprefer-invalid"), "{done}");
    s.wait_for_routes(RELOAD, (' ', " aspa invalid"), ('*', " aspa valid"));
    unknown("deprefer-invalid");
    let log = s.bgpfcd.log_text();
    assert!(
        log.contains("msg=\"rib: rpki aspa changed\" from=monitor to=deprefer-invalid"),
        "{log}"
    );

    s.reload("deprefer-invalid", "drop-invalid");
    s.wait_for_routes(
        RELOAD,
        ('!', " aspa invalid held by aspa"),
        ('*', " aspa valid"),
    );
    unknown("drop-invalid");
    assert_eq!(queries(&s), asked, "the client went on:\n{}", s.report());

    // Off again: the shorter path wins, and nothing is verified.
    let done = s.reload("drop-invalid", "off");
    assert!(done.contains("rtr client restarted"), "{done}");
    s.wait_for_routes(RELOAD, ('*', ""), (' ', ""));
    assert_eq!(s.bgpfcd.log_text().matches("session down").count(), 0);
}

/// A cache that knows no RTR version 2 is asked again in version 1
/// (draft-ietf-sidrops-8210bis-32 §7), which carries no ASPA records: the
/// routes are used, their paths not verified, and bgpfcd says so rather
/// than leave the operator to think them Unknown.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn a_cache_without_version_2_raises_an_alarm() {
    let s = Setup::start("vb", 48, "drop-invalid", Some(1));
    s.wait_for_routes(ESTABLISH, ('*', ""), (' ', ""));
    assert!(
        wait_for(ESTABLISH, || s
            .ctl(&["show", "rpki"])
            .contains("state idle, connected, version 1\n")),
        "{}",
        s.report()
    );
    let rpki = s.ctl(&["show", "rpki"]);
    assert!(
        rpki.contains("aspas none: the cache's RTR version carries no records"),
        "{rpki}"
    );
    let status = s.ctl(&["show", "status"]);
    assert!(
        status.contains("alarm rpki aspa has no records: no path is verified"),
        "{status}"
    );
    assert_eq!(
        s.ctl(&["show", "rpki", "aspa", "AS64999"]).trim_end(),
        "AS64999: no ASPA records in use"
    );
    let log = s.stub.daemon.log_text();
    assert!(
        log.contains("Reset Query v2: Error Report, version 1 at most")
            && log.contains("Reset Query v1: Cache Response"),
        "{log}"
    );
}
