//! Signed paths (RFC 8205) through three `bgpfcd`, with keys that `openssl` made and `StayRTR`
//! serves (RFC 8210 §5.10).
//!
//! The lab: bgpfcd of AS 65001 in B originates 192.0.2.0/24; the one of AS 65000 in A passes it
//! on to the one of AS 65002 in C. BIRD and FRR do not have `BGPsec`, so in a second lab BIRD is
//! the neighbor that takes, and sends, unsigned paths.
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `openssl`, `stayrtr`, `bird` and a
//! built `bgpfcd`. CI runs them with `--include-ignored` under sudo.

use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Daemon, KeyFile, Lab, NeighborOpts, StayRtr, bgpfcctl,
    start_bgpfcd, wait_for,
};

const ESTABLISH: Duration = Duration::from_secs(40);
const CHANGE: Duration = Duration::from_secs(15);

/// The log of `daemon` without what is said of the cache each second.
fn log(daemon: &Daemon) -> String {
    let all = daemon.log_text();
    let lines = all.lines().filter(|l| !l.contains("msg=\"rtr "));
    lines.collect::<Vec<_>>().join("\n")
}

/// A bgpfcd and how to ask it.
struct Router {
    daemon: Daemon,
    socket: PathBuf,
    config: PathBuf,
}

impl Router {
    /// Of `local_as` in `ns`, signing with `key` and asking the cache at `cache`.
    fn start(
        lab: &Lab,
        (ns, local_as): (&str, u32),
        listen: &[Ipv4Addr],
        key: &KeyFile,
        cache: Ipv4Addr,
        neighbors: Vec<NeighborOpts>,
        more: &str,
    ) -> Router {
        let socket = lab.dir.join(format!("{ns}.sock"));
        let opts = BgpfcdOpts {
            local_as,
            router_id: listen[0],
            listen: listen.iter().map(|a| (*a).into()).collect(),
            neighbors,
            extra: format!(
                "control {{ socket {}; }}\nbgpsec {{ key-file \"{}\"; }}\n\
                 rpki {{ mode external; cache {cache} port 3323; backoff 1 1; }}\n{more}",
                socket.display(),
                key.path.display()
            ),
            args: Vec::new(),
            from_host: false,
        };
        let config = interop::bgpfcd_config(lab, ns, &opts);
        Router {
            daemon: start_bgpfcd(lab, ns, &opts),
            socket,
            config,
        }
    }

    fn ctl(&self, args: &[&str]) -> String {
        bgpfcctl(&self.socket, args).0
    }

    /// Wait until what is said of 192.0.2.0/24 has every one of `parts`.
    fn sees(&self, parts: &[&str]) {
        let mut said = String::new();
        let seen = wait_for(CHANGE, || {
            said = self.ctl(&["show", "routes", "192.0.2.0/24"]);
            parts.iter().all(|p| said.contains(p))
        });
        assert!(seen, "{parts:?} not in\n{said}\n{}", log(&self.daemon));
    }

    fn edit(&self, from: &str, to: &str) {
        let text = fs::read_to_string(&self.config).unwrap();
        assert!(text.contains(from), "{from} in {text}");
        fs::write(&self.config, text.replace(from, to)).unwrap();
        self.daemon.reload();
    }
}

fn neighbor(addr: Ipv4Addr, remote_as: u32, extra: &str) -> NeighborOpts {
    NeighborOpts {
        advertisement_interval: Some(0),
        extra: extra.to_owned(),
        ..NeighborOpts::new(addr, remote_as)
    }
}

const ORIGIN: &str = "originate { 192.0.2.0/24; }";

#[test]
#[ignore = "needs root, netns and stayrtr"]
fn a_path_is_signed_on_the_way_and_judged_by_the_keys_there_are() {
    let mut lab = Lab::new("bgpsec", 58);
    let ns_c = lab.add_c();
    let (ns_a, ns_b) = (lab.a.clone(), lab.b.clone());
    let keys = ["a.pem", "b.pem", "b2.pem", "c.pem"].map(|name| KeyFile::new(&lab, name));
    let [a, b, b2, c] = &keys;
    let cache = StayRtr::start(&lab, &ns_a, "0.0.0.0:3323", &[]);
    cache.set_router_keys(&[(65_000, a), (65_001, b)]);
    let (a1, a2) = (lab.a_addr, lab.a2_addr);
    let at_b = Router::start(
        &lab,
        (&ns_b, 65_001),
        &[lab.b_addr],
        b,
        a1,
        vec![neighbor(a1, 65_000, "bgpsec yes;")],
        ORIGIN,
    );
    let at_a = Router::start(
        &lab,
        (&ns_a, 65_000),
        &[a1, a2],
        a,
        a1,
        vec![
            neighbor(lab.b_addr, 65_001, "bgpsec required;"),
            neighbor(lab.c_addr, 65_002, "bgpsec yes;"),
        ],
        "",
    );
    let at_c = Router::start(
        &lab,
        (&ns_c, 65_002),
        &[lab.c_addr],
        c,
        a2,
        vec![neighbor(a2, 65_000, "bgpsec yes; bgpsec-not-valid drop;")],
        "",
    );
    let mut said = String::new();
    let up = wait_for(ESTABLISH, || {
        said = at_c.ctl(&["show", "routes", "192.0.2.0/24"]);
        said.contains("65000 65001")
    });
    assert!(
        up,
        "{said}\n{}\n{}",
        at_c.daemon.log_text(),
        at_a.daemon.log_text()
    );
    at_a.sees(&["*", "bgpsec valid"]);
    at_c.sees(&["*", "bgpsec valid"]);
    let shown = at_a.ctl(&["show", "neighbor", &lab.b_addr.to_string()]);
    assert!(
        shown.contains("bgpsec receive ipv4-unicast,ipv6-unicast send ipv4-unicast,ipv6-unicast"),
        "{shown}"
    );
    assert!(at_a.ctl(&["show", "rpki"]).contains("router-keys 2"));

    // The key of AS 65001 is withdrawn: without any UPDATE, the path is not valid any more. C
    // does not use it; A, which only says so, does.
    cache.set_router_keys(&[(65_000, a)]);
    at_a.sees(&["*", "bgpsec not-valid"]);
    at_c.sees(&["!", "held", "bgpsec not-valid"]);
    cache.set_router_keys(&[(65_000, a), (65_001, b), (65_001, b2)]);
    at_a.sees(&["*", "bgpsec valid"]);
    at_c.sees(&["*", "bgpsec valid"]);

    // B rolls its key over: a reload has it sign its routes again, on the session there is.
    at_b.edit("b.pem", "b2.pem");
    let signing = format!("ski={}", b2.ski);
    assert!(wait_for(CHANGE, || at_b
        .daemon
        .log_text()
        .contains(&signing)));
    std::thread::sleep(Duration::from_secs(2));
    cache.set_router_keys(&[(65_000, a), (65_001, b2)]);
    // Nobody signs with the old one any more.
    let gone = "router keys changed\" keys=2 routes=0";
    let said = wait_for(CHANGE, || at_c.daemon.log_text().contains(gone));
    assert!(said, "{}", log(&at_c.daemon));
    at_a.sees(&["*", "bgpsec valid"]);
    at_c.sees(&["*", "bgpsec valid"]);
    let ups = |r: &Router| r.daemon.log_text().matches("session established").count();
    assert_eq!((ups(&at_a), ups(&at_b), ups(&at_c)), (2, 1, 1));

    // A stops signing: its sessions start again, and C gets a path without signatures.
    at_a.edit("bgpsec { key-file", "# bgpsec { key-file");
    let unsigned = wait_for(ESTABLISH, || {
        let said = at_c.ctl(&["show", "routes", "192.0.2.0/24"]);
        said.contains("65000 65001") && !said.contains("bgpsec")
    });
    assert!(unsigned, "{}", log(&at_c.daemon));
}

#[test]
#[ignore = "needs root, netns, stayrtr and bird"]
fn a_neighbor_without_it_gets_and_gives_unsigned_paths() {
    let mut lab = Lab::new("bgpsecb", 59);
    let ns_c = lab.add_c();
    let (ns_a, ns_b) = (lab.a.clone(), lab.b.clone());
    let (a, b) = (KeyFile::new(&lab, "a.pem"), KeyFile::new(&lab, "b.pem"));
    let cache = StayRtr::start(&lab, &ns_a, "0.0.0.0:3323", &[]);
    cache.set_router_keys(&[(65_000, &a), (65_001, &b)]);
    let (a1, a2) = (lab.a_addr, lab.a2_addr);
    let at_b = Router::start(
        &lab,
        (&ns_b, 65_001),
        &[lab.b_addr],
        &b,
        a1,
        vec![neighbor(a1, 65_000, "bgpsec yes;")],
        ORIGIN,
    );
    let bird = Bird::start(
        &lab,
        &ns_c,
        &BirdOpts {
            local_as: 65_002,
            local: lab.c_addr,
            local_port: 179,
            neighbor: a2,
            neighbor_port: 179,
            remote_as: 65_000,
            hold_time: 30,
            passive: true,
            statics: vec!["198.51.100.0/24".to_owned()],
            channel: String::new(),
            protocol: String::new(),
            export: String::new(),
        },
    );
    let at_a = Router::start(
        &lab,
        (&ns_a, 65_000),
        &[a1, a2],
        &a,
        a1,
        vec![
            neighbor(lab.b_addr, 65_001, "bgpsec yes;"),
            neighbor(lab.c_addr, 65_002, "bgpsec yes;"),
        ],
        "",
    );
    let taken = wait_for(ESTABLISH, || {
        let route = bird.birdc(&lab, &["show route for 192.0.2.0/24 all"]);
        route.contains("BGP.as_path: 65000 65001")
    });
    assert!(taken, "{}", log(&at_a.daemon));
    // RFC 8205 §4.1: what came unsigned stays so.
    let unsigned = wait_for(ESTABLISH, || {
        let said = at_b.ctl(&["show", "routes", "198.51.100.0/24"]);
        said.contains("65000 65002") && !said.contains("bgpsec")
    });
    assert!(unsigned, "{}", log(&at_b.daemon));
    assert!(
        at_a.daemon
            .log_text()
            .contains("the neighbor has no bgpsec")
    );

    // RFC 8205 §7.1: "configured to only use BGPsec", there is no session with it.
    let all = format!("neighbor {} {{ remote-as 65002;", lab.c_addr);
    at_a.edit(&all, &format!("{all} description \"x\";"));
    let text = fs::read_to_string(&at_a.config).unwrap();
    let line = text
        .lines()
        .find(|l| l.starts_with(&all))
        .unwrap()
        .to_owned();
    at_a.edit(&line, &line.replace("bgpsec yes", "bgpsec required"));
    let refused = wait_for(ESTABLISH, || {
        let said = bird.birdc(&lab, &["show protocols all"]);
        said.contains("Unsupported capability") || said.contains("Required capability missing")
    });
    let shown = bird.birdc(&lab, &["show protocols all"]);
    assert!(refused, "{shown}\n{}", log(&at_a.daemon));
}
