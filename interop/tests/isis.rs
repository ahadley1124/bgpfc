//! IS-IS of `bgpfc-igpd` with FRR's `isisd` (`docs/igp.md`), on a LAN and on a link of two;
//! BIRD has none. Every test is `#[ignore]`: needs root, `iproute2` and FRR. Where the
//! kernel has IPv6 both families are tested, and IPv4 alone elsewhere.

use std::fs;
use std::time::Duration;

use interop::igp::{Frr, kernel_route, middle, reaches, sh};
use interop::{Igpd, Lab, wait_for};

const WAIT: Duration = Duration::from_secs(90);

/// A lab with bgpfc-igpd in A, and FRR on a LAN in B and on a link of two in C.
struct Net {
    lab: Lab,
    c: String,
    igpd: Igpd,
    frr: [Frr; 2],
    v6: bool,
}

/// What FRR is told of its `interface`, and of itself: `net` and more lines for both.
fn frr(interface: &str, net: &str, more: (&str, &str)) -> String {
    let (on_interface, of_router) = more;
    format!(
        "interface {interface}\n ip router isis x\n ipv6 router isis x\n \
         isis hello-interval 1\n isis hello-multiplier 4\n{on_interface}\
         interface lo\n ip router isis x\n ipv6 router isis x\n isis passive\n\
         router isis x\n net {net}\n metric-style wide\n lsp-gen-interval 1\n{of_router}"
    )
}

impl Net {
    fn start((lab, c): (Lab, String), v6: bool, config: &str, [b, c_]: [&str; 2]) -> Net {
        let igpd = Igpd::start(&lab, &lab.a.clone(), config);
        let one = |ns: &str, lines: &str| Frr::start(&lab, ns, &[("zebra", ""), ("isisd", lines)]);
        let frr = [one(&lab.b, b), one(&c, c_)];
        Net {
            lab,
            c,
            igpd,
            frr,
            v6,
        }
    }

    /// What everybody has to say, for a test that fails.
    fn state(&self) -> String {
        let mut all: Vec<String> = ["interfaces", "neighbors", "routes", "database"]
            .map(|what| self.igpd.show(&format!("isis {what}")))
            .into();
        for frr in &self.frr {
            for what in ["neighbor detail", "database detail", "route"] {
                all.push(frr.vtysh(&self.lab, "isisd", &format!("show isis {what}")));
            }
        }
        all.push(sh(&self.lab, &self.lab.a, "ip route; ip -6 route"));
        all.push(self.igpd.daemon.log_text());
        all.join("\n")
    }

    fn up(&self, n: usize) {
        let up = || self.igpd.show("isis neighbors").matches("state up").count() == n;
        assert!(wait_for(WAIT, up), "{}", self.state());
    }

    /// Wait until the kernel's route to `prefix` in `ns` has `what` in it, or has not.
    fn route(&self, ns: &str, prefix: &str, what: &str, yes: bool) {
        if prefix.contains(':') && !self.v6 {
            return;
        }
        let is = || kernel_route(&self.lab, ns, prefix).contains(what) == yes;
        let failed = || format!("{ns} {prefix} {what} {yes}\n{}", self.state());
        assert!(wait_for(WAIT, is), "{}", failed());
    }
}

/// The lab, with IPv6 if the kernel has it: whether it has.
fn lab(tag: &str, subnet: u8) -> ((Lab, String), bool) {
    let (lab, c) = middle(tag, subnet);
    let v6 = lab.add_ipv6();
    if v6 {
        for (n, ns) in [(1, &lab.a), (2, &lab.b), (3, &c)] {
            let add = format!("ip addr add 2001:db8:ff::{n}/128 dev lo nodad");
            assert_eq!(sh(&lab, ns, &add), "");
        }
        let forward = "echo 1 > /proc/sys/net/ipv6/conf/all/forwarding";
        let _ = sh(&lab, &lab.a, forward);
    }
    ((lab, c), v6)
}

/// The configuration of bgpfc-igpd in `isis_with_frr`.
fn config(lab: &Lab, cost: u32, more: &str) -> String {
    let key = lab.dir.join("key").display().to_string();
    let key = format!("key 1 {{ algorithm md5; secret-file \"{key}\"; }}");
    format!(
        "router-id 192.0.2.1; fib {{ mode install; }}
         isis {{ area 49.0001; {key} {more} hostname middle;
             interface lo;
             interface {} {{ cost {cost}; hello-interval 1; {key} }}
             interface {} {{ cost 20; hello-interval 1; type point-to-point; }} }}",
        lab.a_link(),
        lab.a2_link()
    )
}

fn with_frr(tag: &str, subnet: u8, multi_topology: bool) {
    let ((lab, c), v6) = lab(tag, subnet);
    if multi_topology && !v6 {
        println!("skipped: this kernel has no IPv6");
        return;
    }
    fs::write(lab.dir.join("key"), "a-secret\n").expect("key");
    let more = if multi_topology {
        "multi-topology yes;"
    } else {
        ""
    };
    let mt = if multi_topology {
        " topology ipv6-unicast\n"
    } else {
        ""
    };
    let (to_b, to_c) = (lab.a_link(), lab.a2_link());
    let _ = sh(&lab, &lab.b, "ip route add blackhole 203.0.113.0/24");
    let router = format!(
        " is-type level-2-only\n domain-password md5 a-secret authenticate snp validate\n{mt}"
    );
    let b = frr(
        &lab.b_link(),
        "49.0001.1920.0000.2002.00",
        (
            " isis password md5 a-secret\n isis metric 10\n",
            &format!("{router} redistribute ipv4 kernel level-2 metric 7\n"),
        ),
    );
    let c_ = frr(
        &to_c.replace("a2", "c"),
        "49.0001.1920.0000.2003.00",
        (" isis network point-to-point\n isis metric 30\n", &router),
    );
    let first = config(&lab, 10, more);
    let mut net = Net::start((lab, c), v6, &first, [&b, &c_]);
    net.up(2);
    let (a, b, c) = (net.lab.a.clone(), net.lab.b.clone(), net.c.clone());
    let (b_addr, c_addr) = (net.lab.b_addr, net.lab.c_addr);
    let by = |addr, dev: &str| format!("via {addr} dev {dev} proto isis metric 110");
    net.route(&a, "192.0.2.2", &by(b_addr, &to_b), true);
    net.route(&a, "192.0.2.3", &by(c_addr, &to_c), true);
    net.route(&a, "203.0.113.0/24", &format!("via {b_addr}"), true);
    net.route(
        &a,
        "2001:db8:ff::2",
        &format!("dev {to_b} proto isis"),
        true,
    );
    net.route(
        &a,
        "2001:db8:ff::3",
        &format!("dev {to_c} proto isis"),
        true,
    );
    // The others go through A.
    net.route(&b, "192.0.2.3", &format!("via {}", net.lab.a_addr), true);
    net.route(&c, "192.0.2.2", &format!("via {}", net.lab.a2_addr), true);
    net.route(&b, "2001:db8:ff::3", "via fe80::", true);
    net.route(&c, "2001:db8:ff::2", "via fe80::", true);
    let across = || reaches(&net.lab, &b, "192.0.2.3", "192.0.2.2");
    assert!(wait_for(WAIT, across), "{}", net.state());
    let external = net.igpd.show("isis routes 203.0.113.0/24");
    assert!(
        external.contains("level-2 cost 17 from 1920.0000.2002("),
        "{external}"
    );
    let known = net.frr[1].vtysh(&net.lab, "isisd", "show isis hostname");
    assert!(known.contains("middle"), "{known}");

    // A reload changes a cost with no session lost.
    net.igpd.reload(&net.lab, &a, &config(&net.lab, 500, more));
    let dearer = || {
        let ours = net.igpd.show("isis routes 192.0.2.2/32");
        let theirs = net.frr[1].vtysh(&net.lab, "isisd", "show isis route");
        ours.contains("cost 510 ") && theirs.contains("540")
    };
    assert!(wait_for(WAIT, dearer), "{}", net.state());
    let lost = net.igpd.daemon.log_text().contains("adjacency lost");
    assert!(!lost, "{}", net.state());

    // The LAN goes, and what is behind it; and it comes back.
    let _ = sh(&net.lab, &a, &format!("ip link set {to_b} down"));
    net.route(&a, "192.0.2.2", "via", false);
    net.route(&c, "192.0.2.2", "via", false);
    net.route(&a, "192.0.2.3", "proto isis", true);
    let _ = sh(&net.lab, &a, &format!("ip link set {to_b} up"));
    net.route(&a, "192.0.2.2", "proto isis", true);
    net.route(&c, "192.0.2.2", "via", true);

    // A stop removes the routes, and the neighbors know at once.
    assert!(net.igpd.daemon.terminate(Duration::from_secs(10)));
    assert_eq!(sh(&net.lab, &a, "ip route show proto isis"), "");
    // Long before the holding time is over.
    let known = || kernel_route(&net.lab, &c, "192.0.2.2").is_empty();
    let gone = wait_for(Duration::from_secs(5), known);
    assert!(
        gone,
        "{}",
        net.frr[1].vtysh(&net.lab, "isisd", "show isis database")
    );
}

#[test]
#[ignore = "needs root, frr and iproute2"]
fn isis_with_frr() {
    with_frr("is", 51, false);
}

/// The same, with a topology for IPv6 by itself (RFC 5120).
#[test]
#[ignore = "needs root, frr, iproute2 and a kernel with IPv6"]
fn multi_topology_with_frr() {
    with_frr("it", 52, true);
}

/// A router of both levels between FRR's of level 1, in its area, and of level 2, in another:
/// the way out, what is leaked, and what goes up.
#[test]
#[ignore = "needs root, frr and iproute2"]
fn levels_with_frr() {
    let ((lab, c), v6) = lab("iu", 53);
    let config = |more: &str| {
        format!(
            "router-id 192.0.2.1; fib {{ mode install; }}
             prefix-list HOSTS {{ 192.0.2.0/24 ge 32; }}
             isis {{ area 49.0001; level 1-2; {more}
                 interface lo;
                 interface v* {{ hello-interval 1; }} }}"
        )
    };
    let _ = sh(
        &lab,
        &lab.a,
        "ip route add blackhole 198.51.100.0/24 proto static",
    );
    let to_c = lab.a2_link().replace("a2", "c");
    let b = frr(
        &lab.b_link(),
        "49.0001.1920.0000.2002.00",
        ("", " is-type level-1\n"),
    );
    let c_ = frr(
        &to_c,
        "49.0002.1920.0000.2003.00",
        ("", " is-type level-2-only\n"),
    );
    let net = Net::start((lab, c), v6, &config(""), [&b, &c_]);
    net.up(2);
    let (a, b, c) = (net.lab.a.clone(), net.lab.b.clone(), net.c.clone());
    let (via_a, via_a2) = (
        format!("via {}", net.lab.a_addr),
        format!("via {}", net.lab.a2_addr),
    );
    // Level 1 has the way out, and level 2 everything.
    net.route(&b, "default", &via_a, true);
    net.route(&b, "192.0.2.3", "via", false);
    net.route(&c, "192.0.2.2", &via_a2, true);
    net.route(&c, "2001:db8:ff::2", "via fe80::", true);
    let across = || reaches(&net.lab, &b, "192.0.2.3", "192.0.2.2");
    assert!(wait_for(WAIT, across), "{}", net.state());
    let ours = net.igpd.show("isis routes");
    assert!(ours.contains("192.0.2.2/32 level-1 cost 20"), "{ours}");
    assert!(ours.contains("192.0.2.3/32 level-2 cost 20"), "{ours}");
    // Hosts are leaked and no more, and a static route is told of.
    let more = "leak prefix-list HOSTS; redistribute static { metric 5; tag 9; }";
    net.igpd.reload(&net.lab, &a, &config(more));
    net.route(&b, "192.0.2.3", &via_a, true);
    net.route(&c, "198.51.100.0/24", &via_a2, true);
    net.route(&b, "198.51.100.0/24", "via", false);
    net.igpd.reload(&net.lab, &a, &config(""));
    net.route(&b, "192.0.2.3", "via", false);
    net.route(&c, "198.51.100.0/24", "via", false);
    // Without the other area there is no way out.
    let _ = sh(
        &net.lab,
        &a,
        &format!("ip link set {} down", net.lab.a2_link()),
    );
    net.route(&b, "default", "via", false);
}
