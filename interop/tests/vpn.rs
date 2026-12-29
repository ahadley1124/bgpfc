//! VRFs (`docs/config.md`, "VRF"): neighbors that share their addresses, and VPNs over MPLS
//! and `SRv6` with FRR as the other router; and labels of our own for other routes. Every
//! test is
//! `#[ignore]`: needs root, `iproute2`, BIRD, FRR and a kernel with VRFs (`docs/lab.md`),
//! and says so and passes without.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use interop::igp::{Bird, Frr, kernel_route, reaches, sh};
use interop::{Daemon, Lab, bgpfcctl, bgpfcd_path, wait_for};

const WAIT: Duration = Duration::from_secs(90);

/// A bgpfcd called `name`, in A if not said otherwise, with a configuration of its own.
struct Bgpfcd {
    daemon: Daemon,
    socket: PathBuf,
}

impl Bgpfcd {
    fn start(lab: &Lab, name: &str, config: &str) -> Bgpfcd {
        Bgpfcd::start_in(lab, &lab.a, name, config)
    }

    fn start_in(lab: &Lab, ns: &str, name: &str, config: &str) -> Bgpfcd {
        let file = |end: &str| lab.dir.join(format!("{name}{end}"));
        let socket = file(".sock");
        let text = format!(
            "log {{ level debug; }} control {{ socket \"{}\"; }}
             policy ANY {{ term all {{ action accept; }} }} {config}",
            socket.display()
        );
        fs::write(file(".conf"), text).expect("config");
        let mut cmd: Command = lab.exec(ns, bgpfcd_path().to_str().expect("path"));
        cmd.arg("-c").arg(file(".conf"));
        let daemon = Daemon::start(cmd, file(".log"));
        Bgpfcd { daemon, socket }
    }

    fn show(&self, words: &str) -> String {
        let words: Vec<&str> = words.split(' ').collect();
        bgpfcctl(&self.socket, &words).0
    }

    fn is_up(&self, neighbor: &str) -> bool {
        self.show(&format!("show neighbor {neighbor}"))
            .contains("Established")
    }
}

/// A lab whose A has the VRFs `red` (table 101, to B) and `blue` (table 102, to C), in both
/// of which it is 10.1.0.1 and the other side 10.1.0.2; `None` if the kernel has no VRFs.
fn lab(tag: &str, subnet: u8) -> Option<(Lab, String)> {
    let mut lab = Lab::new(tag, subnet);
    let c = lab.add_c();
    let at = |ns: &str, command: &str| sh(&lab, ns, command);
    let made = at(&lab.a, "ip link add red type vrf table 101 && echo made");
    if !made.contains("made") {
        println!("skipped: this kernel has no VRFs: {made}");
        return None;
    }
    at(
        &lab.a,
        "ip link add blue type vrf table 102; ip link set red up; ip link set blue up",
    );
    let (red, blue) = (lab.a_link(), lab.a2_link());
    for (link, vrf) in [(&red, "red"), (&blue, "blue")] {
        at(
            &lab.a,
            &format!("ip -4 addr flush dev {link}; ip link set {link} master {vrf}"),
        );
        at(&lab.a, &format!("ip addr add 10.1.0.1/24 dev {link}"));
    }
    for (ns, link) in [(&lab.b, lab.b_link()), (&c, blue.replace("a2", "c"))] {
        at(
            ns,
            &format!("ip -4 addr flush dev {link}; ip addr add 10.1.0.2/24 dev {link}"),
        );
    }
    Some((lab, c))
}

/// Two customers with the same addresses and prefixes, each of its own bgpfcd.
#[test]
#[ignore = "needs root, network namespaces, BIRD and a kernel with VRFs"]
fn two_vrfs_with_the_same_addresses() {
    let Some((lab, c)) = lab("vr", 54) else {
        return;
    };
    let ce = |ns: &str, asn: u32, prefix: &str| {
        let config = format!(
            "router id 10.1.0.2; protocol device {{ }}
             protocol static {{ ipv4; route 198.51.100.0/24 blackhole; route {prefix} blackhole; }}
             protocol bgp pe {{ local 10.1.0.2 as {asn}; neighbor 10.1.0.1 as 65000;
                 ipv4 {{ import all; export all; }}; }}"
        );
        Bird::start(&lab, ns, &config)
    };
    let birds = [
        ce(&lab.b, 65001, "203.0.113.0/25"),
        ce(&c, 65002, "203.0.113.128/25"),
    ];
    let pe = |vrf: &str, asn: u32| {
        let config = format!(
            "router-id 192.0.2.1; local-as 65000; vrf {vrf}; fib {{ mode install; }}
             neighbor 10.1.0.2 {{ remote-as {asn}; import ANY; export ANY; }}"
        );
        Bgpfcd::start(&lab, vrf, &config)
    };
    let (red, blue) = (pe("red", 65001), pe("blue", 65002));
    let up = || red.is_up("10.1.0.2") && blue.is_up("10.1.0.2");
    let logs = || format!("{}\n{}", red.daemon.log_text(), blue.daemon.log_text());
    assert!(
        wait_for(WAIT, up),
        "{}\n{}",
        logs(),
        birds[0].show("show protocols all")
    );
    for (table, has, not, link) in [
        (101, "203.0.113.0/25", "203.0.113.128/25", lab.a_link()),
        (102, "203.0.113.128/25", "203.0.113.0/25", lab.a2_link()),
    ] {
        let routes = || {
            sh(
                &lab,
                &lab.a,
                &format!("ip route show table {table} proto bgp"),
            )
        };
        let there = || routes().contains(has) && routes().contains("198.51.100.0/24");
        assert!(wait_for(WAIT, there), "{}\n{}", routes(), logs());
        assert!(!routes().contains(not), "{}", routes());
        assert!(routes().lines().all(|l| l.contains(&link)), "{}", routes());
    }
    assert_eq!(
        kernel_route(&lab, &lab.a, "198.51.100.0/24"),
        "",
        "the main table"
    );
}

/// Two routers of a provider: bgpfcd in A, whose VRF `red` has the customer in C (BIRD, AS
/// 65001, 198.51.100.0/24), and FRR in B, whose VRF `red` has 203.0.113.0/24 on an interface.
struct Provider {
    lab: Lab,
    c: String,
    _ce: Bird,
}

impl Provider {
    /// `None` if the kernel has no VRFs.
    fn new(tag: &str, subnet: u8) -> Option<Provider> {
        let (lab, c) = lab(tag, subnet)?;
        // The link to B is the provider's.
        let link = lab.a_link();
        let _ = [
            sh(
                &lab,
                &lab.a,
                &format!("ip link set {link} nomaster; ip -4 addr flush dev {link}"),
            ),
            sh(
                &lab,
                &lab.a,
                "ip link set blue down; ip link del red; ip link del blue",
            ),
            sh(
                &lab,
                &lab.a,
                "ip link add red type vrf table 101; ip link set red up",
            ),
        ];
        let customer = lab.a2_link();
        for command in [
            format!("ip link set {customer} master red; ip addr add 10.1.0.1/24 dev {customer}"),
            format!("ip addr add {}/24 dev {link}", lab.a_addr),
            "ip addr add 10.9.0.1/32 dev lo".to_owned(),
            format!("ip route add 10.9.0.2/32 via {}", lab.b_addr),
            "sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1".to_owned(),
        ] {
            let _ = sh(&lab, &lab.a, &command);
        }
        let link = lab.b_link();
        for command in [
            format!(
                "ip -4 addr flush dev {link}; ip addr add {}/24 dev {link}",
                lab.b_addr
            ),
            "ip addr add 10.9.0.2/32 dev lo".to_owned(),
            "ip link add red type vrf table 101; ip link set red up".to_owned(),
            "ip link add customer type dummy; ip link set customer master red up".to_owned(),
            "ip addr add 203.0.113.1/24 dev customer".to_owned(),
            "ip addr add 2001:db8:c::1/64 dev customer nodad".to_owned(),
            "sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1".to_owned(),
        ] {
            let _ = sh(&lab, &lab.b, &command);
        }
        let _ = sh(&lab, &c, "ip addr add 198.51.100.1/32 dev lo");
        let ce = Bird::start(
            &lab,
            &c,
            "router id 10.1.0.2; protocol device { } protocol kernel { ipv4 { export filter {
                 krt_prefsrc = 198.51.100.1; accept; }; }; }
             protocol static { ipv4; route 198.51.100.0/24 blackhole; }
             protocol bgp pe { local 10.1.0.2 as 65001; neighbor 10.1.0.1 as 65000;
                 ipv4 { import all; export where source = RTS_STATIC; }; }",
        );
        Some(Provider { lab, c, _ce: ce })
    }

    /// As LDP would have it, each reaches the other through a label, which the other takes off.
    /// Whether the kernel can.
    fn has_labels(&self) -> bool {
        let lab = &self.lab;
        let _ = sh(lab, &lab.a, "modprobe -a mpls_router mpls_iptunnel");
        for (ns, link, label, to, via) in [
            (&lab.a, lab.a_link(), 17, "10.9.0.2", lab.b_addr),
            (&lab.b, lab.b_link(), 16, "", lab.a_addr),
        ] {
            let on = format!(
                "sysctl -w net.mpls.platform_labels=50000 net.mpls.conf.{link}.input=1 \
                 net.mpls.conf.lo.input=1"
            );
            let done = sh(lab, ns, &on);
            if !done.contains("50000") {
                println!("skipped: this kernel has no MPLS: {done}");
                return false;
            }
            let _ = sh(lab, ns, &format!("ip -M route add {} dev lo", 33 - label));
            if !to.is_empty() {
                let route = format!("ip route replace {to}/32 encap mpls {label} via {via}");
                assert_eq!(sh(lab, ns, &route), "");
            }
        }
        true
    }

    fn bgpfcd(&self, vpn: &str, neighbor: &str, local: &str) -> Bgpfcd {
        let config = format!(
            "router-id 10.9.0.1; local-as 65000; fib {{ mode install; }}
             vrf red {{ rd 65000:1; import-target 65000:100; export-target 65000:100; {vpn} }}
             neighbor 10.1.0.2 {{ remote-as 65001; import ANY; export ANY; }}
             neighbor {neighbor} {{ remote-as 65000; local-address {local};
                 families ipv4-vpn ipv6-vpn route-target; import ANY; export ANY; }}"
        );
        Bgpfcd::start(&self.lab, "pe", &config)
    }

    /// FRR's `bgpd`, with `neighbor` in the families of VPNs, and more for all and the VRF.
    fn frr(&self, neighbor: &str, zebra: &str, all: &str, vrf: &str) -> Frr {
        let bgpd = format!(
            "router bgp 65000\n bgp router-id 10.9.0.2\n no bgp default ipv4-unicast\n \
             neighbor {neighbor} remote-as 65000\n neighbor {neighbor} timers connect 2\n{all} \
             address-family ipv4 vpn\n  neighbor {neighbor} activate\n exit-address-family\n \
             address-family ipv6 vpn\n  neighbor {neighbor} activate\n exit-address-family\n!\n\
             router bgp 65000 vrf red\n bgp router-id 10.9.0.2\n \
             address-family ipv4 unicast\n  redistribute connected\n{vrf}  \
             rd vpn export 65000:2\n  rt vpn both 65000:100\n  export vpn\n  import vpn\n \
             exit-address-family\n \
             address-family ipv6 unicast\n  redistribute connected\n{vrf}  \
             rd vpn export 65000:2\n  rt vpn both 65000:100\n  export vpn\n  import vpn\n \
             exit-address-family\n"
        );
        Frr::start(
            &self.lab,
            &self.lab.b,
            &[("zebra", zebra), ("staticd", zebra), ("bgpd", &bgpd)],
        )
    }

    /// Wait until each has the other's routes, with `encap` in ours, and the customers reach
    /// each other; those for IPv6 as well with `v6`.
    fn works(&self, pe: &Bgpfcd, frr: &Frr, encap: &str, v6: bool) {
        let lab = &self.lab;
        let state = || {
            let mut all = vec![pe.daemon.log_text(), pe.show("show nexthops")];
            for command in [
                "show bgp ipv4 vpn",
                "show bgp vrf red ipv4 unicast 198.51.100.0/24",
            ] {
                all.push(frr.vtysh(lab, "bgpd", command));
            }
            all.push(frr.vtysh(lab, "zebra", "show ip route vrf red"));
            for ns in [&lab.a, &lab.b] {
                let tables = "ip route; ip -6 route; ip -M route; ip route show table 101; \
                              ip -6 route show table 101";
                all.push(sh(lab, ns, tables));
            }
            all.join("\n")
        };
        let ours = |family: &str| sh(lab, &lab.a, &format!("ip {family} route show table 101"));
        let theirs = || sh(lab, &lab.b, "ip route show table 101");
        let there =
            || ours("-4").contains("203.0.113.0/24") && theirs().contains("198.51.100.0/24");
        assert!(wait_for(WAIT, there), "{}", state());
        assert!(ours("-4").contains(encap), "{}", state());
        assert!(
            !v6 || wait_for(WAIT, || ours("-6").contains("2001:db8:c::/64")),
            "{}",
            state()
        );
        let reached = || reaches(lab, &self.c, "203.0.113.1", "198.51.100.1");
        assert!(wait_for(WAIT, reached), "{}", state());
    }
}

/// RFC 4364 with a label for each VRF, over a link of two routers.
#[test]
#[ignore = "needs root, network namespaces, BIRD, FRR and a kernel with VRFs and MPLS"]
fn a_vpn_over_mpls_with_frr() {
    let Some(p) = Provider::new("vm", 55) else {
        return;
    };
    let lab = &p.lab;
    if !p.has_labels() {
        return;
    }
    // The VRF's bgpfcd knows only one in the default VRF, which reflects for it, and for those
    // of other VRFs. It says which routes it wants.
    let hub = Bgpfcd::start(
        lab,
        "hub",
        "router-id 10.9.0.9; local-as 65000;
         neighbor 127.0.0.11 { remote-as 65000; route-reflector-client yes; passive yes;
             families ipv4-vpn ipv6-vpn route-target; import ANY; export ANY; }
         neighbor 10.9.0.2 { remote-as 65000; local-address 10.9.0.1;
             families ipv4-vpn ipv6-vpn; import ANY; export ANY; }",
    );
    let pe = p.bgpfcd("label 1000; next-hop 10.9.0.1;", "127.0.0.1", "127.0.0.11");
    assert!(
        wait_for(WAIT, || hub.is_up("127.0.0.11")),
        "{}",
        hub.daemon.log_text()
    );
    let to_us = format!("ip route 10.9.0.1/32 {} label 16\n", lab.a_addr);
    let source = " neighbor 10.9.0.1 update-source 10.9.0.2\n";
    let frr = p.frr("10.9.0.1", &to_us, source, "  label vpn export 2000\n");
    p.works(&pe, &frr, "encap mpls  17/2000", true);
    let wanted = hub.show("show routes route-target");
    assert!(wanted.contains("65000:100"), "{wanted}");
    let routes = pe.show("show routes");
    assert!(routes.contains("label 2000"), "{routes}");
}

/// The provider edge of [`Provider`] in BIRD's language, with one more VRF that takes the
/// routes of the first; with IPv6 too if `v6`, which goes to a neighbor over IPv4 with bgpfcd alone.
fn in_birds_language(lab: &Lab, v6: bool) -> String {
    let (more, channel) = if v6 {
        (
            "vpn6 table vpns6; ipv6 table red6;
             protocol kernel kred6 { vrf \"red\"; kernel table 101;
                 ipv6 { table red6; export where source != RTS_DEVICE; }; }
             protocol direct dred6 { vrf \"red\"; ipv6 { table red6; }; }
             protocol l3vpn vred6 { vrf \"red\"; ipv6 { table red6; }; vpn6; mpls;
                 rd 65000:1; route target (rt, 65000, 100); }",
            "vpn6 mpls { table vpns6; import all; export all; next hop self; };",
        )
    } else {
        ("", "")
    };
    format!(
        "router id 10.9.0.1;
         mpls domain labels {{ label range core {{ start 5000; length 100; }};
             label range far {{ start 6000; length 100; }}; }};
         mpls table mtab; vpn4 table vpns; ipv4 table red4; ipv4 table blue4;
         protocol device {{ }}
         protocol kernel {{ ipv4 {{ export where source = RTS_STATIC; }}; }}
         protocol kernel km {{ mpls {{ export all; }}; }}
         protocol kernel kred {{ vrf \"red\"; kernel table 101;
             ipv4 {{ table red4; export where source != RTS_DEVICE; }}; }}
         protocol kernel kblue {{ vrf \"blue\"; kernel table 102;
             ipv4 {{ table blue4; export where source != RTS_DEVICE; }}; }}
         protocol static way {{ ipv4; route 10.9.0.2/32 via {} mpls 17; }}
         protocol static sred {{ vrf \"red\"; ipv4 {{ table red4; }};
             route 192.0.2.0/24 via 10.1.0.2; }}
         protocol direct dred {{ vrf \"red\"; ipv4 {{ table red4; }}; }}
         protocol direct dblue {{ vrf \"blue\"; ipv4 {{ table blue4; }}; }}
         protocol bgp ce {{ vrf \"red\"; local 10.1.0.1 as 65000; neighbor 10.1.0.2 as 65001;
             ipv4 {{ table red4; import all; export all; }}; }}
         protocol l3vpn vred {{ vrf \"red\"; ipv4 {{ table red4; }}; vpn4 {{ table vpns; }};
             mpls {{ label policy vrf; }}; rd 65000:1; route target (rt, 65000, 100); }}
         protocol l3vpn vblue {{ vrf \"blue\"; ipv4 {{ table blue4; }}; vpn4 {{ table vpns; }};
             mpls {{ label range far; }}; rd 65000:3; import target [(rt, 65000, 100), (rt, 65000, 101)];
             export target (rt, 65000, 101); }}
         {more}
         protocol bgp other {{ local 10.9.0.1 as 65000; neighbor 10.9.0.2 as 65000;
             connect delay time 1; connect retry time 2;
             vpn4 mpls {{ table vpns; import all; export all; next hop self; }}; {channel}
             mpls {{ label policy aggregate; label range core; }}; }}",
        lab.b_addr
    )
}

/// What of a provider edge is to be the same whoever is one.
#[derive(Debug)]
struct Seen {
    /// The kernel's tables, there and at the other router.
    kernel: Vec<String>,
    /// What the other router was told.
    told: Vec<String>,
    /// What `birdc` answers.
    said: Vec<(&'static str, Vec<String>)>,
}

impl Seen {
    /// The lines that are not the same in both, those of this one with `-`.
    fn differs(&self, other: &Seen) -> Vec<(&'static str, Vec<String>)> {
        let mut all = vec![
            ("the kernel", &self.kernel, &other.kernel),
            ("the other router", &self.told, &other.told),
        ];
        let said = self.said.iter().zip(&other.said);
        all.extend(said.map(|((command, a), (_, b))| (*command, a, b)));
        all.retain(|(_, a, b)| a != b);
        let only = |a: &[String], b: &[String], sign: &str| -> Vec<String> {
            let only = a.iter().filter(|l| !b.contains(l));
            only.map(|l| format!("{sign} {l}")).collect()
        };
        all.into_iter()
            .map(|(what, a, b)| (what, [only(a, b, "-"), only(b, a, "+")].concat()))
            .collect()
    }
}

/// The lines of `text` in order, without what no two runs have alike.
fn lines(text: &str) -> Vec<String> {
    let is_time = |w: &str| w.contains(':') && w.starts_with(|c: char| c.is_ascii_digit());
    let is_clock = |w: &str| is_time(w) && w.trim_end_matches(']').split(['.', ':']).count() >= 3;
    let line = |l: &str| {
        // FRR's groups of next hops have numbers that go up.
        let l = match l.split_once(" nhid ") {
            Some((to, rest)) => {
                to.to_owned() + rest.trim_start_matches(|c: char| c.is_ascii_digit())
            }
            None => l.to_owned(),
        };
        let words = l.split(' ').map(|w| if is_clock(w) { "TIME" } else { w });
        words.collect::<Vec<_>>().join(" ").trim_end().to_owned()
    };
    let changes = ["ready", "Internal route handling", "BGP table version"];
    let passes = |l: &&str| !changes.iter().any(|c| l.contains(c));
    let mut all: Vec<String> = text.lines().filter(passes).map(line).collect();
    all.sort();
    all
}

/// A provider edge with two VRFs, one file for BIRD and for bgpfcd: the customers reach each
/// other through FRR, and the kernel, FRR and `birdc` see the same of both.
#[test]
#[ignore = "needs root, network namespaces, BIRD, FRR and a kernel with VRFs and MPLS"]
fn a_provider_edge_in_birds_language() {
    let Some(p) = Provider::new("vb", 243) else {
        return;
    };
    let lab = &p.lab;
    if !p.has_labels() {
        return;
    }
    let _ = sh(
        lab,
        &lab.a,
        "ip link add blue type vrf table 102; ip link set blue up;
         ip link add office type dummy; ip link set office master blue up;
         ip addr add 10.3.0.1/24 dev office",
    );
    let to_us = format!("ip route 10.9.0.1/32 {} label 16\n", lab.a_addr);
    let source = " neighbor 10.9.0.1 update-source 10.9.0.2\n";
    let frr = p.frr("10.9.0.1", &to_us, source, "  label vpn export 2000\n");
    let file = lab.dir.join("edge.conf");
    let ours = lab.dir.join("bird");
    std::os::unix::fs::symlink(bgpfcd_path(), &ours).expect("link");
    // BIRD 2 has other words for much of what it says.
    let version = Command::new("bird")
        .arg("--version")
        .output()
        .expect("bird");
    let is_new = String::from_utf8_lossy(&version.stderr).contains("version 3");
    let run = |program: &str, tag: &str, v6: bool| {
        fs::write(&file, in_birds_language(lab, v6)).expect("config");
        let socket = lab.dir.join(format!("{tag}.ctl"));
        let mut cmd = lab.exec(&lab.a, program);
        cmd.arg("-f").arg("-c").arg(&file).arg("-s").arg(&socket);
        let daemon = Daemon::start(cmd, lab.dir.join(format!("{tag}.log")));
        let edge = Bgpfcd { daemon, socket };
        p.works(&edge, &frr, "encap mpls  17/2000", v6);
        let ask = |command: &str| {
            let words = command.split(' ');
            let out = Command::new("birdc")
                .arg("-s")
                .arg(&edge.socket)
                .args(words)
                .output();
            String::from_utf8_lossy(&out.expect("birdc").stdout).into_owned()
        };
        let see = || {
            let tables = "ip -M route; ip route show table 101; ip route show table 102; \
                          ip -6 route show table 101 proto bird";
            let commands = [
                "show route table vpns all",
                "show route table red4 all",
                "show route table blue4 all",
                "show route table mtab all",
                "show route table vpns 65000:1 192.0.2.0/24",
                "show route table vpns where net.rd = 65000:3",
                "show mpls ranges",
                "show protocols",
            ];
            let commands = commands.iter().filter(|_| is_new);
            Seen {
                kernel: [&lab.a, &lab.b]
                    .map(|ns| lines(&sh(lab, ns, tables)))
                    .concat(),
                told: ["ipv4", "ipv6"]
                    .map(|v| lines(&frr.vtysh(lab, "bgpd", &format!("show bgp {v} vpn"))))
                    .concat(),
                said: commands.map(|c| (*c, lines(&ask(c)))).collect(),
            }
        };
        // Until nothing more comes.
        let mut last = see();
        let settled = wait_for(WAIT, || {
            std::thread::sleep(Duration::from_secs(3));
            let now = see();
            let is_same =
                (&now.kernel, &now.told, &now.said) == (&last.kernel, &last.told, &last.said);
            last = now;
            is_same
        });
        assert!(settled, "{last:?}");
        let mut edge = edge;
        assert!(edge.daemon.terminate(Duration::from_secs(20)), "it goes on");
        let left = sh(
            lab,
            &lab.a,
            "ip -M route show proto bird; ip route show table 101 proto bird",
        );
        assert_eq!(left, "", "{tag} took its routes away");
        last
    };
    let ours = ours.to_str().expect("path");
    let theirs = run("bird", "theirs", false);
    let its = run(ours, "ours", false);
    let differs = theirs.differs(&its);
    assert!(differs.is_empty(), "{differs:#?}");
    // RFC 4659 §3.2.1.2: IPv6 as well over the same session.
    let _ = run(ours, "both", true);
}

/// Whether the kernel can send packets to a SID.
fn has_srv6(lab: &Lab) -> bool {
    let route = "2001:db8:ffff::/48 encap seg6 mode encap segs 2001:db8::1 dev lo";
    let done = sh(lab, &lab.a, &format!("ip -6 route add {route}"));
    if !done.is_empty() {
        println!("skipped: this kernel has no SRv6: {done}");
        return false;
    }
    let _ = sh(lab, &lab.a, "ip -6 route del 2001:db8:ffff::/48");
    true
}

/// RFC 9252: the same, with a SID for each VRF.
#[test]
#[ignore = "needs root, network namespaces, BIRD, FRR and a kernel with VRFs and SRv6"]
fn a_vpn_over_srv6_with_frr() {
    let Some(p) = Provider::new("vs", 56) else {
        return;
    };
    let lab = &p.lab;
    if !lab.add_ipv6() {
        println!("skipped: this kernel has no IPv6");
        return;
    }
    if !has_srv6(lab) {
        return;
    }
    for (ns, link, n, peer) in [(&lab.a, lab.a_link(), 1, 2), (&lab.b, lab.b_link(), 2, 1)] {
        for command in [
            format!("ip addr add 2001:db8:fe::{n}/64 dev {link} nodad"),
            format!("ip addr add 2001:db8:{n}::1/128 dev lo nodad"),
            format!("ip -6 route add 2001:db8:{peer}::/48 via 2001:db8:fe::{peer}"),
            format!(
                "sysctl -qw net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.{link}.seg6_enabled=1 \
                 net.vrf.strict_mode=1"
            ),
            // Where this is another, the kernel drops what comes to the SID.
            "sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.red.rp_filter=0".to_owned(),
        ] {
            let _ = sh(lab, ns, &command);
        }
    }
    let ours = "sid 2001:db8:1:100::; next-hop 2001:db8:1::1;";
    let pe = p.bgpfcd(ours, "2001:db8:2::1", "2001:db8:1::1");
    let zebra = "segment-routing\n srv6\n  locators\n   locator main\n    \
                 prefix 2001:db8:2:2::/64\n   exit\n  exit\n exit\nexit\n";
    let all = " neighbor 2001:db8:1::1 update-source 2001:db8:2::1\n \
               neighbor 2001:db8:1::1 capability extended-nexthop\n \
               segment-routing srv6\n  locator main\n exit\n";
    let frr = p.frr("2001:db8:1::1", zebra, all, "  sid vpn export auto\n");
    p.works(
        &pe,
        &frr,
        "encap seg6 mode encap segs 1 [ 2001:db8:2:2",
        true,
    );
}

/// RFC 9252 §5.4: IPv6 in the default VRF, between two bgpfcd, each with a SID that goes with
/// its routes and that the other sends the packets for them to: from a host behind one to one behind the other.
#[test]
#[ignore = "needs root, network namespaces and a kernel with SRv6"]
fn ipv6_over_srv6() {
    let lab = Lab::new("s6", 61);
    if !lab.add_ipv6() {
        println!("skipped: this kernel has no IPv6");
        return;
    }
    if !has_srv6(&lab) {
        return;
    }
    for (ns, link, n, peer) in [(&lab.a, lab.a_link(), 1, 2), (&lab.b, lab.b_link(), 2, 1)] {
        // From outside, where the namespaces are.
        let behind = format!(
            "ip netns add {ns}-host && ip -n {ns} link add host type veth peer name eth \
             netns {ns}-host && ip -n {ns} addr add 2001:db8:a{n}::1/64 dev host nodad && \
             ip -n {ns} link set host up && ip -n {ns}-host link set lo up && \
             ip -n {ns}-host addr add 2001:db8:a{n}::2/64 dev eth nodad && \
             ip -n {ns}-host link set eth up && \
             ip -n {ns}-host -6 route add default via 2001:db8:a{n}::1"
        );
        let done = Command::new("sh").args(["-c", &behind]).status();
        assert!(done.is_ok_and(|s| s.success()), "{behind}");
        for command in [
            format!("ip addr add 2001:db8:fe::{n}/64 dev {link} nodad"),
            format!("ip addr add 2001:db8:{n}::1/128 dev lo nodad"),
            format!("ip -6 route add 2001:db8:{peer}::/48 via 2001:db8:fe::{peer}"),
            "ip link add dum0 type dummy; ip link set dum0 up".to_owned(),
            format!(
                "sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv6.conf.all.seg6_enabled=1 \
                 net.ipv6.conf.{link}.seg6_enabled=1"
            ),
        ] {
            assert_eq!(sh(&lab, ns, &command), "", "{command}");
        }
    }
    let start = |ns: &str, n: u8, peer: u8| {
        let config = format!(
            "router-id 10.9.0.{n}; local-as 65000; fib {{ mode install; }}
             srv6 {{ sid 2001:db8:{n}:200:: interface dum0; }}
             originate {{ 2001:db8:a{n}::/48; }}
             neighbor 2001:db8:{peer}::1 {{ remote-as 65000; local-address 2001:db8:{n}::1;
                 families ipv6-unicast; import ANY; export ANY; }}"
        );
        Bgpfcd::start_in(&lab, ns, &format!("r{n}"), &config)
    };
    let (a, b) = (start(&lab.a, 1, 2), start(&lab.b, 2, 1));
    let state = || {
        let mut all = vec![
            a.daemon.log_text(),
            b.daemon.log_text(),
            a.show("show routes"),
        ];
        all.extend([&lab.a, &lab.b].map(|ns| sh(&lab, ns, "ip -6 route")));
        all.join("\n")
    };
    let to_b = || kernel_route(&lab, &lab.a, "2001:db8:a2::/48");
    let there = || to_b().contains("encap seg6 mode encap segs 1 [ 2001:db8:2:200:: ]");
    assert!(wait_for(WAIT, there), "{}", state());
    let own = sh(&lab, &lab.b, "ip -6 route show 2001:db8:2:200::");
    assert!(own.contains("action End.DT6"), "{own}");
    let host = |ns: &str| format!("{ns}-host");
    let reached = || reaches(&lab, &host(&lab.a), "2001:db8:a2::2", "2001:db8:a1::2");
    assert!(wait_for(WAIT, reached), "{}", state());
    // The way to the SID goes: the route waits.
    let _ = sh(&lab, &lab.a, "ip -6 route del 2001:db8:2::/48");
    assert!(wait_for(WAIT, || to_b().is_empty()), "{}", state());
    // B stops, and its SID leads nowhere.
    let mut b = b;
    assert!(b.daemon.terminate(WAIT));
    let left = sh(&lab, &lab.b, "ip -6 route show 2001:db8:2:200::");
    assert_eq!(left, "");
    for ns in [&lab.a, &lab.b] {
        let _ = Command::new("ip")
            .args(["netns", "del", &host(ns)])
            .status();
    }
}

/// A lab with a fourth namespace, D, behind B, which has 203.0.113.1, as C has 198.51.100.1;
/// `None` if the kernel has no MPLS.
fn line(tag: &str, subnet: u8) -> Option<(Lab, String, String)> {
    let mut lab = Lab::new(tag, subnet);
    let c = lab.add_c();
    let _ = sh(&lab, &lab.a, "modprobe -a mpls_router mpls_iptunnel");
    let link_c = lab.a2_link().replace("a2", "c");
    for (ns, links) in [
        (&lab.a, vec![lab.a_link(), lab.a2_link()]),
        (&lab.b, vec![lab.b_link()]),
        (&c, vec![link_c]),
    ] {
        let mut on = "sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
                      net.mpls.platform_labels=50000"
            .to_owned();
        for link in links {
            on = format!("{on} net.mpls.conf.{link}.input=1");
        }
        let done = sh(&lab, ns, &on);
        if !done.contains("50000") {
            println!("skipped: this kernel has no MPLS: {done}");
            return None;
        }
    }
    // D is behind B, and goes with it.
    let d = lab.b.replace("-b", "-d");
    for command in [
        format!("ip netns add {d}"),
        format!(
            "ip -n {b} link add tod type veth peer name tob netns {d}",
            b = lab.b
        ),
        format!("ip -n {b} addr add 10.97.57.1/24 dev tod", b = lab.b),
        format!("ip -n {b} link set tod up", b = lab.b),
        format!("ip -n {d} addr add 10.97.57.2/24 dev tob; ip -n {d} link set tob up"),
        format!("ip -n {d} link set lo up; ip -n {d} addr add 203.0.113.1/32 dev lo"),
        format!("ip -n {d} route add default via 10.97.57.1"),
        format!(
            "ip -n {b} addr add 2001:db8:b::1/128 dev lo nodad",
            b = lab.b
        ),
    ] {
        let done = Command::new("sh").args(["-c", &command]).status();
        assert!(done.is_ok_and(|s| s.success()), "{command}");
    }
    let _ = sh(&lab, &lab.a, "ip addr add 2001:db8:a::1/128 dev lo nodad");
    let _ = sh(&lab, &c, "ip addr add 198.51.100.1/32 dev lo");
    Some((lab, c, d))
}

/// Labeled unicast (RFC 8277) from D (BIRD, without labels) through B and A (bgpfcd, with
/// labels of their own) to C (FRR), each an AS: A has one label for another, B takes it off.
/// And 6PE (RFC 4798): IPv6 between A and B, whose link has IPv4 alone.
#[test]
#[ignore = "needs root, network namespaces, BIRD, FRR and a kernel with MPLS"]
fn labels_of_our_own_with_frr() {
    let Some((lab, c, d)) = line("lu", 57) else {
        return;
    };
    let _bird = Bird::start(
        &lab,
        &d,
        "router id 10.97.57.2; protocol device { }
         protocol static { ipv4; route 203.0.113.0/24 blackhole; }
         protocol bgp b { local as 65003; neighbor 10.97.57.1 as 65001;
             ipv4 { import all; export all; }; }",
    );
    let (a_addr, b_addr, a2, c_addr) = (lab.a_addr, lab.b_addr, lab.a2_addr, lab.c_addr);
    let b = Bgpfcd::start_in(
        &lab,
        &lab.b,
        "b",
        &format!(
            "router-id 10.0.0.2; local-as 65001; fib {{ mode install; }}
             mpls {{ labels 2000 2099; }}
             originate {{ 2001:db8:b::/48; }}
             neighbor 10.97.57.2 {{ remote-as 65003; import ANY; export ANY; }}
             neighbor {a_addr} {{ remote-as 65000; families ipv4-labeled ipv6-labeled;
                 import ANY; export ANY; }}"
        ),
    );
    let a = Bgpfcd::start(
        &lab,
        "a",
        &format!(
            "router-id 10.0.0.1; local-as 65000; fib {{ mode install; }}
             mpls {{ labels 1000 1099; }}
             originate {{ 2001:db8:a::/48; }}
             neighbor {b_addr} {{ remote-as 65001; families ipv4-labeled ipv6-labeled;
                 import ANY; export ANY; }}
             neighbor {c_addr} {{ remote-as 65002; families ipv4-labeled;
                 import ANY; export ANY; }}"
        ),
    );
    let source = "route-map SOURCE permit 10\n set src 198.51.100.1\nexit\n\
                  ip protocol bgp route-map SOURCE\n";
    let bgpd = format!(
        "router bgp 65002\n no bgp ebgp-requires-policy\n no bgp default ipv4-unicast\n \
         neighbor {a2} remote-as 65000\n neighbor {a2} timers connect 2\n \
         address-family ipv4 unicast\n  network 198.51.100.1/32\n \
         exit-address-family\n address-family ipv4 labeled-unicast\n  \
         neighbor {a2} activate\n exit-address-family\n"
    );
    let frr = Frr::start(&lab, &c, &[("zebra", source), ("bgpd", &bgpd)]);
    let state = || {
        let mut all = vec![a.daemon.log_text(), b.daemon.log_text()];
        all.push(frr.vtysh(&lab, "bgpd", "show bgp ipv4 labeled-unicast"));
        for ns in [&lab.a, &lab.b, &c] {
            all.push(sh(&lab, ns, "ip route; ip -6 route; ip -M route"));
        }
        all.join("\n")
    };
    let reached = || reaches(&lab, &c, "203.0.113.1", "198.51.100.1");
    assert!(wait_for(WAIT, reached), "{}", state());
    // A's label is for B's, and B's for none.
    let of = |ns: &str| sh(&lab, ns, "ip -M route");
    assert!(of(&lab.a).contains("as to 20"), "{}", state());
    let for_none = "0 via inet 10.97.57.2 dev tod";
    assert!(of(&lab.b).contains(for_none), "{}", state());
    assert!(
        kernel_route(&lab, &c, "203.0.113.0/24").contains("encap mpls  10"),
        "{}",
        state()
    );
    let six = || kernel_route(&lab, &lab.a, "2001:db8:b::/48").contains("encap mpls  2 ");
    assert!(wait_for(WAIT, six), "{}", state());
    let reached = || reaches(&lab, &lab.a, "2001:db8:b::1", "2001:db8:a::1");
    assert!(wait_for(WAIT, reached), "{}", state());
    let _ = Command::new("ip").args(["netns", "del", &d]).status();
}

/// RFC 8669: a prefix has the label of its index in each router's own block, whoever gave it the
/// index: FRR, and bgpfcd.
#[test]
#[ignore = "needs root, FRR and MPLS in the kernel"]
fn prefix_sids_with_frr() {
    let Some((lab, c, d)) = line("ps", 60) else {
        return;
    };
    let (a_addr, b_addr, a2, c_addr) = (lab.a_addr, lab.b_addr, lab.a2_addr, lab.c_addr);
    let _ = sh(&lab, &lab.b, "ip addr add 203.0.113.1/32 dev lo");
    let b = Bgpfcd::start_in(
        &lab,
        &lab.b,
        "b",
        &format!(
            "router-id 10.0.0.2; local-as 65001; fib {{ mode install; }}
             mpls {{ labels 2000 2099; srgb 20000 20099; }}
             originate {{ 203.0.113.1/32 {{ label-index 7; }} }}
             neighbor {a_addr} {{ remote-as 65000; families ipv4-labeled; segment-routing yes;
                 import ANY; export ANY; }}"
        ),
    );
    let a = Bgpfcd::start(
        &lab,
        "a",
        &format!(
            "router-id 10.0.0.1; local-as 65000; fib {{ mode install; }}
             mpls {{ labels 1000 1099; srgb 30000 30099; }}
             neighbor {b_addr} {{ remote-as 65001; families ipv4-labeled; segment-routing yes;
                 import ANY; export ANY; }}
             neighbor {c_addr} {{ remote-as 65002; families ipv4-labeled; segment-routing yes;
                 import ANY; export ANY; }}"
        ),
    );
    let source = "mpls label global-block 16000 23999\n\
                  route-map SOURCE permit 10\n set src 198.51.100.1\nexit\n\
                  ip protocol bgp route-map SOURCE\n";
    let bgpd = format!(
        "router bgp 65002\n no bgp ebgp-requires-policy\n no bgp default ipv4-unicast\n \
         neighbor {a2} remote-as 65000\n neighbor {a2} timers connect 2\n \
         address-family ipv4 unicast\n  network 198.51.100.1/32 label-index 11\n \
         exit-address-family\n address-family ipv4 labeled-unicast\n  \
         neighbor {a2} activate\n exit-address-family\n"
    );
    let frr = Frr::start(&lab, &c, &[("zebra", source), ("bgpd", &bgpd)]);
    let vtysh = |what: &str| frr.vtysh(&lab, "bgpd", what);
    let state = || {
        let mut all = vec![a.daemon.log_text(), b.daemon.log_text()];
        all.push(vtysh("show bgp ipv4 labeled-unicast 203.0.113.1/32"));
        all.push(vtysh("show bgp ipv4 labeled-unicast 198.51.100.1/32"));
        for ns in [&lab.a, &lab.b, &c] {
            all.push(sh(&lab, ns, "ip route; ip -M route"));
        }
        all.join("\n")
    };
    // FRR has the index of bgpfcd's prefix, and a label of its own block for it.
    let seen = || {
        let said = vtysh("show bgp ipv4 labeled-unicast 203.0.113.1/32");
        said.contains("Label Index: 7") && said.contains("30007")
    };
    assert!(wait_for(WAIT, seen), "{}", state());
    // B sends to FRR's prefix with A's label for index 11, which A takes off.
    let to_frr = || kernel_route(&lab, &lab.b, "198.51.100.1").contains("encap mpls  30011");
    assert!(wait_for(WAIT, to_frr), "{}", state());
    let labels = sh(&lab, &lab.a, "ip -M route");
    for label in ["30007 via inet", "30011 via inet"] {
        assert!(labels.contains(label), "{label}: {}", state());
    }
    let reached = || reaches(&lab, &c, "203.0.113.1", "198.51.100.1");
    assert!(wait_for(WAIT, reached), "{}", state());
    let _ = Command::new("ip").args(["netns", "del", &d]).status();
}
