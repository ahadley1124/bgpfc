//! VRFs (`docs/config.md`, "VRF") with neighbors that share their addresses. Every test is
//! `#[ignore]`: needs root, `iproute2`, BIRD, FRR and a kernel with VRFs (`docs/lab.md`),
//! and says so and passes without.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use interop::igp::{Bird, kernel_route, sh};
use interop::{Daemon, Lab, bgpfcctl, bgpfcd_path, wait_for};

const WAIT: Duration = Duration::from_secs(90);

/// A bgpfcd called `name` in A, with a configuration of its own.
struct Bgpfcd {
    daemon: Daemon,
    socket: PathBuf,
}

impl Bgpfcd {
    fn start(lab: &Lab, name: &str, config: &str) -> Bgpfcd {
        let file = |end: &str| lab.dir.join(format!("{name}{end}"));
        let socket = file(".sock");
        let text = format!(
            "log {{ level debug; }} control {{ socket \"{}\"; }}
             policy ANY {{ term all {{ action accept; }} }} {config}",
            socket.display()
        );
        fs::write(file(".conf"), text).expect("config");
        let mut cmd: Command = lab.exec(&lab.a, bgpfcd_path().to_str().expect("path"));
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
            &format!("ip addr flush dev {link}; ip link set {link} master {vrf}"),
        );
        at(&lab.a, &format!("ip addr add 10.1.0.1/24 dev {link}"));
    }
    for (ns, link) in [(&lab.b, lab.b_link()), (&c, blue.replace("a2", "c"))] {
        at(
            ns,
            &format!("ip addr flush dev {link}; ip addr add 10.1.0.2/24 dev {link}"),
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
