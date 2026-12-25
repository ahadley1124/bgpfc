//! `bgpfc-igpd` with other routers (`docs/igp.md`): BIRD's OSPF on a network and FRR's
//! `ospfd` on a link of two, each with routes of its own. Every test is `#[ignore]`: needs
//! root, `iproute2`, BIRD and FRR, and those of version 3 a kernel with IPv6.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use interop::{Daemon, Igpd, Lab, bgpfcctl, wait_for};

const WAIT: Duration = Duration::from_secs(60);

/// Run a shell command in namespace `ns`; what it says.
fn sh(lab: &Lab, ns: &str, command: &str) -> String {
    let out = lab
        .exec(ns, "sh")
        .args(["-c", command])
        .output()
        .expect("sh");
    let said = [out.stdout, out.stderr].concat();
    String::from_utf8_lossy(&said).into_owned()
}

/// BIRD with nothing but `config`.
struct Bird {
    _daemon: Daemon,
    socket: PathBuf,
}

impl Bird {
    fn start(lab: &Lab, ns: &str, config: &str) -> Bird {
        let path = |end: &str| lab.dir.join(format!("bird-{ns}.{end}"));
        fs::write(path("conf"), config).expect("bird config");
        let mut cmd = lab.exec(ns, "bird");
        cmd.args(["-f", "-c", path("conf").to_str().expect("path")]);
        cmd.args(["-s", path("ctl").to_str().expect("path")]);
        cmd.args(["-P", path("pid").to_str().expect("path")]);
        Bird {
            _daemon: Daemon::start(cmd, path("log")),
            socket: path("ctl"),
        }
    }

    fn show(&self, words: &str) -> String {
        let mut cmd = Command::new("birdc");
        cmd.arg("-s").arg(&self.socket).arg("show");
        let out = cmd.args(words.split_whitespace()).output().expect("birdc");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

/// `zebra` and FRR's `ospfd` or `ospf6d`, each with its lines of `config`.
struct Frr {
    _daemons: Vec<Daemon>,
    dir: PathBuf,
    ns: String,
}

impl Frr {
    fn start(lab: &Lab, ns: &str, config: &[(&str, &str)]) -> Frr {
        let dir = lab.dir.join(format!("frr-{ns}"));
        fs::create_dir_all(&dir).expect("frr dir");
        for (name, lines) in config {
            let text = format!("hostname frr\nlog stdout\n{lines}\n");
            fs::write(dir.join(format!("{name}.conf")), text).expect("frr config");
        }
        let _ = Command::new("chown")
            .args(["-R", "frr:frr", dir.to_str().expect("path")])
            .status();
        let daemons = config.iter().map(|(name, _)| {
            let path = |file: String| dir.join(file).to_str().expect("path").to_owned();
            let mut cmd = lab.exec(ns, &format!("/usr/lib/frr/{name}"));
            cmd.args(["-z", &path("zserv.api".to_owned())]);
            cmd.args(["-f", &path(format!("{name}.conf"))]);
            cmd.args(["-i", &path(format!("{name}.pid"))]);
            cmd.args(["--vty_socket", dir.to_str().expect("path"), "-P", "0"]);
            let log = lab.dir.join(format!("frr-{ns}-{name}.log"));
            let daemon = Daemon::start(cmd, log);
            let vty = dir.join(format!("{name}.vty"));
            let up = wait_for(Duration::from_secs(10), || vty.exists());
            assert!(up, "{name}: {}", daemon.log_text());
            daemon
        });
        let daemons = daemons.collect();
        // A daemon that reads what is said of an interface before zebra has told it of
        // that one forgets some of it, so it is told again.
        std::thread::sleep(Duration::from_secs(1));
        for (name, _) in config {
            let at = dir.to_str().expect("path");
            let again = format!("vtysh --vty_socket {at} -d {name} -f {at}/{name}.conf");
            let _ = sh(lab, ns, &again);
        }
        Frr {
            _daemons: daemons,
            dir: dir.clone(),
            ns: ns.to_owned(),
        }
    }

    fn vtysh(&self, lab: &Lab, daemon: &str, command: &str) -> String {
        let dir = self.dir.to_str().expect("path");
        let words = format!("vtysh --vty_socket {dir} -d {daemon} -c '{command}'");
        sh(lab, &self.ns, &words)
    }
}

/// A route of the kernel in `ns`, without what it says of the interface.
fn kernel_route(lab: &Lab, ns: &str, prefix: &str) -> String {
    let family = if prefix.contains(':') { "-6" } else { "-4" };
    sh(lab, ns, &format!("ip {family} route show {prefix}"))
}

/// Whether a TCP connection from `ns` to `addr` reaches a host: it is refused, as nobody
/// listens, and not lost.
fn reaches(lab: &Lab, ns: &str, addr: &str, from: &str) -> bool {
    let words =
        format!("ip route get {addr} from {from} && timeout 3 bash -c '</dev/tcp/{addr}/9'");
    sh(lab, ns, &words).contains("refused")
}

/// A lab with bgpfc-igpd in A, BIRD in B and FRR in C.
struct Net {
    lab: Lab,
    c: String,
    igpd: Igpd,
    bird: Bird,
    frr: Frr,
    /// FRR's daemon, and what it shows of its neighbors and database.
    frr_shows: (&'static str, [&'static str; 2]),
}

impl Net {
    /// What everybody has to say, for a test that fails.
    fn state(&self) -> String {
        let (daemon, shows) = self.frr_shows;
        let mut all: Vec<String> = ["interfaces", "neighbors", "routes", "database"]
            .map(|what| self.igpd.show(&format!("ospf {what}")))
            .into();
        all.push(self.bird.show("ospf neighbors"));
        all.push(self.bird.show("route all"));
        all.extend(shows.map(|what| self.frr.vtysh(&self.lab, daemon, what)));
        all.push(sh(&self.lab, &self.lab.a, "ip route; ip -6 route"));
        all.push(self.igpd.daemon.log_text());
        all.join("\n")
    }

    /// Wait until `n` neighbors of bgpfc-igpd are adjacent.
    fn full(&self, n: usize) {
        let full = || {
            self.igpd
                .show("ospf neighbors")
                .matches("state full")
                .count()
                == n
        };
        assert!(wait_for(WAIT * 2, full), "{}", self.state());
    }

    /// Wait until the kernel's route to `prefix` in `ns` has `what` in it, or has not.
    fn route(&self, ns: &str, prefix: &str, what: &str, yes: bool) {
        let is = || kernel_route(&self.lab, ns, prefix).contains(what) == yes;
        let failed = || format!("{ns} {prefix} {what} {yes}\n{}", self.state());
        assert!(wait_for(WAIT * 2, is), "{}", failed());
    }

    /// Wait until B reaches C's loopback `to` from its own, through A.
    fn across(&self, to: &str, from: &str) {
        let is = || reaches(&self.lab, &self.lab.b, to, from);
        assert!(wait_for(WAIT, is), "{}", self.state());
    }
}

/// A lab with A in the middle, which forwards, and loopback addresses 192.0.2.1 to .3.
fn lab(tag: &str, subnet: u8) -> (Lab, String) {
    let mut lab = Lab::new(tag, subnet);
    let c = lab.add_c();
    for (n, ns) in [(1, &lab.a), (2, &lab.b), (3, &c)] {
        let done = sh(&lab, ns, &format!("ip addr add 192.0.2.{n}/32 dev lo"));
        assert_eq!(done, "");
    }
    let _ = sh(&lab, &lab.a, "echo 1 > /proc/sys/net/ipv4/ip_forward");
    (lab, c)
}

/// The configuration of bgpfc-igpd in `ospfv2_with_bird_and_frr`.
fn config_v2(lab: &Lab, cost: u16) -> String {
    let (to_b, to_c) = (lab.a_link(), lab.a2_link());
    let key = lab.dir.join("key").display().to_string();
    format!(
        "router-id 192.0.2.1; fib {{ mode install; }}
         ospf {{ area 0 {{
             interface lo;
             interface {to_b} {{ cost {cost}; hello-interval 1; dead-interval 4;
                 key 1 {{ secret-file \"{key}\"; }} }}
             interface {to_c} {{ cost 20; type point-to-point; hello-interval 1;
                 dead-interval 4; key 7 {{ algorithm md5; secret-file \"{key}\"; }} }}
         }} }}"
    )
}

/// bgpfc-igpd with `config` in A, BIRD with `bird` in B, and `ospfd` with `frr` in C.
fn start_v2((lab, c): (Lab, String), config: &str, bird: &str, frr: &str) -> Net {
    let igpd = Igpd::start(&lab, &lab.a.clone(), config);
    let bird = format!(
        "router id 192.0.2.2; protocol device {{ }}
         protocol static {{ ipv4; route 203.0.113.0/24 blackhole; }}
         protocol kernel {{ ipv4 {{ import none; export where source != RTS_STATIC; }}; }}
         {bird}"
    );
    let frr = format!(
        "interface {}\n ip ospf hello-interval 1\n ip ospf dead-interval 4\n{frr}\
         router ospf\n ospf router-id 192.0.2.3\n network 0.0.0.0/0 area 0",
        lab.a2_link().replace("a2", "c")
    );
    Net {
        bird: Bird::start(&lab, &lab.b, &bird),
        frr: Frr::start(&lab, &c, &[("zebra", ""), ("ospfd", &frr)]),
        frr_shows: ("ospfd", ["show ip ospf neighbor", "show ip ospf database"]),
        igpd,
        lab,
        c,
    }
}

#[test]
#[ignore = "needs root, bird, frr and iproute2"]
fn ospfv2_with_bird_and_frr() {
    let (lab, c) = lab("ov", 46);
    fs::write(lab.dir.join("key"), "a-secret\n").expect("key");
    let (to_b, to_c) = (lab.a_link(), lab.a2_link());
    let bird = format!(
        "protocol ospf v2 {{
             ipv4 {{ import all; export filter {{ if source != RTS_STATIC then reject;
                 ospf_metric2 = 77; ospf_tag = 5; accept; }}; }};
             area 0 {{ interface \"lo\" {{ stub; }};
                 interface \"{}\" {{ hello 1; dead 4; cost 10; authentication cryptographic;
                     password \"a-secret\" {{ id 1; algorithm hmac sha256; }}; }}; }};
         }}",
        lab.b_link()
    );
    let frr = " ip ospf network point-to-point\n ip ospf cost 30\n \
               ip ospf authentication message-digest\n \
               ip ospf message-digest-key 7 md5 a-secret\n";
    let config = config_v2(&lab, 10);
    let mut net = start_v2((lab, c), &config, &bird, frr);
    net.full(2);
    let (a, b, c) = (net.lab.a.clone(), net.lab.b.clone(), net.c.clone());
    let (b_addr, c_addr) = (net.lab.b_addr, net.lab.c_addr);
    let by = |addr, dev: &str| format!("via {addr} dev {dev} proto ospf metric 110");
    net.route(&a, "192.0.2.2", &by(b_addr, &to_b), true);
    net.route(&a, "192.0.2.3", &by(c_addr, &to_c), true);
    net.route(&a, "203.0.113.0/24", &format!("via {b_addr}"), true);
    let external = net.igpd.show("ospf routes 203.0.113.0/24");
    let expected = "external-2 cost 10 metric 77 tag 5";
    assert!(external.contains(expected), "{external}");
    // The others go through A.
    net.route(&b, "192.0.2.3", &format!("via {}", net.lab.a_addr), true);
    net.route(&c, "192.0.2.2", &format!("via {}", net.lab.a2_addr), true);
    net.across("192.0.2.3", "192.0.2.2");

    // A reload changes a cost with no session lost.
    net.igpd.reload(&net.lab, &a, &config_v2(&net.lab, 500));
    let dearer = || {
        let ours = net.igpd.show("ospf routes 192.0.2.2/32");
        ours.contains("cost 500 ") && net.bird.show("ospf state all").contains("metric 500")
    };
    assert!(wait_for(WAIT, dearer), "{}", net.state());
    let lost = net.igpd.daemon.log_text().contains("adjacency lost");
    assert!(!lost, "{}", net.state());

    // The link to B goes, and its routes; the others stay; and it comes back.
    let _ = sh(&net.lab, &a, &format!("ip link set {to_b} down"));
    net.route(&a, "192.0.2.2", "via", false);
    net.route(&a, "192.0.2.3", "proto ospf", true);
    let _ = sh(&net.lab, &a, &format!("ip link set {to_b} up"));
    net.route(&a, "192.0.2.2", "proto ospf", true);

    // A stop removes the routes, and the neighbors know at once.
    assert!(net.igpd.daemon.terminate(Duration::from_secs(10)));
    let left = sh(&net.lab, &a, "ip route show proto ospf");
    assert_eq!(left, "");
    let known = || kernel_route(&net.lab, &b, "192.0.2.3").is_empty();
    assert!(wait_for(Duration::from_secs(3), known));
    let (said, ok) = bgpfcctl(&net.igpd.socket, &["show", "ospf"]);
    assert!(!ok, "{said}");
}

/// The daemons of `ospfv3_with_bird_and_frr`.
fn start_v3((lab, c): (Lab, String)) -> Net {
    let (to_b, to_c, b_link) = (lab.a_link(), lab.a2_link(), lab.b_link());
    fs::write(lab.dir.join("key"), "a-secret\n").expect("key");
    let key = lab.dir.join("key").display().to_string();
    let config = format!(
        "router-id 192.0.2.1; fib {{ mode install; }}
         ospf v3 {{ area 0 {{ interface lo;
             interface {to_b} {{ cost 10; hello-interval 1; dead-interval 4;
                 key 200 {{ secret-file \"{key}\"; }} }}
             interface {to_c} {{ cost 20; hello-interval 1; dead-interval 4; }} }} }}
         ospf v3 {{ family ipv4; area 0 {{ interface lo;
             interface {to_b} {{ cost 10; hello-interval 1; dead-interval 4; }} }} }}"
    );
    let igpd = Igpd::start(&lab, &lab.a.clone(), &config);
    let bird = format!(
        "router id 192.0.2.2; protocol device {{ }}
         protocol static {{ ipv6; route 2001:db8:aaaa::/48 blackhole; }}
         protocol kernel {{ ipv6 {{ import none; export where source != RTS_STATIC; }}; }}
         protocol kernel {{ ipv4 {{ import none; export all; }}; }}
         protocol ospf v3 six {{
             ipv6 {{ import all; export filter {{ if source != RTS_STATIC then reject;
                 ospf_metric1 = 7; accept; }}; }};
             area 0 {{ stubnet 2001:db8:ff::2/128;
                 interface \"{b_link}\" {{ hello 1; dead 4; cost 10;
                     authentication cryptographic;
                     password \"a-secret\" {{ id 200; algorithm hmac sha256; }}; }}; }};
         }}
         protocol ospf v3 four {{
             ipv4 {{ import all; export none; }};
             area 0 {{ stubnet 192.0.2.2/32;
                 interface \"{b_link}\" instance 64 {{ hello 1; dead 4; cost 10; }}; }};
         }}"
    );
    let frr = format!(
        "interface {}\n ipv6 ospf6 area 0.0.0.0\n ipv6 ospf6 hello-interval 1\n \
         ipv6 ospf6 dead-interval 4\ninterface lo\n ipv6 ospf6 area 0.0.0.0\n\
         router ospf6\n ospf6 router-id 192.0.2.3",
        to_c.replace("a2", "c")
    );
    let shows = ["show ipv6 ospf6 neighbor", "show ipv6 ospf6 database"];
    Net {
        bird: Bird::start(&lab, &lab.b, &bird),
        frr: Frr::start(&lab, &c, &[("zebra", ""), ("ospf6d", &frr)]),
        frr_shows: ("ospf6d", shows),
        igpd,
        lab,
        c,
    }
}

/// Version 3 for IPv6, and for IPv4 in an instance of its own (RFC 5838), with BIRD and,
/// for IPv6, FRR's `ospf6d`.
#[test]
#[ignore = "needs root, bird, frr, iproute2 and a kernel with IPv6"]
fn ospfv3_with_bird_and_frr() {
    let (lab, c) = lab("oz", 47);
    if !lab.add_ipv6() {
        println!("skipped: this kernel has no IPv6");
        return;
    }
    for (n, ns) in [(1, &lab.a), (2, &lab.b), (3, &c)] {
        let add = format!("ip addr add 2001:db8:ff::{n}/128 dev lo nodad");
        let _ = sh(&lab, ns, &add);
    }
    let forward = "echo 1 > /proc/sys/net/ipv6/conf/all/forwarding";
    let _ = sh(&lab, &lab.a, forward);
    let net = start_v3((lab, c));
    net.full(3);
    let (a, b, c) = (net.lab.a.clone(), net.lab.b.clone(), net.c.clone());
    let (to_b, to_c) = (net.lab.a_link(), net.lab.a2_link());
    let by = |dev: &str| format!("dev {dev} proto ospf metric 110");
    net.route(&a, "2001:db8:ff::2", &by(&to_b), true);
    net.route(&a, "2001:db8:ff::3", &by(&to_c), true);
    net.route(&a, "2001:db8:aaaa::/48", "via fe80::", true);
    let external = net.igpd.show("ospf routes 2001:db8:aaaa::/48");
    assert!(external.contains("external-1 cost 17"), "{external}");
    // The others go through A, by link-local addresses.
    net.route(&b, "2001:db8:ff::3", "via fe80::", true);
    net.route(&c, "2001:db8:ff::2", "via fe80::", true);
    net.across("2001:db8:ff::3", "2001:db8:ff::2");
    // IPv4 by version 3, through the addresses that the link-LSAs have.
    let by_b = format!("via {} dev {to_b} proto ospf", net.lab.b_addr);
    net.route(&a, "192.0.2.2", &by_b, true);
    net.route(&b, "192.0.2.1", &format!("via {}", net.lab.a_addr), true);
}

/// Areas with BIRD and FRR: a not-so-stubby one whose routes from outside bgpfc-igpd tells
/// the rest of, a range, and what `redistribute` takes of the kernel's routes.
#[test]
#[ignore = "needs root, bird, frr and iproute2"]
fn areas_and_routes_from_outside() {
    let (lab, c) = lab("oa", 48);
    let (to_b, to_c) = (lab.a_link(), lab.a2_link());
    let _ = sh(
        &lab,
        &lab.a,
        "ip route add blackhole 198.51.100.0/24 proto static; \
         ip route add blackhole 198.51.101.0/24 proto static; \
         ip route add blackhole 100.64.0.0/10 proto bgp",
    );
    let config = |more: &str| {
        format!(
            "router-id 192.0.2.1; fib {{ mode install; }}
             prefix-list ONE {{ 198.51.100.0/24; }}
             ospf {{ {more}
                 area 0 {{ interface lo;
                     interface {to_c} {{ cost 20; hello-interval 1; dead-interval 4; }} }}
                 area 1 {{ nssa {{ no-summary; default-cost 3; }}
                     interface {to_b} {{ cost 10; hello-interval 1; dead-interval 4; }}
                     range 192.0.2.0/30; }}
             }}"
        )
    };
    let bird = format!(
        "protocol ospf v2 {{
             ipv4 {{ import all; export filter {{ if source != RTS_STATIC then reject;
                 ospf_metric2 = 9; accept; }}; }};
             area 1 {{ nssa; interface \"lo\" {{ stub; }};
                 interface \"{}\" {{ hello 1; dead 4; cost 10; }}; }};
         }}",
        lab.b_link()
    );
    let one = config("redistribute static { prefix-list ONE; metric 50; type 1; }");
    let net = start_v2((lab, c), &one, &bird, "");
    net.full(2);
    let (a, b, c) = (net.lab.a.clone(), net.lab.b.clone(), net.c.clone());
    // BIRD in area 1 has nothing but the default route, and FRR in the backbone the range
    // and the route from outside, which A translated (RFC 3101 §3.2).
    let through = format!("via {}", net.lab.a2_addr);
    net.route(&b, "default", &format!("via {}", net.lab.a_addr), true);
    net.route(&b, "192.0.2.3", "via", false);
    net.route(&c, "192.0.2.0/30", &through, true);
    net.route(&c, "203.0.113.0/24", &through, true);
    net.across("192.0.2.3", "192.0.2.2");
    // One of the two static routes, and none of BGP; and all of them after a reload.
    net.route(&c, "198.51.100.0/24", "via", true);
    net.route(&c, "198.51.101.0/24", "via", false);
    let all = config("redistribute static bgp; default-route;");
    net.igpd.reload(&net.lab, &a, &all);
    for prefix in ["198.51.101.0/24", "100.64.0.0/10", "default"] {
        net.route(&c, prefix, "via", true);
    }
    // As the kernel's routes come and go.
    let _ = sh(&net.lab, &a, "ip route del 198.51.100.0/24");
    net.route(&c, "198.51.100.0/24", "via", false);
    let again = "ip route add blackhole 198.51.100.0/24 proto static";
    let _ = sh(&net.lab, &a, again);
    net.route(&c, "198.51.100.0/24", "via", true);
    net.igpd.reload(&net.lab, &a, &config(""));
    net.route(&c, "100.64.0.0/10", "via", false);
    net.route(&c, "198.51.100.0/24", "via", false);
    net.route(&c, "203.0.113.0/24", "via", true);
}

/// Give a tap device a speed, as `ethtool -s` does: `SIOCETHTOOL` with `ETHTOOL_SSET`.
fn set_speed(lab: &Lab, tap: u32, speed: u32) {
    let (low, high) = (speed & 0xffff, speed >> 16);
    let script = format!(
        "import array,fcntl,socket,struct
c = array.array('B', struct.pack('IIIHBBBBBBIIHBBIII', 2, 0, 0, {low}, 1, 0, 0, 0, 0, 0, 0, 0, \
         {high}, 0, 0, 0, 0, 0))
r = struct.pack('16sP16x', b'tap{tap}', c.buffer_info()[0])
fcntl.ioctl(socket.socket(socket.AF_INET, socket.SOCK_DGRAM), 0x8946, r)"
    );
    let mut cmd = lab.exec(&lab.a, "python3");
    let done = cmd.args(["-c", &script]).output().expect("python3");
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
}

/// The cost of an interface follows its speed: tap devices have the one that they are
/// given.
#[test]
#[ignore = "needs root, iproute2 and python3"]
fn the_cost_follows_the_speed_of_the_link() {
    let (lab, _) = lab("os", 49);
    // Open, as only then a tap device has a carrier.
    let mut held = Vec::new();
    for (n, speed) in [(1, 10), (2, 1000), (3, 100_000)] {
        let made = sh(
            &lab,
            &lab.a,
            &format!(
                "ip tuntap add dev tap{n} mode tap && ip addr add 10.97.{n}.1/24 dev tap{n} && \
                 ip link set tap{n} up"
            ),
        );
        assert_eq!(made, "", "tap{n}");
        set_speed(&lab, n, speed);
        let mut python = lab.exec(&lab.a, "python3");
        python.args([
            "-c",
            &format!(
                "import fcntl,struct,time\nf=open('/dev/net/tun','r+b',buffering=0)\n\
             fcntl.ioctl(f,0x400454ca,struct.pack('16sH',b'tap{n}',0x1002))\ntime.sleep(600)"
            ),
        ]);
        held.push(Daemon::start(python, lab.dir.join(format!("tap{n}.log"))));
    }
    let config = |more: &str| {
        format!(
            "router-id 192.0.2.1; ospf {{ {more} area 0 {{ interface tap*; interface tap2; }} }}"
        )
    };
    let igpd = Igpd::start(&lab, &lab.a.clone(), &config(""));
    let costs = |expected: [u32; 3]| {
        let is = || {
            let shown = igpd.show("ospf interfaces");
            (1..=3).zip(expected).all(|(n, cost)| {
                let of = |l: &str| {
                    l.contains(&format!("tap{n} ")) && l.contains(&format!("cost {cost} "))
                };
                shown.lines().any(of)
            })
        };
        assert!(
            wait_for(WAIT, is),
            "{expected:?}\n{}",
            igpd.show("ospf interfaces")
        );
    };
    // The reference is 100 Gbit/s.
    costs([10_000, 100, 1]);
    // A link that changes its speed: looked at every ten seconds.
    set_speed(&lab, 2, 10_000);
    costs([10_000, 10, 1]);
    igpd.reload(&lab, &lab.a, &config("reference-bandwidth 1000;"));
    costs([100, 1, 1]);
}

/// Internal BGP over OSPF, all with daemons of our own: two exits with a route to one
/// destination, of which the nearer by the cost in the kernel's metric is used, and the
/// other once OSPF has it nearer.
#[test]
#[ignore = "needs root and iproute2"]
fn bgp_takes_the_exit_that_ospf_has_nearer() {
    use interop::{BgpfcdOpts, NeighborOpts, start_bgpfcd};
    const EXIT: &str = "203.0.113.0/24";
    let (lab, c) = lab("ob", 50);
    let config = |n: u32, interfaces: &str| {
        format!(
            "router-id 192.0.2.{n}; fib {{ mode install; metric 110 plus-cost; }}
             ospf {{ area 0 {{ interface lo; {interfaces} }} }}"
        )
    };
    let both = |to_b: u16, to_c: u16| {
        let one = |link: String, cost| {
            format!(
                "interface {link} {{ type point-to-point; cost {cost}; hello-interval 1;
                 dead-interval 4; }}"
            )
        };
        config(1, &(one(lab.a_link(), to_b) + &one(lab.a2_link(), to_c)))
    };
    let end = "interface v* { type point-to-point; hello-interval 1; dead-interval 4; }";
    let igpd = Igpd::start(&lab, &lab.a.clone(), &both(10, 30));
    let _igpd_2 = Igpd::start(&lab, &lab.b.clone(), &config(2, end));
    let _igpd_3 = Igpd::start(&lab, &c, &config(3, end));
    let address = |n: u8| std::net::Ipv4Addr::new(192, 0, 2, n);
    let speaker = |ns: &str, us: u8, others: &[u8], more: &str| {
        let neighbor = |n: &u8| NeighborOpts {
            extra: format!("local-address {};", address(us)),
            ..NeighborOpts::new(address(*n), 65_000)
        };
        let socket = lab.dir.join(format!("bgp{us}.sock"));
        let opts = BgpfcdOpts {
            local_as: 65_000,
            router_id: address(us),
            listen: vec![address(us).into()],
            neighbors: others.iter().map(neighbor).collect(),
            extra: format!("{more} control {{ socket {}; }}\n", socket.display()),
            args: Vec::new(),
            from_host: false,
        };
        (start_bgpfcd(&lab, ns, &opts), socket)
    };
    let origin = format!("originate {{ {EXIT}; }}");
    let _exit_2 = speaker(&lab.b, 2, &[1], &origin);
    let _exit_3 = speaker(&c, 3, &[1], &origin);
    let (_bgpfcd, socket) = speaker(&lab.a, 1, &[2, 3], "igp-cost kernel-metric;");
    let best = |n: u8| {
        let shown = || bgpfcctl(&socket, &["show", "routes", EXIT]).0;
        let is = || {
            let best = format!("*{EXIT}");
            shown()
                .lines()
                .any(|l| l.starts_with(&best) && l.contains(&address(n).to_string()))
        };
        assert!(
            wait_for(WAIT, is),
            "not {n}\n{}\n{}\n{}",
            shown(),
            igpd.show("ospf routes"),
            sh(&lab, &lab.a, "ip route")
        );
    };
    best(2);
    igpd.reload(&lab, &lab.a, &both(40, 30));
    best(3);
    let metric = kernel_route(&lab, &lab.a, "192.0.2.3");
    assert!(metric.contains("metric 140"), "{metric}");
    igpd.reload(&lab, &lab.a, &both(20, 30));
    best(2);
}
