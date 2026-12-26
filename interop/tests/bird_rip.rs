//! `protocol rip` in a configuration of BIRD's (`docs/bird.md`): BIRD and bgpfcd run the same
//! file, one after the other in the same place, between a BIRD and FRR. What each sends, the
//! kernel, the routes of the others and what `birdc` says are the same, also after
//! commands and another configuration.
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `tcpdump`, `bird` and `birdc` of
//! version 3 on `PATH`, FRR, and a built `bgpfcd` and `bgpfc-igpd`; that of `RIPng` a kernel with
//! IPv6 (`docs/lab.md`).

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bgpfc_rip::packet::{Entry, EntryNg, Header};
use bgpfc_wire::reader::Reader;
use interop::igp::{Bird, Found, Frr, birdc, differences, sent as capture, sh};
use interop::{Daemon, Lab, bgpfcd_path, igpd_path, wait_for};

/// The routes that `ip route` has in A by whoever is tested.
fn kernel(lab: &Lab, is_v6: bool) -> Vec<String> {
    let family = if is_v6 { "-6" } else { "-4" };
    let text = Daemon::ip_in(lab, &lab.a, &[family, "route", "show"]);
    let mut routes: Vec<String> = Vec::new();
    for line in text.lines() {
        match routes.last_mut() {
            Some(last) if line.starts_with('\t') => last.push_str(line),
            _ => routes.push(line.trim_end().replace("proto 186", "proto bird")),
        }
    }
    routes.retain(|r| r.contains("metric 32"));
    routes.sort();
    routes
}

/// Which protocol, and where everything is.
struct Tested<'a> {
    lab: &'a Lab,
    is_v6: bool,
    b: Bird,
    c: Frr,
    socket: PathBuf,
}

/// The packets that A sent on `dev` for `seconds`, each as its header and its entries, without
/// what is another one each time.
fn sent(lab: &Lab, dev: &str, is_v6: bool, seconds: u64) -> BTreeSet<String> {
    let filter = if is_v6 {
        "udp port 521"
    } else {
        "udp port 520"
    };
    let mut found = BTreeSet::new();
    for ip in capture(lab, dev, filter, seconds, || ()) {
        let (ttl, tos, to, udp) = if is_v6 {
            let class = ip[0] << 4 | ip[1] >> 4;
            (ip[7], class, format!("{:02x?}", &ip[24..40]), &ip[40..])
        } else {
            (ip[8], ip[1], format!("{:?}", &ip[16..20]), &ip[20..])
        };
        let ports = format!("{:?}", &udp[..4]);
        let mut r = Reader::new(&udp[8..]);
        let header = Header::read(&mut r).unwrap();
        let mut entries = Vec::new();
        // A next hop of RIPng is for those after it.
        let mut next_hop = None;
        while r.remaining() >= 20 {
            if is_v6 {
                let e = EntryNg::read(&mut r).unwrap();
                if e.metric == 0xff {
                    // RFC 2080 §2.1.1: it "must always be a link-local address". BIRD sends
                    // others as well, which say as little as none, and bgpfc does not.
                    let is_one = e.address.is_unicast_link_local();
                    next_hop = is_one.then_some(e.address);
                } else {
                    entries.push(format!("{e:?} by {next_hop:?}"));
                }
                continue;
            }
            let e = Entry::read(&mut r).unwrap();
            // The first one has a number, and after the last one there is the digest.
            if e.family == 0xffff && entries.is_empty() {
                // How long the packet is, the key and the length of the digest.
                entries.push(format!("authentication {} {}", e.tag, e.address));
            } else if e.family == 0xffff {
                break;
            } else {
                entries.push(format!("{e:?}"));
            }
        }
        // They lie in BIRD's table in no order.
        entries.sort();
        found.insert(format!(
            "to {to} ports {ports} ttl {ttl} tos {tos} {header:?}\n  {}",
            entries.join("\n  ")
        ));
    }
    found
}

impl Tested<'_> {
    fn start(&self, program: &Path, config: &Path) -> Daemon {
        let _ = fs::remove_file(&self.socket);
        let mut cmd = self.lab.exec(&self.lab.a, program.to_str().unwrap());
        cmd.arg("-f")
            .arg("-c")
            .arg(config)
            .arg("-s")
            .arg(&self.socket);
        Daemon::start(cmd, self.lab.dir.join("run.log"))
    }

    /// What is to be the same but for the packets.
    fn all(&self) -> Found {
        let of_c = if self.is_v6 {
            self.c.vtysh(self.lab, "ripngd", "show ipv6 ripng")
        } else {
            self.c.vtysh(self.lab, "ripd", "show ip rip")
        };
        // With IPv6 what is of a route stands in the next line. The last column is a time.
        let of_c = of_c.replace("\n   ", " ");
        let of_c = of_c.lines().map(|l| {
            let words = l
                .split_whitespace()
                .filter(|w| !w.contains(':') || w.len() > 5);
            words.collect::<Vec<_>>().join(" ")
        });
        // Those that are gone go when their time is over, which is another one each time.
        let of_c = of_c.filter(|l| !l.contains(" 16 "));
        let mut all = vec![
            ("the kernel".to_owned(), kernel(self.lab, self.is_v6)),
            ("the routes of C".to_owned(), of_c.collect()),
        ];
        let of_b = self.b.show("route protocol r all");
        let mut of_b: Vec<String> = of_b
            .lines()
            .filter(|l| l.contains("unicast") || l.contains("via") || l.contains("rip_"))
            .map(|l| match l.split_once("[r ") {
                Some((net, rest)) => format!("{net}{}", rest.split_once(']').unwrap().1),
                None => l.to_owned(),
            })
            .collect();
        of_b.sort();
        all.push(("the routes of B".to_owned(), of_b));
        for command in [
            "show route",
            "show route all",
            "show route protocol r",
            "show route export r",
            "show route noexport r",
            "show route where rip_metric > 3",
            "show route where rip_tag = 77 all",
            "show rip interfaces",
            "show rip neighbors",
            "show rip neighbors r \"v*a\"",
            "show rip interfaces own",
            "show protocols",
            "show protocols all r",
        ] {
            all.push((command.to_owned(), birdc(&self.socket, command)));
        }
        all
    }

    /// The same, once nothing changes any more.
    fn settled(&self, daemon: &Daemon) -> Found {
        assert!(birdc(&self.socket, "show status").len() > 4, "it is gone");
        let (mut last, mut since, mut changed) = (self.all(), Instant::now(), None);
        let settled = wait_for(Duration::from_mins(6), || {
            std::thread::sleep(Duration::from_secs(1));
            let now = self.all();
            let before = std::mem::replace(&mut last, now);
            if before != last {
                since = Instant::now();
            }
            let differ = before.iter().zip(&last).find(|(a, b)| a != b);
            changed = differ
                .map(|(a, b)| format!("{a:#?}\n{b:#?}"))
                .or(changed.take());
            since.elapsed() > Duration::from_secs(9)
        });
        let changed = changed.unwrap_or_default();
        assert!(settled, "{}\n{changed}", daemon.log_text());
        last
    }

    /// Run `program` with `files`, one after the other, and with commands in between: everything
    /// that is to be the same.
    fn outcome(&self, program: &Path, files: &[PathBuf; 2]) -> Found {
        let mut daemon = self.start(program, &files[0]);
        let up = || birdc(&self.socket, "show route protocol r").len() > 5;
        let is_up = wait_for(Duration::from_secs(60), up);
        assert!(is_up, "{}\n{:#?}", daemon.log_text(), self.all());
        let mut all = self.settled(&daemon);
        for dev in [self.lab.a_link(), self.lab.a2_link()] {
            let what = format!("sent on {dev}");
            let packets = sent(self.lab, &dev, self.is_v6, 9);
            all.push((what, packets.into_iter().collect()));
        }
        let mut say = |command: &str| {
            let said = birdc(&self.socket, command);
            if command.starts_with("configure") || command == "disable r" {
                // B has another password now, or both hear nothing more, as neither BIRD nor
                // bgpfcd says good-bye: what they had from A times out, and then goes.
                std::thread::sleep(Duration::from_secs(35));
            }
            all.push((command.to_owned(), said));
            all.extend(self.settled(&daemon));
        };
        say("disable r");
        say("enable r");
        say("restart r");
        say("reload filters r");
        say("reload filters out r");
        // Another configuration: the neighbors stay. (BIRD 3.4.1 often crashes where an
        // interface has to begin anew, as for another `port` or `tx class`.)
        let configure = format!("configure \"{}\"", files[1].display());
        say(&configure);
        for dev in [self.lab.a_link(), self.lab.a2_link()] {
            let what = format!("sent on {dev} then");
            let packets = sent(self.lab, &dev, self.is_v6, 9);
            all.push((what, packets.into_iter().collect()));
        }
        // A link goes, and comes back.
        for state in ["down", "up"] {
            let c = self.lab.c.as_ref().unwrap();
            let dev = self.lab.a2_link().replace("a2", "c");
            let _ = sh(self.lab, c, &format!("ip link set {dev} {state}"));
            if self.is_v6 && state == "up" {
                let add = format!("ip addr add 2001:db8:8::2/64 dev {dev} nodad");
                let _ = sh(self.lab, c, &add);
            }
            let found = self.settled(&daemon);
            all.push((format!("the link is {state}"), Vec::new()));
            all.extend(found);
        }
        assert!(daemon.terminate(Duration::from_secs(20)), "it goes on");
        assert_eq!(kernel(self.lab, self.is_v6), Vec::<String>::new());
        all
    }
}

/// Compare what BIRD and bgpfcd make of `files` in A, each with B and C beside it, which
/// `neighbors` starts anew.
fn compare(lab: &Lab, is_v6: bool, neighbors: impl Fn() -> (Bird, Frr), files: [String; 2]) {
    let mut n = 0;
    let files = files.map(|text| {
        n += 1;
        let path = lab.dir.join(format!("bird-{n}.conf"));
        fs::write(&path, text).unwrap();
        path
    });
    // By this name it takes BIRD's arguments, and the process of RIP lies beside it.
    let ours = lab.dir.join("bird");
    let _ = igpd_path();
    symlink(bgpfcd_path(), &ours).unwrap();
    let run = |program: &Path| {
        let (b, c) = neighbors();
        let socket = lab.dir.join("run.ctl");
        let t = Tested {
            lab,
            is_v6,
            b,
            c,
            socket,
        };
        t.outcome(program, &files)
    };
    let theirs = run(Path::new("bird"));
    let own = run(&ours);
    let log = fs::read_to_string(lab.dir.join("run.log")).unwrap();
    let differ = differences(&theirs, &own);
    assert!(differ.is_empty(), "{log}\n{differ}=== end");
    let kernel = &theirs[0].1;
    assert!(kernel.len() > 6, "{kernel:?}");
    // Until B has another password.
    let before = log.split("msg=\"reloaded\"").next().unwrap();
    // FRR answers a request for the table with the hop limit 64, which BIRD drops as well.
    let is_known = |l: &str| is_v6 && l.contains("why=\"wrong TTL (64)\"");
    let mut warnings = before.lines().filter(|l| l.contains("WARN  msg=\"rip"));
    assert!(warnings.all(is_known), "{log}");
}

/// The timers of every interface, short so that the test is: FRR has none below 5 seconds.
const TIMES: &str = "update time 5; timeout time 20; garbage time 10;";

#[test]
#[ignore = "needs root, bird, FRR, tcpdump and iproute2"]
fn the_same_rip_does_the_same() {
    let mut lab = Lab::new("br", 214);
    let c = lab.add_c();
    let (ab, ac) = (lab.a_link(), lab.a2_link());
    let file = |export: &str, of_b: &str, more: &str| {
        format!(
            "router id 192.0.2.1;\n\
             protocol device {{ }}\n\
             protocol static own {{ ipv4;\n\
               route 10.200.1.0/24 blackhole;\n\
               route 10.200.2.0/24 via {b} {{ rip_metric = 3; }};\n\
               route 10.200.3.0/24 unreachable {{ rip_metric = 4; rip_tag = 9; }};\n\
               route 10.200.4.0/24 via {c};\n\
               route 10.200.5.0/24 via {c} {{ rip_metric = 16; }};\n\
               route 10.9.3.0/24 via {c} {{ preference = 100; }};\n\
             }}\n\
             protocol kernel {{ ipv4 {{ export all; }}; }}\n\
             protocol rip r {{\n\
               ipv4 {{ import filter {{ if net = 10.9.9.0/24 then reject;\n\
                   if rip_tag = 77 then rip_metric = rip_metric + 2; accept; }};\n\
                 export {export}; }};\n\
               interface \"{ab}\" {{ {TIMES} {of_b} authentication cryptographic;\n\
                 password \"a secret\" {{ algorithm hmac sha256; }}; }};\n\
               interface \"{ac}\" {{ {TIMES} ttl security tx only; tx class 0x40; }};\n\
               {more}\n\
             }}\n",
            b = lab.b_addr,
            c = lab.c_addr,
        )
    };
    let files = [
        file("where net != 10.200.1.0/24", "metric 2;", ""),
        file(
            "where source = RTS_RIP || net ~ 10.200.0.0/16",
            "metric 1; split horizon no; password \"another\";",
            "ecmp no;",
        ),
    ];
    for net in ["10.77.1.1/24", "10.77.2.1/24", "10.9.1.1/24"] {
        let _ = sh(&lab, &c, &format!("ip addr add {net} dev lo"));
    }
    let neighbors = || {
        let b = Bird::start(
            &lab,
            &lab.b,
            &format!(
                "router id 192.0.2.2; protocol device {{ }}\n\
             protocol static {{ ipv4; route 10.9.1.0/24 blackhole {{ rip_metric = 2; }}; \
               route 10.9.2.0/24 blackhole {{ rip_metric = 3; rip_tag = 77; }}; \
               route 10.9.3.0/24 blackhole; route 10.9.4.0/24 blackhole {{ rip_metric = 14; }}; \
               route 10.9.9.0/24 blackhole; }}\n\
             protocol rip r {{ ipv4 {{ export all; }}; interface \"{}\" {{ {TIMES} \
               authentication cryptographic; password \"a secret\" {{ algorithm hmac sha256; }}; \
             }}; }}",
                lab.b_link()
            ),
        );
        let frr = Frr::start(
            &lab,
            &c,
            &[
                ("zebra", ""),
                (
                    "ripd",
                    "router rip\n timers basic 5 20 10\n network 10.98.0.0/16\n redistribute connected",
                ),
            ],
        );
        (b, frr)
    };
    compare(&lab, false, neighbors, files);
}

/// `RIPng`, with next hops that are link-local addresses.
#[test]
#[ignore = "needs root, bird, FRR, tcpdump, iproute2 and a kernel with IPv6"]
fn the_same_ripng_does_the_same() {
    let mut lab = Lab::new("bs", 215);
    let c = lab.add_c();
    if !lab.add_ipv6() {
        eprintln!("skipped: this kernel has no IPv6");
        return;
    }
    let (ab, ac) = (lab.a_link(), lab.a2_link());
    let file = |export: &str, of_b: &str, more: &str| {
        format!(
            "router id 192.0.2.1;\n\
             protocol device {{ }}\n\
             protocol static own {{ ipv6;\n\
               route 2001:db8:a1::/48 blackhole;\n\
               route 2001:db8:a2::/48 via 2001:db8:9::2 {{ rip_metric = 3; }};\n\
               route 2001:db8:a3::/48 unreachable {{ rip_metric = 4; rip_tag = 9; }};\n\
               route 2001:db8:a4::/48 via 2001:db8:8::2;\n\
             }}\n\
             protocol kernel {{ ipv6 {{ export all; }}; }}\n\
             protocol rip ng r {{\n\
               ipv6 {{ import filter {{ if net = 2001:db8:b9::/48 then reject;\n\
                   if rip_tag = 77 then rip_metric = rip_metric + 2; accept; }};\n\
                 export {export}; }};\n\
               interface \"{ab}\" {{ {TIMES} {of_b} }};\n\
               interface \"{ac}\" {{ {TIMES} }};\n\
               {more}\n\
             }}\n"
        )
    };
    let files = [
        file("where net != 2001:db8:a1::/48", "metric 2;", ""),
        file(
            "where source = RTS_RIP",
            "metric 1; tx length 300;",
            "ecmp no;",
        ),
    ];
    for net in [
        "2001:db8:c1::1/48",
        "2001:db8:c2::1/48",
        "2001:db8:b1::1/48",
    ] {
        let _ = sh(&lab, &c, &format!("ip addr add {net} dev lo nodad"));
    }
    let neighbors = || {
        let b = Bird::start(
            &lab,
            &lab.b,
            &format!(
                "router id 192.0.2.2; protocol device {{ }}\n\
             protocol static {{ ipv6; route 2001:db8:b1::/48 blackhole {{ rip_metric = 2; }}; \
               route 2001:db8:b2::/48 blackhole {{ rip_metric = 3; rip_tag = 77; }}; \
               route 2001:db8:b3::/48 blackhole; route 2001:db8:b9::/48 blackhole; }}\n\
             protocol rip ng r {{ ipv6 {{ export all; }}; interface \"{}\" {{ {TIMES} }}; }}",
                lab.b_link()
            ),
        );
        let frr = Frr::start(
            &lab,
            &c,
            &[
                ("zebra", ""),
                (
                    "ripngd",
                    &format!(
                        "router ripng\n timers basic 5 20 10\n network {}\n redistribute connected",
                        lab.a2_link().replace("a2", "c")
                    ),
                ),
            ],
        );
        (b, frr)
    };
    compare(&lab, true, neighbors, files);
}
