//! The options of `protocol ospf` (`docs/bird.md`), one set after the other: BIRD and bgpfcd run
//! the same file in A, one after the other, with a BIRD on either side. What the neighbors know
//! and have for routes, the kernel's routes and what `birdc` says are the same.
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird` and `birdc` on `PATH`, and a
//! built `bgpfcd` and `bgpfc-igpd`.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::Duration;

use interop::igp::{Found, Frr, birdc, differences, middle, sent, sh};
use interop::{Daemon, Lab, bgpfcd_path, igpd_path, wait_for};

/// Three routers in a row with A in the middle, which has three networks more.
struct Place {
    lab: Lab,
    c: String,
    ours: PathBuf,
}

/// The names of the links in a file: A's to B and to C, and B's and C's.
const LINKS: [&str; 4] = ["AB", "AC", "BA", "CA"];

impl Place {
    fn new(tag: &str, subnet: u8) -> Place {
        let (lab, c) = middle(tag, subnet);
        for (n, addr) in ["10.50.1.1/24", "10.50.2.1/24", "10.50.3.1/32"]
            .iter()
            .enumerate()
        {
            let made = format!(
                "ip link add d{n} type veth peer name x{n} && ip addr add {addr} dev d{n} &&
                 ip link set d{n} up && ip link set x{n} up"
            );
            assert_eq!(sh(&lab, &lab.a, &made), "");
        }
        // By this name it takes BIRD's arguments, and OSPF's process lies beside it.
        let ours = lab.dir.join("bird");
        let _ = igpd_path();
        symlink(bgpfcd_path(), &ours).unwrap();
        Place { lab, c, ours }
    }

    /// Start `program` in `ns` with an OSPF protocol called `o` that has `body`, and more
    /// protocols.
    fn start(&self, program: &Path, (ns, n): (&str, u8), body: &str) -> (Daemon, PathBuf) {
        let path = |end: &str| self.lab.dir.join(format!("{n}.{end}"));
        let links = [
            self.lab.a_link(),
            self.lab.a2_link(),
            self.lab.b_link(),
            self.lab.a2_link().replace("a2", "c"),
        ];
        let body = (LINKS.iter().zip(&links)).fold(body.to_owned(), |b, (name, link)| {
            b.replace(&format!("\"{name}\""), &format!("\"{link}\""))
        });
        let conf = format!(
            "router id 192.0.2.{n}; protocol device {{ }}\n\
             protocol kernel {{ ipv4 {{ export where source ~ [ RTS_OSPF, RTS_OSPF_IA, \
               RTS_OSPF_EXT1, RTS_OSPF_EXT2 ]; }}; }}\n{body}"
        );
        fs::write(path("conf"), conf).unwrap();
        let _ = fs::remove_file(path("ctl"));
        let mut cmd = self.lab.exec(ns, program.to_str().unwrap());
        cmd.arg("-f").arg("-c").arg(path("conf"));
        cmd.arg("-s").arg(path("ctl"));
        (Daemon::start(cmd, path("log")), path("ctl"))
    }

    /// The routes that A's kernel has by whoever is tested.
    fn kernel(&self) -> Vec<String> {
        let text = Daemon::ip_in(&self.lab, &self.lab.a, &["route", "show"]);
        let mut routes: Vec<String> = Vec::new();
        for line in text.lines() {
            match routes.last_mut() {
                Some(last) if line.starts_with('\t') => last.push_str(line),
                _ => routes.push(line.trim_end().replace("proto 186", "proto bird")),
            }
        }
        routes.retain(|r| r.contains("metric 32"));
        for r in &mut routes {
            // In whatever order the several ways are.
            let mut ways: Vec<&str> = r.split('\t').map(str::trim_end).collect();
            ways[1..].sort_unstable();
            *r = ways.join("\t");
        }
        routes.sort();
        routes
    }

    /// Everything that is to be the same: what A, B and C say at their sockets, and the kernel.
    fn found(&self, sockets: [&Path; 3]) -> Found {
        let mut all = vec![("the kernel".to_owned(), self.kernel())];
        for command in ["neighbors", "interface", "state all", "topology all", ""] {
            let command = format!("show ospf {command}");
            let said = in_order(birdc(sockets[0], command.trim_end()));
            all.push((command, said));
        }
        let said = birdc(sockets[0], "show route protocol o all");
        all.push(("show route".to_owned(), said));
        for (who, socket) in [("B", sockets[1]), ("C", sockets[2])] {
            for command in ["show ospf state all", "show route protocol o all"] {
                let said = in_order(birdc(socket, command));
                all.push((format!("{command} of {who}"), said));
            }
        }
        all
    }

    /// What is found once A has `full` neighbors and nothing changes any more. A router may make
    /// its LSA anew 5 seconds after the last one at the earliest (RFC 2328 §12.4,
    /// `MinLSInterval`).
    fn settled(&self, daemon: &Daemon, sockets: [&Path; 3], full: usize) -> Found {
        let is_full = |b: &String| b.contains("Full/");
        let up = || {
            let all = birdc(sockets[0], "show ospf neighbors");
            all.iter().filter(|b| is_full(b)).count() == full
        };
        let is_up = wait_for(Duration::from_secs(60), up);
        let seen = || format!("{}\n{:#?}", daemon.log_text(), self.found(sockets));
        assert!(is_up, "{}", seen());
        let (mut last, mut same) = (self.found(sockets), 0);
        let settled = wait_for(Duration::from_mins(1), || {
            std::thread::sleep(Duration::from_secs(1));
            let now = self.found(sockets);
            let is_same = std::mem::replace(&mut last, now) == last;
            same = if is_same { same + 1 } else { 0 };
            same == 7
        });
        assert!(settled, "{}", seen());
        last
    }

    /// Run `file` in A, by BIRD and then by us, with `others` in B and C, and see that it comes
    /// to the same. What BIRD came to is given back.
    fn compare(&self, what: &str, file: &str, others: [&str; 2], full: usize) -> Found {
        self.compare_after(what, file, others, full, &[]).remove(0)
    }

    /// The same, and again after each of `steps`: a command in a namespace, and how many neighbors
    /// are there then.
    fn compare_after(
        &self,
        what: &str,
        file: &str,
        others: [&str; 2],
        full: usize,
        steps: &[(&str, String, usize)],
    ) -> Vec<Found> {
        let bird = Path::new("bird");
        let b = self.start(bird, (&self.lab.b, 2), others[0]);
        let c = self.start(bird, (&self.c, 3), others[1]);
        // Who leads a network does not depend on who is quicker: they do before A comes.
        std::thread::sleep(Duration::from_secs(1));
        wait_for(Duration::from_secs(10), || {
            let of = |socket| birdc(socket, "show ospf interface").join("\n");
            let all = [of(&b.1), of(&c.1)].concat();
            !all.lines().any(|l| l.ends_with("State: Waiting"))
        });
        let mut both = Vec::new();
        for program in [bird, &self.ours] {
            let (mut a, socket) = self.start(program, (&self.lab.a, 1), file);
            let sockets: [&Path; 3] = [&socket, &b.1, &c.1];
            let mut found = vec![self.settled(&a, sockets, full)];
            for (ns, command, full) in steps {
                assert_eq!(sh(&self.lab, ns, command), "");
                found.push(self.settled(&a, sockets, *full));
            }
            both.push(found);
            assert!(a.terminate(Duration::from_secs(20)), "it goes on");
            // The others hear that it goes, and do not wait for it.
            let gone = wait_for(Duration::from_secs(10), || {
                let routes = birdc(&b.1, "show route protocol o");
                !routes.iter().any(|r| r.contains("[192.0.2.1]"))
            });
            assert!(gone, "{what}: the others still have its routes");
        }
        for (n, (theirs, own)) in both[0].iter().zip(&both[1]).enumerate() {
            let differ = differences(theirs, own);
            assert!(differ.is_empty(), "{what}, step {n}\n{differ}");
        }
        both.remove(0)
    }
}

/// What packets of OSPF say of how they are sent: the octet with the DSCP and the TTL; of a Hello
/// where to, and its mask; and of the others where those go that are not for `neighbor`. None is
/// longer than `most`.
fn seen(packets: &[Vec<u8>], neighbor: [u8; 4], most: usize) -> BTreeSet<String> {
    let one = |p: &Vec<u8>| {
        assert!(p.len() <= most, "{} octets", p.len());
        // Which updates are for one alone depends on who is first.
        let to = Some(&p[16..20]).filter(|to| **to != neighbor);
        let mask = if p[21] == 1 { &p[44..48] } else { &[] };
        format!("{:?}", (p[1], p[8], to, mask))
    };
    // The kernel sends the reports of IGMP as it likes.
    packets.iter().filter(|p| p[9] == 89).map(one).collect()
}

/// The last router-LSA of version 2 (RFC 2328 §A.4.2) that A made itself in `packets`: its flags
/// and its links.
fn links_of_a(packets: &[Vec<u8>]) -> Option<(u8, Vec<[u8; 12]>)> {
    let updates = packets.iter().filter(|p| p[9] == 89 && p[21] == 4);
    let mut last = None;
    for p in updates {
        // A digest may follow.
        let len = usize::from(u16::from_be_bytes([p[22], p[23]]));
        let mut rest = &p[48..20 + len];
        while let Some((_, after)) = rest.split_first_chunk::<20>() {
            let len = usize::from(u16::from_be_bytes([rest[18], rest[19]]));
            if rest[3] == 1 && rest[8..12] == [192, 0, 2, 1] {
                let mut links = after[4..len - 20].as_chunks::<12>().0.to_vec();
                links.sort_unstable();
                last = Some((after[0], links));
            }
            rest = &rest[len..];
        }
    }
    last
}

/// `said` with the links and networks of each router in an order of their own.
fn in_order(said: Vec<String>) -> Vec<String> {
    let one = |block: String| {
        // BIRD counts some that it does not list any more, by what there was before.
        let is_count = |l: &&str| l.starts_with("Number of LSAs");
        let mut lines: Vec<&str> = block.lines().filter(|l| !is_count(l)).collect();
        let first = lines.iter().position(|l| l.starts_with("\t\t"));
        let first = first.unwrap_or(lines.len());
        lines[first..].sort_unstable();
        lines.join("\n")
    };
    said.into_iter().map(one).collect()
}

/// Whether what was found under `name` has `text`.
fn has(found: &Found, name: &str, text: &str) -> bool {
    let its = found.iter().filter(|(n, _)| n == name);
    let mut lines = its.flat_map(|(_, lines)| lines);
    lines.any(|l| l.contains(text))
}

/// A neighbor in `area`, whose link is called `link`, with a loopback address.
fn plain(area: u8, link: &str) -> String {
    format!(
        "protocol ospf v2 o {{ ipv4 {{ export none; }}; area {area} {{
           interface \"lo\" {{ stub; }};
           interface \"{link}\" {{ hello 1; type ptp; }}; }}; }}"
    )
}

/// What is told of the networks that a router is on, and between areas.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn networks_and_areas() {
    let place = Place::new("on", 131);
    // Without the backbone, which is there all the same.
    let file = "protocol ospf v2 o { ipv4 { export none; };
        area 1 { interface \"AB\" { hello 1; type ptp; }; interface \"d*\" { stub; cost 7; }; };
        area 2 { interface \"AC\" { hello 1; type ptp; }; interface \"lo\" { stub; }; }; }";
    let others = [plain(1, "BA"), plain(2, "CA")];
    let others = [others[0].as_str(), others[1].as_str()];
    let found = place.compare("without a backbone", file, others, 2);
    assert!(has(
        &found,
        "show route protocol o all of B",
        "192.0.2.3/32"
    ));

    // Networks that A is on are told of, kept to itself, or covered by others.
    let others = [plain(0, "BA"), plain(2, "CA")];
    let others = [others[0].as_str(), others[1].as_str()];
    let links = "interface \"AB\" { hello 1; type ptp; }; interface \"d*\" { stub; cost 7; };";
    let area_2 = "area 2 { stubnet 10.98.0.0/16 { hidden; summary; };
        interface \"AC\" { hello 1; type ptp; }; };";
    for (stubnets, told) in [
        (
            "stubnet 10.50.0.0/16; stubnet 10.50.2.0/24 { hidden; };",
            [true, true, false],
        ),
        (
            "stubnet 10.50.0.0/16 { summary; cost 3; }; stubnet 10.50.2.0/24 { cost 5; };",
            [true, false, true],
        ),
        (
            "stubnet 10.50.0.0/16 { summary; hidden; }; stubnet 10.77.0.0/16;",
            [false, false, false],
        ),
    ] {
        let file = format!(
            "protocol ospf v2 o {{ ipv4 {{ export none; }}; area 0 {{ {stubnets} {links} }}; {area_2} }}"
        );
        let found = place.compare(stubnets, &file, others, 2);
        let nets = ["10.50.0.0/16", "10.50.1.0/24", "10.50.2.0/24"];
        let is_told = |net: &&str| has(&found, "show route protocol o all of C", net);
        assert_eq!(nets.each_ref().map(is_told), told, "{stubnets}");
    }
}

/// How packets go on the link to B, and which are taken from there: nobody is adjacent in vain.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn on_the_wire() {
    let place = Place::new("ow", 132);
    let on = |link: &str, options: &str| {
        format!(
            "protocol static {{ ipv4; route 10.77.1.0/24 blackhole; }}
             protocol ospf v2 o {{ ipv4 {{ export where source = RTS_STATIC; }}; area 0 {{
               interface \"{link}\" {{ hello 1; {options} }}; }}; }}"
        )
    };
    let bird = Path::new("bird");
    for (ours, theirs, is_full, most) in [
        ("type ptp;", "type ptp;", true, 1500),
        // RFC 5082: what comes from further away than the link is dropped.
        (
            "type ptp; ttl security; tx dscp 10;",
            "type ptp; ttl security;",
            true,
            1500,
        ),
        ("type ptp; ttl security;", "type ptp;", false, 1500),
        (
            "wait 2; ttl security tx only; tx class 0x55;",
            "wait 2; ttl security;",
            true,
            1500,
        ),
        (
            "wait 2; tx length 256; tx priority 3;",
            "wait 2;",
            true,
            256,
        ),
        (
            "type ptp; real broadcast;",
            "type ptp; real broadcast;",
            true,
            1500,
        ),
        (
            "wait 2; real broadcast;",
            "wait 2; real broadcast;",
            true,
            1500,
        ),
        (
            "type ptp; ptp netmask no; ptp address no;",
            "type ptp;",
            true,
            1500,
        ),
        // Keys of every kind, one after the other, and one that is longer than its digest.
        (
            "type ptp; authentication cryptographic; password \"a secret\" { algorithm keyed sha1; };",
            "type ptp; authentication cryptographic; password \"a secret\" { algorithm keyed sha1; };",
            true,
            1500,
        ),
        (
            "type ptp; authentication cryptographic; password \"old\" { to \"2020-01-01\"; };
             password \"a secret\" { id 9; algorithm hmac md5; from \"2020-01-01\"; };
             password \"new\" { from \"2100-01-01\"; };",
            "type ptp; authentication cryptographic; password \"a secret\" { id 9; algorithm hmac md5; };",
            true,
            1500,
        ),
        (
            "type ptp; authentication simple; password \"old\" { generate to \"2020-01-01\"; };
             password \"longer than eight\";",
            "type ptp; authentication simple; password \"longer than eight\";",
            true,
            1500,
        ),
        (
            "type ptp; authentication cryptographic; password \"a secret\" { algorithm keyed sha512; };",
            "type ptp; authentication cryptographic; password \"another\" { algorithm keyed sha512; };",
            false,
            1500,
        ),
    ] {
        let (_b, b_socket) = place.start(bird, (&place.lab.b, 2), &on("BA", theirs));
        let mut both = Vec::new();
        for program in [bird, &place.ours] {
            let mut running = None;
            let start = || running = Some(place.start(program, (&place.lab.a, 1), &on("AB", ours)));
            let packets = sent(&place.lab, &place.lab.a_link(), "ip", 14, start);
            let (mut a, socket) = running.unwrap();
            let neighbors = birdc(&socket, "show ospf neighbors");
            let full = neighbors.iter().any(|l| l.contains("Full/"));
            let log = a.log_text();
            assert_eq!(full, is_full, "{ours} {program:?}\n{neighbors:?}\n{log}");
            let seen = seen(&packets, place.lab.b_addr.octets(), most);
            both.push((seen, links_of_a(&packets)));
            assert!(a.terminate(Duration::from_secs(20)), "it goes on");
            let gone = wait_for(Duration::from_secs(10), || {
                let routes = birdc(&b_socket, "show ospf neighbors");
                !routes.iter().any(|r| r.contains("Full"))
            });
            assert!(gone, "{ours}");
        }
        assert_eq!(both[0], both[1], "{ours}");
        assert!(!both[0].0.is_empty() && both[0].1.is_some() == is_full);
    }
}

/// Links whose other end stands in the place of a network, or that have none at all.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn links_without_a_network() {
    let place = Place::new("ol", 133);
    let (ab, ba) = (place.lab.a_link(), place.lab.b_link());
    for (ours, theirs, options, full) in [
        ("10.1.0.1 peer 10.1.0.2", "10.1.0.2 peer 10.1.0.1", "", 1),
        (
            "10.1.0.1 peer 10.1.0.2",
            "10.1.0.2 peer 10.1.0.1",
            "type ptp; real broadcast; ptp netmask; ptp address no;",
            1,
        ),
        ("10.9.9.1/32", "10.9.9.2/32", "", 0),
        ("10.9.9.1/32", "10.9.9.2/32", "type ptp;", 1),
        ("10.1.0.0/31", "10.1.0.1/31", "", 1),
    ] {
        for (ns, link, addr) in [(&place.lab.a, &ab, ours), (&place.lab.b, &ba, theirs)] {
            let made = format!("ip addr flush dev {link} && ip addr add {addr} dev {link}");
            assert_eq!(sh(&place.lab, ns, &made), "");
        }
        let on = |link| {
            format!(
                "protocol ospf v2 o {{ ipv4 {{ export none; }}; area 0 {{
                   interface \"lo\" {{ stub; }};
                   interface \"{link}\" {{ hello 1; {options} }}; }}; }}"
            )
        };
        let found = place.compare(
            ours,
            &on("AB"),
            [&on("BA"), "protocol ospf o { ipv4; area 0 { }; }"],
            full,
        );
        let there = has(&found, "show route", "192.0.2.2/32");
        assert_eq!(there, full == 1, "{ours}");
    }
}

/// What goes into a not-so-stubby area, and what of its external routes comes out.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn not_so_stubby_areas() {
    let place = Place::new("os", 134);
    let c = "protocol static { ipv4;
          route 10.70.1.0/24 blackhole { ospf_metric2 = 5; ospf_tag = 9; };
          route 10.70.2.0/24 blackhole { ospf_metric2 = 50; };
          route 10.70.3.0/24 blackhole { ospf_metric1 = 7; };
          route 10.71.0.0/24 blackhole { ospf_metric1 = 8; };
          route 10.72.0.0/16 blackhole { ospf_metric2 = 3; }; }
        protocol ospf v2 o { ipv4 { export where source = RTS_STATIC; }; area 1 { nssa;
          interface \"CA\" { hello 1; type ptp; }; }; }";
    let b = plain(0, "BA");
    for (options, told, default) in [
        ("", "10.70.1.0/24", "OSPF-IA"),
        (
            "translator; external { 10.70.0.0/16 tag 77; 10.71.0.0/16; 10.72.0.0/16; 10.60.0.0/16; };",
            "10.70.0.0/16",
            "OSPF-IA",
        ),
        (
            "summary; default nssa; default cost 33;
             external { 10.70.0.0/16 hidden; 10.70.1.0/24; 10.71.0.0/16 hidden; };",
            "10.70.1.0/24",
            "OSPF-E1",
        ),
        (
            "summary; default nssa; default cost2 44;",
            "10.70.1.0/24",
            "OSPF-E2",
        ),
        ("summary;", "10.70.1.0/24", ""),
    ] {
        let file = format!(
            "protocol static {{ ipv4; route 10.99.0.0/16 blackhole; }}
             protocol ospf v2 o {{ ipv4 {{ export where source = RTS_STATIC; }};
               area 0 {{ interface \"AB\" {{ hello 1; type ptp; }}; }};
               area 1 {{ nssa; {options} interface \"AC\" {{ hello 1; type ptp; }}; }}; }}"
        );
        let found = place.compare(options, &file, [&b, c], 2);
        assert!(
            has(&found, "show route protocol o all of B", told),
            "{options}"
        );
        let routes = "show route protocol o all of C";
        let its = found.iter().filter(|(n, _)| n == routes);
        let mut its = its
            .flat_map(|(_, all)| all)
            .filter(|r| r.starts_with("0.0.0.0/0"));
        let is_as_said = its.next().map_or(default.is_empty(), |r| {
            r.lines().any(|l| l.trim() == format!("source: {default}"))
        });
        assert!(is_as_said, "{options}");
    }
}

/// Interfaces without a carrier, which are there or not, and what goes out of each of several.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn links_and_ways() {
    let place = Place::new("oc", 135);
    // B and C both have the network 10.77.0.0/16, and a route from outside; C is in another area,
    // and further away.
    let other = |area: u8, link: &str| {
        format!(
            "protocol static {{ ipv4; route 10.88.0.0/16 blackhole; }}
             protocol ospf v2 o {{ ipv4 {{ export where source = RTS_STATIC; }};
               area {area} {{ stubnet 10.77.0.0/16 {{ cost {}; }};
                 interface \"{link}\" {{ hello 1; wait 2; }}; }}; }}",
            30 - 10 * u32::from(area)
        )
    };
    let others = [other(0, "BA"), other(0, "CA")];
    let far = other(1, "CA");
    for (options, c, on_c) in [
        ("", others[1].as_str(), 0),
        ("check link no; ecmp weight 7;", others[1].as_str(), 0),
        ("ecmp weight 3;", far.as_str(), 1),
        ("rfc1583", far.as_str(), 1),
    ] {
        let (compat, options) = match options {
            "rfc1583" => ("rfc1583compat;", ""),
            other => ("", other),
        };
        let areas = |rest: &str| {
            let ac = "interface \"AC\" { hello 1; wait 2; cost 20; };";
            let ab = format!("interface \"AB\" {{ hello 1; wait 2; cost 10; {options} }};");
            let more = format!(
                "interface \"d0\" {{ stub; {options} }}; interface \"d1\" {{ hello 1; wait 2; {options} }};"
            );
            if on_c == 0 {
                format!(
                    "area 0 {{ {ab} {} {more} {rest} }};",
                    ac.replace("20", "10")
                )
            } else {
                format!("area 0 {{ {ab} {more} {rest} }}; area 1 {{ {ac} }};")
            }
        };
        let file = format!(
            "protocol ospf v2 o {{ ipv4 {{ export none; }}; {compat} {} }}",
            areas(&format!("interface \"d2\" {{ type ptp; {options} }};"))
        );
        let link = |up: &str| {
            let all = format!("for d in x0 x1 x2; do ip link set $d {up}; done");
            (place.lab.a.as_str(), all, 2)
        };
        let steps = [link("down"), link("up")];
        let steps = if on_c == 0 { &steps[..] } else { &[] };
        let found = place.compare_after(options, &file, [&others[0], c], 2, steps);
        // Not from the side: 16.4.1 has the way inside the area of C before the shorter one to B.
        let routes = "show route";
        let outside = |f: &Found, via: String| {
            let its = f.iter().filter(|(n, _)| n == routes);
            let mut its = its.flat_map(|(_, all)| all);
            its.any(|r| r.starts_with("10.88.0.0/16") && r.contains(&via))
        };
        let (by_b, by_c) = (
            format!("via {}", place.lab.b_addr),
            format!("via {}", place.lab.c_addr),
        );
        let first = &found[0];
        assert_eq!(
            outside(first, by_c),
            on_c == 0 || compat.is_empty(),
            "{options}"
        );
        assert!(on_c == 0 || compat.is_empty() || outside(first, by_b));
        if let [_, down, up] = &found[..] {
            assert_eq!(
                has(down, "show ospf interface", "State: Loopback"),
                options.is_empty()
            );
            assert!(!has(up, "show ospf interface", "State: Loopback"));
            assert!(has(first, "the kernel", "nexthop via"));
        }
    }
}

/// One network of all three on which each packet goes to one neighbor: a link to each, or one with
/// a Designated Router.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn networks_without_broadcasts() {
    let place = Place::new("ob", 136);
    let lab = &place.lab;
    let (ab, ac, ba) = (lab.a_link(), lab.a2_link(), lab.b_link());
    let ca = ac.replace("a2", "c");
    let bridge = format!(
        "ip link add lan type bridge mcast_snooping 0 && ip link set {ab} master lan &&
         ip link set {ac} master lan && ip addr flush dev {ab} && ip addr flush dev {ac} &&
         ip addr add 10.1.0.1/24 dev lan && ip link set lan up"
    );
    assert_eq!(sh(lab, &lab.a, &bridge), "");
    for (ns, link, n) in [(&lab.b, &ba, 2), (&place.c, &ca, 3)] {
        let made = format!("ip addr flush dev {link} && ip addr add 10.1.0.{n}/24 dev {link}");
        assert_eq!(sh(lab, ns, &made), "");
    }
    let on = |link: &str, options: &str| {
        format!(
            "protocol ospf v2 o {{ ipv4 {{ export none; }}; area 0 {{ interface \"lo\" {{ stub; }};
               interface \"{link}\" {{ hello 1; wait 3; {options} }}; }}; }}"
        )
    };
    let known = "neighbors { 10.1.0.1 eligible; 10.1.0.2 eligible; 10.1.0.3; };";
    let ptmp = format!("type ptmp; {known}");
    let nbma = format!("type nbma; poll 2; {known}");
    let both = "type nbma; poll 2; neighbors { 10.1.0.1; 10.1.0.2 eligible; 10.1.0.3 eligible; };";
    let both = both.to_owned();
    for (a, b, c, full) in [
        (ptmp.as_str(), ptmp.clone(), ptmp.clone(), 2),
        // Who is not named is heard all the same, or not.
        ("type ptmp;", ptmp.clone(), ptmp.clone(), 2),
        (
            "type ptmp; strict nonbroadcast; neighbors { 10.1.0.2; };",
            ptmp.clone(),
            ptmp.clone(),
            1,
        ),
        // Whose priority is highest leads, and one without waits to be spoken to.
        (
            nbma.as_str(),
            format!("priority 5; {nbma}"),
            "type nbma; priority 0;".to_owned(),
            2,
        ),
        (
            "type nbma; priority 0;",
            format!("priority 5; {both}"),
            both.clone(),
            2,
        ),
    ] {
        let found = place.compare(a, &on("lan", a), [&on("BA", &b), &on("CA", &c)], full);
        let host = "10.1.0.2/32";
        assert_eq!(has(&found, "show route", host), a.contains("ptmp"), "{a}");
    }
}

/// Virtual links: an area that is joined to the backbone through another one, and the other end
/// of it, whose packets are signed.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn virtual_links() {
    let place = Place::new("ov", 137);
    let ospf = |areas: &str| {
        format!(
            "protocol static {{ ipv4; route 10.99.0.0/16 blackhole; }}
             protocol ospf v2 o {{ ipv4 {{ export where source = RTS_STATIC; }}; {areas} }}"
        )
    };
    // NOTE(interop): over a link of two BIRD's virtual links do not come up.
    let link = |name: &str, options: &str| {
        format!("interface \"{name}\" {{ hello 1; wait 2; {options} }};")
    };
    let key = "hello 1; authentication cryptographic; password \"far\" { algorithm hmac sha256; };";
    let (ab, ac) = (link("AB", "cost 7;"), link("AC", "type ptp;"));
    let (ba, ca) = (link("BA", ""), link("CA", "type ptp;"));
    let lo = "interface \"lo\" { stub; };";
    // C, the backbone in B and A in between; and the backbone in C, B at the end.
    let first = [
        ospf(&format!(
            "area 1 {{ virtual link 192.0.2.2 {{ hello 1; }}; {ab} }}; area 2 {{ {ac} }};"
        )),
        ospf(&format!(
            "area 0 {{ {lo} }}; area 1 {{ virtual link 192.0.2.1 {{ hello 1; }}; {ba} }};"
        )),
        ospf(&format!("area 2 {{ {lo} {ca} }};")),
    ];
    let second = [
        ospf(&format!(
            "area 0 {{ {ac} networks {{ 10.98.0.0/16; }}; }};
             area 1 {{ virtual link 192.0.2.2 {{ {key} }}; {ab} }};"
        )),
        ospf(&format!(
            "area 0 {{ }}; area 1 {{ virtual link 192.0.2.1 {{ {key} }}; {ba} }}; area 3 {{ {lo} }};"
        )),
        ospf(&format!("area 0 {{ {lo} {ca} }};")),
    ];
    for [a, b, c] in [first, second] {
        let found = place.compare("a virtual link", &a, [&b, &c], 3);
        for (of, net) in [("B", "192.0.2.3/32"), ("C", "192.0.2.2/32")] {
            let routes = format!("show route protocol o all of {of}");
            assert!(has(&found, &routes, net), "{net} {a}");
        }
        assert!(has(&found, "show ospf ", "Transit:\tYes"));
    }
}

/// A neighbor that starts again (RFC 3623) is still there for the others, unless we are not to help
/// it. It is FRR, as BIRD 3.4.1 tells its neighbors nothing of it.
#[test]
#[ignore = "needs root, bird, frr and iproute2"]
fn a_neighbor_that_starts_again() {
    let place = Place::new("og", 138);
    let lab = &place.lab;
    let ospfd = |options: &str| {
        format!(
            "interface {}\n ip ospf hello-interval 1\n ip ospf dead-interval 4\n{options}\
             router ospf\n ospf router-id 192.0.2.2\n network 0.0.0.0/0 area 0\n \
             capability opaque\n graceful-restart grace-period 60\n",
            lab.b_link()
        )
    };
    let (_c, c) = place.start(Path::new("bird"), (&place.c, 3), &plain(2, "CA"));
    let there = || {
        let routes = birdc(&c, "show route protocol o");
        routes.iter().any(|r| r.starts_with("192.0.2.2/32"))
    };
    for (options, theirs, is_helped) in [
        ("type ptp;", " ip ospf network point-to-point\n", true),
        // It is the Designated Router.
        ("wait 2;", " ip ospf priority 9\n", true),
        ("type ptp;", " ip ospf network point-to-point\n", false),
    ] {
        let mut frr = Frr::start(lab, &lab.b, &[("zebra", ""), ("ospfd", &ospfd(theirs))]);
        let no = if is_helped {
            ""
        } else {
            "graceful restart no;"
        };
        let file = format!(
            "protocol ospf v2 o {{ ipv4 {{ export none; }}; {no}
               area 0 {{ interface \"AB\" {{ hello 1; {options} }}; }};
               area 2 {{ interface \"AC\" {{ hello 1; type ptp; }}; }}; }}"
        );
        let (mut a, socket) = place.start(&place.ours, (&lab.a, 1), &file);
        assert!(wait_for(Duration::from_secs(60), there), "{}", a.log_text());
        // What FRR has to say of its links goes out no sooner than 5 seconds after the last time.
        std::thread::sleep(Duration::from_secs(7));
        let said = frr.vtysh(lab, "ospfd", "graceful-restart prepare ip ospf");
        assert!(!said.contains('%'), "{said}");
        let down = std::thread::scope(|s| {
            // As long as it is away. Once back, FRR 8.4 says what links it has without the one to
            // A first and with it 5 seconds later, so its route goes for that long, whoever helps.
            let watch = s.spawn(|| {
                let mut lost = false;
                wait_for(Duration::from_secs(20), || {
                    let gone = !there();
                    let is_back = a.log_text().contains("why=\"it is back\"");
                    lost = gone && !is_back;
                    gone || is_back
                });
                lost
            });
            frr.kill_and_start(lab, "ospfd", Duration::from_secs(8));
            watch.join().unwrap()
        });
        assert_eq!(down, !is_helped, "{options}\n{}", a.log_text());
        let full = || {
            let all = birdc(&socket, "show ospf neighbors");
            all.iter().filter(|n| n.contains("Full")).count() == 2 && there()
        };
        assert!(wait_for(Duration::from_secs(60), full), "{}", a.log_text());
        let log = a.log_text();
        assert_eq!(log.contains("why=\"it is back\""), is_helped, "{log}");
        assert!(a.terminate(Duration::from_secs(20)), "it goes on");
        drop(frr);
        let gone = wait_for(Duration::from_secs(10), || !there());
        assert!(gone, "{options}");
    }
}

/// Several interfaces of OSPF on one of the kernel's: one for each network that it is on, and one
/// for each instance (RFC 6549), in one area or in two.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn several_on_one_interface() {
    let place = Place::new("oi", 139);
    let lab = &place.lab;
    for (ns, link, n) in [(&lab.a, lab.a_link(), 1), (&lab.b, lab.b_link(), 2)] {
        // The last one is in the network of another.
        let made = format!(
            "ip addr add 10.4.0.{n}/24 dev {link} && ip addr add 10.4.0.10{n}/24 dev {link}"
        );
        assert_eq!(sh(lab, ns, &made), "");
    }
    let on = |areas: &str, link: &str| {
        let areas = areas.replace("LINK", &format!("interface \"{link}\""));
        format!("protocol ospf v2 o {{ ipv4 {{ export none; }}; {areas} }}")
    };
    let lo = "interface \"lo\" { stub; };";
    let two = "{ hello 1; type ptp; }";
    for (areas, theirs, full) in [
        (format!("area 0 {{ {lo} LINK {two}; }};"), None, 2),
        (
            format!(
                "area 0 {{ {lo} LINK 10.99.139.0/24 {{ hello 1; wait 2; }}; }};
                 area 1 {{ LINK 10.4.0.0/24 {two}; }};"
            ),
            None,
            2,
        ),
        (
            format!(
                "area 0 {{ {lo} LINK 10.4.0.0/24 instance 5 {two}; }};
                 area 1 {{ LINK 10.4.0.0/24 instance 7 {{ hello 1; type ptp; cost 3; }}; }};"
            ),
            None,
            2,
        ),
        // The other side has one of the instances alone.
        (
            format!(
                "instance id 5; area 0 {{ {lo} LINK 10.4.0.0/24 {two}; LINK instance 7 {two}; }};"
            ),
            Some(format!(
                "area 0 {{ {lo} LINK 10.4.0.0/24 instance 5 {two}; }};"
            )),
            1,
        ),
    ] {
        let theirs = theirs.unwrap_or_else(|| areas.clone());
        let b = on(&theirs, "BA");
        let c = "protocol ospf o { ipv4; area 0 { }; }";
        let found = place.compare(&areas, &on(&areas, "AB"), [&b, c], full);
        assert!(has(&found, "show route", "192.0.2.2/32"), "{areas}");
    }
}

/// The provider's edge of a VPN (RFC 4577): B takes what it tells of, and C does not, which is one
/// too.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn the_edge_of_a_vpn() {
    let place = Place::new("oe", 140);
    let on = |options: &str, areas: &str, net: &str| {
        format!(
            "protocol static {{ ipv4; route {net} blackhole; }}
             protocol ospf v2 o {{ {options} ipv4 {{ export where source = RTS_STATIC; }}; {areas} }}"
        )
    };
    let link = |name: &str| format!("interface \"{name}\" {{ hello 1; type ptp; }};");
    let (ab, ac, ba, ca) = (link("AB"), link("AC"), link("BA"), link("CA"));
    let a = format!("area 0 {{ {ab} }}; area 1 {{ nssa; summary; default nssa; {ac} }};");
    let a = on("vpn pe;", &a, "10.99.1.0/24");
    let b = on("", &format!("area 0 {{ {ba} }};"), "10.99.2.0/24");
    let c = on(
        "vpn pe;",
        &format!("area 1 {{ nssa; {ca} }};"),
        "10.99.3.0/24",
    );
    let found = place.compare("vpn pe", &a, [&b, &c], 2);
    let b_has = |net| has(&found, "show route protocol o all of B", net);
    assert_eq!(["10.99.1.0/24", "10.99.3.0/24"].map(b_has), [true, false]);
    assert!(has(&found, "show route", "10.99.2.0/24"));
}
