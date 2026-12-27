//! `protocol radv` in a configuration of BIRD's (`docs/bird.md`): BIRD and bgpfcd run the same
//! file, one after the other in the same place, on two links with a host on each. The router
//! advertisements that each sends, what the hosts make of them and what `birdc` says are the
//! same, also when the trigger goes, an address changes, a host asks and the daemon stops.
//!
//! It is `#[ignore]`: it needs root, `iproute2`, `tcpdump`, `bird` and `birdc` of version 3 on
//! `PATH`, a built `bgpfcd` and `bgpfc-igpd`, and a kernel with IPv6 (`docs/lab.md`).

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::time::Duration;

use bgpfc_radv::{Advertisement, Opt};
use interop::igp::{Found, birdc, differences, sent as capture, sh};
use interop::{Daemon, Lab, bgpfcd_path, igpd_path, wait_for};

/// The advertisements that A sends on `dev` while `what` is done and for `seconds`, without how
/// often each is: its receiver, its hop limit and all that it says, but for a route to everywhere
/// unless `with_default`.
fn sent(
    lab: &Lab,
    dev: &str,
    (seconds, with_default): (u64, bool),
    what: impl FnOnce(),
) -> Vec<String> {
    let mut found = BTreeSet::new();
    for ip in capture(lab, dev, "icmp6 and ip6[40] == 134", seconds, what) {
        // A link-local address comes from the MAC address of the link.
        let to = match <[u8; 16]>::try_from(&ip[24..40]).unwrap() {
            to @ [0xff, ..] => std::net::Ipv6Addr::from(to).to_string(),
            _ => "one host".to_owned(),
        };
        let mut read = Advertisement::decode(&ip[40..]).unwrap();
        // The routes lie in BIRD's table in no order, and are the last options.
        let first = |o: &Opt| matches!(o, Opt::Route { .. });
        let first = read.options.iter().position(first);
        let first = first.unwrap_or(read.options.len());
        assert!(
            read.options[first..]
                .iter()
                .all(|o| matches!(o, Opt::Route { .. }))
        );
        read.options[first..].sort_by_key(|o| format!("{o:?}"));
        // What a reader passes over is in the octets.
        assert_eq!(read.encode().len(), ip.len() - 40);
        let is_default =
            |o: &Opt| matches!(o, Opt::Route { prefix, .. } if prefix.prefix_len() == 0);
        read.options.retain(|o| with_default || !is_default(o));
        found.insert(format!("to {to}, hop limit {}: {read:#?}", ip[7]));
    }
    found.into_iter().collect()
}

/// What a host has from the advertisements: its addresses, and its routes.
fn host(lab: &Lab, ns: &str) -> Vec<String> {
    let addresses = sh(lab, ns, "ip -6 -o addr show scope global");
    let routes = sh(lab, ns, "ip -6 route show proto ra");
    let all = format!("{addresses}\n{routes}");
    // Without the times that are left.
    let cut = |l: &str| {
        let words: Vec<&str> = l.split_whitespace().collect();
        let mut out = Vec::new();
        let mut rest = words.iter();
        while let Some(w) = rest.next() {
            if ["expires", "valid_lft", "preferred_lft"].contains(w) {
                rest.next();
            } else {
                out.push(*w);
            }
        }
        out.join(" ")
    };
    let mut all: Vec<String> = all.lines().map(cut).filter(|l| !l.is_empty()).collect();
    all.sort();
    all
}

/// Run `program` with `files`, one after the other: everything that is to be the same.
fn outcome(lab: &Lab, program: &Path, files: &[String; 2]) -> Found {
    let c = lab.c.as_ref().unwrap();
    let (ab, ac) = (lab.a_link(), lab.a2_link());
    let socket = lab.dir.join("run.ctl");
    let _ = fs::remove_file(&socket);
    let paths = [1, 2].map(|n| lab.dir.join(format!("bird-{n}.conf")));
    for (path, text) in paths.iter().zip(files) {
        fs::write(path, text).unwrap();
    }
    // Hosts that begin anew.
    for (ns, dev) in [(&lab.b, lab.b_link()), (c, ac.replace("a2", "c"))] {
        let _ = sh(lab, ns, "sysctl -qw net.ipv6.conf.all.forwarding=0");
        let _ = sh(
            lab,
            ns,
            &format!("sysctl -qw net.ipv6.conf.{dev}.accept_ra=1"),
        );
        let _ = sh(lab, ns, &format!("ip link set {dev} down"));
        let _ = sh(lab, ns, &format!("ip link set {dev} up"));
    }
    let _ = sh(lab, &lab.a, "sysctl -qw net.ipv6.conf.all.forwarding=1");
    let of_a = format!("ip addr replace 2001:db8:9::1/64 dev {ab} nodad");
    let _ = sh(lab, &lab.a, &of_a);
    // Their link-local addresses take a second.
    std::thread::sleep(Duration::from_secs(4));

    let mut cmd = lab.exec(&lab.a, program.to_str().unwrap());
    cmd.args(["-f", "-c", paths[0].to_str().unwrap()]);
    cmd.args(["-s", socket.to_str().unwrap()]);
    let mut daemon = Daemon::start(cmd, lab.dir.join("run.log"));
    let up = || birdc(&socket, "show radv interfaces").len() > 3;
    assert!(
        wait_for(Duration::from_mins(3), up),
        "{}\n{:#?}\n{}",
        daemon.log_text(),
        birdc(&socket, "show radv interfaces"),
        sh(lab, &lab.a, "ip -6 addr")
    );
    // What went out as it began can have been without some of the routes.
    std::thread::sleep(Duration::from_secs(8));
    let mut all: Found = Vec::new();
    let mut look = |what: &str, said: Vec<String>, on: [Vec<String>; 2]| {
        all.push((what.to_owned(), said));
        for (dev, packets) in ["B", "C"].into_iter().zip(on) {
            all.push((format!("{what}: sent to {dev}"), packets));
        }
        all.push((format!("{what}: B"), host(lab, &lab.b)));
        all.push((format!("{what}: C"), host(lab, c)));
        for command in [
            "show radv interfaces",
            "show radv interfaces r \"v*a\"",
            "show radv interfaces own",
            "show protocols",
            "show protocols all r",
            "show route export r all",
        ] {
            all.push((format!("{what}: {command}"), birdc(&socket, command)));
        }
    };
    let both = |of| [&ab, &ac].map(|dev| sent(lab, dev, of, || ()));
    look("start", Vec::new(), both((12, true)));
    // The host asks, as it does when its link comes up.
    let asked = sent(lab, &ab, (8, true), || {
        let dev = lab.b_link();
        let _ = sh(
            lab,
            &lab.b,
            &format!("ip link set {dev} down; ip link set {dev} up"),
        );
    });
    look("asked", Vec::new(), [asked, Vec::new()]);
    // Without the routes of `own` the trigger is gone, too.
    for command in [
        "disable own",
        "enable own",
        "disable r",
        "enable r",
        "restart r",
    ] {
        let said = birdc(&socket, command);
        assert!(command == "disable r" || wait_for(Duration::from_mins(3), up));
        std::thread::sleep(Duration::from_secs(8));
        look(command, said, both((8, true)));
    }
    // What there is to say is another. (BIRD 3.4.1 crashes at this with a `trigger`. And what
    // was the trigger is a route as any other then, of which it tells only from its next start.)
    let said = birdc(&socket, &format!("configure \"{}\"", paths[1].display()));
    std::thread::sleep(Duration::from_secs(8));
    look("configure", said, both((8, false)));
    // An address goes, and hosts are told so.
    let _ = sh(
        lab,
        &lab.a,
        &format!("ip addr del 2001:db8:9::1/64 dev {ab}"),
    );
    std::thread::sleep(Duration::from_secs(8));
    look("an address goes", Vec::new(), both((8, false)));
    let last = sent(lab, &ac, (8, false), || {
        assert!(daemon.terminate(Duration::from_secs(20)), "it goes on");
    });
    // Routes go with the router, which the one before may not have said yet.
    let last = last.into_iter().filter(|p| !p.contains("lifetime: 77"));
    all.push(("the last ones".to_owned(), last.collect()));
    all
}

#[test]
#[ignore = "needs root, bird, tcpdump, iproute2 and a kernel with IPv6"]
fn the_same_radv_does_the_same() {
    let mut lab = Lab::new("bv", 216);
    let _ = lab.add_c();
    if !lab.add_ipv6() {
        eprintln!("skipped: this kernel has no IPv6");
        return;
    }
    let (ab, ac) = (lab.a_link(), lab.a2_link());
    let file = |common: &str, of_b: &str, of_c: &str| {
        format!(
            "router id 192.0.2.1;\n\
             protocol device {{ }}\n\
             protocol static own {{ ipv6;\n\
               route ::/0 via 2001:db8:8::2;\n\
               route 2001:db8:a1::/48 blackhole;\n\
               route 2001:db8:a2::/48 via 2001:db8:8::2 \
                 {{ radv_preference = RA_PREF_HIGH; radv_lifetime = 77; }};\n\
               route 2001:db8:a3::1/128 unreachable {{ radv_preference = RA_PREF_LOW; }};\n\
               route fd00:1::/32 unreachable;\n\
             }}\n\
             protocol radv r {{\n\
               ipv6 {{ export where net !~ [ fd00::/8+ ]; }};\n\
               propagate routes yes; rdnss 2001:db8::53;\n\
               prefix 2001:db8:8::/48 {{ skip; }};\n\
               {common}\n\
               interface \"{ab}\" {{ max ra interval 5; min ra interval 3; min delay 1;\n\
                 {of_b} }};\n\
               interface \"{ac}\" {{ max ra interval 4; min delay 1; route linger time 4;\n\
                 {of_c} }};\n\
             }}\n"
        )
    };
    let files = [
        file(
            "trigger ::/0; dnssl { domain \"a.example\"; domain \"lab\"; lifetime 99; }; \
             custom option type 200 value hex:01:02:03:04:05:06:07;",
            "solicited ra unicast; other config; link mtu 1400; reachable time 30000; \
             retrans timer 1000; current hop limit 32; default preference high; \
             default lifetime 100; route lifetime 90 sensitive; route preference low; \
             route linger time 100; rdnss { ns 2001:db8::54; ns 2001:db8::55; lifetime mult 7; }; \
             dnssl \"b.example\"; dnssl local; \
             prefix 2001:db8:9::/64 { valid lifetime 600; preferred lifetime 300 sensitive; };",
            "",
        ),
        file(
            "",
            "managed; default lifetime 100 sensitive no; route lifetime 90 sensitive; \
             prefix linger time 60;",
            "default lifetime 0; route lifetime 0;",
        ),
    ];
    let ours = lab.dir.join("bird");
    let _ = igpd_path();
    symlink(bgpfcd_path(), &ours).unwrap();
    let theirs = outcome(&lab, Path::new("bird"), &files);
    let own = outcome(&lab, &ours, &files);
    let log = fs::read_to_string(lab.dir.join("run.log")).unwrap();
    let differ = differences(&theirs, &own);
    assert!(differ.is_empty(), "{log}\n{differ}=== end");
    let get = |what: &str| &theirs.iter().find(|(w, _)| w == what).unwrap().1;
    assert_ne!(get("start: sent to B"), &Vec::<String>::new());
    assert!(
        get("asked: sent to B")
            .iter()
            .any(|p| p.contains("to one host"))
    );
    assert!(get("start: B").iter().any(|r| r.starts_with("default")));
    assert_ne!(get("the last ones"), &Vec::<String>::new());
}
