//! BIRD's own `birdc` with bgpfcd (`docs/control.md`, "BIRD's commands"): it is answered as
//! by the BIRD at the other end of the session.
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird` and `birdc` on `PATH`, and a
//! built `bgpfcd`.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use interop::{BgpfcdOpts, Bird, BirdOpts, Lab, NeighborOpts, bgpfcctl, start_bgpfcd, wait_for};

/// What `birdc` prints of the daemon at `socket`, without its greeting. The times are `TIME`.
fn birdc(socket: &Path, args: &[&str]) -> Vec<String> {
    let mut cmd = Command::new("birdc");
    let out = cmd.arg("-s").arg(socket).args(args).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let is_time = |w: &&str| w.len() == 12 && w.matches(':').count() == 2 && w.contains('.');
    let even = |line: &str| {
        let mut line = line.trim_end().to_owned();
        let words: Vec<String> = (line.split([' ', ']']).filter(is_time))
            .map(str::to_owned)
            .collect();
        for w in words {
            line = line.replace(&w, "TIME");
        }
        line
    };
    text.lines().skip(1).map(even).collect()
}

/// What each line begins with, up to its first value.
fn shape(lines: &[String]) -> Vec<String> {
    let key = |l: &String| {
        let end = l.find(": ").map_or(l.len(), |i| i + 1);
        l[..end].to_owned()
    };
    lines.iter().map(key).collect()
}

/// The lines of a route with the names that version 3 has for them, and none of those that only
/// it has. The last of them has numbers of BIRD's own.
fn attributes(route: &[String]) -> Vec<String> {
    let new = [
        "preference: ",
        "from: ",
        "source: ",
        "Internal route handling values: ",
    ];
    let is_old = |l: &&String| !l.starts_with("Type: ") && !new.iter().any(|n| l.starts_with(n));
    let named = |l: &String| {
        l.replace("BGP.as_path: ", "bgp_path: ")
            .replace("BGP.", "bgp_")
    };
    route.iter().filter(is_old).map(named).collect()
}

/// The session, line for line but for what the two can do and count.
fn same_session(both: [&Path; 2]) {
    let session = both.map(|s| {
        let lines = shape(&birdc(s, &["show", "protocols", "all", "peer"]));
        let known = |l: &String| {
            let l = l.trim_start();
            [
                "BGP state:",
                "Neighbor address:",
                "Neighbor AS:",
                "Local AS:",
                "Neighbor ID:",
            ]
            .iter()
            .chain(&[
                "Session:",
                "Source address:",
                "Hold timer:",
                "Keepalive timer:",
            ])
            .chain(&["Channel ipv4", "State:", "Table:", "Preference:", "Routes:"])
            .chain(&["Import updates:", "Export withdraws:", "BGP Next hop:"])
            .any(|k| l == *k)
        };
        lines.into_iter().filter(known).collect::<Vec<_>>()
    });
    assert!(session[0].len() > 14, "{session:?}");
    assert_eq!(session[0], session[1]);
}

/// Commands that both do alike, in short forms too, which `birdc` spells out.
fn same_answers(both: [&Path; 2]) {
    for command in [
        "show protocols nobody*",
        "sh ro 203.0.113.0/24",
        "show interfaces summary",
        "show bfd sessions",
        "eval 2 + 3",
        "configure confirm",
        "disable peer",
        "disable peer",
        "enable peer",
    ] {
        let args: Vec<&str> = command.split(' ').collect();
        let [theirs, ours] = both.map(|s| birdc(s, &args));
        assert_eq!(theirs.len(), ours.len(), "{command}: {theirs:?} {ours:?}");
        if !command.contains("interfaces") && !command.contains("nobody") {
            assert_eq!(theirs, ours, "{command}");
        }
    }
}

#[test]
#[ignore = "needs root, bird and iproute2"]
fn birdc_is_answered_as_by_bird() {
    let lab = Lab::new("bc", 1);
    let bird = Bird::start(
        &lab,
        &lab.b.clone(),
        &BirdOpts {
            local_as: 65_001,
            local: lab.b_addr,
            local_port: 179,
            neighbor: lab.a_addr,
            neighbor_port: 179,
            remote_as: 65_000,
            hold_time: 30,
            passive: true,
            statics: vec!["192.0.2.0/24".to_owned()],
            channel: String::new(),
            protocol: String::new(),
            export: String::new(),
        },
    );
    let socket = lab.dir.join("bird-of-bgpfcd.ctl");
    let own = lab.dir.join("bgpfcd.sock");
    let mut opts = BgpfcdOpts::single(65_000, lab.a_addr, {
        let mut n = NeighborOpts::new(lab.b_addr, 65_001);
        n.extra = "name peer; families ipv4-unicast;".to_owned();
        n
    });
    opts.extra = format!(
        "control {{ socket \"{}\"; bird-socket \"{}\"; }}\noriginate {{ 198.51.100.0/24; }}",
        own.display(),
        socket.display()
    );
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts);
    let both = [bird.socket(), socket.as_path()];
    let up = wait_for(Duration::from_secs(40), || {
        let there = |socket: &Path, net: &str| birdc(socket, &["show", "route", net]).len() > 2;
        there(bird.socket(), "198.51.100.0/24") && socket.exists() && there(&socket, "192.0.2.0/24")
    });
    assert!(up, "{}", bgpfcd.log_text());
    // Each has one route from the other, which differ in nothing but whose they are.
    let route = |socket: &Path, net: &str, asn: &str, hop: &str| {
        let lines = birdc(socket, &["show", "route", net, "all"]);
        let one = |l: &String| {
            let l = l
                .replace(net, "NET")
                .replace(asn, "ASN")
                .replace(hop, "HOP");
            // The name of the interface, and the blanks after a network of another length.
            let l = l.split(" on ").next().unwrap_or_default().to_owned();
            l.split_whitespace().collect::<Vec<_>>().join(" ")
        };
        lines.iter().map(one).collect::<Vec<_>>()
    };
    let theirs = route(
        bird.socket(),
        "198.51.100.0/24",
        "65000",
        &lab.a_addr.to_string(),
    );
    let ours = route(&socket, "192.0.2.0/24", "65001", &lab.b_addr.to_string());
    assert!(
        ours[1].starts_with("NET unicast [peer TIME") && ours.len() == 11,
        "{ours:?}"
    );
    assert_eq!(attributes(&theirs), attributes(&ours));
    same_session(both);
    same_answers(both);
    // `bgpfcctl` knows them over its own socket.
    let (text, ok) = bgpfcctl(&own, &["sh", "pro", "peer"]);
    assert!(ok && text.contains("peer       BGP"), "{text}");
    let (text, ok) = bgpfcctl(&own, &["show", "route", "203.0.113.0/24"]);
    assert!(!ok && text.contains("Network not found"), "{text}");
    let (text, ok) = bgpfcctl(&own, &["bird", "show", "status"]);
    assert!(ok && text.contains("Daemon is up and running"), "{text}");
}
