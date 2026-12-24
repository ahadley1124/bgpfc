//! The `bmp-station` block (RFC 7854, RFC 8671, RFC 9069), with pmacct's
//! `pmbmpd`, a station that knows nothing of bgpfc (AGENTS.md §5,
//! `interop/` row).
//!
//! The test is `#[ignore]`: it needs root, `iproute2`, `bird`, `pmbmpd` and
//! a built `bgpfcd`. CI runs it with `--include-ignored` under sudo.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Daemon, Lab, NeighborOpts, bgpfcctl, bgpfcd_config, read,
    start_bgpfcd, wait_for,
};

const B_AS: u32 = 65_001;
const C_AS: u32 = 4_200_000_001;

/// pmbmpd in A's namespace, and the file it writes a line of JSON to for
/// every route and every message about a session.
struct Station {
    daemon: Daemon,
    file: PathBuf,
}

impl Station {
    fn start(lab: &Lab, name: &str) -> Station {
        let file = lab.dir.join(format!("{name}.json"));
        let config = lab.dir.join(format!("{name}.conf"));
        fs::write(
            &config,
            format!(
                "bmp_daemon_ip: 127.0.0.1\n\
                 bmp_daemon_port: 11019\n\
                 bmp_daemon_msglog_file: {}\n\
                 bmp_daemon_msglog_output: json\n",
                file.display()
            ),
        )
        .expect("pmbmpd's configuration");
        let mut cmd = lab.exec(&lab.a, "pmbmpd");
        cmd.arg("-f").arg(&config);
        let daemon = Daemon::start(cmd, lab.dir.join(format!("{name}.log")));
        // bgpfcd tries again only after half a minute.
        let ok = wait_for(Duration::from_secs(10), || {
            daemon.log_text().contains("waiting for BMP data")
        });
        assert!(ok, "{}", daemon.log_text());
        Station { daemon, file }
    }

    /// The lines that have all of `parts`.
    fn lines(&self, parts: &[&str]) -> Vec<String> {
        read(&self.file)
            .lines()
            .filter(|l| parts.iter().all(|p| l.contains(p)))
            .map(str::to_owned)
            .collect()
    }

    fn wait(&self, parts: &[&str], count: usize) {
        let ok = wait_for(Duration::from_secs(40), || self.lines(parts).len() >= count);
        assert!(
            ok,
            "no {count} of {parts:?}\n{}\n{}",
            read(&self.file),
            self.daemon.log_text()
        );
    }
}

/// BIRD in B, with these prefixes.
fn bird(lab: &Lab, statics: &[&str]) -> Bird {
    Bird::start(
        lab,
        &lab.b.clone(),
        &BirdOpts {
            local_as: B_AS,
            local: lab.b_addr,
            local_port: 179,
            neighbor: lab.a_addr,
            neighbor_port: 179,
            remote_as: 65_000,
            hold_time: 30,
            passive: true,
            statics: statics.iter().map(|s| (*s).to_owned()).collect(),
            channel: "add paths yes;".to_owned(),
            protocol: String::new(),
            export: String::new(),
        },
    )
}

#[test]
#[ignore = "needs root, bird, pmbmpd and iproute2"]
fn pmbmpd_follows_the_sessions_and_the_routes() {
    let mut lab = Lab::new("bmp", 83);
    let ns_c = lab.add_c();
    let _bird_c = Bird::three_paths(&lab, &ns_c, C_AS);
    let mut bird_b = bird(&lab, &["198.51.100.0/24", "203.0.113.0/24"]);
    let socket = lab.dir.join("ctl.sock");
    let options = |interval: u32| BgpfcdOpts {
        local_as: 65_000,
        router_id: lab.a_addr,
        listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
        neighbors: vec![
            NeighborOpts {
                import: "CHANGE".to_owned(),
                // Both ways: pmbmpd 1.7.8 looks for Path Identifiers only
                // where both OPENs offer to send them.
                extra: "add-path receive ipv4-unicast yes; add-path send ipv4-unicast all;"
                    .to_owned(),
                ..NeighborOpts::new(lab.b_addr, B_AS)
            },
            NeighborOpts::new(lab.c_addr, C_AS),
        ],
        extra: format!(
            "control {{ socket {}; }}\n\
             prefix-list DOC {{ 203.0.113.0/24; }}\n\
             policy CHANGE {{\n\
               term no {{ match prefix-list DOC; action reject; }}\n\
               term all {{ set med 77; action accept; }}\n\
             }}\n\
             bmp-station pmacct {{\n\
               address 127.0.0.1; port 11019;\n\
               monitor pre-policy post-policy adj-rib-out loc-rib;\n\
               statistics-interval {interval};\n\
             }}",
            socket.display()
        ),
        args: Vec::new(),
        from_host: false,
    };
    let station = Station::start(&lab, "first");
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &options(2));
    let ctl = |args: &[&str]| bgpfcctl(&socket, args);

    station.wait(&["\"init\"", "bgpfc "], 1);
    station.wait(&["\"peer_up\"", "Loc-RIB Instance Peer"], 1);
    let (b, c) = (lab.b_addr.to_string(), lab.c_addr.to_string());
    let (from_b, from_c) = (peer(&b), peer(&c));
    station.wait(&["\"peer_up\"", &from_b, "\"peer_asn\": 65001"], 1);
    station.wait(&["\"peer_up\"", &from_c, "\"peer_asn\": 4200000001"], 1);

    // What B sent, with its Path Identifiers, and what policy made of it.
    let (before, after) = ("\"is_post\": 0", "\"is_post\": 1");
    let sent_by_b = |view, prefix: &str| {
        let prefix = format!("\"ip_prefix\": \"{prefix}\"");
        station.lines(&["\"update\"", "\"is_in\": 1", view, &prefix, &from_b])
    };
    let ok = wait_for(Duration::from_secs(20), || {
        !sent_by_b(after, "198.51.100.0/24").is_empty()
            && !sent_by_b(before, "203.0.113.0/24").is_empty()
    });
    assert!(ok, "{}\n{}", read(&station.file), bgpfcd.log_text());
    let line = &sent_by_b(before, "198.51.100.0/24")[0];
    assert!(
        line.contains("as_path_id") && !line.contains("\"med\""),
        "{line}"
    );
    let line = &sent_by_b(after, "198.51.100.0/24")[0];
    assert!(line.contains("\"med\": 77"), "{line}");
    assert_eq!(sent_by_b(after, "203.0.113.0/24").len(), 0);
    // What was chosen, and what C was told of it.
    let of_b = "\"ip_prefix\": \"198.51.100.0/24\"";
    station.wait(&["\"update\"", "\"is_loc\": 1", of_b, "\"med\": 77"], 1);
    let to_c = ["\"is_out\": 1", of_b, &from_c];
    station.wait(&[&["\"update\"", "65000 65001"], &to_c[..]].concat(), 1);
    // The statistics: B had a route rejected.
    station.wait(
        &[
            "\"stats\"",
            &from_b,
            "\"counter_type\": 0,",
            "\"counter_value\": 1",
        ],
        1,
    );
    let (out, ok) = ctl(&["show", "bmp"]);
    assert!(ok && out.contains("pmacct 127.0.0.1:11019 up"), "{out}");

    // A reload that changes the station begins a new session, which gets the
    // tables again; the BGP sessions stay.
    let _ = bgpfcd_config(&lab, &lab.a, &options(3));
    let (out, ok) = ctl(&["reload"]);
    assert!(ok && out.contains("bmp stations changed"), "{out}");
    station.wait(&["\"init\"", "bgpfc "], 2);
    station.wait(&["\"peer_up\"", &from_b], 2);
    station.wait(&["\"update\"", "\"is_loc\": 1", of_b, "\"med\": 77"], 2);
    station.wait(&[&["\"update\"", "65000 65001"], &to_c[..]].concat(), 2);
    assert!(!bgpfcd.log_text().contains("session down"));

    // B goes: its session, with the reason, and its route from the rest.
    bird_b.daemon.terminate(Duration::from_secs(5));
    station.wait(&["\"peer_down\"", &from_b, "\"reason_type\": 3"], 1);
    station.wait(&["\"withdraw\"", "\"is_loc\": 1", of_b], 1);
    station.wait(&[&["\"withdraw\""], &to_c[..]].concat(), 1);
}

/// How pmbmpd writes whom a line is about.
fn peer(addr: &str) -> String {
    format!("\"peer_ip\": \"{addr}\"")
}
