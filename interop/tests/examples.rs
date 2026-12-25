//! The multihomed network of `contrib/examples/` between two transits that
//! are BIRD: what its filters let in and what leaves it (RFC 7454). Every
//! test is `#[ignore]`: needs root, `iproute2` and BIRD.

use std::fs;
use std::path::Path;
use std::time::Duration;

use interop::{Bird, BirdOpts, Daemon, Lab, bgpfcctl, bgpfcd_path, wait_for};

const WAIT: Duration = Duration::from_secs(40);

/// The transit at `local` for our side at `neighbor`, with routes to `nets`.
/// It adds AS 64512, a private one, to that for 9.9.9.0/24.
fn transit(lab: &Lab, ns: &str, asn: u32, (local, neighbor): (&str, &str), nets: &[&str]) -> Bird {
    let opts = BirdOpts {
        local_as: asn,
        local: local.parse().unwrap(),
        local_port: 179,
        neighbor: neighbor.parse().unwrap(),
        neighbor_port: 179,
        remote_as: 64_500,
        hold_time: 30,
        passive: true,
        statics: nets.iter().map(|n| (*n).to_owned()).collect(),
        channel: String::new(),
        protocol: "ttl security on; local role provider;".to_owned(),
        export: "filter { if source != RTS_STATIC then reject;
            if net = 9.9.9.0/24 then bgp_path.prepend(64512); accept; }"
            .to_owned(),
    };
    Bird::start(lab, ns, &opts)
}

#[test]
#[ignore = "needs root, bird and iproute2"]
fn the_multihomed_example_filters_and_leaks_nothing() {
    let mut lab = Lab::new("ex", 27);
    let ns_c = lab.add_c();
    let (to_b, to_c) = (lab.a_link(), lab.a2_link());
    let from_c = format!("{}c", to_c.trim_end_matches("a2"));
    for (ns, dev, addr) in [
        (&lab.a, &to_b, "198.51.100.2/30"),
        (&lab.b, &lab.b_link(), "198.51.100.1/30"),
        (&lab.a, &to_c, "198.51.100.6/30"),
        (&ns_c, &from_c, "198.51.100.5/30"),
    ] {
        let _ = Daemon::ip_in(&lab, ns, &["addr", "add", addr, "dev", dev]);
    }
    let bad = [
        "0.0.0.0/0",      // the default route
        "10.20.0.0/16",   // private
        "1.2.3.0/25",     // too specific
        "203.0.113.0/24", // ours
        "9.9.9.0/24",     // through a private AS
        "224.1.0.0/16",   // multicast
    ];
    let sent: Vec<&str> = [&["8.8.8.0/24", "1.0.0.0/8"], &bad[..]].concat();
    let a = transit(&lab, &lab.b, 1001, ("198.51.100.1", "198.51.100.2"), &sent);
    let b = transit(
        &lab,
        &ns_c,
        1002,
        ("198.51.100.5", "198.51.100.6"),
        &["4.4.4.0/24"],
    );

    // The file as it is, but for where it is run: IPv4 alone, a socket in the
    // lab, and transits whose AS numbers are not those for documentation,
    // which its filter drops.
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../contrib/examples");
    let socket = lab.dir.join("ctl.sock");
    let text = fs::read_to_string(examples.join("multihomed.conf")).unwrap();
    let text = text
        .replace("64501", "1001")
        .replace("64502", "1002")
        .replace("level info", "level debug")
        .replace("address ::;", "address 0.0.0.0;")
        .replace("/run/bgpfc/bgpfc.sock", socket.to_str().unwrap());
    let main = lab.dir.join("multihomed.conf");
    fs::write(&main, text).unwrap();
    fs::copy(examples.join("bogons.conf"), lab.dir.join("bogons.conf")).unwrap();
    let mut cmd = lab.exec(&lab.a, bgpfcd_path().to_str().unwrap());
    cmd.args(["-c", main.to_str().unwrap()]);
    let bgpfcd = Daemon::start(cmd, lab.dir.join("bgpfcd.log"));

    let learned = || {
        let (routes, _) = bgpfcctl(&socket, &["show", "routes"]);
        let mut nets: Vec<String> = (routes.lines())
            .filter_map(|l| l.strip_prefix('*')?.split_whitespace().next())
            .map(str::to_owned)
            .collect();
        nets.sort_unstable();
        nets
    };
    let good = ["1.0.0.0/8", "203.0.113.0/24", "4.4.4.0/24", "8.8.8.0/24"];
    let ok = wait_for(WAIT, || learned() == good);
    assert!(
        ok,
        "{:?}\n{}\n{}",
        learned(),
        bgpfcctl(&socket, &["show", "routes", "held"]).0,
        bgpfcd.log_text()
    );
    // Each transit has our network, and nothing of the other's.
    for bird in [&a, &b] {
        let at = || bird.birdc(&lab, &["show", "route", "all", "protocol", "peer"]);
        assert!(
            wait_for(WAIT, || at().contains("203.0.113.0/24")),
            "{}",
            at()
        );
        std::thread::sleep(Duration::from_secs(1));
        let all = at();
        assert_eq!(all.matches("BGP.as_path:").count(), 1, "{all}");
        assert!(all.contains("BGP.as_path: 64500\n"), "{all}");
        // The marks are for us alone.
        assert!(!all.contains("large_community"), "{all}");
    }
}
