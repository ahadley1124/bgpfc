//! The files of the `mrt` block (RFC 6396, RFC 8050), read by `bgpdump`,
//! a reader that knows nothing of bgpfc (AGENTS.md §5, `interop/` row).
//!
//! The test is `#[ignore]`: it needs root, `iproute2`, `bird`, `bgpdump`
//! and a built `bgpfcd`. CI runs it with `--include-ignored` under sudo.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Lab, NeighborOpts, bgpfcctl, bgpfcd_config, start_bgpfcd, wait_for,
};

const B_AS: u32 = 65_001;
const C_AS: u32 = 4_200_000_001;

/// What `bgpdump` makes of a file: a line for each route or change, and
/// what it complains about.
fn bgpdump(file: &Path) -> Vec<String> {
    let out = Command::new("bgpdump")
        .arg("-m")
        .arg(file)
        .output()
        .expect("bgpdump");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect()
}

/// BIRD in B, with two prefixes.
fn two_prefixes(lab: &Lab) -> Bird {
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
            statics: vec!["198.51.100.0/24".to_owned(), "203.0.113.0/24".to_owned()],
            channel: String::new(),
            protocol: String::new(),
            export: String::new(),
        },
    )
}

/// bgpfcd between the two, with its updates in `updates`.
fn options(lab: &Lab, socket: &Path, updates: &Path) -> BgpfcdOpts {
    BgpfcdOpts {
        local_as: 65_000,
        router_id: lab.a_addr,
        listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
        neighbors: vec![
            NeighborOpts {
                import: "CHANGE".to_owned(),
                ..NeighborOpts::new(lab.b_addr, B_AS)
            },
            NeighborOpts {
                extra: "add-path receive ipv4-unicast yes;".to_owned(),
                ..NeighborOpts::new(lab.c_addr, C_AS)
            },
        ],
        extra: format!(
            "control {{ socket {}; }}\n\
             policy CHANGE {{ term all {{ set med 77; set as-path prepend 64999; action accept; }} }}\n\
             mrt {{ updates {}; }}",
            socket.display(),
            updates.display()
        ),
        args: Vec::new(),
        from_host: false,
    }
}

#[test]
#[ignore = "needs root, bird, bgpdump and iproute2"]
fn bgpdump_reads_what_was_received() {
    let mut lab = Lab::new("mrt", 82);
    let ns_c = lab.add_c();
    let bird_c = Bird::three_paths(&lab, &ns_c, C_AS);
    let mut bird_b = two_prefixes(&lab);
    let socket = lab.dir.join("ctl.sock");
    let (first, second) = (lab.dir.join("up.1"), lab.dir.join("up.2"));
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &options(&lab, &socket, &first));
    let ctl = |args: &[&str]| bgpfcctl(&socket, args);
    let ok = wait_for(Duration::from_secs(40), || {
        let routes = ctl(&["show", "routes"]).0;
        ["198.51.100.0/24", "203.0.113.0/24", "192.0.2.0/24"]
            .iter()
            .all(|p| routes.contains(p))
    });
    assert!(
        ok,
        "{}\n{}\n{}",
        bgpfcd.log_text(),
        bird_b.peer_status(&lab),
        bird_c.peer_status(&lab)
    );

    // The table: every path, as BIRD sent it and not as policy made it.
    let rib = lab.dir.join("rib");
    let (out, ok) = ctl(&["dump", "mrt", rib.to_str().expect("path")]);
    assert!(ok, "{out}");
    assert!(
        out.contains("5 routes to 3 prefixes from 2 neighbors"),
        "{out}"
    );
    let lines = bgpdump(&rib);
    // Between the prefix and the AS path is the Path Identifier, if any.
    let (b, c) = (lab.b_addr, lab.c_addr);
    let route = |from, asn, prefix: &str, path: &str| {
        [
            format!("|{from}|{asn}|{prefix}|"),
            format!("|{path}|IGP|{from}|0|"),
        ]
    };
    let own = B_AS.to_string();
    let mut wanted = vec![
        route(b, B_AS, "198.51.100.0/24", &own),
        route(b, B_AS, "203.0.113.0/24", &own),
    ];
    for more in ["", " 64999", " 64999 64998"] {
        wanted.push(route(c, C_AS, "192.0.2.0/24", &format!("{C_AS}{more}")));
    }
    let count = |lines: &[String], kind: &str, w: &[String; 2]| {
        let of = |l: &&String| l.contains(kind) && w.iter().all(|part| l.contains(part));
        lines.iter().filter(of).count()
    };
    assert_eq!(lines.len(), wanted.len(), "{lines:#?}");
    for w in &wanted {
        assert_eq!(count(&lines, "|B|", w), 1, "{w:?}: {lines:#?}");
    }

    // Another file from here on, with no session the wiser; it has the
    // end of one, and what is in the first is still there.
    let _ = bgpfcd_config(&lab, &lab.a, &options(&lab, &socket, &second));
    let (out, ok) = ctl(&["reload"]);
    assert!(ok && out.contains("mrt files changed"), "{out}");
    bird_b.daemon.terminate(Duration::from_secs(5));
    let ok = wait_for(Duration::from_secs(20), || {
        second.exists() && !bgpdump(&second).is_empty()
    });
    assert!(ok, "{}", bgpfcd.log_text());
    let lines = bgpdump(&first);
    let state = |addr, asn, old, new| format!("|STATE|{addr}|{asn}|{old}|{new}");
    for (addr, asn) in [(b, B_AS), (c, C_AS)] {
        let up = state(addr, asn, 5, 6);
        assert_eq!(
            lines.iter().filter(|l| l.ends_with(&up)).count(),
            1,
            "{lines:#?}"
        );
    }
    for w in &wanted {
        assert_eq!(count(&lines, "|A|", w), 1, "{w:?}: {lines:#?}");
    }
    let lines = bgpdump(&second);
    assert!(
        lines
            .iter()
            .any(|l| l.contains(&format!("|STATE|{}|{B_AS}|6|", lab.b_addr))),
        "{lines:#?}"
    );
    let (out, _) = ctl(&["show", "mrt"]);
    assert!(out.contains(&format!("file {}", second.display())), "{out}");
    assert!(out.contains(", lost 0"), "{out}");
}
