//! Dynamic neighbors (AGENTS.md §5, `interop/` row): BIRD 2.14 and FRR 8.4
//! connect to a bgpfcd whose configuration names neither, only the range
//! their addresses are in, with TCP MD5 (RFC 2385) for all of it.
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird`, `birdc`,
//! FRR's `bgpd` and `vtysh`, and a built `bgpfcd`. CI runs them with
//! `--include-ignored` under sudo.

use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Frr, Lab, OtherOpts, bgpfcctl, bgpfcd_config, start_bgpfcd,
    wait_for,
};

const ESTABLISH: Duration = Duration::from_secs(40);
const KEY: &str = "one-for-all";

fn show(socket: &Path, addr: Ipv4Addr) -> String {
    bgpfcctl(socket, &["show", "neighbor", &addr.to_string()]).0
}

fn is_up(socket: &Path, addr: Ipv4Addr) -> bool {
    show(socket, addr).contains("state Established")
}

fn has_route(socket: &Path, prefix: &str) -> bool {
    let (text, ok) = bgpfcctl(socket, &["show", "routes", "ipv4"]);
    ok && text.contains(prefix)
}

fn bird(lab: &Lab) -> Bird {
    Bird::start(
        lab,
        &lab.b,
        &BirdOpts {
            local_as: 65_001,
            local: lab.b_addr,
            local_port: 179,
            neighbor: lab.a_addr,
            neighbor_port: 179,
            remote_as: 65_000,
            hold_time: 30,
            passive: false,
            statics: vec!["198.51.100.0/24".to_owned()],
            channel: String::new(),
            protocol: format!(
                "password \"{KEY}\"; error wait time 1, 2; connect delay time 1; \
                 connect retry time 3;"
            ),
            export: String::new(),
        },
    )
}

fn frr(lab: &Lab, c: &str) -> Frr {
    Frr::start_with(
        lab,
        c,
        &OtherOpts {
            local_as: 65_001,
            local: lab.c_addr,
            neighbor: lab.a2_addr,
            remote_as: 65_000,
            networks: vec!["203.0.113.0/24".to_owned()],
        },
        &format!(
            " neighbor {a} password {KEY}\n neighbor {a} timers connect 3\n",
            a = lab.a2_addr
        ),
        "",
    )
}

/// The first to connect takes the one place there is, and the other gets
/// one once a reload makes room; a reload that changes the block resets
/// both, a neighbor that stops goes, with its routes, and so do all when
/// the block does.
#[test]
#[ignore = "needs root and network namespaces"]
fn bird_and_frr_come_and_go_as_dynamic_neighbors() {
    let mut lab = Lab::new("dyn", 84);
    let c = lab.add_c();
    let key = lab.dir.join("range.key");
    fs::write(&key, format!("{KEY}\n")).expect("key file");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).expect("key file mode");
    let socket = lab.dir.join("ctl.sock");
    let control = format!("control {{ socket {}; }}", socket.display());
    let with = |block: &str| format!("{control} {block}");
    let block = |items: &str| {
        with(&format!(
            "dynamic-neighbors 10.98.0.0/15 {{
                 remote-as 65001; import ANY; export ANY;
                 password-file \"{}\"; {items}
             }}",
            key.display()
        ))
    };
    let mut opts = BgpfcdOpts {
        local_as: 65_000,
        router_id: lab.a_addr,
        listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
        neighbors: Vec::new(),
        extra: block("limit 1;"),
        args: Vec::new(),
        from_host: false,
    };
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts);
    let up = |addr, who: &str| {
        assert!(
            wait_for(ESTABLISH, || is_up(&socket, addr)),
            "{who}: {}",
            bgpfcd.log_text()
        );
    };
    let _bird = bird(&lab);
    up(lab.b_addr, "BIRD");
    let text = show(&socket, lab.b_addr);
    assert!(text.contains("  dynamic, from 10.98.0.0/15"), "{text}");
    assert!(text.contains("  authentication tcp-md5"), "{text}");
    assert!(wait_for(ESTABLISH, || has_route(
        &socket,
        "198.51.100.0/24"
    )));

    let mut frr = frr(&lab, &c);
    let full = "dynamic-neighbors at its limit, closing";
    assert!(
        wait_for(ESTABLISH, || bgpfcd.log_text().contains(full)),
        "{}",
        bgpfcd.log_text()
    );
    assert!(show(&socket, lab.c_addr).contains("no neighbor"));

    let mut reload = |extra: String| {
        opts.extra = extra;
        let _ = bgpfcd_config(&lab, &lab.a, &opts);
        let (said, ok) = bgpfcctl(&socket, &["reload"]);
        assert!(ok, "{said}");
        said
    };
    let said = reload(block("limit 2;"));
    assert!(
        said.contains("reset 0") && said.contains("unchanged 1"),
        "{said}"
    );
    up(lab.c_addr, "FRR");
    assert!(wait_for(ESTABLISH, || has_route(&socket, "203.0.113.0/24")));

    let said = reload(block("limit 2; hold-time 20;"));
    assert!(said.contains("reset 2"), "{said}");
    up(lab.b_addr, "BIRD again");
    up(lab.c_addr, "FRR again");

    frr.daemon.kill();
    assert!(
        wait_for(Duration::from_secs(120), || show(&socket, lab.c_addr)
            .contains("no neighbor")),
        "{}",
        bgpfcd.log_text()
    );
    assert!(!has_route(&socket, "203.0.113.0/24"));
    assert!(is_up(&socket, lab.b_addr));

    let said = reload(with(""));
    assert!(said.contains("removed 1"), "{said}");
    assert!(show(&socket, lab.b_addr).contains("no neighbor"));
    assert!(!wait_for(Duration::from_secs(8), || is_up(
        &socket, lab.b_addr
    )));
}
