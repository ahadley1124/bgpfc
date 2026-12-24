//! Signed sessions (AGENTS.md §5, `interop/` row): TCP MD5 (RFC 2385) with
//! BIRD 2.14 and FRR 8.4, and TCP-AO (RFC 5925), which neither has, between
//! two bgpfcd.
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird`, `birdc`,
//! FRR's `bgpd` and `vtysh`, and a built `bgpfcd`. CI runs them with
//! `--include-ignored` under sudo. The TCP-AO test says so and does nothing
//! on a kernel without it (Linux 6.7, `CONFIG_TCP_AO`).

use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use interop::{
    BgpfcdOpts, Bird, BirdOpts, Daemon, Frr, Lab, NeighborOpts, OtherOpts, bgpfcctl, bgpfcd_config,
    start_bgpfcd, wait_for,
};

const ESTABLISH: Duration = Duration::from_secs(40);

/// Write the key file `name` of the lab; its path.
fn key(lab: &Lab, name: &str, secret: &str) -> PathBuf {
    let path = lab.dir.join(name);
    fs::write(&path, format!("{secret}\n")).expect("key file");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("key file mode");
    path
}

/// `show neighbor ADDR` of the bgpfcd whose control socket is `socket`.
fn show(socket: &std::path::Path, addr: Ipv4Addr) -> String {
    bgpfcctl(socket, &["show", "neighbor", &addr.to_string()]).0
}

fn is_up(socket: &std::path::Path, addr: Ipv4Addr) -> bool {
    show(socket, addr).contains("state Established")
}

/// Seconds the session is up for.
fn up_for(socket: &std::path::Path, addr: Ipv4Addr) -> u64 {
    let text = show(socket, addr);
    text.split_once("state Established for ")
        .and_then(|(_, rest)| rest.split_once('s'))
        .and_then(|(n, _)| n.parse().ok())
        .unwrap_or_else(|| panic!("not up: {text}"))
}

const BIRD_KEY: &str = "s3cret of BIRD";
const FRR_KEY: &str = "frr&bgpfcd";

/// BIRD in B, which waits for bgpfcd, and FRR in C, which calls it.
fn speakers(lab: &Lab, c: &str) -> (Bird, Frr) {
    let bird = Bird::start(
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
            passive: true,
            statics: vec!["198.51.100.0/24".to_owned()],
            channel: String::new(),
            protocol: format!("password \"{BIRD_KEY}\"; error wait time 1, 2;"),
            export: String::new(),
        },
    );
    let frr = Frr::start_with(
        lab,
        c,
        &OtherOpts {
            local_as: 65_002,
            local: lab.c_addr,
            neighbor: lab.a2_addr,
            remote_as: 65_000,
            networks: vec!["203.0.113.0/24".to_owned()],
        },
        &format!(
            " neighbor {a} password {FRR_KEY}\n neighbor {a} timers connect 3\n",
            a = lab.a2_addr
        ),
        "",
    );
    (bird, frr)
}

/// BIRD's session, which bgpfcd connects to, and FRR's, which connects to
/// bgpfcd, are signed; a wrong key keeps BIRD's down and says why; a reload
/// that finds another key in BIRD's file resets that session alone, and one
/// that finds no key changes nothing.
#[test]
#[ignore = "needs root and network namespaces"]
fn md5_signs_the_sessions_of_bird_and_frr_both_ways() {
    let mut lab = Lab::new("md5", 76);
    let c = lab.add_c();
    let bird_key = key(&lab, "bird.key", "not it");
    let frr_key = key(&lab, "frr.key", FRR_KEY);
    let socket = lab.dir.join("ctl.sock");
    let opts = BgpfcdOpts {
        local_as: 65_000,
        router_id: lab.a_addr,
        listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
        neighbors: vec![
            NeighborOpts {
                extra: format!(
                    "connect-retry-time 60; password-file \"{}\";",
                    bird_key.display()
                ),
                ..NeighborOpts::new(lab.b_addr, 65_001)
            },
            NeighborOpts {
                passive: true,
                extra: format!("password-file \"{}\";", frr_key.display()),
                ..NeighborOpts::new(lab.c_addr, 65_002)
            },
        ],
        extra: format!("control {{ socket {}; }}", socket.display()),
        args: Vec::new(),
        from_host: false,
    };
    let (bird, _frr) = speakers(&lab, &c);
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts);
    assert!(
        wait_for(ESTABLISH, || is_up(&socket, lab.c_addr)),
        "FRR: {}",
        bgpfcd.log_text()
    );

    // BIRD's key is another: nothing answers, and the log says what that
    // may be.
    assert!(
        wait_for(ESTABLISH, || bgpfcd.log_text().contains("signed session")),
        "{}",
        bgpfcd.log_text()
    );
    let text = show(&socket, lab.b_addr);
    assert!(!text.contains("Established"), "{text}");
    assert!(text.contains("  authentication tcp-md5"), "{text}");
    assert!(text.contains("last error"), "{text}");

    // The right key in the same file.
    key(&lab, "bird.key", BIRD_KEY);
    let frr_since = up_for(&socket, lab.c_addr);
    let (said, ok) = bgpfcctl(&socket, &["reload"]);
    assert!(ok && said.contains("reset 1"), "{said}");
    assert!(
        wait_for(ESTABLISH, || is_up(&socket, lab.b_addr)),
        "BIRD: {} {}",
        bgpfcd.log_text(),
        bird.daemon.log_text()
    );
    assert!(up_for(&socket, lab.c_addr) >= frr_since, "FRR was reset");
    let routes = || bgpfcctl(&socket, &["show", "routes", "ipv4"]);
    for p in ["198.51.100.0/24", "203.0.113.0/24"] {
        assert!(
            wait_for(
                ESTABLISH,
                || matches!(routes(), (text, true) if text.contains(p))
            ),
            "{p}: {}",
            routes().0
        );
    }

    // No key at all is no reload.
    let bird_since = up_for(&socket, lab.b_addr);
    fs::write(&bird_key, "").expect("key file");
    let (said, _) = bgpfcctl(&socket, &["reload"]);
    assert!(said.contains("it is empty"), "{said}");
    assert!(up_for(&socket, lab.b_addr) >= bird_since);

    // Without the statement the neighbor's signed segments are refused.
    let mut opts = opts;
    "connect-retry-time 60;".clone_into(&mut opts.neighbors[0].extra);
    let _ = bgpfcd_config(&lab, &lab.a, &opts);
    let (said, ok) = bgpfcctl(&socket, &["reload"]);
    assert!(ok && said.contains("reset 1"), "{said}");
    assert!(!show(&socket, lab.b_addr).contains("authentication"));
    assert!(
        !wait_for(Duration::from_secs(8), || is_up(&socket, lab.b_addr)),
        "a session came up unsigned"
    );
}

struct Side {
    socket: PathBuf,
    opts: BgpfcdOpts,
    daemon: Daemon,
    ns: String,
    peer: Ipv4Addr,
}

impl Side {
    fn start(lab: &Lab, ns: &str, me: (Ipv4Addr, u32), peer: (Ipv4Addr, u32), keys: &str) -> Side {
        let socket = lab.dir.join(format!("{ns}.sock"));
        let opts = BgpfcdOpts {
            extra: Side::extra(&socket, keys),
            ..BgpfcdOpts::single(
                me.1,
                me.0,
                NeighborOpts {
                    hold_time: 9,
                    extra: "connect-retry-time 3; tcp-ao CORE;".to_owned(),
                    ..NeighborOpts::new(peer.0, peer.1)
                },
            )
        };
        Side {
            daemon: start_bgpfcd(lab, ns, &opts),
            socket,
            opts,
            ns: ns.to_owned(),
            peer: peer.0,
        }
    }

    fn extra(socket: &std::path::Path, keys: &str) -> String {
        format!(
            "control {{ socket {}; }} tcp-ao CORE {{ {keys} }}",
            socket.display()
        )
    }

    fn reload(&mut self, lab: &Lab, keys: &str) -> String {
        self.opts.extra = Side::extra(&self.socket, keys);
        let _ = bgpfcd_config(lab, &self.ns, &self.opts);
        let (said, ok) = bgpfcctl(&self.socket, &["reload"]);
        assert!(ok, "{said}");
        said
    }

    fn show(&self) -> String {
        show(&self.socket, self.peer)
    }
}

fn signs_with_the_new(side: &Side) {
    assert!(
        wait_for(Duration::from_secs(20), || side
            .show()
            .contains("send-id 2 in use")),
        "{}\n{}",
        side.show(),
        side.daemon.log_text()
    );
}

/// RFC 5925 §4: the operators of both sides add a key, ask for it, and drop
/// the old one, with the session up all the time.
#[test]
#[ignore = "needs root and network namespaces"]
fn tcp_ao_keys_change_under_a_running_session() {
    let probe = bgpfc_sys::TcpAuth::Ao(
        [bgpfc_sys::AoKey {
            send_id: 1,
            recv_id: 1,
            algorithm: bgpfc_sys::AoAlgorithm::HmacSha1,
            include_options: true,
            secret: bgpfc_sys::Secret::new(b"x".to_vec()).expect("a key"),
        }]
        .into(),
    );
    if bgpfc_sys::check_auth(Ipv4Addr::LOCALHOST.into(), &probe).is_err() {
        eprintln!("skipped: this kernel has no TCP-AO");
        return;
    }
    let lab = Lab::new("ao", 77);
    let old = key(&lab, "old.key", "the old key");
    let new = key(&lab, "new.key", "the new key");
    let old = format!("key 1 {{ secret-file \"{}\"; }}", old.display());
    let new = format!(
        "key 2 {{ secret-file \"{}\"; algorithm aes128; }}",
        new.display()
    );
    let (a, b) = ((lab.a_addr, 65_000), (lab.b_addr, 65_001));
    let mut left = Side::start(&lab, &lab.a, a, b, &old);
    let mut right = Side::start(&lab, &lab.b, b, a, &old);
    assert!(
        wait_for(ESTABLISH, || is_up(&left.socket, left.peer)
            && is_up(&right.socket, right.peer)),
        "{}\n{}",
        left.daemon.log_text(),
        right.daemon.log_text()
    );
    let text = left.show();
    assert!(
        text.contains("  authentication tcp-ao CORE, send-id 1 in use, recv-id 1 asked for"),
        "{text}"
    );

    // Both know the new key, and go on with the old one.
    for side in [&mut left, &mut right] {
        let said = side.reload(&lab, &format!("{old} {new}"));
        assert!(said.contains("reset 0"), "{said}");
        assert!(said.contains("tcp-ao keys changed for 1"), "{said}");
    }
    // Each asks to be sent the first of its keys, and the other follows:
    // the two directions change by themselves (§7.4, §7.5).
    left.reload(&lab, &format!("{new} {old}"));
    signs_with_the_new(&right);
    assert!(
        left.show()
            .contains("send-id 1 in use, recv-id 2 asked for"),
        "{}",
        left.show()
    );
    right.reload(&lab, &format!("{new} {old}"));
    signs_with_the_new(&left);
    // Neither needs the old one any more.
    left.reload(&lab, &new);
    right.reload(&lab, &new);
    // Past the hold time, so what comes is signed right.
    std::thread::sleep(Duration::from_secs(12));
    for side in [&left, &right] {
        let text = side.show();
        assert!(up_for(&side.socket, side.peer) >= 12, "{text}");
        assert!(text.contains("send-id 2 in use"), "{text}");
        assert!(text.contains(" bad 0"), "{text}");
        let log = side.daemon.log_text();
        assert!(!log.contains("cannot change the keys"), "{log}");
        assert_eq!(
            log.matches("msg=\"session established\"").count(),
            1,
            "{log}"
        );
    }

    // Another key under the same identifier is another session.
    key(&lab, "new.key", "yet another");
    let said = left.reload(&lab, &new);
    assert!(said.contains("reset 1"), "{said}");
    assert!(!wait_for(Duration::from_secs(8), || is_up(
        &left.socket,
        left.peer
    )));
    let said = right.reload(&lab, &new);
    assert!(said.contains("reset 1"), "{said}");
    assert!(
        wait_for(ESTABLISH, || is_up(&left.socket, left.peer)),
        "{}",
        left.daemon.log_text()
    );
}
