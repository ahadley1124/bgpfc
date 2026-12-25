//! Route flap damping (RFC 2439): a route that BIRD announces and withdraws.
//!
//! `#[ignore]`: it needs root, `iproute2`, `bird` and a built `bgpfcd`.

use std::time::Duration;

use interop::{BgpfcdOpts, Bird, BirdOpts, Lab, NeighborOpts, bgpfcctl, start_bgpfcd, wait_for};

const WAIT: Duration = Duration::from_secs(40);
const NET: &str = "203.0.113.0/24";

#[test]
#[ignore = "needs root, bird and iproute2"]
fn a_flapping_route_waits_until_it_is_at_rest() {
    let lab = Lab::new("dam", 35);
    let bird = Bird::start_with(
        &lab,
        &lab.b.clone(),
        &BirdOpts {
            local_as: 1_002,
            local: lab.b_addr,
            local_port: 179,
            neighbor: lab.a_addr,
            neighbor_port: 179,
            remote_as: 65_001,
            hold_time: 30,
            passive: true,
            statics: vec!["198.51.100.0/24".to_owned()],
            channel: String::new(),
            protocol: String::new(),
            export: String::new(),
        },
        &format!("protocol static flapping {{ ipv4; route {NET} blackhole; }}\n"),
    );
    let socket = lab.dir.join("ctl.sock");
    let neighbor = NeighborOpts {
        advertisement_interval: Some(0),
        extra: "connect-retry-time 5;
                damping { suppress 2500; reuse 750; half-life 5; max-suppress 15; }"
            .to_owned(),
        ..NeighborOpts::new(lab.b_addr, 1_002)
    };
    let bgpfcd = start_bgpfcd(
        &lab,
        &lab.a.clone(),
        &BgpfcdOpts {
            extra: format!("control {{ socket {}; }}", socket.display()),
            ..BgpfcdOpts::single(65_001, lab.a_addr, neighbor)
        },
    );
    let ask = |args: &[&str]| bgpfcctl(&socket, args).0;
    let used = || ask(&["show", "routes"]).contains(NET);
    assert!(wait_for(WAIT, used), "{}", bgpfcd.log_text());
    for _ in 0..4 {
        for what in ["disable", "enable"] {
            let _ = bird.birdc(&lab, &[what, "flapping"]);
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let held = || ask(&["show", "routes", "held"]);
    let ok = wait_for(WAIT, || held().contains("damped"));
    let damped = ask(&["show", "damping"]);
    assert!(ok && !used(), "{}\n{damped}\n{}", held(), bgpfcd.log_text());
    assert!(
        damped.contains(NET) && !damped.contains("in use"),
        "{damped}"
    );
    // The one beside it was at rest all along.
    assert!(ask(&["show", "routes"]).contains("198.51.100.0/24"));
    assert!(wait_for(WAIT, used), "{}", ask(&["show", "damping"]));
    let sessions = bgpfcd.log_text().matches("session established").count();
    assert_eq!(sessions, 1);
}
