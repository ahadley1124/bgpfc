//! Outbound route filters (RFC 5291, RFC 5292) between `bgpfcd` and FRR: each
//! asks the other for some of its routes only.
//!
//! `#[ignore]`: it needs root, `iproute2`, FRR's `bgpd` and a built `bgpfcd`.

use std::time::Duration;

use interop::{
    BgpfcdOpts, Frr, Lab, NeighborOpts, OtherOpts, bgpfcctl, bgpfcd_config, start_bgpfcd, wait_for,
};

const WAIT: Duration = Duration::from_secs(40);

#[test]
#[ignore = "needs root, frr and iproute2"]
fn each_side_sends_what_the_other_asked_for() {
    let lab = Lab::new("orf", 34);
    let family = format!(
        "  neighbor {a} capability orf prefix-list both
  neighbor {a} prefix-list WANTED in
 exit-address-family
exit
ip prefix-list WANTED seq 5 deny 10.1.0.0/16 le 32
ip prefix-list WANTED seq 10 permit 10.0.0.0/8 ge 16 le 24
router bgp 65002
 address-family ipv4 unicast
",
        a = lab.a_addr
    );
    let frr = Frr::start_with(
        &lab,
        &lab.b.clone(),
        &OtherOpts {
            local_as: 65_002,
            local: lab.b_addr,
            neighbor: lab.a_addr,
            remote_as: 65_001,
            networks: [
                "192.0.2.0/24",
                "198.51.100.0/24",
                "198.51.100.0/25",
                "203.0.113.0/24",
            ]
            .map(str::to_owned)
            .to_vec(),
        },
        "",
        &family,
    );
    let socket = lab.dir.join("ctl.sock");
    let opts = |entries: &str| {
        let neighbor = NeighborOpts {
            advertisement_interval: Some(0),
            extra: "connect-retry-time 5; enhanced-refresh no; orf-prefix send WANTED; orf-prefix receive;".to_owned(),
            ..NeighborOpts::new(lab.b_addr, 65_002)
        };
        BgpfcdOpts {
            extra: format!(
                "control {{ socket {}; }}
                 prefix-list WANTED {{ {entries} }}
                 originate {{ policy ANY; 10.1.2.0/24; 10.2.0.0/16; 10.3.4.0/24; 10.0.0.0/8; 172.16.0.0/16; }}",
                socket.display()
            ),
            ..BgpfcdOpts::single(65_001, lab.a_addr, neighbor)
        }
    };
    let bgpfcd = start_bgpfcd(&lab, &lab.a.clone(), &opts("198.51.100.0/24 le 25;"));
    let ask = |args: &[&str]| bgpfcctl(&socket, args).0;
    // What came over the session, by the count of routes and by name: import
    // policy takes them all.
    let has = |names: &[&str]| {
        let routes = ask(&["show", "routes"]);
        let received = format!(" {} ", names.len());
        let n = ask(&["show", "neighbors"]);
        names.iter().all(|p| routes.contains(p)) && n.contains(&received)
    };
    let ok = wait_for(WAIT, || has(&["198.51.100.0/24", "198.51.100.0/25"]));
    let detail = || ask(&["show", "neighbor", &lab.b_addr.to_string()]);
    assert!(
        ok,
        "{}\n{}\n{}",
        ask(&["show", "routes"]),
        detail(),
        bgpfcd.log_text()
    );
    // Theirs: the first entry that matches decides, and no match is a no.
    let at_frr = || frr.vtysh(&lab, "show bgp ipv4 unicast");
    let ok = wait_for(WAIT, || at_frr().contains("10.3.4.0/24"));
    let seen = at_frr();
    assert!(ok && seen.contains("10.2.0.0/16"), "{seen}\n{}", detail());
    for kept in ["10.1.2.0/24", "10.0.0.0/8", "172.16.0.0"] {
        assert!(!seen.contains(kept), "{kept}: {seen}");
    }
    assert!(
        detail().contains("received for ipv4-unicast, 2 entries"),
        "{}",
        detail()
    );

    // Another list by reload goes over the same session.
    let _ = bgpfcd_config(&lab, &lab.a, &opts("203.0.113.0/24; 192.0.2.0/24;"));
    bgpfcd.reload();
    let ok = wait_for(WAIT, || {
        has(&["203.0.113.0/24", "192.0.2.0/24"])
            && !ask(&["show", "routes"]).contains("198.51.100.0")
    });
    assert!(ok, "{}\n{}", ask(&["show", "routes"]), bgpfcd.log_text());
    let log = bgpfcd.log_text();
    assert_eq!(log.matches("session established").count(), 1, "{log}");
}
