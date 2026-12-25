//! Sessions between link-local addresses, over links without any other
//! address (`docs/config.md`, "Link-local neighbors"): with FRR and with
//! BIRD, IPv6 routes and IPv4 ones with an IPv6 next hop (RFC 8950). Every
//! test is `#[ignore]`: needs root, `iproute2`, FRR, BIRD and a kernel with
//! IPv6 (`docs/lab.md`).

use std::time::Duration;

use interop::{BgpfcdOpts, Bird, BirdOpts, Daemon, Frr, Lab, NeighborOpts, OtherOpts};
use interop::{start_bgpfcd, wait_for};

const WAIT: Duration = Duration::from_secs(60);
const US: u32 = 65_000;
const FRR: u32 = 65_010;
const BIRD: u32 = 65_020;

/// FRR in B, with a network of each family for `fe80::1`.
fn frr(lab: &Lab) -> Frr {
    let opts = OtherOpts {
        local_as: FRR,
        local: lab.b_addr,
        neighbor: "192.0.2.250".parse().unwrap(),
        remote_as: 64_999,
        networks: Vec::new(),
    };
    Frr::start_with_bfd(
        lab,
        &lab.b,
        &opts,
        &format!(
            " neighbor fe80::1 remote-as {US}\n neighbor fe80::1 interface {}\n \
             neighbor fe80::1 capability extended-nexthop\n address-family ipv4 unicast\n  \
             network 203.0.113.0/25\n  neighbor fe80::1 activate\n exit-address-family\n \
             address-family ipv6 unicast\n  network 2001:db8:b::/48\n  \
             neighbor fe80::1 activate\n exit-address-family\n",
            lab.b_link()
        ),
    )
}

/// BIRD in `ns`, on `link`, the same.
fn bird(lab: &Lab, ns: &str, link: &str) -> Bird {
    Bird::start_with(
        lab,
        ns,
        &BirdOpts {
            local_as: BIRD,
            local: lab.c_addr,
            local_port: 1790,
            neighbor: "192.0.2.250".parse().unwrap(),
            neighbor_port: 1790,
            remote_as: 64_999,
            hold_time: 30,
            passive: true,
            statics: vec!["203.0.113.128/25".to_owned()],
            channel: String::new(),
            protocol: String::new(),
            export: String::new(),
        },
        &format!(
            "protocol static {{ ipv6; route 2001:db8:c::/48 blackhole; }}
             protocol bgp link {{ local fe80::2 as {BIRD}; neighbor fe80::1%'{link}' as {US};
                ipv4 {{ import all; export all; extended next hop on; }};
                ipv6 {{ import all; export all; }}; }}"
        ),
    )
}

/// The neighbor on both links of A has the same address, `fe80::2`.
#[test]
#[ignore = "needs root, frr, bird, iproute2 and IPv6"]
fn routes_go_over_links_with_link_local_addresses_alone() {
    let mut lab = Lab::new("un", 25);
    let ns_c = lab.add_c();
    let to_c = lab.a2_link();
    let from_c = format!("{}c", to_c.trim_end_matches("a2"));
    let links = [
        (lab.a.clone(), lab.a_link(), "fe80::1"),
        (lab.b.clone(), lab.b_link(), "fe80::2"),
        (lab.a.clone(), to_c.clone(), "fe80::1"),
        (ns_c.clone(), from_c.clone(), "fe80::2"),
    ];
    for (ns, dev, addr) in &links {
        let args = [
            "-6",
            "addr",
            "add",
            &format!("{addr}/64"),
            "dev",
            dev,
            "nodad",
        ];
        let done = lab.exec(ns, "ip").args(args).output().expect("ip");
        if !done.status.success() {
            eprintln!("skipped: the kernel has no IPv6");
            return;
        }
    }
    let frr = frr(&lab);
    let bird = bird(&lab, &ns_c, &from_c);
    let neighbor = |dev: &str, asn| {
        format!(
            "neighbor fe80::2%{dev} {{ remote-as {asn}; import ANY; export ANY;
             families ipv4-unicast ipv6-unicast; extended-next-hop yes;
             advertisement-interval 0; }}\n"
        )
    };
    let bgpfcd = start_bgpfcd(
        &lab,
        &lab.a,
        &BgpfcdOpts {
            listen: vec!["::".parse().unwrap()],
            extra: format!(
                "fib {{ mode install; }}\n{}{}",
                neighbor(&lab.a_link(), FRR),
                neighbor(&to_c, BIRD)
            ),
            ..BgpfcdOpts::single(US, lab.a_addr, NeighborOpts::new(lab.b_addr, 64_998))
        },
    );
    let kernel = |family| Daemon::ip_in(&lab, &lab.a, &[family, "route", "show", "proto", "bgp"]);
    let through = |dev: &str| format!("via inet6 fe80::2 dev {dev} ");
    let installed = wait_for(WAIT, || {
        let (v4, v6) = (kernel("-4"), kernel("-6"));
        v4.contains(&format!("203.0.113.0/25 {}", through(&lab.a_link())))
            && v4.contains(&format!("203.0.113.128/25 {}", through(&to_c)))
            && v6.contains(&format!("2001:db8:b::/48 via fe80::2 dev {}", lab.a_link()))
            && v6.contains(&format!("2001:db8:c::/48 via fe80::2 dev {to_c}"))
    });
    assert!(
        installed,
        "{}\n{}\n{}\n{}",
        kernel("-4"),
        kernel("-6"),
        frr.vtysh(&lab, "show bgp neighbors fe80::1"),
        bgpfcd.log_text()
    );
    // And from one to the other, with our address on their link.
    let at_frr = || {
        frr.vtysh(&lab, "show bgp ipv4 unicast 203.0.113.128/25")
            + &frr.vtysh(&lab, "show bgp ipv6 unicast 2001:db8:c::/48")
    };
    let at_bird = || bird.birdc(&lab, &["show", "route", "all", "protocol", "link"]);
    let passed = wait_for(WAIT, || {
        let (frr, bird) = (at_frr(), at_bird());
        frr.matches("valid, external, best").count() == 2
            && frr.matches("fe80::1").count() >= 2
            && bird.contains("203.0.113.0/25")
            && bird.contains("2001:db8:b::/48")
            && bird.matches("via fe80::1 on").count() == 2
    });
    assert!(passed, "{}\n{}\n{}", at_frr(), at_bird(), bgpfcd.log_text());
    let log = bgpfcd.log_text();
    let shown = format!("peer=fe80::2%{}", lab.a_link());
    assert!(log.contains(&shown), "{log}");
}
