//! Labels, VPNs and VRFs. What is refused with BIRD's words was refused by it with these.

use bgpfc_wire::community::ExtendedCommunity;
use bgpfc_wire::types::{AddressFamily, Afi};
use bgpfc_wire::vpn::RouteDistinguisher;

use super::super::*;
use super::parsed;
use crate::ast::Way;
use crate::diff::{ConfigDiff, GlobalChange};

/// The two VRFs of a provider edge, with a customer in one.
const EDGE: &str = r#"
    router id 192.0.2.1;
    mpls domain d { label range few { start 2000; length 100; }; };
    mpls table labels;
    vpn4 table vpns;
    ipv4 table red;
    ipv4 table blue;
    protocol kernel { mpls { export all; }; }
    protocol kernel kred { vrf "red"; ipv4 { table red; export all; }; kernel table 101; }
    protocol kernel kblue { vrf "blue"; ipv4 { table blue; export all; }; kernel table 102; }
    protocol static { ipv4; route 192.0.2.2/32 via 198.51.100.2 mpls 100/200; }
    protocol static sred { vrf "red"; ipv4 { table red; }; route 203.0.113.0/24 via 10.1.0.2; }
    protocol bgp customer {
      vrf "red"; local 10.1.0.1 as 65000; neighbor 10.1.0.2 as 65001;
      ipv4 { table red; import all; export all; };
    }
    protocol l3vpn vred {
      vrf "red"; ipv4 { table red; }; vpn4 { table vpns; }; mpls { label policy vrf; };
      rd 65000:1; route target (rt, 65000, 1);
    }
    protocol l3vpn vblue {
      vrf "blue"; ipv4 { table blue; }; vpn4 { table vpns; preference 90; }; mpls;
      rd 65000:2; import target [(rt, 65000, 1..2)]; export target (rt, 65000, 2);
    }
    protocol bgp core {
      local 192.0.2.1 as 65000; neighbor 192.0.2.2 as 65000;
      vpn4 mpls { table vpns; import all; export all; };
      mpls { label policy aggregate; label range few; };
    }
"#;

fn target(n: u16) -> u64 {
    0x0002_fde8_0000_0000 | u64::from(n)
}

fn bird(c: &Config) -> &Settings {
    c.bird.as_deref().unwrap()
}

#[test]
fn a_provider_edge_has_a_configuration_for_each_vrf() {
    let c = parsed(EDGE).unwrap();
    let main = bird(&c);
    let place = |name: &str| {
        let at = main.protocols.iter().position(|p| &*p.name == name);
        u16::try_from(at.unwrap()).unwrap()
    };
    let of_vrf = |name: &str| {
        let mut all = main.planes.iter();
        &all.find(|p| &*p.0 == name).unwrap().1
    };
    // From the table of the VPNs, which is with the main ones, into the VRFs.
    let into: Vec<_> = main.crossings.iter().map(|c| (c.source, &c.into)).collect();
    let within = |a, b| CrossesInto::Vrf {
        import: Some(vec![(target(a), target(b))]),
    };
    let (red, blue) = (within(1, 1), within(1, 2));
    assert_eq!(into, [(place("vred"), &red), (place("vblue"), &blue)]);
    assert!(
        (main.crossings.iter()).all(|c| c.export.family == AddressFamily::IPV4_VPN
            && c.export.through == Through::All)
    );
    // And back.
    for (name, protocol, rd) in [("red", "vred", 1), ("blue", "vblue", 2)] {
        let p = of_vrf(name);
        assert_eq!(p.vrf.as_ref().unwrap().name, name);
        assert_eq!(p.fib.table, 100 + u32::from(rd));
        let [one] = &bird(p).crossings[..] else {
            panic!("{:?}", bird(p).crossings)
        };
        assert_eq!(one.source, place(protocol));
        assert_eq!(one.export.family, AddressFamily::IPV4_UNICAST);
        let expected = CrossesInto::Vpn {
            rd: RouteDistinguisher((0xfde8_0000_0000 | u64::from(rd)).to_be_bytes()),
            export: vec![ExtendedCommunity(target(rd).to_be_bytes())],
            vrf: Some(name.into()),
        };
        assert_eq!(one.into, expected);
        assert!(bird(p).crossing_import.is_some());
    }
    assert!(c.vrf.is_none());
    // The customer is reached in its VRF, and the core is not.
    let device = |addr: &str| {
        let n = c.neighbor(addr.parse().unwrap()).unwrap();
        c.device_of(n).map(str::to_owned)
    };
    assert_eq!(device("10.1.0.2").as_deref(), Some("red"));
    assert_eq!(device("192.0.2.2"), None);
    let listens: Vec<&str> = main.listen.iter().map(|l| &*l.1).collect();
    assert_eq!(listens, ["red"]);
}

#[test]
fn who_gives_labels_and_which() {
    let c = parsed(EDGE).unwrap();
    let main = bird(&c);
    let shown = |l: &Labeler| {
        let name = main.protocols[usize::from(l.source)].name.to_string();
        (name, l.range, l.vrf.as_deref().map(str::to_owned))
    };
    let all: Vec<_> = main.labelers.iter().map(shown).collect();
    let expected = [
        ("vred", (1000, 10_000), Some("red")),
        ("vblue", (1000, 10_000), Some("blue")),
        ("core", (2000, 2100), None),
    ];
    let expected = expected.map(|(n, r, v)| (n.to_owned(), r, v.map(str::to_owned)));
    assert_eq!(all, expected);
    let ranges: Vec<_> = main.domains[0].ranges.iter().map(|r| &*r.name).collect();
    assert_eq!(ranges, ["static", "dynamic", "few"]);
    // Labels go to the kernel, and are routes to other tables of it alike.
    let kernel: Vec<_> = main.kernel.iter().map(|k| k.family).collect();
    assert_eq!(kernel, [AddressFamily::LABELS]);
    let way = &c.originate.as_ref().unwrap().networks[0].way;
    let gateway = Way::Gateway("198.51.100.2".parse().unwrap());
    assert_eq!(way, &Some(Way::Labeled(Box::new(gateway), vec![100, 200])));
}

#[test]
fn a_reload_tells_labels_and_vrfs_apart() {
    let old = parsed(EDGE).unwrap();
    let changed = |from: &str, to: &str| {
        let text = EDGE.replace(from, to);
        assert_ne!(text, EDGE);
        ConfigDiff::between(&old, &parsed(&text).unwrap())
    };
    // Its routes are to have other labels.
    let d = changed("length 100;", "length 200;");
    assert_eq!(d.reset, ["192.0.2.2".parse::<std::net::IpAddr>().unwrap()]);
    assert!(d.global.contains(&GlobalChange::Own));
    // What comes first in the file is of no account to a session.
    let d = changed("protocol kernel {", "protocol device { } protocol kernel {");
    assert!(d.reset.is_empty(), "{d:?}");
    let customer = "vrf \"red\"; local 10.1.0.1 as 65000; neighbor 10.1.0.2 as 65001;\n      \
                    ipv4 { table red;";
    let d = changed(customer, &customer.replace("red", "blue")).reset;
    assert_eq!(d, ["10.1.0.2".parse::<std::net::IpAddr>().unwrap()]);
}

#[test]
fn what_is_wrong_with_labels_and_vpns() {
    let all = "vpn4 table v; mpls table m; ipv4 table r; mpls domain d;";
    let vpn =
        |options: &str| format!("{all} protocol l3vpn x {{ ipv4 {{ table r; }}; {options} }}");
    let domain = |ranges: &str| format!("mpls domain d {{ {ranges} }}; protocol device {{ }}");
    for (text, why) in [
        (
            vpn("mpls; rd 1:1; route target (rt, 1, 1);"),
            "For IPv4 L3VPN, both IPv4 and VPNv4 channels must be specified",
        ),
        (
            vpn("vpn4; rd 1:1; route target (rt, 1, 1);"),
            "MPLS channel not specified",
        ),
        (
            vpn("vpn4; mpls; route target (rt, 1, 1);"),
            "Route distinguisher not specified",
        ),
        (vpn("vpn4; mpls; rd 1:1;"), "Route target not specified"),
        (
            vpn("vpn4; mpls; rd 1:1; import target all;"),
            "Export target not specified",
        ),
        (
            vpn("vpn4; mpls; rd 1:1; import target (ro, 1, 1);"),
            "Extended community is not route target",
        ),
        (
            domain("label range a { start 5000; };"),
            "MPLS label range start and length must be specified",
        ),
        (
            domain("label range a { start 1048000; length 1000; };"),
            "MPLS label range end must be less than 2^20",
        ),
        (
            domain("label range a { start 20; length 0; };"),
            "MPLS label range length must be nonzero",
        ),
        (
            "protocol static { ipv4; route 10.0.0.0/8 mpls 100 via 192.0.2.9; }".to_owned(),
            "Route 10.0.0.0/8 has MPLS label, but MPLS channel not specified",
        ),
        (
            "protocol static { ipv4; route 10.0.0.0/8 via 192.0.2.9 mpls 1048576; }".to_owned(),
            "MPLS label must be less than 2^20",
        ),
        (
            "protocol static { ipv4; mpls; route 10.0.0.0/8 via 192.0.2.9; }".to_owned(),
            "Routing table not specified",
        ),
    ] {
        let e = parsed(&format!("router id 192.0.2.1; {text}")).expect_err(&text);
        assert!(e.contains(why), "{text}: {e}");
    }
}

#[test]
fn what_of_labels_and_vpns_bgpfcd_does_not_have() {
    for (from, to, why) in [
        (
            "protocol kernel { mpls { export all; };",
            "protocol kernel { mpls { export all; }; metric 5;",
            "for the kernel's routes to labels",
        ),
        (
            "mpls { label policy aggregate;",
            "mpls { import where mpls_label > 5; label policy aggregate;",
            "`import all` and `import none` alone",
        ),
        (
            "mpls { label policy aggregate; label range few; };",
            "mpls { domain e; };",
            "one MPLS domain for all protocols",
        ),
        (
            "protocol bgp customer {\n      vrf \"red\";",
            "protocol bgp customer {\n      vrf \"blue\";",
            "in one VRF",
        ),
        (
            "vpn4 mpls { table vpns; import all;",
            "ipv4 mpls { export all; }; ipv4 { export all; }; vpn4 mpls { table vpns; import all;",
            "with labels or without",
        ),
        (
            "local 192.0.2.1 as 65000; neighbor 192.0.2.2 as 65000;",
            "local 192.0.2.1 as 65000; neighbor 10.1.0.2 as 65000;",
            "`core` has that of `customer`",
        ),
    ] {
        assert!(EDGE.contains(from), "{from}");
        let text =
            EDGE.replacen(from, to, 1)
                .replacen("mpls table", "mpls domain e; mpls table", 1);
        let e = parsed(&text).expect_err(to);
        assert!(e.contains(why), "{to}: {e}");
    }
}

#[test]
fn a_domain_is_there_without_one() {
    let c = parsed(
        "router id 192.0.2.1; mpls table m; protocol static { ipv4; mpls { label policy static; }; \
         route 10.0.0.0/8 mpls 100 via 192.0.2.9; }",
    )
    .unwrap();
    assert_eq!(&*bird(&c).domains[0].name, "mpls1");
    let all = format!("{:?}", c.warnings);
    assert!(all.contains("No MPLS domain defined"), "{all}");
    // The routes to labels of a file, and to VPNs, are named by their octets.
    let c = parsed(
        "router id 192.0.2.1; mpls table m; vpn4 table v; mpls domain d; \
         protocol static { mpls; route mpls 1234 via 192.0.2.9 mpls 5; } \
         protocol static { vpn4; route 65000:1 10.0.0.0/8 blackhole; }",
    )
    .unwrap();
    let objects = &bird(&c).objects;
    let families: Vec<_> = objects.iter().map(|o| o.0).collect();
    assert_eq!(families, [AddressFamily::LABELS, AddressFamily::IPV4_VPN]);
    assert_eq!(*objects[0].1, 1234_u32.to_be_bytes());
}

#[test]
fn routes_of_ethernet_vpns_and_flows_are_objects() {
    let c = parsed(
        "router id 192.0.2.1; evpn table e; flow4 table f4; flow6 table f6;
         protocol static own { evpn;
           route evpn mac 65000:1 0 02:00:00:00:00:0a * via 192.0.2.9 mpls 500;
           route evpn imet 65000:1 100 192.0.2.1 blackhole; }
         protocol static four { flow4; route flow4 { dst 10.0.0.0/8; proto = 6; }; }
         protocol static six { flow6; route flow6 { dst 2001:db8::/32; }; }",
    )
    .unwrap();
    let objects = &bird(&c).objects;
    let families: Vec<_> = objects.iter().map(|o| o.0).collect();
    let expected = [
        AddressFamily::EVPN,
        AddressFamily::EVPN,
        AddressFamily::IPV4_FLOW,
        AddressFamily::IPV6_FLOW,
    ];
    assert_eq!(families, expected);
    // RFC 8955 §4.2: the components, without the length.
    assert_eq!(*objects[2].1, [1, 8, 10, 3, 0x81, 6]);
    assert!(objects[0].2.way.is_some() && objects[1].2.way.is_none());
}

#[test]
fn a_route_is_one_for_its_channel_and_leads_somewhere() {
    for (text, what) in [
        ("evpn; route 10.0.0.0/8 blackhole;", "incompatible"),
        ("ipv6; route 10.0.0.0/8 blackhole;", "incompatible"),
        ("flow4; route flow6 { dst 2001:db8::/32; };", "incompatible"),
        ("vpn4; route 10.0.0.0/8 blackhole;", "incompatible"),
        ("ipv4; route 10.0.0.0/8;", "missing nexthop"),
        (
            "evpn; route evpn imet 65000:1 1 192.0.2.1;",
            "missing nexthop",
        ),
        (
            "flow4; route flow4 { dst 10.0.0.0/8; } blackhole;",
            "Unexpected or missing",
        ),
    ] {
        let text = format!(
            "router id 192.0.2.1; evpn table e; flow4 table f; vpn4 table v;
             protocol static {{ {text} }}"
        );
        let e = parsed(&text).unwrap_err();
        assert!(e.contains(what), "{text}: {e}");
    }
    let refused = [
        ("evpn", "passes EVPN routes on"),
        ("bridge", "bridges of the kernel"),
    ];
    for (protocol, why) in refused {
        let text = format!("router id 192.0.2.1; protocol {protocol} {{ }}");
        let e = parsed(&text).unwrap_err();
        assert!(e.contains(why), "{e}");
    }
}

#[test]
fn the_main_tables_are_of_one_vrf() {
    let main = |text: &str| {
        let text = format!("router id 192.0.2.1; ipv4 table red; ipv6 table red6; {text}");
        let c = parsed(&text).unwrap_or_else(|e| panic!("{text}: {e}"));
        let planes = bird(&c).planes.iter().map(|p| p.0.to_string());
        let vrf = c.vrf.as_ref().map(|v| v.name.clone());
        (vrf, planes.collect::<Vec<_>>())
    };
    let red = "protocol direct a { vrf \"red\"; ipv4 { table red; }; }";
    let red6 = "protocol direct b { vrf \"red\"; ipv6 { table red6; }; }";
    let blue6 = "protocol direct b { vrf \"blue\"; ipv6 { table red6; }; }";
    let none = "protocol static c { ipv4; route 192.0.2.0/24 blackhole; }";
    let some = |v: &str| Some(v.to_owned());
    assert_eq!(main(&format!("{red} {red6}")), (some("red"), vec![]));
    let two = main(&format!("{red} {blue6}"));
    assert_eq!(two, (some("red"), vec!["red6".to_owned()]));
    // The one table for IPv6 is of a VRF, and those of IPv4 begin outside of one.
    let both = ["red".to_owned(), "red6".to_owned()];
    assert_eq!(main(&format!("{red} {red6} {none}")), (None, both.to_vec()));
}

#[test]
fn ipv4_and_ipv6_of_a_vrf_share_a_table_of_the_kernels() {
    let text = |table: &str| {
        format!(
            "router id 192.0.2.1; ipv4 table red; ipv6 table red6; ipv4 table more;
             protocol kernel {{ ipv4 {{ export all; }}; }}
             protocol kernel a {{ vrf \"red\"; kernel table 101; ipv4 {{ table red; export all; }}; }}
             protocol kernel b {{ vrf \"red\"; kernel table 101; ipv6 {{ table red6; export all; }}; }}
             protocol kernel c {{ kernel table 101; {table} export all; }}; }}"
        )
    };
    let c = parsed(
        &text("ipv4 { table more;").replace("101; ipv4 { table more;", "102; ipv4 { table more;"),
    )
    .unwrap();
    let main = bird(&c);
    assert_eq!(main.not_in_kernel, []);
    let left = |table: &str| {
        let (_, c) = main.planes.iter().find(|p| &*p.0 == table).unwrap();
        (c.fib.table, bird(c).not_in_kernel.clone())
    };
    assert_eq!(left("red"), (101, vec![Afi::Ipv6]));
    assert_eq!(left("red6"), (101, vec![Afi::Ipv4]));
    assert_eq!(left("more"), (102, vec![]));
    // Two tables for one family are one too many.
    let e = parsed(&text("ipv4 { table more;")).unwrap_err();
    assert!(e.contains("Kernel table 101 already registered"), "{e}");
}
