//! Address families whose destinations are no IP prefixes, through bgpfcd:
//! from a speaker that says what the test tells it to (`bgp-stub`) to `GoBGP`,
//! which reads them, and to another stub, which gets the octets that the first
//! one sent; and flow specifications between `GoBGP`, BIRD and FRR. Every test is
//! `#[ignore]`: needs root, `iproute2`, `gobgpd`, and the last one BIRD and FRR.

use std::net::Ipv4Addr;
use std::slice::from_ref;
use std::time::Duration;

use interop::bgp::{ORIGIN_IGP, Stub, StubOpts, as_path, attribute, hex};
use interop::{
    BgpfcdOpts, Bird, BirdOpts, Daemon, Frr, GoBgp, Lab, NeighborOpts, OtherOpts, bgpfcctl,
    start_bgpfcd, wait_for,
};

const BGPFC_AS: u32 = 65_000;
const STUB_AS: u32 = 65_010;
const GOBGP_AS: u32 = 65_003;
const SOON: Duration = Duration::from_secs(20);

struct Through {
    from: Stub,
    to: Stub,
    gobgp: GoBgp,
    bgpfcd: Daemon,
    lab: Lab,
}

impl Through {
    /// A stub, bgpfcd, `GoBGP` and another stub, which all speak `family`, as
    /// bgpfcd calls it and as `GoBGP` does.
    fn start((tag, subnet): (&str, u8), family: (&str, &str)) -> Through {
        let lab = Lab::new(tag, subnet);
        let (first, second) = (lab.add_b_addr(21), lab.add_b_addr(22));
        let opts = OtherOpts {
            local_as: GOBGP_AS,
            local: lab.b_addr,
            neighbor: lab.a_addr,
            remote_as: BGPFC_AS,
            networks: Vec::new(),
        };
        let gobgp = GoBgp::start_with(&lab, &lab.b, &opts, &[family.1]);
        let neighbor = |addr: Ipv4Addr, asn| {
            let mut n = NeighborOpts::new(addr, asn);
            n.advertisement_interval = Some(0);
            // Nothing listens where a stub is: it connects.
            n.passive = asn != GOBGP_AS;
            n.extra = format!("families {}; segment-routing yes;", family.0);
            n
        };
        let neighbors = vec![
            neighbor(first, STUB_AS),
            neighbor(second, STUB_AS + 1),
            neighbor(lab.b_addr, GOBGP_AS),
        ];
        let socket = lab.dir.join("ctl.sock");
        let bgpfcd = start_bgpfcd(
            &lab,
            &lab.a,
            &BgpfcdOpts {
                local_as: BGPFC_AS,
                router_id: lab.a_addr,
                listen: vec![lab.a_addr.into()],
                neighbors,
                extra: format!("control {{ socket {}; }}", socket.display()),
                args: Vec::new(),
                from_host: false,
            },
        );
        let stub = |name, local, asn| {
            let opts = StubOpts {
                local,
                router_id: local,
                asn,
                old: false,
            };
            Stub::start(&lab, &lab.b, name, lab.a_addr, opts)
        };
        let from = stub("from", first, STUB_AS);
        let to = stub("to", second, STUB_AS + 1);
        from.wait_up();
        to.wait_up();
        let up = wait_for(Duration::from_secs(40), || {
            gobgp.neighbors(&lab).contains("Establ")
        });
        assert!(up, "gobgp:\n{}", gobgp.daemon.log_text());
        Through {
            from,
            to,
            gobgp,
            bgpfcd,
            lab,
        }
    }

    /// An UPDATE from the first stub with this `MP_REACH_NLRI` (RFC 4760 §3).
    fn announce(&mut self, family: [u8; 3], next_hop: &[u8], nlri: &[u8], more: &[Vec<u8>]) {
        let len = u8::try_from(next_hop.len()).expect("a next hop");
        let reach = [&family[..], &[len], next_hop, &[0], nlri].concat();
        let mut all = vec![
            ORIGIN_IGP.to_vec(),
            as_path(&[STUB_AS]),
            attribute(0x80, 14, &reach),
        ];
        all.extend_from_slice(more);
        self.send(&all);
    }

    fn withdraw(&mut self, family: [u8; 3], nlri: &[u8]) {
        self.send(&[attribute(0x80, 15, &[&family[..], nlri].concat())]);
    }

    fn send(&mut self, attributes: &[Vec<u8>]) {
        let all = attributes.concat();
        let len = u16::try_from(all.len()).expect("a short UPDATE");
        self.from
            .send(&[&[0, 0][..], &len.to_be_bytes(), &all].concat());
    }

    /// What `GoBGP` has of `family`.
    fn seen(&self, family: &str) -> String {
        self.gobgp
            .gobgp(&self.lab, &["global", "rib", "-a", family])
    }

    fn show(&self, family: &str) -> String {
        bgpfcctl(&self.lab.dir.join("ctl.sock"), &["show", "routes", family]).0
    }

    /// Wait until the second stub was sent something with `octets` in it.
    fn arrives(&self, octets: &[u8]) {
        let text = hex(octets);
        assert!(
            wait_for(SOON, || self.to.log_text().contains(&text)),
            "no {text}:\n{}\n{}",
            self.to.log_text(),
            self.bgpfcd.log_text()
        );
    }
}

/// A TLV of RFC 9552 §5.1.
fn tlv(kind: u16, value: &[u8]) -> Vec<u8> {
    let len = u16::try_from(value.len()).expect("a short TLV");
    [&kind.to_be_bytes()[..], &len.to_be_bytes(), value].concat()
}

#[test]
#[ignore = "needs root, gobgpd and iproute2"]
fn a_topology_is_handed_on_as_it_came() {
    const LINK_STATE: [u8; 3] = [0x40, 0x04, 71];
    let mut t = Through::start(("ls", 36), ("link-state", "ls"));
    let router = |which, n| {
        let of = [
            tlv(512, &STUB_AS.to_be_bytes()),
            tlv(513, &[0, 0, 0, 0]),
            tlv(514, &[0, 0, 0, 0]),
            tlv(515, &[10, 0, 0, n]),
        ];
        tlv(which, &of.concat())
    };
    let nlri = |kind, tlvs: &[Vec<u8>]| {
        tlv(
            kind,
            &[&[3, 0, 0, 0, 0, 0, 0, 0, 0][..], &tlvs.concat()].concat(),
        )
    };
    let node = nlri(1, &[router(256, 1)]);
    let link = nlri(
        2,
        &[
            router(256, 1),
            router(257, 2),
            tlv(259, &[192, 0, 2, 1]),
            tlv(260, &[192, 0, 2, 2]),
        ],
    );
    let prefix = nlri(3, &[router(256, 1), tlv(265, &[24, 198, 51, 100])]);
    let of_node = attribute(0x80, 29, &tlv(1026, b"first"));
    let of_link = attribute(
        0x80,
        29,
        &[
            tlv(1089, &1.25e9f32.to_be_bytes()),
            tlv(1095, &[0, 10]),
            tlv(60_000, &[1, 2, 3]),
        ]
        .concat(),
    );
    t.announce(LINK_STATE, &[192, 0, 2, 9], &node, from_ref(&of_node));
    t.announce(LINK_STATE, &[192, 0, 2, 9], &link, from_ref(&of_link));
    let seen = |what: &str| wait_for(SOON, || t.seen("ls").contains(what));
    assert!(
        seen("192.0.2.1->192.0.2.2") && seen("Max Link BW: 1.25e+09"),
        "gobgp:\n{}",
        t.seen("ls")
    );
    // Listed apart: the `gobgp` command, not `gobgpd`, panics on a prefix.
    t.withdraw(LINK_STATE, &link);
    let gone = wait_for(SOON, || !t.seen("ls").contains("192.0.2.2"));
    assert!(gone, "gobgp:\n{}", t.seen("ls"));
    t.announce(LINK_STATE, &[192, 0, 2, 9], &link, from_ref(&of_link));
    t.announce(LINK_STATE, &[192, 0, 2, 9], &prefix, &[]);
    // To the other stub octet for octet, the TLV nobody knows with them.
    for octets in [&node, &link, &prefix, &of_node, &of_link] {
        t.arrives(octets);
    }
    let shown = t.show("link-state");
    for line in [
        "*node ospfv2 10.0.0.1 ",
        "*link ospfv2 10.0.0.1 > 10.0.0.2 192.0.2.1 ",
        "*prefix ospfv2 10.0.0.1 198.51.100.0/24 ",
        "node-name first",
        "max-bandwidth 1250000000 igp-metric 10 tlv-60000 010203",
    ] {
        assert!(shown.contains(line), "{line}:\n{shown}");
    }
    // One NLRI with its TLVs in the wrong order is passed over, and the ones
    // around it are not (RFC 9552 §8.2.2).
    let wrong = nlri(2, &[router(257, 2), router(256, 1)]);
    let last = nlri(1, &[router(256, 3)]);
    let both = [wrong, last.clone()].concat();
    t.announce(LINK_STATE, &[192, 0, 2, 9], &both, &[]);
    t.arrives(&last);
    assert_eq!(t.show("link-state").matches("ospfv2").count(), 4);
    assert!(!t.from.is_closed());
    assert!(t.gobgp.neighbors(&t.lab).contains("Establ"));
}

/// A family, and a route of it.
struct Case {
    /// Its name to bgpfcd, in the configuration of `GoBGP` and to its command,
    /// which cannot list all of them.
    names: [&'static str; 3],
    family: [u8; 3],
    next_hop: &'static [u8],
    nlri: Vec<u8>,
    /// What bgpfcd shows of the route, and what `GoBGP` does.
    shown: &'static str,
    seen: &'static str,
}

fn cases() -> Vec<Case> {
    // Label 100 with the bottom-of-stack bit, and a Route Distinguisher.
    const LABEL: [u8; 3] = [0x00, 0x06, 0x41];
    const RD: [u8; 8] = [0, 0, 0xfd, 0xe8, 0, 0, 0, 1];
    let mac = [
        &[2, 33][..],
        &RD,
        &[0; 14],
        &[48, 2, 0, 0, 0, 0, 0x0a],
        &[0],
        &[0, 0, 100],
    ]
    .concat();
    let prefix = [
        &[5, 34][..],
        &RD,
        &[0; 14],
        &[24, 198, 51, 100, 0],
        &[0; 4],
        &[0, 0, 100],
    ]
    .concat();
    let own_hop: &[u8] = &[192, 0, 2, 9];
    let vpn_hop: &[u8] = &[0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 9];
    vec![
        Case {
            names: ["ipv4-labeled", "ipv4-labelled-unicast", "ipv4-mpls"],
            family: [0, 1, 4],
            next_hop: own_hop,
            nlri: [&[48][..], &LABEL, &[198, 51, 100]].concat(),
            shown: "198.51.100.0/24 192.0.2.9",
            seen: "198.51.100.0/24",
        },
        Case {
            names: ["ipv4-vpn", "l3vpn-ipv4-unicast", "vpnv4"],
            family: [0, 1, 128],
            next_hop: vpn_hop,
            nlri: [&[112][..], &LABEL, &RD, &[198, 51, 100]].concat(),
            shown: "65000:1:198.51.100.0/24 192.0.2.9",
            seen: "65000:1:198.51.100.0/24",
        },
        Case {
            names: ["evpn", "l2vpn-evpn", "evpn"],
            family: [0, 25, 70],
            next_hop: own_hop,
            nlri: mac,
            shown: "65000:1 mac 02:00:00:00:00:0a 192.0.2.9",
            seen: "02:00:00:00:00:0a",
        },
        Case {
            names: ["evpn", "l2vpn-evpn", "evpn"],
            family: [0, 25, 70],
            next_hop: own_hop,
            nlri: prefix,
            shown: "65000:1 prefix 198.51.100.0/24 192.0.2.9",
            seen: "198.51.100.0/24",
        },
        Case {
            names: ["route-target", "rtc", "rtc"],
            family: [0, 1, 132],
            next_hop: own_hop,
            nlri: vec![96, 0, 0, 0xfd, 0xe8, 0, 2, 0xfd, 0xe8, 0, 0, 0, 100],
            shown: "origin-as 65000 target 65000:100",
            seen: "65000:100",
        },
        Case {
            names: ["ipv4-sr-policy", "ipv4-srpolicy", ""],
            family: [0, 1, 73],
            next_hop: own_hop,
            nlri: vec![96, 0, 0, 0, 1, 0, 0, 0, 100, 192, 0, 2, 9],
            shown: "color 100 endpoint 192.0.2.9 distinguisher 1",
            seen: "192.0.2.9",
        },
    ]
}

#[test]
#[ignore = "needs root, gobgpd and iproute2"]
fn labels_vpns_and_the_rest_are_handed_on_as_they_came() {
    let target = attribute(0xc0, 16, &[0, 2, 0xfd, 0xe8, 0, 0, 0, 100]);
    // Preference 200 and a binding SID (RFC 9830 §2.4), for 192.0.2.1.
    let policy = [
        &[0, 15, 0, 15][..],
        &[12, 6, 0, 0, 0, 0, 0, 200],
        &[13, 5, 0, 0, 0, 0, 0],
    ]
    .concat();
    let headend = attribute(0xc0, 16, &[1, 2, 192, 0, 2, 1, 0, 0]);
    for case in cases() {
        let Case {
            names: [ours, theirs, command],
            family,
            next_hop,
            nlri,
            shown,
            seen,
        } = case;
        let mut t = Through::start(("fa", 39), (ours, theirs));
        let mut more = vec![target.clone()];
        if family[2] == 73 {
            more = vec![headend.clone(), attribute(0xc0, 23, &policy)];
        }
        t.announce(family, next_hop, &nlri, &more);
        t.arrives(&nlri);
        // Labels go with the next hop that gave them (RFC 8277 §3.2.1).
        let labeled = !matches!(family[2], 73 | 132);
        let kept = [
            &family[..],
            &[u8::try_from(next_hop.len()).expect("few")],
            next_hop,
        ];
        if labeled {
            t.arrives(&kept.concat());
        }
        let has = |text: &str| {
            let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
            text.contains(shown)
        };
        assert!(has(&t.show(ours)), "{ours}:\n{}", t.show(ours));
        // Its command cannot list SR Policy.
        let listed = |t: &Through, on: bool| {
            let now = || command.is_empty() || t.seen(command).contains(seen) == on;
            assert!(wait_for(SOON, now), "{ours}: gobgp:\n{}", t.seen(command));
            assert!(t.gobgp.neighbors(&t.lab).contains("Establ"));
        };
        listed(&t, true);
        // Withdrawn with another label, which means nothing (§2.4).
        let mut gone = nlri.clone();
        if let ([_, a, b, c, ..], 4 | 128) = (&mut gone[..], family[2]) {
            (*a, *b, *c) = (0, 0, 0);
        }
        t.withdraw(family, &gone);
        let left = wait_for(SOON, || !has(&t.show(ours)));
        assert!(left && !t.from.is_closed(), "{ours}:\n{}", t.show(ours));
        listed(&t, false);
    }
}

/// `GoBGP` with 192.0.2.0/24, BIRD with 203.0.113.0/24 and FRR, each with flow
/// specifications, around bgpfcd.
struct Rules {
    gobgp: GoBgp,
    bird: Bird,
    frr: Frr,
    bgpfcd: Daemon,
    lab: Lab,
}

impl Rules {
    const BIRD_AS: u32 = 65_002;
    const FRR_AS: u32 = 65_004;

    fn start() -> Rules {
        let mut lab = Lab::new("fs", 37);
        let ns_c = lab.add_c();
        let frr_addr = lab.add_b_addr(21);
        let other = |local_as, local, networks| OtherOpts {
            local_as,
            local,
            neighbor: lab.a_addr,
            remote_as: BGPFC_AS,
            networks,
        };
        let gobgp = GoBgp::start_with(
            &lab,
            &lab.b,
            &other(GOBGP_AS, lab.b_addr, vec!["192.0.2.0/24".to_owned()]),
            &["ipv4-unicast", "ipv4-flowspec"],
        );
        let family = format!(
            " exit-address-family\n address-family ipv4 flowspec\n  neighbor {} activate\n",
            lab.a_addr
        );
        let opts = other(Rules::FRR_AS, frr_addr, Vec::new());
        let frr = Frr::start_with(&lab, &lab.b, &opts, "", &family);
        let bird = Rules::bird(&lab, &ns_c);
        let neighbor = |addr: Ipv4Addr, asn| {
            let mut n = NeighborOpts::new(addr, asn);
            n.advertisement_interval = Some(0);
            "families ipv4-unicast ipv4-flowspec;".clone_into(&mut n.extra);
            n
        };
        let socket = lab.dir.join("ctl.sock");
        let bgpfcd = start_bgpfcd(
            &lab,
            &lab.a,
            &BgpfcdOpts {
                local_as: BGPFC_AS,
                router_id: lab.a_addr,
                listen: vec![lab.a_addr.into(), lab.a2_addr.into()],
                neighbors: vec![
                    neighbor(lab.b_addr, GOBGP_AS),
                    neighbor(frr_addr, Rules::FRR_AS),
                    neighbor(lab.c_addr, Rules::BIRD_AS),
                ],
                extra: format!("control {{ socket {}; }}", socket.display()),
                args: Vec::new(),
                from_host: false,
            },
        );
        Rules {
            gobgp,
            bird,
            frr,
            bgpfcd,
            lab,
        }
    }

    /// BIRD has a rule for its own prefix, and one for `GoBGP`'s, which is not
    /// its to make.
    fn bird(lab: &Lab, ns: &str) -> Bird {
        let rules = "flow4 table rules;\n\
            protocol static {\n    flow4 { table rules; };\n\
            \x20   route flow4 { dst 203.0.113.0/24; proto = 6; dport 80..90; } {\n\
            \x20       bgp_ext_community.add((generic, 0x80060000, 0x49742400)); };\n\
            \x20   route flow4 { dst 192.0.2.0/25; proto = 1; } {\n\
            \x20       bgp_ext_community.add((generic, 0x80060000, 0x0)); };\n}\n";
        Bird::start_with(
            lab,
            ns,
            &BirdOpts {
                local_as: Rules::BIRD_AS,
                local: lab.c_addr,
                local_port: 179,
                neighbor: lab.a2_addr,
                neighbor_port: 179,
                remote_as: BGPFC_AS,
                hold_time: 30,
                passive: true,
                statics: vec!["203.0.113.0/24".to_owned()],
                channel: String::new(),
                protocol: "flow4 { table rules; import all; export all; };".to_owned(),
                export: String::new(),
            },
            rules,
        )
    }

    /// `add` or `del` `GoBGP`'s rule for its own prefix.
    fn rule(&self, what: &str) {
        let rule = [
            "global",
            "rib",
            what,
            "-a",
            "ipv4-flowspec",
            "match",
            "destination",
            "192.0.2.0/24",
            "protocol",
            "udp",
            "destination-port",
            ">=137&<=139 ==8080",
            "fragment",
            "=is-fragment",
            "then",
            "discard",
        ];
        let said = self.gobgp.gobgp(&self.lab, &rule);
        assert_eq!(said, "");
    }

    /// `add` or `del` `GoBGP`'s prefix.
    fn prefix(&self, what: &str) {
        let command = ["global", "rib", what, "192.0.2.0/24"];
        let _ = self.gobgp.gobgp(&self.lab, &command);
    }

    fn show(&self, more: &[&str]) -> String {
        let command = [&["show", "routes", "ipv4-flowspec"][..], more].concat();
        bgpfcctl(&self.lab.dir.join("ctl.sock"), &command).0
    }

    /// Wait until BIRD's rule for its own prefix is everywhere, and `GoBGP`'s
    /// is with the others, or not.
    fn settle(&self, on: bool) {
        let lab = &self.lab;
        let theirs = || {
            (
                self.bird
                    .birdc(lab, &["show", "route", "table", "rules", "all"]),
                self.frr.vtysh(lab, "show bgp ipv4 flowspec detail"),
                self.gobgp
                    .gobgp(lab, &["global", "rib", "-a", "ipv4-flowspec"]),
            )
        };
        let settled = wait_for(Duration::from_secs(40), || {
            let (bird, frr, gobgp) = theirs();
            let has = |text: &str| text.contains("8080") && text.contains("139");
            gobgp.contains("203.0.113.0/24")
                && frr.contains("203.0.113.0/24")
                && has(&bird) == on
                && has(&frr) == on
        });
        assert!(
            settled,
            "{on}:\n{}\n{:#?}\n{}",
            self.show(&[]),
            theirs(),
            self.bgpfcd.log_text()
        );
    }
}

#[test]
#[ignore = "needs root, gobgpd, bird, bgpd and iproute2"]
fn flow_rules_go_from_one_to_the_others_if_the_traffic_is_the_senders() {
    let t = Rules::start();
    t.rule("add");
    t.settle(true);
    let shown = t.show(&[]);
    let ours = "*dst 192.0.2.0/24 proto 17 dport >=137&<=139,8080 fragment =is-fragment ";
    assert!(
        shown.contains(ours) && shown.contains(" discard"),
        "{shown}"
    );
    assert!(shown.contains("rate 1000000"), "{shown}");
    let held = t.show(&["held"]);
    assert!(
        held.contains("!dst 192.0.2.0/25 proto 1 ") && held.contains("not the neighbor's traffic"),
        "{held}"
    );
    // The traffic is no longer GoBGP's, and so its rule goes, though it has not
    // taken it back.
    t.prefix("del");
    t.settle(false);
    t.prefix("add");
    t.settle(true);
    t.rule("del");
    t.settle(false);
}

/// `nft list ruleset` in the namespace of bgpfcd.
fn ruleset(lab: &Lab) -> String {
    let mut nft = lab.exec(&lab.a, "nft");
    let out = nft.args(["list", "ruleset"]).output().expect("nft");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "nft list ruleset: {said}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Whether bgpfcd's `to` answers `GoBGP`'s host: that nothing listens there.
fn answers(lab: &Lab, to: Ipv4Addr) -> bool {
    let mut connect = lab.exec(&lab.b, "timeout");
    connect.args(["1", "bash", "-c", &format!("echo > /dev/tcp/{to}/9")]);
    let said = connect.output().expect("bash").stderr;
    String::from_utf8_lossy(&said).contains("refused")
}

#[test]
#[ignore = "needs root, gobgpd, nft and iproute2"]
fn the_kernel_filters_what_the_rules_say() {
    let lab = Lab::new("fe", 38);
    let elsewhere = lab.add_a_addr(9);
    let opts = OtherOpts {
        local_as: GOBGP_AS,
        local: lab.b_addr,
        neighbor: lab.a_addr,
        remote_as: BGPFC_AS,
        networks: Vec::new(),
    };
    let gobgp = GoBgp::start_with(&lab, &lab.b, &opts, &["ipv4-unicast", "ipv4-flowspec"]);
    let mut neighbor = NeighborOpts::new(lab.b_addr, GOBGP_AS);
    "families ipv4-unicast ipv4-flowspec; flowspec-validation no;".clone_into(&mut neighbor.extra);
    let socket = lab.dir.join("ctl.sock");
    let mut bgpfcd = start_bgpfcd(
        &lab,
        &lab.a,
        &BgpfcdOpts {
            extra: format!(
                "control {{ socket {}; }} flowspec {{ install yes; }}",
                socket.display()
            ),
            // Rules change after the end of root as well.
            args: vec!["--user".to_owned(), "nobody".to_owned()],
            ..BgpfcdOpts::single(BGPFC_AS, lab.a_addr, neighbor)
        },
    );
    let up = wait_for(Duration::from_secs(40), || {
        gobgp.neighbors(&lab).contains("Establ")
    });
    assert!(up, "{}", bgpfcd.log_text());
    assert!(answers(&lab, elsewhere));
    let rule = |what, matching: &[&str], then: &[&str]| {
        let mut all = vec!["global", "rib", what, "-a", "ipv4-flowspec", "match"];
        all.extend(matching);
        all.push("then");
        all.extend(then);
        assert_eq!(gobgp.gobgp(&lab, &all), "");
    };
    let (other, ours) = (format!("{elsewhere}/32"), format!("{}/32", lab.a_addr));
    let tcp = ["destination", &other, "protocol", "tcp"];
    let session = ["destination", &ours, "protocol", "tcp"];
    let show = || bgpfcctl(&socket, &["show", "flowspec"]).0;
    // All TCP to bgpfcd: its session is let through nevertheless.
    rule("add", &session, &["discard"]);
    rule("add", &tcp, &["discard"]);
    let shut = wait_for(SOON, || !answers(&lab, elsewhere));
    assert!(shut, "{}\n{}\n{}", show(), ruleset(&lab), bgpfcd.log_text());
    assert!(!answers(&lab, lab.a_addr));
    let shown = show();
    let line = format!("dst {other} proto 6 discard; ");
    let counted = shown.lines().find(|l| l.starts_with(&line));
    assert!(
        counted.is_some_and(|l| !l.contains("; 0 packets")),
        "{shown}"
    );
    // Its withdrawal comes over that session.
    rule("del", &tcp, &["discard"]);
    let open = wait_for(SOON, || answers(&lab, elsewhere));
    assert!(open, "{}\n{}", show(), ruleset(&lab));
    assert!(show().contains(&format!("dst {ours} proto 6 discard; ")));
    // Only so much, which one packet a second is within.
    rule("add", &tcp, &["rate-limit", "10000"]);
    let limited = wait_for(SOON, || {
        ruleset(&lab).contains("limit rate over 10000 bytes/second")
    });
    assert!(limited && answers(&lab, elsewhere), "{}", ruleset(&lab));
    assert!(bgpfcd.terminate(SOON));
    assert_eq!(ruleset(&lab), "");
}
