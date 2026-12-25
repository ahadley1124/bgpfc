//! Address families whose destinations are no IP prefixes, through bgpfcd:
//! from a speaker that says what the test tells it to (`bgp-stub`) to `GoBGP`,
//! which reads them, and to another stub, which gets the octets that the first
//! one sent. Every test is `#[ignore]`: needs root, `iproute2` and `gobgpd`.

use std::net::Ipv4Addr;
use std::slice::from_ref;
use std::time::Duration;

use interop::bgp::{ORIGIN_IGP, Stub, StubOpts, as_path, attribute, hex};
use interop::{
    BgpfcdOpts, Daemon, GoBgp, Lab, NeighborOpts, OtherOpts, bgpfcctl, start_bgpfcd, wait_for,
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
            n.extra = format!("families {};", family.0);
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
