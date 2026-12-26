//! Routes with labels among the others (`edge.rs`, `labels.rs`): RFC 8277 §3.

use bgpfc_wire::encap::Encap;
use bgpfc_wire::nlri::{Codec, Nlri};
use bgpfc_wire::vpn::{Label, labeled_key};

use super::nexthop::{connected, table};
use super::*;
use crate::edge::Edge;
use crate::nexthop::{KernelChange, KernelUpdate};

const LABELED: AddressFamily = AddressFamily::IPV4_LABELED;
const LABELED6: AddressFamily = AddressFamily::IPV6_LABELED;

pub(super) fn label(n: u32) -> Label {
    Label::new(n).unwrap()
}

/// A neighbor that has the routes of both families with labels.
pub(super) fn labeled(addr: &str, remote_as: u32, id: u32) -> PeerInfo {
    let mut info = peer(addr, remote_as, id);
    info.families = vec![LABELED, LABELED6];
    info.receive_families = info.families.clone();
    info.options.edge = Edge::Labeled { v4: true, v6: true };
    info
}

/// A RIB with 16 to 19 for its labels, whose neighbors are on a network of ours.
fn rib(peers: &[&PeerInfo]) -> Rib {
    let mut rib = Rib::new(LOCAL_AS);
    rib.set_labels(label(16)..=label(19));
    outputs(|out| rib.kernel(table(&[connected("10.0.0.0/24", 2)]), now(), out));
    for info in peers {
        outputs(|out| rib.peer_up((*info).clone(), now(), out));
    }
    rib
}

/// `prefix` with label `n` through `next_hop`.
pub(super) fn route(prefix: &str, n: u32, next_hop: &str, path: &[u32]) -> DecodedUpdate {
    let family = if prefix.contains(':') {
        LABELED6
    } else {
        LABELED
    };
    let mut m = attrs(path, next_hop).to_update(family, Vec::new());
    m.mp_reach.as_mut().unwrap().objects = vec![Nlri {
        key: labeled_key(None, p(prefix)),
        rest: label(n).octets().into(),
    }]
    .into();
    DecodedUpdate {
        message: m,
        ..DecodedUpdate::default()
    }
}

/// What `to` was told: `PREFIX label N via NEXT-HOP`, or `PREFIX -`.
pub(super) fn told(out: &[Output], to: &PeerInfo) -> Vec<String> {
    let all = sends(out, to.addr)
        .into_iter()
        .flat_map(|m| decode_sent(m, to));
    let one = |m: UpdateMessage| {
        let mut out = Vec::new();
        if let Some(r) = m.mp_reach {
            let codec = Codec::of(r.family).unwrap();
            let hop = r.next_hop;
            out.extend(
                (r.objects.all.iter())
                    .map(|n| format!("{} {} via {hop}", codec.show(&n.key), codec.details(n))),
            );
        }
        if let Some(u) = m.mp_unreach {
            let codec = Codec::of(u.family).unwrap();
            out.extend((u.objects.all.iter()).map(|n| format!("{} -", codec.show(&n.key))));
        }
        out
    };
    all.flat_map(one).collect()
}

/// What our labels are for from now on: `16 to 10.0.0.1 label 100`, or `16 -`.
pub(super) fn ours(out: &[Output]) -> Vec<String> {
    let one = |o: &Output| match o {
        Output::Label { label, hop: None } => Some(format!("{label} -")),
        Output::Label {
            label,
            hop: Some(h),
        } => Some(format!("{label} to {} {}", h.gateway, h.encap)),
        _ => None,
    };
    out.iter().filter_map(one).collect()
}

#[test]
fn a_label_of_ours_stands_for_the_one_we_were_given() {
    let (from, to) = (
        labeled("10.0.0.1", 65_001, 1),
        labeled("10.0.0.2", 65_002, 2),
    );
    let mut rib = rib(&[&from, &to]);
    let mut send = |u: DecodedUpdate| outputs(|out| rib.update(from.addr, &u, now(), out));
    let out = send(route("192.0.2.0/24", 100, "10.0.0.1", &[65_001]));
    assert_eq!(
        fib(&out)[0].next_hop.as_ref().map(|h| match h {
            Hops::One(h) => h.encap,
            Hops::Several(_) => Encap::None,
        }),
        Some(Encap::read(&label(100).octets()))
    );
    assert_eq!(ours(&out), ["16 to 10.0.0.1 label 100"]);
    assert_eq!(told(&out, &to), ["192.0.2.0/24 label 16 via 10.0.0.254"]);
    // The same label is the same way.
    let out = send(route("198.51.100.0/24", 100, "10.0.0.1", &[65_001]));
    assert_eq!(
        (ours(&out).len(), told(&out, &to)),
        (
            0,
            vec!["198.51.100.0/24 label 16 via 10.0.0.254".to_owned()]
        )
    );
    // Another is another, and the neighbor is told though all else is as it was.
    let out = send(route("192.0.2.0/24", 101, "10.0.0.1", &[65_001]));
    assert_eq!(ours(&out), ["17 to 10.0.0.1 label 101"]);
    assert_eq!(told(&out, &to), ["192.0.2.0/24 label 17 via 10.0.0.254"]);
    // Gone with the last of its routes.
    let gone = |prefix: &str| {
        let mut m = UpdateMessage::end_of_rib(LABELED);
        m.mp_unreach.as_mut().unwrap().objects = vec![Nlri {
            key: labeled_key(None, p(prefix)),
            rest: Box::default(),
        }]
        .into();
        DecodedUpdate {
            message: m,
            ..DecodedUpdate::default()
        }
    };
    let out = send(gone("192.0.2.0/24"));
    assert_eq!(ours(&out), ["17 -"]);
    assert_eq!(told(&out, &to), ["192.0.2.0/24 -"]);
    rib.check_next_hops();
}

#[test]
fn a_label_stays_with_the_next_hop_that_gave_it() {
    let from = labeled("10.0.0.1", 65_001, 1);
    let inner = labeled("10.0.0.3", LOCAL_AS.0, 3);
    let plain = peer("10.0.0.4", 65_004, 4);
    let mut rib = rib(&[&from, &inner, &plain]);
    let u = route("192.0.2.0/24", 100, "10.0.0.1", &[65_001]);
    let out = outputs(|out| rib.update(from.addr, &u, now(), out));
    assert_eq!(told(&out, &inner), ["192.0.2.0/24 label 100 via 10.0.0.1"]);
    // One without labels has it as any other route, and those of such go on with a label.
    let sent = decode_sent(sends(&out, plain.addr)[0], &plain).remove(0);
    assert_eq!(sent.nlri, [p("192.0.2.0/24")]);
    let a = attrs(&[65_004], "10.0.0.4");
    let u = announce(&["203.0.113.0/24"], &a);
    let out = outputs(|out| rib.update(plain.addr, &u, now(), out));
    assert_eq!(ours(&out), ["17 to 10.0.0.4 "]);
    for to in [&from, &inner] {
        assert_eq!(told(&out, to), ["203.0.113.0/24 label 17 via 10.0.0.254"]);
    }
}

/// RFC 4798 §2, §3: over IPv4, with our IPv4 address in an IPv6 one.
#[test]
fn ipv6_goes_over_ipv4_with_labels() {
    let (from, to) = (
        labeled("10.0.0.1", 65_001, 1),
        labeled("10.0.0.2", 65_002, 2),
    );
    let mut rib = rib(&[&from, &to]);
    let u = route("2001:db8::/32", 100, "::ffff:10.0.0.1", &[65_001]);
    let out = outputs(|out| rib.update(from.addr, &u, now(), out));
    assert_eq!(ours(&out), ["16 to 10.0.0.1 label 100"]);
    let want = ["2001:db8::/32 label 16 via ::ffff:10.0.0.254"];
    assert_eq!(told(&out, &to), want);
    // One of our own.
    let own = crate::Origination {
        networks: [(
            p("2001:db8:1::/48"),
            crate::Network {
                way: None,
                source: None,
                prefix_sid: None,
                if_route: false,
                discard: false,
                communities: Vec::new(),
                large_communities: Vec::new(),
            },
        )]
        .into(),
        ..crate::Origination::default()
    };
    let out = outputs(|out| rib.set_origination(own, now(), out));
    assert_eq!(
        told(&out, &to),
        ["2001:db8:1::/48 label 2 via ::ffff:10.0.0.254"]
    );
}

#[test]
fn labels_follow_the_way_to_the_next_hop_and_run_out() {
    let (from, to) = (
        labeled("10.0.0.1", 65_001, 1),
        labeled("10.0.0.2", 65_002, 2),
    );
    let mut rib = rib(&[&from, &to]);
    let u = route("192.0.2.0/24", 100, "10.0.0.1", &[65_001]);
    outputs(|out| rib.update(from.addr, &u, now(), out));
    let gone = KernelUpdate::Changes(vec![KernelChange::Gone {
        prefix: p("10.0.0.0/24"),
        metric: 0,
    }]);
    let out = outputs(|out| rib.kernel(gone, now(), out));
    assert_eq!(ours(&out), ["16 -"]);
    assert_eq!(told(&out, &to), ["192.0.2.0/24 -"]);
    let back = KernelUpdate::Changes(vec![KernelChange::Route(connected("10.0.0.0/24", 2))]);
    let out = outputs(|out| rib.kernel(back, now(), out));
    assert_eq!(ours(&out), ["16 to 10.0.0.1 label 100"]);
    assert_eq!(told(&out, &to), ["192.0.2.0/24 label 16 via 10.0.0.254"]);
    // Three more labels, and none for the fourth.
    for n in 1..=4 {
        let u = route(&format!("198.51.{n}.0/24"), 200 + n, "10.0.0.1", &[65_001]);
        let out = outputs(|out| rib.update(from.addr, &u, now(), out));
        assert_eq!(told(&out, &to).len(), usize::from(n < 4), "{n}");
        let out_of = out.iter().any(|o| matches!(o, Output::OutOfLabels));
        assert_eq!(out_of, n == 4);
        assert_eq!(fib(&out).len(), 1);
    }
}

/// RFC 8669: a RIB as [`rib`], with 100 to 109 for the prefixes that bring an index, and its
/// neighbors in its segment routing domain.
fn with_block(peers: &mut [PeerInfo]) -> Rib {
    let mut rib = Rib::new(LOCAL_AS);
    rib.set_labels(label(16)..=label(19));
    rib.set_label_block(&(label(100)..=label(109)));
    outputs(|out| rib.kernel(table(&[connected("10.0.0.0/24", 2)]), now(), out));
    for info in peers {
        info.options.sr_domain = crate::SrDomain::Inside;
        outputs(|out| rib.peer_up(info.clone(), now(), out));
    }
    rib
}

/// [`route`] with the index `n` for its label.
fn indexed(prefix: &str, n: u32, next_hop: &str, index: u32) -> DecodedUpdate {
    let mut u = route(prefix, n, next_hop, &[65_001]);
    u.message.attributes.push(PathAttribute::Unknown {
        flags: 0xc0,
        code: bgpfc_wire::tunnel::PREFIX_SID,
        value: bgpfc_wire::tunnel::prefix_sid(index, (16_000, 100)),
    });
    u
}

#[test]
fn a_prefix_with_an_index_gets_its_label_of_the_block() {
    let mut peers = [
        labeled("10.0.0.1", 65_001, 1),
        labeled("10.0.0.2", 65_002, 2),
    ];
    let mut rib = with_block(&mut peers);
    let [from, to] = &peers;
    let mut send = |u: DecodedUpdate| outputs(|out| rib.update(from.addr, &u, now(), out));
    let out = send(indexed("192.0.2.0/24", 500, "10.0.0.1", 5));
    let label_105 = "105 to 10.0.0.1 label 500".to_owned();
    assert!(ours(&out).contains(&label_105), "{:?}", ours(&out));
    assert_eq!(told(&out, to), ["192.0.2.0/24 label 105 via 10.0.0.254"]);
    // §5: "SHOULD advertise the BGP Prefix-SID received with the path without modification".
    let m = &decode_sent(sends(&out, to.addr)[0], to)[0];
    let sid = |a: &&PathAttribute| matches!(a, PathAttribute::Unknown { code: 40, .. });
    assert_eq!(
        m.attributes.iter().find(sid),
        indexed("192.0.2.0/24", 500, "10.0.0.1", 5)
            .message
            .attributes
            .last()
    );
    // The label it came with is another: ours stays, and leads there.
    let out = send(indexed("192.0.2.0/24", 501, "10.0.0.1", 5));
    assert!(ours(&out).contains(&"105 to 10.0.0.1 label 501".to_owned()));
    // One past the block (§4.1, "conflicting"): a label as any.
    let out = send(indexed("198.51.100.0/24", 501, "10.0.0.1", 10));
    assert_eq!(told(&out, to), ["198.51.100.0/24 label 17 via 10.0.0.254"]);
    // It goes with the route.
    let out = send(route("192.0.2.0/24", 501, "10.0.0.1", &[65_001]));
    assert_eq!(ours(&out), ["105 -"]);
    assert_eq!(told(&out, to), ["192.0.2.0/24 label 17 via 10.0.0.254"]);
}

/// §4.1: "If multiple different prefixes are received with the same label index, all of the
/// different prefixes MUST have their BGP Prefix-SID attribute considered to be "conflicting"",
/// and "all impacted prefixes revert to using the label indices" when that is over.
#[test]
fn two_prefixes_with_one_index_have_none() {
    let mut peers = [
        labeled("10.0.0.1", 65_001, 1),
        labeled("10.0.0.2", 65_002, 2),
    ];
    let mut rib = with_block(&mut peers);
    let [from, to] = peers.clone();
    let mut send = |u: DecodedUpdate| outputs(|out| rib.update(from.addr, &u, now(), out));
    send(indexed("192.0.2.0/24", 500, "10.0.0.1", 5));
    let out = send(indexed("198.51.100.0/24", 500, "10.0.0.1", 5));
    assert_eq!(ours(&out), ["105 -"]);
    let mut all = told(&out, &to);
    all.sort();
    assert_eq!(
        all,
        [
            "192.0.2.0/24 label 16 via 10.0.0.254",
            "198.51.100.0/24 label 16 via 10.0.0.254"
        ]
    );
    let out = send(indexed("198.51.100.0/24", 500, "10.0.0.1", 6));
    let mut leads = ours(&out);
    leads.sort();
    assert_eq!(
        leads,
        ["105 to 10.0.0.1 label 500", "106 to 10.0.0.1 label 500"]
    );
    assert_eq!(told(&out, &to).len(), 2);
    // Where the neighbor goes, so do its prefixes and their labels.
    let out = outputs(|out| rib.peer_down(from.addr, now(), out));
    let mut leads: Vec<String> = ours(&out);
    leads.retain(|l| l.starts_with("10"));
    leads.sort();
    assert_eq!(leads, ["105 -", "106 -"]);
}

/// §5: outside of the domain nobody is told of it, and an attribute without the index is none.
#[test]
fn an_index_stays_in_the_domain() {
    let mut peers = [
        labeled("10.0.0.1", 65_001, 1),
        labeled("10.0.0.2", 65_002, 2),
    ];
    let mut rib = with_block(&mut peers);
    let outside = labeled("10.0.0.3", 65_003, 3);
    outputs(|out| rib.peer_up(outside.clone(), now(), out));
    let has = |out: &[Output], to: &PeerInfo| {
        let m = &decode_sent(sends(out, to.addr)[0], to)[0];
        let sid = |a: &PathAttribute| matches!(a, PathAttribute::Unknown { code: 40, .. });
        m.attributes.iter().any(sid)
    };
    let u = indexed("192.0.2.0/24", 500, "10.0.0.1", 5);
    let out = outputs(|out| rib.update(peers[0].addr, &u, now(), out));
    assert_eq!((has(&out, &peers[1]), has(&out, &outside)), (true, false));
    assert_eq!(
        told(&out, &outside),
        ["192.0.2.0/24 label 105 via 10.0.0.254"]
    );
    // Another TLV alone.
    let mut u = route("198.51.100.0/24", 500, "10.0.0.1", &[65_001]);
    u.message.attributes.push(PathAttribute::Unknown {
        flags: 0xc0,
        code: 40,
        value: vec![9, 0, 1, 0],
    });
    let out = outputs(|out| rib.update(peers[0].addr, &u, now(), out));
    assert!(!has(&out, &peers[1]));
}
