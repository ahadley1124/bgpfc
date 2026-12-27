//! TLVs as in the figures of RFC 8966 §4.6, RFC 8967 §6 and RFC 9616 §6, packets that BIRD sent,
//! and what of a packet is ignored.

use std::assert_matches;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;

use super::{p, rid};
use crate::packet::{Body, NoPacket, Tlv, Update, read, split, write};
use crate::{INFINITY, RouterId};

const FROM: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0xc8ef, 0x83ff, 0xfef6, 0x9d33);

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let octet = |d: &[u8; 2]| u8::from_str_radix(std::str::from_utf8(d).unwrap(), 16).unwrap();
    digits.as_chunks().0.iter().map(octet).collect()
}

fn tlvs(body: &str) -> Vec<Tlv> {
    let Body { tlvs, malformed } = read(&hex(body), FROM);
    assert_eq!(malformed, None, "{body}");
    tlvs
}

fn bad(body: &str) -> (Vec<Tlv>, (u8, usize)) {
    let Body { tlvs, malformed } = read(&hex(body), FROM);
    (tlvs, malformed.expect(body))
}

/// The one packet that `tlvs` are.
fn written(tlvs: &[Tlv]) -> Vec<u8> {
    let mut queue: VecDeque<Tlv> = tlvs.to_vec().into();
    let packet = write(&mut queue, 1452, FROM, 0x0102_0304).unwrap();
    assert_eq!(queue, []);
    packet
}

fn update(prefix: &str, next_hop: IpAddr, router: u16, metric: u16) -> Update {
    Update {
        prefix: Some(p(prefix)),
        next_hop: Some(next_hop),
        router: Some(rid(router)),
        seqno: 1,
        metric,
        interval: 400,
    }
}

#[test]
fn tlvs_are_laid_out_as_in_the_figures() {
    let neighbor = IpAddr::from(Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4));
    let hello = |unicast, sent| Tlv::Hello {
        unicast,
        seqno: 7,
        interval: 400,
        sent,
    };
    let ihu = |to, heard| Tlv::Ihu {
        to,
        rxcost: 96,
        interval: 1200,
        heard,
    };
    let v4 = Ipv4Addr::new(192, 0, 2, 9).into();
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9).into();
    let heard = Some((0x0a0b_0c0d, 0x0e0f_1011));
    for (tlv, octets) in [
        // §4.6.3 to §4.6.6.
        (
            Tlv::AckRequest {
                opaque: 0x1234,
                interval: 20,
            },
            "02 06 0000 1234 0014",
        ),
        (Tlv::Ack { opaque: 0x1234 }, "03 02 1234"),
        (hello(false, None), "04 06 0000 0007 0190"),
        (hello(true, None), "04 06 8000 0007 0190"),
        (ihu(None, None), "05 06 00 00 0060 04b0"),
        (ihu(Some(v4), None), "05 0a 01 00 0060 04b0 c0000209"),
        (
            ihu(Some(v6), None),
            "05 16 02 00 0060 04b0 20010db8 00000000 00000000 00000009",
        ),
        (
            ihu(Some(neighbor), None),
            "05 0e 03 00 0060 04b0 0001000200030004",
        ),
        // §4.6.10 and §4.6.11.
        (Tlv::RouteRequest(None), "09 02 00 00"),
        (
            Tlv::RouteRequest(Some(p("10.8.0.0/13"))),
            "09 04 01 0d 0a08",
        ),
        (
            Tlv::RouteRequest(Some(p("2001:db8::/32"))),
            "09 06 02 20 20010db8",
        ),
        (
            Tlv::SeqnoRequest {
                prefix: p("10.8.0.0/13"),
                router: rid(1),
                seqno: 9,
                hops: 64,
            },
            "0a 10 01 0d 0009 40 00 00000000c0000201 0a08",
        ),
        // §4.6.9: of all routes.
        (
            Tlv::Update(Update {
                prefix: None,
                next_hop: None,
                router: None,
                seqno: 3,
                metric: INFINITY,
                interval: 1600,
            }),
            "08 0a 00 00 00 00 0640 0003 ffff",
        ),
        // RFC 8967 §6.3 and §6.4: which are read before all others, and are not here.
        (Tlv::ChallengeRequest(vec![1, 2, 3]), "12 03 010203"),
        (Tlv::ChallengeReply(vec![1, 2, 3]), "13 03 010203"),
    ] {
        let body = hex(octets);
        let len = u8::try_from(body.len()).unwrap();
        assert_eq!(
            written(std::slice::from_ref(&tlv)),
            [&[42, 2, 0, len], &body[..]].concat()
        );
        if !matches!(tlv, Tlv::ChallengeRequest(_) | Tlv::ChallengeReply(_)) {
            assert_eq!(tlvs(octets), [tlv]);
        }
    }

    // RFC 9616 §6: the time of a Hello is that of the packet, and an IHU has none in one without
    // such a Hello.
    let both = [hello(false, Some(5)), ihu(Some(neighbor), heard)];
    let octets = "040c 0000 0007 0190 0304 01020304 \
                  0518 03 00 0060 04b0 0001000200030004 0308 0a0b0c0d 0e0f1011";
    assert_eq!(written(&both)[4..], hex(octets));
    let read = tlvs(octets);
    assert_eq!(read, [hello(false, Some(0x0102_0304)), both[1].clone()]);
    assert_eq!(
        written(&both[1..])[4..],
        hex("050e 0300 0060 04b0 0001000200030004")
    );
}

/// Two packets that BIRD 3.4.1 sent, but for an octet of a Next Hop that is to be ignored, and
/// which it does not clear.
#[test]
fn packets_of_bird_are_read_and_written() {
    let v4 = IpAddr::from(Ipv4Addr::new(10, 1, 2, 2));
    let first = "2a0200ba 060a000000000000c0000202 070601000a010202 \
        080d010018000190000100000a0102 060a000000000000c0000201 080c010010000190000100600a64 \
        060a000000000000c0000202 080d010018000190000100000a0203 060a000000000000c0000201 \
        080c010010000190000100920a65 060a000000000000c0000202 080c010010000190000100000ac8 \
        08120280400001900001000020010db8000b0000 060a000000000000c0000201 \
        080c020030040190000100600100";
    let packet = hex(first);
    let parts = split(&packet).unwrap();
    assert_eq!((parts.signed, parts.trailer), (&packet[..], &[][..]));
    let body = read(parts.body, FROM);
    assert_eq!(body.malformed, None);
    let want = [
        update("10.1.2.0/24", v4, 2, 0),
        update("10.100.0.0/16", v4, 1, 96),
        update("10.2.3.0/24", v4, 2, 0),
        update("10.101.0.0/16", v4, 1, 146),
        update("10.200.0.0/16", v4, 2, 0),
        update("2001:db8:b::/64", FROM.into(), 2, 0),
        update("2001:db8:100::/48", FROM.into(), 1, 96),
    ]
    .map(Tlv::Update);
    assert_eq!(body.tlvs, want);
    assert_eq!(written(&body.tlvs), packet);

    let second = "2a020062 040c0000002f006403040102 0304 \
        051803000100012c18e31efffe74531f030804cda03c04cda7ca 0a1001100002ff0000000000c00002010a64 \
        0a1402300002ff0000000000c000020120010db80100 08100280300001900001ffff20010db80100";
    let packet = hex(second);
    let body = read(split(&packet).unwrap().body, FROM);
    assert_eq!((body.tlvs.len(), body.malformed), (5, None));
    assert_eq!(written(&body.tlvs), packet);
}

/// §4.5: what a TLV leaves out is in those before it, in those that are ignored as well.
#[test]
fn what_is_left_out_comes_from_before() {
    let none = Ipv6Addr::UNSPECIFIED;
    let metrics = "0190 0001 0005";
    let one = |body: &str| {
        let all = tlvs(body);
        let [Tlv::Update(u)] = &all[..] else {
            panic!("{all:?}");
        };
        (
            u.prefix.unwrap().to_string(),
            u.next_hop.unwrap(),
            u.router.unwrap(),
        )
    };
    let router = "060a 0000 00000000c0000201";
    // The first two octets are those of the prefix before, whose TLV has an unknown sub-TLV that
    // must be known (§4.4) and is ignored itself.
    let ignored = format!("{router} 0814 02 80 40 00 {metrics} 20010db8 00010002 80 00");
    let (prefix, next_hop, id) = one(&format!("{ignored} 080c 02 00 20 02 {metrics} 0db9"));
    assert_eq!(
        (&*prefix, next_hop, id),
        ("2001:db9::/32", FROM.into(), rid(1))
    );
    // So is its router, with the R flag: the last 8 octets of the address, or all of an IPv4
    // one.
    let host = format!("081c 02 40 80 00 {metrics} 20010db8 00000000 0a0b0c0d 0e0f1011 8000");
    let after = format!("080c 02 00 10 00 {metrics} 2001");
    assert_eq!(
        one(&format!("{host} {after}")).2,
        RouterId(0x0a0b_0c0d_0e0f_1011)
    );
    let v4 = format!("0706 01 00 c0000207 080e 01 40 20 00 {metrics} c0000201");
    assert_eq!(one(&v4).2, RouterId(0xc000_0201));
    // And of a link-local one, which itself is of no use (AE 3 has 8 octets).
    let link = format!("0812 03 40 40 00 {metrics} 0a0b0c0d0e0f1011 {after}");
    assert_eq!(one(&link).2, RouterId(0x0a0b_0c0d_0e0f_1011));

    // RFC 9229: an IPv4 prefix whose next hop is the sender, or another, with a default prefix
    // of its own.
    let v4 = |ae: &str| format!("{router} 080e {ae} 80 20 00 {metrics} 0a010203");
    let next = |ae: &str| format!("080b {ae} 00 18 02 {metrics} 09");
    let own = |a: &str, b: &str| read(&hex(&format!("{} {}", v4(a), next(b))), FROM);
    let via = own("04", "04");
    assert_eq!(via.malformed, None);
    let Tlv::Update(u) = via.tlvs[1] else {
        panic!()
    };
    assert_eq!(
        (u.prefix, u.next_hop),
        (Some(p("10.1.9.0/24")), Some(FROM.into()))
    );
    assert!(own("04", "01").malformed.is_some());
    let given = "070a 03 00 0000000000000009";
    let (_, next_hop, _) = one(&format!("{given} {}", v4("04")));
    assert_eq!(
        next_hop,
        IpAddr::from(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 9))
    );
    let given = "0712 02 00 20010db8 00000000 00000000 00000009";
    let (_, next_hop, _) = one(&format!("{given} {}", v4("04")));
    assert_eq!(
        next_hop,
        IpAddr::from(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9))
    );
    assert_ne!(next_hop, IpAddr::from(none));

    // §4.6.9: bits after the prefix are no part of it.
    let (prefix, ..) = one(&format!("{router} 080c 02 00 0d 00 {metrics} 20ff"));
    assert_eq!(prefix, "20f8::/13");
}

/// What must be ignored is, and nothing else with it.
#[test]
fn what_is_wrong_is_left_out_alone() {
    let ack = "0302 0001";
    let is_ack = |tlvs: &[Tlv]| tlvs == [Tlv::Ack { opaque: 1 }];
    let router = "060a 0000 00000000c0000201";
    for quiet in [
        // Padding, unknown TLVs, those of RFC 8967, and unknown encodings.
        "00 00 0103 000000",
        "c802 0001",
        "1106 00000001 0102 1000 1203 010203",
        "0506 07 00 0060 04b0",
        // RFC 9229 §4.2: "Such (incorrect) TLVs MUST be ignored upon reception."
        "050a 04 00 0060 04b0 0a000001",
        "0706 04 00 0a000001",
        "0903 07 08 0a",
        // A sub-TLV that must be known, among them that of RFC 9079 §5.1.
        "0408 0000 0001 0190 8100",
        "0907 02 08 20 80 02 08 20",
    ] {
        assert!(is_ack(&tlvs(&format!("{quiet} {ack}"))), "{quiet}");
    }
    let before = format!("{router} 0706 01 00 0a000001");
    for (wrong, kind) in [
        ("0205 0000 0001 00", 2),
        ("0301 00", 3),
        ("0405 0000 0001 00", 4),
        ("0508 03 00 0060 04b0 0001", 5),
        ("0608 0000 000000000001", 6),
        ("0702 00 00", 7),
        ("0704 01 00 0a00", 7),
        // With a finite metric for everything, or with a length for it.
        ("080a 00 00 00 00 0190 0001 0005", 8),
        ("080a 00 00 08 00 0190 0001 ffff", 8),
        ("080a 00 00 00 01 0190 0001 ffff", 8),
        // Longer than an address, cut, more left out than there is, nothing to take it from.
        ("080f 01 00 21 00 0190 0001 0005 0a01020304", 8),
        ("080b 01 00 10 00 0190 0001 0005 0a", 8),
        ("080a 01 00 08 02 0190 0001 0005", 8),
        ("080a 01 00 08 01 0190 0001 0005", 8),
        ("0903 00 08 0a", 9),
        ("0907 01 21 0a01020304", 9),
        // No encoding, no hops, no router (§4.6.11).
        ("0a0f 00 08 0001 05 00 00000000c0000201 0a", 10),
        ("0a0f 01 08 0001 00 00 00000000c0000201 0a", 10),
        ("0a0f 01 08 0001 05 00 0000000000000000 0a", 10),
        ("0a0f 01 08 0001 05 00 ffffffffffffffff 0a", 10),
        // A sub-TLV that is longer than the TLV.
        ("0308 0001 0105 00000000", 3),
    ] {
        let (tlvs, what) = bad(&format!("{before} {wrong} {ack}"));
        assert!(is_ack(&tlvs), "{wrong}: {tlvs:?}");
        assert_eq!(what, (kind, 20), "{wrong}");
    }
    // Without a router, with one that there cannot be, and without a next hop.
    let u = "080b 01 00 08 00 0190 0001 0005 0a";
    for before in [
        "0706 01 00 0a000001".to_owned(),
        "0706 01 00 0a000001 060a 0000 0000000000000000".to_owned(),
        router.to_owned(),
    ] {
        assert!(is_ack(&bad(&format!("{before} {u} {ack}")).0), "{before}");
    }
    // A retraction needs neither.
    let gone = tlvs("080b 01 00 08 00 0190 0001 ffff 0a");
    assert_matches!(&gone[..], [Tlv::Update(u)] if u.metric == INFINITY);
    // What comes after one that is longer than the body cannot be found.
    assert_eq!(bad(&format!("{ack} 04ff 00 {ack}")).1, (4, 4));

    // RFC 9616 §6: a time that is too short is ignored by itself, and one that is longer read.
    let hello = |time: &str| tlvs(&format!("{time} {ack}")).remove(0);
    let short = hello("040a 0000 0001 0190 0302 0102");
    assert_matches!(short, Tlv::Hello { sent: None, .. });
    let long = hello("040e 0000 0001 0190 0306 01020304 0506");
    assert_matches!(
        long,
        Tlv::Hello {
            sent: Some(0x0102_0304),
            ..
        }
    );
    let one = hello("050c 00 00 0060 04b0 0304 01020304");
    assert_matches!(one, Tlv::Ihu { heard: None, .. });
    // §4.6.5: other flags.
    assert_matches!(
        hello("0406 7fff 0001 0190"),
        Tlv::Hello { unicast: false, .. }
    );
}

#[test]
fn a_packet_is_split_into_its_parts() {
    let packet = hex("2a02 0004 0302 0001 1002 abcd");
    let parts = split(&packet).unwrap();
    assert_eq!(parts.signed, &packet[..8]);
    assert_eq!((parts.body, parts.trailer), (&packet[4..8], &packet[8..]));
    // §4.2: those "MUST be silently ignored".
    for strange in ["2b020000", "2a030000"] {
        assert_eq!(split(&hex(strange)), Err(NoPacket::Strange));
    }
    for short in ["", "2a", "2a02", "2a0200", "2a020001"] {
        assert_eq!(split(&hex(short)), Err(NoPacket::Short), "{short}");
    }
}

/// A packet has as much as goes into it, and the next one begins anew.
#[test]
fn packets_are_as_long_as_they_may_be() {
    let next_hop = Ipv4Addr::new(10, 1, 2, 2).into();
    let nets = |i: u8| Tlv::Update(update(&format!("10.0.{i}.0/24"), next_hop, 1, 5));
    let all: Vec<Tlv> = (0..100).map(nets).collect();
    let mut queue: VecDeque<Tlv> = all.clone().into();
    let mut got = Vec::new();
    while let Some(packet) = write(&mut queue, 208, FROM, 0) {
        assert!(packet.len() <= 208 && (queue.is_empty() || packet.len() > 190));
        got.extend(read(split(&packet).unwrap().body, FROM).tlvs);
    }
    assert_eq!(got, all);
    // One that has no room at all is lost, and those after it say everything again.
    let long = Tlv::ChallengeReply(vec![0; 192]);
    let mut queue = VecDeque::from([long, nets(1)]);
    let packet = write(&mut queue, 64, FROM, 0).unwrap();
    assert_eq!(read(split(&packet).unwrap().body, FROM).tlvs, [nets(1)]);
    assert_eq!(write(&mut queue, 64, FROM, 0), None);
}

fn any_prefix() -> impl Strategy<Value = bgpfc_wire::prefix::Prefix> {
    let v4 = (any::<u32>(), 0..=32u8).prop_map(|(a, len)| (Ipv4Addr::from(a).into(), len));
    // Many that begin alike.
    let v6 = (any::<[u8; 3]>(), 0..=128u8).prop_map(|(a, len)| {
        let mut octets = [0x20; 16];
        (octets[3], octets[7], octets[15]) = (a[0] & 1, a[1] & 1, a[2]);
        (Ipv6Addr::from(octets).into(), len)
    });
    prop_oneof![v4.boxed(), v6.boxed()]
        .prop_map(|(a, len)| bgpfc_wire::prefix::Prefix::new(a, len).unwrap())
}

fn any_tlv() -> impl Strategy<Value = Tlv> {
    let host = |n: u8| Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n.into());
    prop_oneof![
        any::<(u16, u16)>().prop_map(|(opaque, interval)| Tlv::AckRequest { opaque, interval }),
        any::<u16>().prop_map(|opaque| Tlv::Ack { opaque }),
        (any::<(bool, u16, u16)>()).prop_map(|(unicast, seqno, interval)| Tlv::Hello {
            unicast,
            seqno,
            interval,
            sent: None
        }),
        any::<(u8, u16, u16)>().prop_map(move |(n, rxcost, interval)| Tlv::Ihu {
            to: Some(host(n).into()),
            rxcost,
            interval,
            heard: None
        }),
        prop::option::of(any_prefix()).prop_map(Tlv::RouteRequest),
        (any_prefix(), 1..9u16, any::<u16>(), 1..=255u8).prop_map(|(prefix, r, seqno, hops)| {
            Tlv::SeqnoRequest {
                prefix,
                router: rid(r),
                seqno,
                hops,
            }
        }),
        (any_prefix(), 1..4u16, any::<(u16, bool)>(), 0..INFINITY).prop_map(
            |(prefix, r, (seqno, v4), metric)| {
                let v4 = v4 && prefix.addr().is_ipv4();
                let v4 = v4.then(|| Ipv4Addr::new(10, 0, 0, u8::try_from(r).unwrap()).into());
                Tlv::Update(Update {
                    prefix: Some(prefix),
                    next_hop: Some(v4.unwrap_or(FROM.into())),
                    router: Some(rid(r)),
                    seqno,
                    metric,
                    interval: 1,
                })
            }
        ),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: if cfg!(miri) { 8 } else { 256 }, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn what_is_written_is_read_again(tlvs in prop::collection::vec(any_tlv(), 1..40)) {
        let mut queue: VecDeque<Tlv> = tlvs.clone().into();
        let mut got = Vec::new();
        while let Some(packet) = write(&mut queue, 300, FROM, 0) {
            let body = read(split(&packet).unwrap().body, FROM);
            prop_assert_eq!(body.malformed, None);
            got.extend(body.tlvs);
        }
        prop_assert_eq!(got, tlvs);
    }

    #[test]
    fn no_octets_are_a_panic(octets in prop::collection::vec(any::<u8>(), 0..200)) {
        let _ = split(&octets);
        let _ = read(&octets, FROM);
    }

    /// Nor those that look like TLVs.
    #[test]
    fn no_tlv_is_a_panic(all in prop::collection::vec(
        (0..20u8, prop::collection::vec(0..40u8, 0..30)), 0..9,
    )) {
        let mut body = Vec::new();
        for (kind, value) in all {
            body.extend([kind, u8::try_from(value.len()).unwrap()]);
            body.extend(value);
        }
        let _ = read(&body, FROM);
    }
}
