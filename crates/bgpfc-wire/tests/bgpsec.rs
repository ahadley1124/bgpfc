//! Signed paths in UPDATE messages: the examples of RFC 8608 §A.3 and §A.4, whose attribute has the
//! type code 30 there and 33 here, which IANA assigned it (RFC 8205 §9).

use bgpfc_wire::attribute::PathAttribute;
use bgpfc_wire::bgpsec::{SecurePath, SecureSegment, Signature, SignatureBlock, SignedFamilies};
use bgpfc_wire::types::Asn;
use bgpfc_wire::update::{
    AddPathFamilies, Confederation, DecodeContext, DecodedUpdate, EncodeContext, NextHops,
    PeerKind, UpdateMessage,
};
use proptest::collection::vec;
use proptest::prelude::*;

const IPV4: &str = "
    000000ec4001010280040400000000800e0d00010104c63364640018c00002902100cd000e01000001000001
    000000fbf000bf0147f23bf1ab2f8a9d26864ebbd8df2711c74406ec00483046022100efd48b2aacb6a8fd11
    40dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf371602210090f2c129abb2f39b6a07963bd555a87ab2b7
    333b7b91f1668fd8618c83fac3f1ab4d910f55cae71a215ef3cafe3acc45b5eec15400483046022100efd48b
    2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf37160221008e21f60e44c6066c8b8a95a3
    c09d3ad4379585a2d728eead07a17ed7aa055eca";
const IPV6: &str = "
    000000f94001010280040400000000800e1a00020110fd0000000000000000000000c6336464002020010db8
    902100cd000e01000001000001000000fbf000bf0147f23bf1ab2f8a9d26864ebbd8df2711c74406ec004830
    46022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716022100d1b94f6251
    046d2136a105b0f4727cc5bcd674d97d28e61b8f43bdde91c30626ab4d910f55cae71a215ef3cafe3acc45b5
    eec15400483046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf37160221
    00e2a02c68fe53cb96934c781f5a14a2971979200c9156edf855058e8053f4acd3";

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let octet = |d: &[u8]| u8::from_str_radix(std::str::from_utf8(d).unwrap(), 16).unwrap();
    digits.chunks(2).map(octet).collect()
}

const CTX: DecodeContext = DecodeContext {
    local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
    four_octet_as: true,
    peer: PeerKind::External,
    confederation: Confederation::Outside,
    allow_as_set: false,
    extended_next_hop: false,
    next_hops: NextHops::Global,
    add_path: AddPathFamilies::NONE,
    signed_paths: SignedFamilies {
        ipv4: true,
        ipv6: true,
    },
};

fn decode(body: &[u8], ctx: DecodeContext) -> DecodedUpdate {
    UpdateMessage::decode(body, &ctx).unwrap()
}

#[test]
fn the_examples_are_read_and_written() {
    for body in [IPV4, IPV6] {
        let body = hex(body);
        let decoded = decode(&body, CTX);
        assert_eq!(decoded.treated_as_withdraw, None);
        let path = |a: &PathAttribute| matches!(a, PathAttribute::BgpsecPath(_));
        assert!(decoded.message.attributes.iter().any(path));
        // RFC 8205 §4.4.
        assert_eq!(
            decoded.message.as_path().unwrap().to_string(),
            "65536 64496"
        );
        let ctx = EncodeContext {
            four_octet_as: true,
            extended_next_hop: false,
            add_path: AddPathFamilies::NONE,
        };
        // The MP_REACH_NLRI goes first here, and a length that fits in one octet has one.
        let ours = decoded.message.encode(&ctx).unwrap();
        assert_eq!(ours.len(), body.len() - 1);
        assert_eq!(decode(&ours, CTX), decoded);
    }
}

#[test]
fn who_did_not_negotiate_it_does_not_know_it() {
    let mut ctx = CTX;
    ctx.signed_paths = SignedFamilies::NONE;
    let decoded = decode(&hex(IPV4), ctx);
    // So the message has no AS_PATH.
    assert!(decoded.treated_as_withdraw.is_some());
    // RFC 8205 §2.2: for the address family.
    ctx.signed_paths.ipv6 = true;
    assert!(decode(&hex(IPV4), ctx).treated_as_withdraw.is_some());
    assert!(decode(&hex(IPV6), ctx).treated_as_withdraw.is_none());
}

/// RFC 8205 §4.1 and §5.2.
#[test]
fn what_must_not_be_is_a_withdrawal() {
    let body = hex(IPV4);
    let with = |extra: &[u8]| {
        let mut body = body.clone();
        body.extend_from_slice(extra);
        let len = u16::try_from(body.len() - 4).unwrap();
        body[2..4].copy_from_slice(&len.to_be_bytes());
        decode(&body, CTX)
    };
    assert!(with(&[]).treated_as_withdraw.is_none());
    // An AS_PATH beside it, and a route in the message's own field, for which there is a
    // NEXT_HOP.
    assert!(with(&[0x40, 2, 0]).treated_as_withdraw.is_some());
    let mut both = body.clone();
    both.extend_from_slice(&[24, 192, 0, 3]);
    assert!(decode(&both, CTX).treated_as_withdraw.is_some());
    // Two prefixes, and a path cut short.
    let mut two = body.clone();
    let at = two.windows(4).position(|w| w == [0x18, 192, 0, 2]).unwrap();
    two.splice(at..at, [24, 192, 0, 3]);
    two[3] += 4;
    let reach = two.windows(3).position(|w| w == [0x80, 14, 13]).unwrap();
    two[reach + 2] += 4;
    let two = decode(&two, CTX);
    assert_eq!(two.message.mp_reach.as_ref().unwrap().nlri.len(), 2);
    assert!(two.treated_as_withdraw.is_some());
    let mut short = body;
    let at = short.windows(4).position(|w| w == [0, 14, 1, 0]).unwrap();
    short[at + 1] = 13;
    assert!(decode(&short, CTX).treated_as_withdraw.is_some());
}

/// RFC 8205 §4.4, the special case.
#[test]
fn an_internal_neighbor_may_leave_out_the_empty_path() {
    let mut body = hex(IPV4);
    let at = body
        .windows(4)
        .position(|w| w == [0x90, 33, 0, 205])
        .unwrap();
    body.truncate(at);
    body[2..4].copy_from_slice(&u16::try_from(at - 4).unwrap().to_be_bytes());
    assert!(decode(&body, CTX).treated_as_withdraw.is_some());
    let internal = DecodeContext {
        peer: PeerKind::Internal,
        ..CTX
    };
    let decoded = decode(&body, internal);
    assert!(decoded.treated_as_withdraw.is_none());
    assert_eq!(decoded.message.as_path().unwrap().hop_count(), 0);
}

fn segment() -> impl Strategy<Value = SecureSegment> {
    (any::<u8>(), any::<u8>(), any::<u32>()).prop_map(|(pcount, flags, asn)| SecureSegment {
        pcount,
        flags,
        asn: Asn(asn),
    })
}

fn path() -> impl Strategy<Value = SecurePath> {
    let signature = (any::<[u8; 20]>(), vec(any::<u8>(), 0..=80)).prop_map(|(ski, octets)| {
        let octets = octets.into();
        Signature { ski, octets }
    });
    (vec(segment(), 1..6), 1u8..=2).prop_flat_map(move |(segments, blocks)| {
        let n = segments.len();
        let block = vec(signature.clone(), n..=n);
        vec(block, usize::from(blocks)).prop_map(move |all| SecurePath {
            segments: segments.clone(),
            blocks: (1..)
                .zip(all)
                .map(|(suite, signatures)| SignatureBlock { suite, signatures })
                .collect(),
        })
    })
}

proptest! {
    // Miri has no files to keep failures in, and is slow.
    #![proptest_config(ProptestConfig {
        cases: if cfg!(miri) { 16 } else { 256 },
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn what_is_written_is_read_again(path in path()) {
        let mut out = Vec::new();
        path.encode(&mut out);
        prop_assert_eq!(out.len(), path.encoded_len());
        prop_assert_eq!(SecurePath::decode(&out), Ok(path));
    }

    #[test]
    fn nothing_makes_it_panic(octets in vec(any::<u8>(), 0..200)) {
        if let Ok(path) = SecurePath::decode(&octets) {
            let mut out = Vec::new();
            path.encode(&mut out);
            prop_assert_eq!(out, octets);
        }
    }

    /// RFC 8205 §4.4.
    #[test]
    fn the_as_path_has_each_as_as_often_as_it_counts(path in path()) {
        let mut path = path;
        path.segments.iter_mut().for_each(|s| s.flags &= 0x7f);
        let each = |s: &SecureSegment| std::iter::repeat_n(s.asn, usize::from(s.pcount));
        let want: Vec<Asn> = path.segments.iter().flat_map(each).collect();
        let got = path.as_path();
        prop_assert_eq!(got.asns().collect::<Vec<_>>(), want);
        prop_assert!(got.segments().skip(1).all(|s| s.len() == 255));
    }
}
