//! Rules as in the examples of RFC 8955 §4.3 and RFC 8956 §3.8, what is
//! malformed, which rule comes first, and what the actions say.

use super::*;
use crate::nlri::{Codec, Objects};

const V4: Codec = Codec::Flow { v6: false };
const V6: Codec = Codec::Flow { v6: true };

fn bytes(hex: &str) -> Vec<u8> {
    let digits: Vec<u8> = hex.bytes().filter(|b| *b != b' ').collect();
    (digits.chunks(2))
        .map(|d| u8::from_str_radix(std::str::from_utf8(d).unwrap(), 16).unwrap())
        .collect()
}

/// The rule of an NLRI, which encodes to the same octets.
fn rule(codec: Codec, hex: &str) -> Box<[u8]> {
    let wire = bytes(hex);
    let (objects, _) = codec.decode(&wire, false, false).unwrap();
    let mut again = Vec::new();
    codec.encode(&objects.all, &[], &mut again);
    assert_eq!(again, wire);
    let [one] = &objects.all[..] else {
        panic!("{objects:?}")
    };
    // Its components say all that there is in it.
    let v6 = codec == V6;
    let all = components(&one.key, v6).unwrap();
    let again = super::rule(&all, v6);
    assert_eq!(components(&again, v6), Some(all));
    assert!(again.len() <= one.key.len() || v6);
    one.key.clone()
}

fn shown(codec: Codec, hex: &str) -> String {
    codec.show(&rule(codec, hex)).to_string()
}

#[test]
fn the_examples_of_rfc_8955() {
    // §4.3.1 to §4.3.3.
    for (hex, text) in [
        (
            "0b 01 18 c0 00 02 03 81 06 04 81 19",
            "dst 192.0.2.0/24 proto 6 port 25",
        ),
        (
            "12 01 18 c0 00 02 02 18 cb 00 71 04 03 89 45 8b 91 1f 90",
            "dst 192.0.2.0/24 src 203.0.113.0/24 port >=137&<=139,8080",
        ),
        (
            "09 01 20 c0 00 02 01 0c 80 05",
            "dst 192.0.2.1/32 fragment df+first",
        ),
    ] {
        assert_eq!(shown(V4, hex), text);
    }
    let port = &components(&bytes("04 03 89 45 8b 91 1f 90"), false).unwrap()[0];
    let Component::Field(Field::Port, terms) = port else {
        panic!("{port:?}")
    };
    let matching: Vec<u64> = (0..=65_535).filter(|p| matches(terms, *p)).collect();
    assert_eq!(matching, [137, 138, 139, 8080]);
}

#[test]
fn the_examples_of_rfc_8956() {
    // §3.8.1 (whose figure has bb where the text below it has b8), §3.8.2.
    assert_eq!(
        shown(
            V6,
            "12 01 20 00 20 01 0d b8 02 68 40 12 34 56 78 9a 03 81 06"
        ),
        "dst 2001:db8::/32 src ::1234:5678:9a00:0/64-104 proto 6"
    );
    assert_eq!(
        shown(V6, "0f 01 20 00 20 01 0d b8 02 68 41 24 68 ac f1 34"),
        "dst 2001:db8::/32 src ::1234:5678:9a00:0/65-104"
    );
    assert_eq!(shown(V6, "06 0d a1 00 01 23 45"), "flow-label 74565");
    assert_eq!(shown(V6, "03 01 00 00"), "dst ::/0");
}

#[test]
fn bits_that_mean_nothing_are_cleared() {
    // §4.2.1.1: the AND of the first operator, and the bit that is zero.
    // §4.2.2.12, RFC 4271 §4.3: the fragment bits not defined, and what
    // follows a prefix.
    let (objects, _) = V4
        .decode(&bytes("0b 01 14 c0 00 0f 03 c9 06 0c cc f5"), false, false)
        .unwrap();
    assert_eq!(
        *objects.all[0].key,
        bytes("01 14 c0 00 00 03 81 06 0c 80 05")
    );
}

#[test]
fn a_length_of_240_takes_two_octets() {
    // §4.1.
    let mut rule = vec![PORT];
    for i in 0u8..119 {
        rule.extend([if i == 118 { 0x81 } else { 0x01 }, i]);
    }
    let mut wire = vec![0xef];
    wire.extend(&rule);
    assert_eq!(V4.decode(&wire, false, false).unwrap().0.all.len(), 1);
    rule.splice(0..0, [PROTOCOL, 0x81, 6]);
    let len = rule.len();
    assert_eq!(len, 242);
    let mut wire = vec![0xf0, 0xf2];
    wire.extend(&rule);
    let (objects, _) = V4.decode(&wire, false, false).unwrap();
    assert_eq!(V4.wire_len(&objects.all[0].key, 0), 244);
    let mut again = Vec::new();
    V4.encode(&objects.all, &[], &mut again);
    assert_eq!(again, wire);
}

#[test]
fn malformed_rules() {
    for (codec, hex) in [
        // Cut short, empty, and shorter than its length says.
        (V4, "0b 01 18 c0 00 02"),
        (V4, "00"),
        (V4, "f0"),
        // A prefix that is too long, or without its octets.
        (V4, "07 01 21 c0 00 02 01 00"),
        (V4, "03 01 18 c0"),
        // Out of order, twice, unknown, and one of IPv6.
        (V4, "06 04 81 19 03 81 06"),
        (V4, "06 03 81 06 03 81 07"),
        (V4, "03 0e 81 06"),
        (V4, "06 0d a1 00 01 23 45"),
        // No last operator, and values longer than they may be.
        (V4, "03 03 01 06"),
        (V4, "04 0b 91 00 06"),
        (V4, "04 0c 90 00 06"),
        (V4, "06 09 a1 00 00 00 06"),
        // An offset that is not below the length, and a length of 129.
        (V6, "04 01 20 20 20"),
        (V6, "03 01 00 01"),
        (
            V6,
            "14 01 81 00 20 01 0d b8 00 00 00 00 00 00 00 00 00 00 00 00 00",
        ),
    ] {
        assert!(codec.decode(&bytes(hex), false, false).is_err(), "{hex}");
    }
}

/// RFC 8955 Appendix A and RFC 8956 Appendix A, as they are written: whether
/// `first` has precedence.
fn by_the_book(first: &[u8], second: &[u8], v6: bool) -> Ordering {
    let split = |rule: &[u8]| -> Vec<(u8, Component, Vec<u8>)> {
        let mut at = 0;
        (components(rule, v6).unwrap().into_iter())
            .map(|c| {
                let len = octets(&c, &rule[at..], v6);
                let own = rule[at..at + len].to_vec();
                at += len;
                (own[0], c, own[1..].to_vec())
            })
            .collect()
    };
    let (first, second) = (split(first), split(second));
    for i in 0..first.len().max(second.len()) {
        let (Some((kind, x, octets)), Some((other, y, others))) = (first.get(i), second.get(i))
        else {
            return if i < first.len() {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        };
        if kind != other {
            return kind.cmp(other);
        }
        let by = match (x, y) {
            (Component::Destination(mine), Component::Destination(theirs))
            | (Component::Source(mine), Component::Source(theirs)) => {
                if mine.offset.cmp(&theirs.offset).is_ne() {
                    mine.offset.cmp(&theirs.offset)
                } else {
                    let (whole, other) = (
                        Prefix::new(mine.addr, mine.len).unwrap(),
                        Prefix::new(theirs.addr, theirs.len).unwrap(),
                    );
                    if whole.contains(&other) || other.contains(&whole) {
                        theirs.len.cmp(&mine.len)
                    } else {
                        mine.addr.cmp(&theirs.addr)
                    }
                }
            }
            _ => {
                let common = octets.len().min(others.len());
                match octets[..common].cmp(&others[..common]) {
                    Ordering::Equal => others.len().cmp(&octets.len()),
                    by => by,
                }
            }
        };
        if by.is_ne() {
            return by;
        }
    }
    Ordering::Equal
}

#[test]
fn the_order_of_rules() {
    let v4 = [
        "01 20 c0 00 02 01 0c 80 05",
        "01 18 c0 00 02 02 18 cb 00 71 04 81 19",
        "01 18 c0 00 02 03 81 06 04 81 19",
        "01 18 c0 00 02 03 81 06",
        "01 18 c0 00 02 03 81 11",
        "01 18 c0 00 02",
        "01 10 c0 00 04 81 19",
        "01 08 c6",
        "01 00",
        "02 18 cb 00 71",
        "03 01 06 81 11",
        "03 01 07 81 11",
        "03 81 06",
        "04 81 19",
    ];
    let v6 = [
        "01 20 00 20 01 0d b8 03 81 06",
        "01 20 00 20 01 0d b8",
        "01 10 00 20 01",
        "01 68 40 12 34 56 78 9a",
        "01 60 40 12 34 56 78",
        "02 20 00 20 01 0d b8",
        "0d a1 00 01 23 45",
    ];
    for (rules, v6) in [(&v4[..], false), (&v6[..], true)] {
        let rules: Vec<Vec<u8>> = rules.iter().map(|h| bytes(h)).collect();
        for (i, a) in rules.iter().enumerate() {
            for (k, b) in rules.iter().enumerate() {
                assert_eq!(precedence(a, b, v6), by_the_book(a, b, v6), "{a:?} {b:?}");
                assert_eq!(precedence(a, b, v6), i.cmp(&k), "{a:?} {b:?}");
            }
        }
    }
}

#[test]
fn the_destination_is_a_prefix_without_an_offset() {
    let of = |hex: &str, v6| destination(&bytes(hex), v6).map(|p| p.to_string());
    assert_eq!(
        of("01 18 c0 00 02 03 81 06", false).unwrap(),
        "192.0.2.0/24"
    );
    assert_eq!(of("01 20 00 20 01 0d b8", true).unwrap(), "2001:db8::/32");
    // RFC 8956 §5.
    assert_eq!(of("01 68 40 12 34 56 78 9a", true), None);
    assert_eq!(of("02 18 cb 00 71", false), None);
}

#[test]
fn rules_that_nothing_matches() {
    for (hex, v6, can) in [
        // "ICMP Type AND Port" (§4.2).
        ("04 81 19 07 81 08", false, false),
        ("03 81 01 04 81 19", false, false),
        ("03 81 11 09 81 02", false, false),
        ("03 81 01 07 81 08", false, true),
        ("03 81 01 07 81 08", true, false),
        ("03 81 3a 07 81 80", true, true),
        ("03 83 06 04 81 19", false, true),
        ("01 18 c0 00 02", false, true),
    ] {
        let all = components(&bytes(hex), v6).unwrap();
        assert_eq!(can_match(&all, v6), can, "{hex}");
    }
}

#[test]
fn bitmask_operators() {
    // §4.2.1.2: any of the bits, all of them, and not.
    let term = |all, not| Term {
        and: false,
        test: Test::Bits { all, not },
        value: 0x12,
    };
    let holds = |all, not| [0x00, 0x02, 0x12, 0x1f].map(|data| term(all, not).holds(data));
    assert_eq!(holds(false, false), [false, true, true, true]);
    assert_eq!(holds(true, false), [false, false, true, true]);
    assert_eq!(holds(false, true), [true, false, false, false]);
    assert_eq!(holds(true, true), [true, true, false, false]);
    assert_eq!(shown(V4, "05 09 01 02 c2 10"), "tcp-flags =syn&!ack");
}

#[test]
fn actions_are_read_from_communities() {
    let of = |hex: &str| {
        let c = ExtendedCommunity(bytes(hex).try_into().unwrap());
        Action::of(c).map(|a| a.to_string())
    };
    for (hex, text) in [
        ("80 06 fd e8 00 00 00 00", "discard"),
        ("80 06 fd e8 49 74 24 00", "rate 1000000"),
        // Below one, negative, infinite.
        ("80 06 fd e8 3f 00 00 00", "rate 1"),
        ("80 06 fd e8 c9 74 24 00", "discard"),
        ("80 06 fd e8 7f 80 00 00", "rate 18446744073709551615"),
        ("80 0c fd e8 42 c8 00 00", "rate-packets 100"),
        ("80 07 00 00 00 00 00 03", "sample continue"),
        ("80 07 ff ff ff ff ff fc", "stop"),
        ("80 08 fd e8 00 00 00 64", "redirect as2:2:65000:100"),
        ("81 08 c0 00 02 01 00 64", "redirect ipv4:2:192.0.2.1:100"),
        ("82 08 00 01 00 00 00 64", "redirect as4:2:65536:100"),
        ("80 09 00 00 00 00 00 ea", "mark 42"),
        ("01 0c c0 00 02 01 00 00", "redirect 192.0.2.1"),
        ("01 0c c0 00 02 01 00 01", "copy 192.0.2.1"),
    ] {
        assert_eq!(of(hex).as_deref(), Some(text), "{hex}");
    }
    assert_eq!(of("00 02 fd e8 00 00 00 64"), None);
}

#[test]
fn a_next_hop_is_ignored_and_none_is_sent() {
    // §4: "The Network Address of the Next-Hop field MUST be ignored."
    let objects = Objects::from(vec![Nlri {
        key: bytes("01 18 c0 00 02").into(),
        rest: Box::default(),
    }]);
    let family = crate::types::AddressFamily::IPV4_FLOW;
    let mut out = Vec::new();
    let reach = crate::mp::MpReach {
        family,
        next_hop: crate::mp::NextHop::None,
        nlri: Vec::new(),
        objects,
    };
    reach.encode(&mut out);
    assert_eq!(out, bytes("00 01 85 00 00 05 01 18 c0 00 02"));
    for with in ["04 c0 00 02 09", "00"] {
        let wire = bytes(&format!("00 01 85 {with} 00 05 01 18 c0 00 02"));
        let again = crate::mp::MpReach::decode(&wire, false).unwrap();
        assert_eq!(again, reach);
    }
}
