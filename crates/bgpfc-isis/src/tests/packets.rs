//! PDUs as the figures of the standards have them.

use bgpfc_crypto::Hash;
use proptest::prelude::*;

use super::system;
use crate::auth::{Auth, Key, Refused};
use crate::pdu::{Frame, Hello, Kind, List, Malformed, sum};
use crate::tlv::{self, Entry, Reach, ThreeWay};
use crate::{Area, Level, Levels, LspId, NodeId, SystemId};

/// A hello for a link of two (RFC 1142 §9.7) with an area, IPv4 and IPv6, an address of
/// each, and a neighbor that is up (RFC 5303 §3.1).
const HELLO: [u8; 73] = [
    0x83, 20, 1, 0, 17, 1, 0, 0, // the header of all
    2, 0x19, 0x20, 0, 0, 0, 1, 0, 30, 0, 73, 5, // level 2, us, 30 s, its length, circuit 5
    1, 4, 3, 0x49, 0, 1, // areas
    129, 2, 0xcc, 0x8e, // protocols
    132, 4, 192, 0, 2, 1, // address
    232, 16, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, // link-local
    240, 15, 0, 0, 0, 0, 7, 0x19, 0x20, 0, 0, 0, 2, 0, 0, 0, 9, // up, 7, the neighbor, 9
    8, 0, // padding
];

/// An LSP (§9.8) with a neighbor (RFC 5305 §3) and a prefix of each family (RFC 5305 §4,
/// RFC 5308 §2), the first with a tag (RFC 5130 §3.1).
const LSP: [u8; 84] = [
    0x83, 27, 1, 0, 20, 1, 0, 0, // the header of all
    0, 84, 0x04, 0xb0, // its length, 1200 s
    0x19, 0x20, 0, 0, 0, 1, 0, 2, // the third part of what we say
    0, 0, 0, 9, 0x2d, 0x5c, 3, // its number, its checksum, level 2
    22, 18, 0x19, 0x20, 0, 0, 0, 2, 0, 0, 1, 0, 7, 9, 4, 0, 0, 0, 1, 0xff, // and a sub-TLV
    135, 15, 0, 0, 0, 20, 0x58, 198, 51, 100, 6, 1, 4, 0, 0, 0, 42, // tag 42
    236, 10, 0, 0, 1, 0, 0x80, 32, 0x20, 1, 0x0d, 0xb8, // came down
    137, 6, b'r', b'1', 0x1b, b'[', b'm', b'!', // a name with what a terminal obeys
];

#[test]
fn a_hello_is_read() {
    let octets = &HELLO[..];
    let frame = Frame::read(octets).unwrap();
    assert_eq!(frame.kind, Kind::P2pHello);
    let hello = Hello {
        levels: Levels::TWO,
        source: system(1),
        holding: 30,
        priority: 0,
        lan: NodeId {
            system: system(1),
            lan: 5,
        },
    };
    assert_eq!(frame.hello(), Ok(hello));
    assert_eq!(frame.tlvs.areas(), ["49.0001".parse::<Area>().unwrap()]);
    assert_eq!(
        frame.tlvs.addresses_v4(),
        ["192.0.2.1".parse::<std::net::Ipv4Addr>().unwrap()]
    );
    assert_eq!(
        frame.tlvs.addresses_v6(),
        ["fe80::1".parse::<std::net::Ipv6Addr>().unwrap()]
    );
    assert_eq!(frame.tlvs.topologies(), [0]);
    let three = ThreeWay {
        state: 0,
        circuit: Some(7),
        heard: Some((system(2), Some(9))),
    };
    let value = frame.tlvs.of(tlv::THREE_WAY).next().unwrap();
    assert_eq!(ThreeWay::read(value), Some(three));
    // An earlier version of the option has the state alone (§3.2).
    let alone = ThreeWay {
        state: 1,
        circuit: None,
        heard: None,
    };
    assert_eq!(ThreeWay::read(&[1]), Some(alone));
    assert!(frame.lsp().is_err() && frame.list().is_err());
    let mut again = hello.begin(Kind::P2pHello);
    again.extend(&HELLO[20..]);
    Kind::P2pHello.end(&mut again);
    assert_eq!(again, HELLO);
}

#[test]
fn an_lsp_is_read() {
    let mut octets = LSP.to_vec();
    sum(&mut octets);
    let frame = Frame::read(&octets).unwrap();
    assert!(frame.is_intact());
    let header = frame.lsp().unwrap();
    let id = LspId {
        node: NodeId::router(system(1)),
        number: 2,
    };
    assert_eq!(id.to_string(), "1920.0000.0001.00-02");
    assert_eq!(
        (
            header.entry.id,
            header.entry.sequence,
            header.entry.lifetime
        ),
        (id, 9, 1200)
    );
    let neighbors: Vec<_> = frame.tlvs.neighbors(tlv::STANDARD).collect();
    assert_eq!(neighbors, [(NodeId::router(system(2)), 256)]);
    assert_eq!(frame.tlvs.neighbors(tlv::IPV6).count(), 0);
    let v4 = Reach {
        prefix: "198.51.100.0/24".parse().unwrap(),
        metric: 20,
        down: false,
        external: false,
        tag: 42,
    };
    assert_eq!(frame.tlvs.prefixes_v4().collect::<Vec<_>>(), [v4]);
    let v6 = Reach {
        prefix: "2001:db8::/32".parse().unwrap(),
        metric: 256,
        down: true,
        external: false,
        tag: 0,
    };
    assert_eq!(
        frame.tlvs.prefixes_v6(tlv::STANDARD).collect::<Vec<_>>(),
        [v6]
    );
    assert_eq!(frame.tlvs.hostname().as_deref(), Some("r1[m!"));
    // RFC 3719 §7: a checksum of zero is none.
    let mut none = octets.clone();
    none[24..26].fill(0);
    assert!(!Frame::read(&none).unwrap().is_intact());
    let mut written = Vec::new();
    v4.write(&mut written);
    assert_eq!(written, LSP[49..64]);
    written.clear();
    v6.write(&mut written);
    assert_eq!(written, LSP[66..76]);
}

#[test]
fn a_topology_of_its_own_is_read() {
    // RFC 5120 §7: topology 2 with both of its bits, and what is of others.
    let tlvs = [
        229, 6, 0, 0, 0xc0, 2, 0, 3, // topologies
        222, 13, 0, 2, 0x19, 0x20, 0, 0, 0, 2, 0, 0, 0, 5, 0, // a neighbor
        222, 13, 0, 0, 0x19, 0x20, 0, 0, 0, 3, 0, 0, 0, 5,
        0, // "MUST be ignored if the ID is zero"
        237, 12, 0, 2, 0, 0, 0, 1, 0x40, 32, 0x20, 1, 0x0d, 0xb8, // a prefix from outside
    ];
    let tlvs = tlv::Tlvs::read(&tlvs).unwrap();
    assert_eq!(tlvs.topologies(), [0, 0xc002, 3]);
    let neighbors: Vec<_> = tlvs.neighbors(tlv::IPV6).collect();
    assert_eq!(neighbors, [(NodeId::router(system(2)), 5)]);
    assert_eq!(tlvs.neighbors(tlv::STANDARD).count(), 0);
    let prefixes: Vec<_> = tlvs.prefixes_v6(tlv::IPV6).collect();
    assert!(prefixes.len() == 1 && prefixes[0].external);
}

#[test]
fn numbers_are_written_as_people_write_them() {
    let id: SystemId = "1921.6800.1001".parse().unwrap();
    assert_eq!(id, SystemId([0x19, 0x21, 0x68, 0, 0x10, 1]));
    assert_eq!(id.to_string(), "1921.6800.1001");
    for bad in [
        "",
        "1921.6800",
        "1921.6800.10013",
        "1921.6800.100g",
        "19216800.10.01",
    ] {
        assert!(bad.parse::<SystemId>().is_err(), "{bad}");
    }
    let area: Area = "49.0001.00a0".parse().unwrap();
    assert_eq!(
        (area.octets(), area.to_string().as_str()),
        (&[0x49, 0, 1, 0, 0xa0][..], "49.0001.00a0")
    );
    assert_eq!("49".parse::<Area>().unwrap().to_string(), "49");
    for bad in ["", "4", "49.0", "xx", "00112233445566778899aabbccdd"] {
        assert!(bad.parse::<Area>().is_err(), "{bad}");
    }
    let last = LspId {
        node: NodeId {
            system: system(1),
            lan: 0xff,
        },
        number: 0xff,
    };
    assert_eq!(last.next().to_string(), "1920.0000.0002.00-00");
}

/// Digests that another program computed from the text of RFC 5304 §2 and RFC 5310 §3.3,
/// of the hello and of the LSP above.
const SIGNED: [(Hash, &str, &str, &str); 10] = [
    (
        Hash::Md5,
        "a secret",
        "f66ecd7dbc44cd50bfb2db1f34be6ed9",
        "86fd3f5e310b24a87004764980a10ca5",
    ),
    (
        Hash::Md5,
        "a secret of more octets than the digest of SHA-1 has",
        "7dba9a8d11450eee5135fea90a6f6b77",
        "72a0b56426de1ce3545ec990aa25a8b3",
    ),
    (
        Hash::Sha1,
        "a secret",
        "03499205a77d7ba482e54d6cc250ff85cf37fc89",
        "486031613ff6b28f270e82d045f8ccc5d2bfb152",
    ),
    (
        Hash::Sha1,
        "a secret of more octets than the digest of SHA-1 has",
        "c5b459b5668fd6dff690a978637ab06c61fff13a",
        "3a0515d72697e6d326b181824888fe3032e04e77",
    ),
    (
        Hash::Sha256,
        "a secret",
        "51b0f361bf76bffa54eb20abf299b4de2d4aabdd9f57951df697f5c160eb9628",
        "237239fb254e0dc5d1910b70d2347d90ec16bbc5c36dcae00671a8f22b9475f2",
    ),
    (
        Hash::Sha256,
        "a secret of more octets than the digest of SHA-1 has",
        "d68a3fe3a1baa5c69f4ae191d66164d2e953e9353bc98682dae1d9bdc7eecc5e",
        "041dabb099f783c648f10a95e110e16a6c884d45846fdd92e73044fc30911e77",
    ),
    (
        Hash::Sha384,
        "a secret",
        "c520aeb72af4a9efdb70c9c69dfcead64e7fc9012172b36dcf237eb632dc3c32462a25ed32531d71b80b609399cc61b6",
        "4f74f4fa53a12cbbf450613aa2c40b48aa38bb100711e3cec7f02609ead8775290141fcbb632adcde772190a18854c73",
    ),
    (
        Hash::Sha384,
        "a secret of more octets than the digest of SHA-1 has",
        "12f3f6a3fe1be60c23ddf6b2eb63ec3d0d84c07c70408e71e90a08f233b968f09606ffeb568f8c0ea661026aa418ffa9",
        "4fd7957fc4535fef776a329711fbb2ad8f901b6d313dcebc99a81d67b013c8f73da7ec3d8bf31baa71b0dfd0c09c2aa2",
    ),
    (
        Hash::Sha512,
        "a secret",
        "25c29f7cd8cc00f11e1dc370c6890b2974b2e8d96ebc4b6ceb9addfb90f90d85b6048353613588e3a263b9caf0fce97c3bc83b7a86c6f673ec8b012caf38e9b5",
        "e922eb317f093ec81fbcfa760f19c13932ebb845fc8fc5353d5eab6f0d570b037680a3d5205a50e31205471c43a6503cca5b94f3e98b1113295a1cbf1998dd9c",
    ),
    (
        Hash::Sha512,
        "a secret of more octets than the digest of SHA-1 has",
        "f5f82435e7fad3d7d4cd6a995bf47e0cb387973ca1d97d103d5042c44bb223183c1af7274e59e22a817d802670bceb3aff6f462ad021fa06c8eb1a7987c16069",
        "63c92ea08c757c2b64e63be6abfe0e4537847ea83f63f83390f0411ea0385f7bdc835361393900ba25736afa67cdd26eb29a84607788b67f6c1d9ce123cf6daa",
    ),
];

#[test]
fn pdus_are_signed_as_the_rfcs_say() {
    for (hash, secret, hello, lsp) in SIGNED {
        let key = |id, secret: &str| Key {
            id,
            hash,
            secret: secret.as_bytes().to_vec(),
        };
        let auth = Auth::Keys(vec![key(7, secret)]);
        for (kind, pdu, digest) in [
            (Kind::P2pHello, &HELLO[..], hello),
            (Kind::Lsp(Level::Two), &LSP[..], lsp),
        ] {
            let (head, tlvs) = pdu.split_at(kind.header());
            let mut signed = head.to_vec();
            auth.begin(&mut signed);
            signed.extend(tlvs);
            assert_eq!(signed.len(), pdu.len() + auth.len());
            kind.end(&mut signed);
            auth.sign(kind, &mut signed);
            let digest = digest.as_bytes().as_chunks::<2>().0.iter();
            let digest =
                digest.map(|h| u8::from_str_radix(str::from_utf8(h).unwrap(), 16).unwrap());
            let end = head.len() + auth.len();
            let octets = signed[end - hash.len()..end].iter().copied();
            assert!(octets.eq(digest), "{hash:?} {kind:?}");
            // The checksum and the lifetime are not signed: they change on the way.
            if kind != Kind::P2pHello {
                signed[10] ^= 1;
                sum(&mut signed);
            }
            let verify = |auth: &Auth, pdu: &[u8]| auth.verify(&Frame::read(pdu).unwrap());
            assert_eq!(verify(&auth, &signed), Ok(()));
            let several = Auth::Keys(vec![key(1, "x"), key(7, "y"), key(7, secret)]);
            assert_eq!(verify(&several, &signed), Ok(()));
            let wrong = Auth::Keys(vec![key(7, "wrong")]);
            assert_eq!(verify(&wrong, &signed), Err(Refused::Digest));
            // HMAC-MD5 has no Key ID (RFC 5304 §2).
            let other = verify(&Auth::Keys(vec![key(8, secret)]), &signed);
            assert_eq!(
                other,
                if hash == Hash::Md5 {
                    Ok(())
                } else {
                    Err(Refused::Key)
                }
            );
            assert_eq!(verify(&auth, pdu), Err(Refused::Type));
            assert_eq!(
                verify(&Auth::Password(b"x".to_vec()), &signed),
                Err(Refused::Type)
            );
            let mut torn = signed.clone();
            *torn.last_mut().unwrap() ^= 0x40;
            if let Ok(frame) = Frame::read(&torn) {
                assert_eq!(auth.verify(&frame), Err(Refused::Digest));
            }
        }
    }
}

fn id() -> impl Strategy<Value = LspId> {
    any::<[u8; 8]>().prop_map(LspId::from_octets)
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: if cfg!(miri) { 8 } else { 256 },
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn whatever_comes_is_read_without_a_panic(
        kind in 15..28u8,
        mut octets in proptest::collection::vec(any::<u8>(), 20..200),
    ) {
        let header = match kind { 17 => 20, 24 | 25 => 33, 26 | 27 => 17, _ => 27 };
        octets[..8].copy_from_slice(&[0x83, header, 1, 0, kind, 1, 0, 0]);
        let len = u8::try_from(octets.len()).unwrap();
        for at in [8, 17] {
            octets[at..at + 2].copy_from_slice(&[0, len]);
        }
        match Frame::read(&octets) {
            Ok(frame) => {
                let _ = (frame.hello(), frame.lsp(), frame.list(), frame.is_intact());
                let _ = (frame.entries().count(), frame.tlvs.areas(), frame.tlvs.hostname());
                for topology in [0, 2] {
                    let _ = frame.tlvs.neighbors(topology).count();
                    let _ = frame.tlvs.prefixes_v6(topology).count();
                }
                let _ = frame.tlvs.prefixes_v4().count();
            }
            Err(why) => prop_assert_ne!(why, Malformed::Areas),
        }
    }

    #[test]
    fn a_list_is_read_as_it_was_written(
        range in proptest::option::of((id(), id())),
        entries in proptest::collection::vec((id(), any::<(u16, u32, u16)>()), 0..40),
    ) {
        let list = List { source: NodeId::router(system(1)), range };
        let mut out = list.begin(Level::One);
        let entries: Vec<Entry> = entries
            .into_iter()
            .map(|(id, (lifetime, sequence, checksum))| Entry { id, lifetime, sequence, checksum })
            .collect();
        let octets: Vec<Vec<u8>> = entries
            .iter()
            .map(|e| {
                let mut one = Vec::new();
                e.write(&mut one);
                one
            })
            .collect();
        tlv::push_all(&mut out, tlv::ENTRIES, &[], octets.iter().map(|e| &e[..]));
        let kind = if range.is_some() { Kind::Complete(Level::One) } else { Kind::Partial(Level::One) };
        kind.end(&mut out);
        let frame = Frame::read(&out).unwrap();
        prop_assert_eq!(frame.kind, kind);
        prop_assert_eq!(frame.list(), Ok(list));
        prop_assert_eq!(frame.entries().collect::<Vec<_>>(), entries);
    }

    #[test]
    fn a_prefix_is_read_as_it_was_written(
        address: std::net::IpAddr,
        len in 0..=128u8,
        metric: u32,
        down: bool,
        external: bool,
        tag: u32,
    ) {
        let v4 = address.is_ipv4();
        let prefix = bgpfc_wire::prefix::Prefix::new(address, if v4 { len % 33 } else { len }).unwrap();
        let reach = Reach { prefix, metric, down, external: external && !v4, tag };
        let mut value = Vec::new();
        reach.write(&mut value);
        let mut out = Vec::new();
        tlv::push(&mut out, if v4 { tlv::PREFIXES_V4 } else { tlv::PREFIXES_V6 }, &value);
        let tlvs = tlv::Tlvs::read(&out).unwrap();
        let all: Vec<Reach> = if v4 { tlvs.prefixes_v4().collect() } else { tlvs.prefixes_v6(0).collect() };
        prop_assert_eq!(all, [reach]);
    }
}
