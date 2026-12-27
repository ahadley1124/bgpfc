//! Packets, octet for octet.

use std::net::SocketAddr;

use bgpfc_crypto::{Hash, Mac};
use bgpfc_wire::reader::Reader;

use super::{ip, net, usual};
use crate::config::{Address, Config, InterfaceConfig};
use crate::packet::{Entry, EntryNg, Header, Malformed, Update};
use crate::{Arrived, Auth, How, Kind, Output, Refused, Rip, Secret, Told};

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    let octet = |d: &[u8]| u8::from_str_radix(str::from_utf8(d).unwrap(), 16).unwrap();
    digits.chunks(2).map(octet).collect()
}

/// RFC 2453 §4: the header, and an entry of version 2.
#[test]
fn an_entry_is_as_in_the_figure() {
    let octets = hex("02 02 0000  0002 004d 0a090200 ffffff00 00000000 00000005");
    let mut r = Reader::new(&octets);
    let header = Header::read(&mut r).unwrap();
    let plain = Header {
        command: 2,
        version: 2,
        update: None,
    };
    assert_eq!((header, header.size()), (plain, 4));
    let entry = Entry::read(&mut r).unwrap();
    assert_eq!(entry.address, ip("10.9.2.0"));
    assert_eq!((entry.family, entry.tag, entry.metric), (2, 77, 5));
    assert_eq!((entry.prefix_len(), r.is_empty()), (Some(24), true));
    let mut again = Vec::new();
    header.write(&mut again);
    entry.write(&mut again);
    assert_eq!(again, octets);
    for (mask, len) in [
        ("0.0.0.0", Some(0)),
        ("255.255.255.255", Some(32)),
        ("255.0.255.0", None),
        ("0.0.0.255", None),
    ] {
        let mask = mask.parse().unwrap();
        assert_eq!(Entry { mask, ..entry }.prefix_len(), len);
    }
}

/// RFC 2080 §2.1.
#[test]
fn an_entry_of_ripng_is_as_in_the_figure() {
    let octets = hex("02 01 0000  20010db8000100000000000000000000 004d 30 05");
    let mut r = Reader::new(&octets);
    let header = Header::read(&mut r).unwrap();
    let entry = EntryNg::read(&mut r).unwrap();
    assert_eq!(entry.address, ip("2001:db8:1::"));
    assert_eq!((entry.tag, entry.len, entry.metric), (77, 48, 5));
    let mut again = Vec::new();
    header.write(&mut again);
    entry.write(&mut again);
    assert_eq!(again, octets);
}

/// RFC 2091 §5.1.
#[test]
fn an_update_header_is_as_in_the_figure() {
    let octets = hex("0a 02 0000  01 01 1234");
    let header = Header::read(&mut Reader::new(&octets)).unwrap();
    let update = Update {
        flush: true,
        sequence: 0x1234,
    };
    assert_eq!((header.update, header.size()), (Some(update), 8));
    let mut again = Vec::new();
    header.write(&mut again);
    assert_eq!(again, octets);
    let read = |text: &str| Header::read(&mut Reader::new(&hex(text)));
    assert_eq!(read("0a 02 0000 02 01 1234"), Err(Malformed::Update(2)));
    assert_eq!(read("09 02 0000 01 02 1234"), Err(Malformed::Update(2)));
    assert_eq!(read("0b 02 0000 01 00 12"), Err(Malformed::Short));
    assert_eq!(read("01 00 0000"), Err(Malformed::Version(0)));
    assert_eq!(read("01 02 00"), Err(Malformed::Short));
    assert_eq!(read(""), Err(Malformed::Short));
}

fn secret(how: How, octets: &[u8]) -> Secret {
    Secret {
        id: 1,
        how,
        octets: octets.to_vec(),
        signs: 0..u64::MAX,
        accepted: 0..u64::MAX,
    }
}

/// RFC 2453 §4.1.
#[test]
fn a_password_is_the_first_entry() {
    let auth = Auth::Password(vec![secret(How::Keyed(Hash::Md5), b"secret")]);
    let mut packet = hex("01 02 0000");
    packet.resize(24, 0);
    packet.extend(hex("0000 0000 00000000 00000000 00000000 00000010"));
    assert!(auth.sign(&mut packet, 4, 0, 1));
    let expected = "01 02 0000  ffff 0002 736563726574 00000000000000000000 \
                    0000 0000 00000000 00000000 00000000 00000010";
    assert_eq!(packet, hex(expected));
    assert_eq!(auth.verify(&packet, 4, 1).unwrap().len, 44);
    packet[9] ^= 1;
    assert_eq!(auth.verify(&packet, 4, 1), Err(Refused::Password));
    assert_eq!(Auth::None.verify(&packet, 4, 1), Err(Refused::Type(2)));
    assert_eq!(auth.verify(&packet[..23], 4, 1), Err(Refused::Type(0)));
}

/// Under Miri not every octet.
const STEP: usize = if cfg!(miri) { 31 } else { 1 };

/// Of [`digests_are_those_of_bird`].
const DIGESTS: [(How, &str); 14] = [
    (
        How::Keyed(Hash::Md5),
        "01020000ffff0003002c011400000000000000000000000000000000000000000000000000000000 \
         00000010ffff0001f56c2facd216153783007bff5babb7c6",
    ),
    (
        How::Keyed(Hash::Sha1),
        "01020000ffff0003002c011800000000000000000000000000000000000000000000000000000000 \
         00000010ffff0001433b1d0f072da9e750feb63e65b1f57877e827a8",
    ),
    (
        How::Keyed(Hash::Sha256),
        "01020000ffff0003002c012400000000000000000000000000000000000000000000000000000000 \
         00000010ffff000195b312080ddc67a4fb799290aa0b6655d97c1dbce2158714951090fba2515450",
    ),
    (
        How::Keyed(Hash::Sha384),
        "01020000ffff0003002c013400000000000000000000000000000000000000000000000000000000 \
         00000010ffff0001d9b0cfa69b98eae361c3d6963c23fb67d392ad0243760606cdae2ebb8431b324 \
         15cc4d8c37f4b12f13e032734b266a19",
    ),
    (
        How::Keyed(Hash::Sha512),
        "01020000ffff0003002c014400000000000000000000000000000000000000000000000000000000 \
         00000010ffff0001bd405b4347708b344e168047f2a305dc44ae3f56afd04ab44a83b41aad5b6e9d \
         f3e00ff29c784c1be17cd666e6201d97d1eca0fa771fab29d3b86498bc265283",
    ),
    (
        How::Hmac(Hash::Md5),
        "01020000ffff0003002c011000000000000000000000000000000000000000000000000000000000 \
         00000010ffff00012c8cfad5c5039727ac8cc686a4dbe441",
    ),
    (
        How::Hmac(Hash::Sha1),
        "01020000ffff0003002c011400000000000000000000000000000000000000000000000000000000 \
         00000010ffff00016809b858251a43c608d7aefa633afb5e1b5d6bb5",
    ),
    (
        How::Hmac(Hash::Sha256),
        "01020000ffff0003002c012000000000000000000000000000000000000000000000000000000000 \
         00000010ffff0001acdbdb365010eab324e67dfe29de427a54108f8561cd54b1d3248c4334e6d321",
    ),
    (
        How::Hmac(Hash::Sha384),
        "01020000ffff0003002c013000000000000000000000000000000000000000000000000000000000 \
         00000010ffff00017d9a2cfbd4b6a23198864cdde3414f8822de73fff2c4d00f0f243d4e4b225e67 \
         abe7fb05347ad6b17d21034161596929",
    ),
    (
        How::Hmac(Hash::Sha512),
        "01020000ffff0003002c014000000000000000000000000000000000000000000000000000000000 \
         00000010ffff00014ab202046ea905febb966d65f0aab2c156bb33e3d718151137ed985e040159a0 \
         d9fa14e3e004ccc1c56d9d532a206efdf2898c340fd11ce3465c715a6a4e06d7",
    ),
    (
        How::Code(Mac::Blake2s128),
        "01020000ffff0003002c011400000000000000000000000000000000000000000000000000000000 \
         00000010ffff0001cf99c17d430d7cba7468da6832854349",
    ),
    (
        How::Code(Mac::Blake2s256),
        "01020000ffff0003002c012400000000000000000000000000000000000000000000000000000000 \
         00000010ffff0001a10d31b8854e462e67bb833c5a18c14a720195f847c13a13f0cfb89d28822c73",
    ),
    (
        How::Code(Mac::Blake2b256),
        "01020000ffff0003002c012400000000000000000000000000000000000000000000000000000000 \
         00000010ffff000159b3a20f4213b74732a0eb7489085e321ecc4debf6975bbd2fffa7552e3f6613",
    ),
    (
        How::Code(Mac::Blake2b512),
        "01020000ffff0003002c014400000000000000000000000000000000000000000000000000000000 \
         00000010ffff0001670c1ae274c78e505f18fdc836e014d8c6c659dafd73934b1bb789a2b6f6db77 \
         909f326840a50d3c033d805ee515b1769c06193dfbae618340983276de1a950f",
    ),
];

/// What BIRD 3.4.1 sent for each algorithm, with the password `secret` and the ID 1
/// (`tcpdump`): its first request, whose number is 0.
#[test]
fn digests_are_those_of_bird() {
    for (how, digest) in DIGESTS {
        let auth = Auth::Digest(vec![secret(how, b"secret")]);
        let mut packet = hex("01 02 0000");
        packet.resize(24, 0);
        packet.extend(hex("0000 0000 00000000 00000000 00000000 00000010"));
        assert!(auth.sign(&mut packet, 4, 0, 1));
        assert_eq!(packet, hex(digest), "{how:?}");
        let found = auth.verify(&packet, 4, 1).unwrap();
        assert_eq!((found.len, found.sequence), (44, Some((1, 0))));
        // Nothing of it can be changed.
        for at in (0..packet.len()).step_by(STEP) {
            let mut other = packet.clone();
            other[at] ^= 0x10;
            assert!(auth.verify(&other, 4, 1).is_err(), "{how:?} {at}");
        }
        for len in (0..packet.len()).step_by(STEP) {
            assert!(auth.verify(&packet[..len], 4, 1).is_err(), "{how:?} {len}");
        }
    }
}

/// The same with a password that is longer than the digest, whose place after the packet it is cut
/// for.
#[test]
fn a_long_secret_of_blake2() {
    let password = b"12345678901234567890123456789012";
    let auth = Auth::Digest(vec![secret(How::Code(Mac::Blake2s128), password)]);
    let bird = hex(
        "01020000ffff0003002c011400000000000000000000000000000000000000000000000000000000 \
         00000010ffff00014f3db2cbaac1252ac0b2b323840604fc",
    );
    assert_eq!(auth.verify(&bird, 4, 1).unwrap().len, 44);
}

/// RFC 4822 §3.3 (1) hashes a key that is longer than a digest; BIRD one that is longer than a
/// block. Both are taken.
#[test]
fn a_long_key_is_hashed() {
    let long = [b'k'; 40];
    let how = How::Hmac(Hash::Sha1);
    let auth = Auth::Digest(vec![secret(how, &long)]);
    let hashed = Hash::Sha1.digest(&[&long]);
    let same = Auth::Digest(vec![secret(how, hashed.as_bytes())]);
    let sign = |auth: &Auth| {
        let mut packet = vec![0; 24];
        auth.sign(&mut packet, 4, 7, 1);
        packet
    };
    assert_eq!(sign(&auth), sign(&same));
    let mut bird = sign(&auth);
    let body = bird.len() - 20;
    let pad = [0x87, 0x8f, 0xe1, 0xf3].repeat(5);
    let digest = Hash::Sha1.hmac(&long, &[&bird[..body], &pad]);
    bird[body..].copy_from_slice(digest.as_bytes());
    assert_ne!(bird, sign(&auth));
    assert!(auth.verify(&bird, 4, 1).is_ok());
}

fn interface(kind: Kind) -> InterfaceConfig {
    let (ours, network, source) = match kind {
        Kind::Rip => ("10.1.0.1", "10.1.0.0/24", "10.1.0.1"),
        Kind::Ng => ("2001:db8:1::1", "2001:db8:1::/64", "fe80::1"),
    };
    let mut addresses = vec![Address {
        ours: ip(ours),
        network: net(network),
    }];
    if kind == Kind::Ng {
        addresses.push(Address {
            ours: ip(source),
            network: net("fe80::/64"),
        });
    }
    InterfaceConfig {
        index: 3,
        source: ip(source),
        addresses,
        ..usual(kind)
    }
}

/// What a process with some routes sends to begin with.
fn first_update(config: InterfaceConfig, kind: Kind, routes: &[(&str, Told)]) -> Vec<Vec<u8>> {
    let now = std::time::Instant::now();
    let of = Config {
        kind,
        infinity: 16,
        most_hops: 16,
    };
    let mut rip = Rip::new(of, now, 1000, 1);
    let mut out = Vec::new();
    for (prefix, told) in routes {
        rip.tell(net(prefix), Some(*told), now, &mut out);
    }
    rip.interface_up(config, now, &mut out);
    let sent = out.into_iter().filter_map(|o| match o {
        Output::Send { to, packet, .. } => {
            assert_eq!(to, SocketAddr::new(kind.group(), kind.port()));
            Some(packet)
        }
        _ => None,
    });
    sent.collect()
}

fn told(metric: u32, tag: u32, via: Option<(&str, u32)>) -> Told {
    Told {
        metric,
        tag,
        is_ours: false,
        via: via.map(|(a, i)| (Some(ip(a)), i)),
    }
}

/// RFC 2453 §3.9.1, §4.4: the request for everything, and routes with the next hop where it is
/// on the same link.
#[test]
fn a_router_asks_and_tells_as_it_comes_up() {
    let routes = [
        ("0.0.0.0/0", told(1, 0, None)),
        ("10.8.1.0/24", told(1, 0, Some(("10.1.0.2", 3)))),
        ("10.8.2.0/24", told(5, 77, Some(("10.2.0.2", 4)))),
        ("10.8.3.7/32", told(16, 0, None)),
    ];
    let sent = first_update(interface(Kind::Rip), Kind::Rip, &routes);
    assert_eq!(
        sent[0],
        hex("01 02 0000  0000 0000 00000000 00000000 00000000 00000010")
    );
    let update = "02 02 0000 \
        0002 0000 00000000 00000000 00000000 00000001 \
        0002 0000 0a080100 ffffff00 0a010002 00000001 \
        0002 004d 0a080200 ffffff00 00000000 00000005 \
        0002 0000 0a080307 ffffffff 00000000 00000010";
    assert_eq!(sent[1..], [hex(update)]);
}

/// RFC 2080 §2.4.1, §2.1.1: a next hop has an entry of its own, and there is one to go back to
/// the sender itself.
#[test]
fn next_hops_of_ripng_come_before_their_routes() {
    let routes = [
        ("2001:db8:a::/48", told(1, 0, None)),
        ("2001:db8:b::/48", told(2, 7, Some(("fe80::9", 3)))),
        ("2001:db8:c::/48", told(2, 7, Some(("fe80::9", 3)))),
        // Which no next hop may be.
        ("2001:db8:d::/48", told(2, 7, Some(("2001:db8:1::9", 3)))),
        ("2001:db8:e::/48", told(2, 7, Some(("fe80::9", 4)))),
    ];
    let sent = first_update(interface(Kind::Ng), Kind::Ng, &routes);
    assert_eq!(
        sent[0],
        hex("01 01 0000  00000000000000000000000000000000 0000 00 10")
    );
    let update = "02 01 0000 \
        20010db8000a00000000000000000000 0000 30 01 \
        fe800000000000000000000000000009 0000 00 ff \
        20010db8000b00000000000000000000 0007 30 02 \
        20010db8000c00000000000000000000 0007 30 02 \
        00000000000000000000000000000000 0000 00 ff \
        20010db8000d00000000000000000000 0007 30 02 \
        20010db8000e00000000000000000000 0007 30 02";
    assert_eq!(sent[1..], [hex(update)]);
}

/// RFC 2453 §3.9.1: "If the request is for specific entries, they are looked up in the routing
/// table and the information is returned as is", to the port that it is from.
#[test]
fn a_query_for_some_routes_is_answered() {
    for (kind, from, query, answer) in [
        (
            Kind::Rip,
            "10.1.0.2:40000",
            "01 02 0000 \
             0002 0000 0a080200 ffffff00 00000000 00000000 \
             0002 0000 0a090000 ffff0000 00000000 00000000",
            "02 02 0000 \
             0002 0000 0a080200 ffffff00 00000000 00000005 \
             0002 0000 0a090000 ffff0000 00000000 00000010",
        ),
        (
            Kind::Ng,
            "[fe80::2]:40000",
            "01 01 0000 20010db8000a00000000000000000000 0000 30 00",
            "02 01 0000 20010db8000a00000000000000000000 0000 30 05",
        ),
    ] {
        let now = std::time::Instant::now();
        let of = Config {
            kind,
            infinity: 16,
            most_hops: 16,
        };
        let mut rip = Rip::new(of, now, 1000, 1);
        let mut out = Vec::new();
        rip.interface_up(interface(kind), now, &mut out);
        let prefix = if kind == Kind::Rip {
            "10.8.2.0/24"
        } else {
            "2001:db8:a::/48"
        };
        // From this very link, which counts for nothing here.
        let route = Told {
            is_ours: true,
            ..told(5, 77, Some(("10.1.0.2", 3)))
        };
        rip.tell(net(prefix), Some(route), now, &mut out);
        out.clear();
        let from: SocketAddr = from.parse().unwrap();
        let mut ask = |octets: &[u8]| {
            let arrived = Arrived {
                from,
                ttl: Some(1),
                is_cut: false,
                octets,
            };
            let mut out = Vec::new();
            rip.receive(3, &arrived, now, &mut out);
            out
        };
        let expected = Output::Send {
            interface: 3,
            to: from,
            packet: hex(answer),
        };
        assert_eq!(ask(&hex(query)), [expected]);
        // Everything goes there as well, and is what a router would get.
        let whole = match kind {
            Kind::Rip => "01 02 0000 0000 0000 00000000 00000000 00000000 00000010",
            Kind::Ng => "01 01 0000 00000000000000000000000000000000 0000 00 10",
        };
        let Some(Output::Send { to, packet, .. }) = ask(&hex(whole)).pop() else {
            panic!("no answer");
        };
        assert_eq!((to, packet[23]), (from, 16));
        // Whoever asks so is no neighbor.
        assert_eq!(rip.neighbors(3).count(), 0);
        assert!(rip.deadline().is_some());
    }
}
