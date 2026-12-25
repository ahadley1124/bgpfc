//! The vectors of RFC 6979 and RFC 8608, and keys and signatures made by OpenSSL.

use super::*;

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let octet = |d: &[u8]| u8::from_str_radix(std::str::from_utf8(d).unwrap(), 16).unwrap();
    digits.chunks(2).map(octet).collect()
}

fn number(s: &str) -> Limbs {
    read(hex(s).try_into().unwrap())
}

fn key(s: &str) -> SigningKey {
    SigningKey::new(hex(s).try_into().unwrap()).unwrap()
}

/// Keys, messages, public keys and signatures, by OpenSSL.
const OPENSSL: [(&str, &str, &str, &str); 7] = [
    (
        "0000000000000000000000000000000000000000000000000000000000000001",
        "message 0",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        "30450220084bc6fb2c44ecc934f4f3af65e9c3c5c54e0aef11d3629ad517e5bdf49d34f402210081196098869081c5f098df3250b8dfec241e35badac3e3f1f2ced1bf8ccba831",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000002",
        "message 1",
        "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1",
        "3045022100d220164254ddc8c937959d4c68aad51c1aa8dd38658963c5cd06dc98ce8c591d02204959d7df31d63ebcdfe9a539f8636e272cb3e4af0f99d99c9174d38261977a44",
    ),
    (
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
        "message 2",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296b01cbd1c01e58065711814b583f061e9d431cca994cea1313449bf97c840ae0a",
        "304602210082ab1481a612efdf503d74fe2603816373264f6813c303897458b404bb3d2cbe022100f536e3fd4634ee595edc825adab6b931c3b8a17954ea3aa6286327f28346343a",
    ),
    (
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f",
        "message 3",
        "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978f888aaee24712fc0d6c26539608bcf244582521ac3167dd661fb4862dd878c2e",
        "3046022100eebe1ea9be316a56fb2d3b76d1c4cbb176e07c69300c5db0759cab0fb257a5d302210093ada8a22ad354616879f3fe3e6cb51d07825cbba4561a02165c20f6a7aadd36",
    ),
    (
        "0000000000000000000000000000000100000000000000000000000000000000",
        "message 4",
        "447d739beedb5e67fb982fd588c6766efc35ff7dc297eac357c84fc9d789bd852d4825ab834131eee12e9d953a4aaff73d349b95a7fae5000c7e33c972e25b32",
        "30450220256b9335dec0904dc6e0aedce432b7a8a154e67b0dbca88f3ecd46df6e05825f022100d913ef83240bfd3e69f8f7277400b0e363c1de9ffc1e5a40a77de5d87404fd31",
    ),
    (
        "69bb2edf33d5ad77800e005b34622979a0aedb35e727468cb0ac5a8b0dbf8e69",
        "message 5",
        "9ccf8d1a30895daf2accfc916aa047ab4888b566e29eb43683669c25e0a14773b6ac3b3e182e54e3cca53577549bed6fa875576208fd76e5a876e89658ea3b40",
        "30460221009e3a34b97542a4a63b90a26c1cd85e2fd1ee929df931676c37a76427a4e05097022100c1203dbefaeeb7a05f767aa2d132c5c4d0a7db24fb84b7a2563066ebf22ab5ea",
    ),
    (
        "733559b24b7cdb0af567ab63fdd63e27f9d843179c6c1044c51671a97fde684e",
        "message 6",
        "e90527876fff9f26698ca19160a94c2daf81eb3eec5093e1e62ec20f825f3950e735f4a650e16491f6eec8818227946485f53f25f553a354377f69820bd4a536",
        "3045022040d473b3db1787836c0a9fa1a36baf892c568bade713a83772d326263ba51421022100900c04f07eebae2142319b199b05da643bf6df69ab5e3dcfc0eeef17c19010a1",
    ),
];

#[test]
fn openssl_agrees_on_keys_and_signatures() {
    for (private, message, public, signature) in OPENSSL {
        let key = key(private);
        assert_eq!(key.public().octets[..], hex(public));
        let signature = hex(signature);
        assert!(key.public().verifies(&[message.as_bytes()], &signature));
        assert!(!key.public().verifies(&[b"another"], &signature));
        let ours = key.sign(&[message.as_bytes()]);
        assert!(key.public().verifies(&[message.as_bytes()], &ours));
        for at in 0..ours.len() {
            let mut bad = ours.clone();
            bad[at] ^= 1;
            assert!(!key.public().verifies(&[message.as_bytes()], &bad), "{at}");
        }
    }
}

/// RFC 6979 §A.2.5.
#[test]
fn signatures_are_those_of_rfc_6979() {
    let key = key("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
    for (message, r, s) in [
        (
            "sample",
            "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
            "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
        ),
        (
            "test",
            "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
            "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
        ),
    ] {
        let signature = key.sign(&[message.as_bytes()]);
        assert_eq!(signature_parts(&signature), Some((number(r), number(s))));
    }
}

/// RFC 8608 §A.2: how a key is named.
#[test]
fn a_key_is_named_by_its_sha1() {
    let key = key("D8AA4DFBE2478F86E88A7451BF075565709C575AC1C136D081C540254CA440B9");
    let name = hex("AB4D910F55CAE71A215EF3CAFE3ACC45B5EEC154");
    assert_eq!(key.public().identifier()[..], name);
    let again = PublicKey::from_spki(&key.public().spki()).unwrap();
    assert_eq!(&again, key.public());
    assert_eq!(
        format!("{key:?}"),
        "SigningKey(of PublicKey(ab4d910f55cae71a215ef3cafe3acc45b5eec154))"
    );
}

#[test]
fn what_is_no_key_or_signature_is_refused() {
    assert!(SigningKey::new([0; 32]).is_none());
    assert!(SigningKey::new(write(N.prime)).is_none());
    let public = key(OPENSSL[0].0).public().spki();
    for at in 0..public.len() {
        let mut bad = public.clone();
        bad[at] ^= 1;
        assert!(PublicKey::from_spki(&bad).is_none(), "{at}");
    }
    assert!(PublicKey::from_spki(&public[..90]).is_none());
    for bad in [
        "",
        "3006020100020101",
        "3006020101020100",
        "300602018102010101",
        "3007020200010201 01",
        "300602010102010100",
        "3080020101020101 0000",
        "3006020101030101",
        "30818002010102010 1",
        // The number of points.
        "3026022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551020101",
    ] {
        assert_eq!(signature_parts(&hex(bad)), None, "{bad}");
    }
    assert!(signature_parts(&hex("3006020101020101")).is_some());
}

const SEC1: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIGm7Lt8z1a13gA4AWzRiKXmgrts15ydGjLCsWosNv45poAoGCCqGSM49
AwEHoUQDQgAEnM+NGjCJXa8qzPyRaqBHq0iItWbinrQ2g2acJeChR3O2rDs+GC5U
48ylNXdUm+1vqHVXYgj9duWoduiWWOo7QA==
-----END EC PRIVATE KEY-----\n";
const PKCS8: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgabsu3zPVrXeADgBb
NGIpeaCu2zXnJ0aMsKxaiw2/jmmhRANCAAScz40aMIldryrM/JFqoEerSIi1ZuKe
tDaDZpwl4KFHc7asOz4YLlTjzKU1d1Sb7W+odVdiCP125ah26JZY6jtA
-----END PRIVATE KEY-----\n";

#[test]
fn keys_are_read_as_openssl_writes_them() {
    for text in [SEC1, PKCS8] {
        let key = SigningKey::from_pem(&format!("some text\n{text}")).unwrap();
        let want = "69bb2edf33d5ad77800e005b34622979a0aedb35e727468cb0ac5a8b0dbf8e69";
        assert_eq!(key.scalar, number(want));
    }
    assert!(SigningKey::from_pem("-----BEGIN EC PRIVATE KEY-----\nMHc=\n-----END").is_none());
    assert!(SigningKey::from_pem("").is_none());
    assert_eq!(base64("Zm9v YmE=\n").as_deref(), Some(&b"fooba"[..]));
    assert_eq!(base64("Zm9v!"), None);
}

#[test]
fn numbers_modulo_a_prime() {
    for m in [P, N] {
        let max = less(m.prime, [1, 0, 0, 0]).0;
        for v in [[1, 0, 0, 0], [2, 0, 0, 0], max, [u64::MAX, 7, 0, 1]] {
            let a = m.enter(v);
            assert_eq!(m.leave(a), v);
            assert_eq!(m.mul(a, m.invert(a)), m.one);
            assert_eq!(m.sub(m.add(a, a), a), a);
            assert_eq!(m.add(a, m.sub([0; 4], a)), [0; 4]);
        }
        assert_eq!(m.invert([0; 4]), [0; 4]);
        assert_eq!(m.leave(m.enter(m.prime)), [0; 4]);
    }
}

#[test]
fn points_add_up() {
    let two = BASE.plus(&BASE);
    let minus = Point {
        y: P.sub([0; 4], BASE.y),
        ..BASE
    };
    assert_eq!(BASE.plus(&minus).affine(), None);
    assert_eq!(BASE.plus(&Point::ZERO).affine(), BASE.affine());
    assert_eq!(Point::ZERO.plus(&Point::ZERO).affine(), None);
    assert_eq!(two.plus(&minus).affine(), BASE.affine());
    assert_eq!(BASE.times(N.prime).affine(), None);
    let k = number(OPENSSL[5].0);
    assert_eq!(BASE.times(k).affine(), Point::times_base(k).affine());
}
