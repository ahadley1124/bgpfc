//! The vectors of the RFCs, and lengths about the edges of blocks, whose digests
//! came from another implementation.

use crate::Hash::{Md5, Sha1, Sha224, Sha256, Sha384, Sha512};
use crate::{Digest, Hash, Mac};

fn hex(d: &Digest) -> String {
    format!("{d:?}")
}

#[test]
fn the_vectors_of_the_rfcs() {
    // RFC 1321 §A.5, RFC 3174 §7.3, RFC 6234 §8.5.
    let two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let four = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
                ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    for (hash, message, digest) in [
        (Md5, "", "d41d8cd98f00b204e9800998ecf8427e"),
        (Md5, "message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (Sha1, "abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (Sha1, two, "84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
        (
            Sha224,
            "abc",
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
        ),
        (
            Sha256,
            "abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            Sha256,
            two,
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            Sha384,
            "abc",
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        ),
        (
            Sha384,
            four,
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
        ),
        (
            Sha512,
            "abc",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            Sha512,
            four,
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        ),
    ] {
        let parts = message.as_bytes().split_at(message.len() / 2);
        assert_eq!(hex(&hash.digest(&[parts.0, parts.1])), digest, "{hash:?}");
    }
}

#[test]
fn every_length_about_a_block() {
    let message = [b'a'; 300];
    for (hash, digest) in [
        (Md5, "4a0125a7ff7488a489fe225c37fc99fc"),
        (Sha1, "59fd9a7a8ec7eb10d31fe6c625152f122c4e1606"),
        (
            Sha224,
            "1b22bc28d273be0efedaba513176d1be5d60188c91a9fb60da750d9b",
        ),
        (
            Sha256,
            "80e953e3b006c4bab43fd5d792f8bd29c122f6cf1497318365fe66bf2d61398d",
        ),
        (
            Sha384,
            "3e67e819ed3728f536cb6fdeeca3192d03c9330d9f59d3fd761a9da151e9b7cd74090f102bd163b4ac6bf95562bce2d9",
        ),
        (
            Sha512,
            "31c336adab577370612bbdd2a77b25de07ec8389de752295ba890ce160fc80654d34f23f93a5819b359f2a8ef15f3f274cbfa5becc521e5728397d60265ffb21",
        ),
    ] {
        // The digest of all their digests.
        let all: Vec<u8> = (0..300)
            .flat_map(|n| hash.digest(&[&message[..n]]).as_bytes().to_vec())
            .collect();
        assert_eq!(hex(&hash.digest(&[&all])), digest, "{hash:?}");
    }
}

#[test]
fn the_hmac_of_the_rfcs() {
    // RFC 2202 §2, §3 and RFC 4231 §4.3, "what do ya want for nothing?"; and a key
    // longer than a block.
    let (key, message) = (b"Jefe", b"what do ya want for nothing?");
    let long = [0xaa; 131];
    for (hash, short_key, long_key) in [
        (
            Md5,
            "750c783e6ab0b503eaa86e310a5db738",
            "a48bb76c062d756bc9f81e39ed6f58be",
        ),
        (
            Sha1,
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
            "e793242774e7d0328842004759e696c4ceee0127",
        ),
        (
            Sha224,
            "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44",
            "4ff70ae451565e72b0f6cd02e62c3a3bbcb15aedcfbc0727b3b7b6db",
        ),
        (
            Sha256,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            "bbdac401abeea01d2e53972bc420224af5faf9b35f65738d35b1bae551738199",
        ),
        (
            Sha384,
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
            "962366fff63e5ac0578bd4c26fedf892ac7d06bd8b31eecb8729f9031ee0bb08601ac82648381121cd652be04a8113a2",
        ),
        (
            Sha512,
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            "23612f1c767d023f0a0d618698befd28efd2909c00597eacd2b50e2310c8cc3f91decbe658279d59c93eb5a92f1ae6368e0980e7adfeec411ac4a770f09ab658",
        ),
    ] {
        assert_eq!(hex(&hash.hmac(key, &[message])), short_key);
        let digest = hash.hmac(&long, &[&message[..5], &message[5..]]);
        assert_eq!(hex(&digest), long_key);
        assert!(digest.matches(digest.as_bytes()));
        assert!(!digest.matches(&digest.as_bytes()[1..]));
        assert!(!digest.matches(&[0; 64][..Hash::len(hash)]));
    }
}

/// RFC 7693 §E: every length about a block, with keys of every length, against another
/// implementation; the codes are hashed together.
// Miri takes a quarter of an hour for it, and has the vectors below.
#[cfg(not(miri))]
#[test]
fn blake2_with_keys_of_every_length() {
    let message = [b'a'; 300];
    let key: Vec<u8> = (0..64).collect();
    for (mac, all) in [
        (
            Mac::Blake2s128,
            "99f3f13c6ac5801dde04359f8cfc03a1b2921a8aa11569cdaad141f0c5b9a74d",
        ),
        (
            Mac::Blake2s256,
            "15c072d86bebf483b760dada5bdd97e4885ee1967dc9e57000e2230895444f9c",
        ),
        (
            Mac::Blake2b256,
            "4c1618613b3efea9b0e8c696b5d8e47efb333dfc3d338fa3a450f6d3ff6a7f72",
        ),
        (
            Mac::Blake2b512,
            "82d42c15346cca1d37b1375c4af9ec91dcd8f390875ca97c9362a5c9f32405a1",
        ),
    ] {
        let most = mac.longest_key().unwrap();
        let codes = (0..300).flat_map(|n| {
            // However it is cut.
            let parts = message[..n].split_at(n / 3);
            let code = mac.of(&key[..n % (most + 1)], &[parts.0, parts.1]);
            assert_eq!(code.as_bytes().len(), mac.len());
            code.as_bytes().to_vec()
        });
        assert_eq!(
            hex(&Sha256.digest(&[&codes.collect::<Vec<u8>>()])),
            all,
            "{mac:?}"
        );
    }
    // What a key has over what there is room for does not count.
    let long = Mac::Blake2s128.of(&key, &[b"abc"]);
    assert_eq!(long, Mac::Blake2s128.of(&key[..32], &[b"abc"]));
}

/// RFC 7693 §A and §B, without a key, and the first vectors with one of the reference
/// implementation.
#[test]
fn the_vectors_of_blake2() {
    let key: Vec<u8> = (0..64).collect();
    for (mac, key, message, code) in [
        (
            Mac::Blake2b512,
            &key[..0],
            &b"abc"[..],
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
        ),
        (
            Mac::Blake2s256,
            &key[..0],
            &b"abc"[..],
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
        ),
        (
            Mac::Blake2s256,
            &key[..32],
            &b""[..],
            "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49",
        ),
        (
            Mac::Blake2b512,
            &key[..],
            &b""[..],
            "10ebb67700b1868efb4417987acf4690ae9d972fb7a590c2f02871799aaa4786b5e996e8f0f4eb981fc214b005f42d2ff4233499391653df7aefcbc13fc51568",
        ),
    ] {
        assert_eq!(hex(&mac.of(key, &[message])), code, "{mac:?}");
    }
    let hmac = Mac::Hmac(Sha256);
    assert_eq!(hmac.of(b"k", &[b"m"]), Sha256.hmac(b"k", &[b"m"]));
    assert_eq!((hmac.len(), hmac.longest_key()), (32, None));
}
