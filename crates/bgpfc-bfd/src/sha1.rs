//! SHA-1 (RFC 3174), for the authentication of RFC 5880 §6.7.4, which has
//! no other hash. Written here as shipped crates use std only.

const START: [u32; 5] = [
    0x6745_2301,
    0xEFCD_AB89,
    0x98BA_DCFE,
    0x1032_5476,
    0xC3D2_E1F0,
];

/// The hash of `message`.
pub(crate) fn sha1(message: &[u8]) -> [u8; 20] {
    // RFC 3174 §4: a one bit, zeros up to 64 bits short of a block, and
    // the length of the message in bits.
    let mut padded = message.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    let bits = u64::try_from(message.len()).unwrap_or(u64::MAX) * 8;
    padded.extend_from_slice(&bits.to_be_bytes());

    let mut hash = START;
    for block in padded.as_chunks::<64>().0 {
        add_block(&mut hash, block);
    }
    let mut out = [0; 20];
    for (to, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(hash) {
        *to = word.to_be_bytes();
    }
    out
}

/// RFC 3174 §6.1.
fn add_block(hash: &mut [u32; 5], block: &[u8; 64]) {
    let mut words = [0u32; 80];
    for (word, octets) in words.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*octets);
    }
    for t in 16..80 {
        words[t] = (words[t - 3] ^ words[t - 8] ^ words[t - 14] ^ words[t - 16]).rotate_left(1);
    }
    // A to E of the RFC.
    let mut v = *hash;
    for (t, word) in words.iter().enumerate() {
        let (f, k) = match t {
            0..20 => ((v[1] & v[2]) | (!v[1] & v[3]), 0x5A82_7999),
            20..40 => (v[1] ^ v[2] ^ v[3], 0x6ED9_EBA1),
            40..60 => ((v[1] & v[2]) | (v[1] & v[3]) | (v[2] & v[3]), 0x8F1B_BCDC),
            _ => (v[1] ^ v[2] ^ v[3], 0xCA62_C1D6_u32),
        };
        let next = v[0]
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(v[4])
            .wrapping_add(*word)
            .wrapping_add(k);
        v = [next, v[0], v[1].rotate_left(30), v[2], v[3]];
    }
    for (h, v) in hash.iter_mut().zip(v) {
        *h = h.wrapping_add(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test driver of RFC 3174 §7.3, and FIPS 180's empty message.
    #[test]
    fn the_vectors_of_the_rfc() {
        for (message, times, digest) in [
            ("abc", 1, "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                1,
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
            (
                "0123456701234567012345670123456701234567012345670123456701234567",
                10,
                "dea356a2cddd90c7a7ecedc5ebb563934f460452",
            ),
            ("", 1, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        ] {
            let hash = sha1(message.repeat(times).as_bytes());
            assert_eq!(crate::hex(&hash), digest);
        }
    }
}
