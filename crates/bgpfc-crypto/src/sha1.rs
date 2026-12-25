//! SHA-1 (RFC 3174).

use crate::{Digest, blocks};

const START: [u32; 5] = [
    0x6745_2301,
    0xEFCD_AB89,
    0x98BA_DCFE,
    0x1032_5476,
    0xC3D2_E1F0,
];

pub(crate) fn digest(parts: &[&[u8]]) -> Digest {
    let mut hash = START;
    blocks(parts, false, |b| add_block(&mut hash, b));
    Digest::of(hash.map(u32::to_be_bytes), 20)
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
