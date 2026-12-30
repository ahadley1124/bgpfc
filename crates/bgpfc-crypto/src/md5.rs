//! MD5 (RFC 1321).

use crate::{Digest, blocks};

const START: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

/// §3.4: by how much each of the four operations of a round rotates.
const SHIFTS: [[u8; 4]; 4] = [
    [7, 12, 17, 22],
    [5, 9, 14, 20],
    [4, 11, 16, 23],
    [6, 10, 15, 21],
];

/// §3.4: "T[i] ... the integer part of 4294967296 times abs(sin(i))".
const SINES: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

pub(crate) fn digest(parts: &[&[u8]]) -> Digest {
    let mut hash = START;
    blocks(parts, true, |b| add_block(&mut hash, b));
    Digest::of(hash.map(u32::to_le_bytes), 16)
}

fn add_block(hash: &mut [u32; 4], block: &[u8; 64]) {
    let mut words = [0; 16];
    for (word, octets) in words.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*octets);
    }
    let mut v = *hash;
    for (i, sine) in SINES.iter().enumerate() {
        let (f, word) = match i / 16 {
            0 => ((v[1] & v[2]) | (!v[1] & v[3]), i),
            1 => ((v[1] & v[3]) | (v[2] & !v[3]), 5 * i + 1),
            2 => (v[1] ^ v[2] ^ v[3], 3 * i + 5),
            _ => (v[2] ^ (v[1] | !v[3]), 7 * i),
        };
        let sum = (v[0].wrapping_add(f))
            .wrapping_add(words[word % 16])
            .wrapping_add(*sine);
        let next = v[1].wrapping_add(sum.rotate_left(u32::from(SHIFTS[i / 16][i % 4])));
        v = [v[3], next, v[1], v[2]];
    }
    for (h, v) in hash.iter_mut().zip(v) {
        *h = h.wrapping_add(v);
    }
}
