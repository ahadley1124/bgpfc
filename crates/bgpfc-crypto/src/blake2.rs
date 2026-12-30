//! BLAKE2 (RFC 7693) with a key: the hash is a MAC by itself then, without HMAC (§2.9). BLAKE2s
//! works on words of 32 bits, and `BLAKE2b` of 64.

/// §2.7: which word of a block goes where in each round.
const SIGMA: [[u8; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// §3.2: the words that each mixing of a round works on, columns first and then diagonals.
const MIXED: [[u8; 4]; 8] = [
    [0, 4, 8, 12],
    [1, 5, 9, 13],
    [2, 6, 10, 14],
    [3, 7, 11, 15],
    [0, 5, 10, 15],
    [1, 6, 11, 12],
    [2, 7, 8, 13],
    [3, 4, 9, 14],
];

macro_rules! blake2 {
    ($name:ident, $word:ty, $block:literal, $rounds:literal, $rotate:expr, $start:expr, $split:expr) => {
        pub(crate) mod $name {
            use super::{MIXED, SIGMA};
            use crate::Digest;

            const WORD: usize = size_of::<$word>();
            const START: [$word; 8] = $start;
            /// Half a block.
            const LONGEST_KEY: usize = $block / 2;
            /// A number as two words, the lower one first.
            const SPLIT: fn(u64) -> [$word; 2] = $split;

            /// The MAC of `parts` with `key`, of `len` octets (§3.3). What of the key is over
            /// half a block does not count: there is no room for it.
            pub(crate) fn mac(key: &[u8], parts: &[&[u8]], len: usize) -> Digest {
                let key = &key[..key.len().min(LONGEST_KEY)];
                let mut hash = START;
                // §2.5: the lengths of the digest and of the key, and one for each other
                // parameter of a hash that is no tree. Both are 64 at most.
                hash[0] ^= SPLIT(0x0101_0000 | (key.len() as u64) << 8 | len as u64)[0];
                let mut block = [0; $block];
                let mut filled = 0;
                let mut total: u64 = 0;
                if !key.is_empty() {
                    block[..key.len()].copy_from_slice(key);
                    filled = $block;
                }
                for part in parts {
                    let mut rest = *part;
                    while !rest.is_empty() {
                        // The last block is told apart, so that a full one waits for more.
                        if filled == $block {
                            total += $block;
                            mix(&mut hash, &block, total, false);
                            filled = 0;
                        }
                        let n = rest.len().min($block - filled);
                        block[filled..filled + n].copy_from_slice(&rest[..n]);
                        filled += n;
                        rest = &rest[n..];
                    }
                }
                total += filled as u64;
                block[filled..].fill(0);
                mix(&mut hash, &block, total, true);
                Digest::of(hash.map(<$word>::to_le_bytes), len)
            }

            /// §3.2, F, with the count of octets so far.
            fn mix(hash: &mut [$word; 8], block: &[u8; $block], total: u64, is_last: bool) {
                let mut words = [0; 16];
                for (word, octets) in words.iter_mut().zip(block.as_chunks::<WORD>().0) {
                    *word = <$word>::from_le_bytes(*octets);
                }
                let mut v = [0; 16];
                v[..8].copy_from_slice(hash);
                v[8..].copy_from_slice(&START);
                let count = SPLIT(total);
                v[12] ^= count[0];
                v[13] ^= count[1];
                if is_last {
                    v[14] = !v[14];
                }
                let turns = $rotate;
                for round in 0..$rounds {
                    let order = &SIGMA[round % SIGMA.len()];
                    for (at, pair) in MIXED.iter().zip(order.as_chunks::<2>().0) {
                        // §3.1, G, in its two halves.
                        // Widened one by one: after `at.map`, the indices of `v` are checked.
                        let [first, second, third, fourth] = *at;
                        let [first, second, third, fourth] = [
                            usize::from(first),
                            usize::from(second),
                            usize::from(third),
                            usize::from(fourth),
                        ];
                        for (n, turn) in pair
                            .iter()
                            .zip([[turns[0], turns[1]], [turns[2], turns[3]]])
                        {
                            v[first] = v[first]
                                .wrapping_add(v[second])
                                .wrapping_add(words[usize::from(*n)]);
                            v[fourth] = (v[fourth] ^ v[first]).rotate_right(turn[0]);
                            v[third] = v[third].wrapping_add(v[fourth]);
                            v[second] = (v[second] ^ v[third]).rotate_right(turn[1]);
                        }
                    }
                }
                for (i, h) in hash.iter_mut().enumerate() {
                    *h ^= v[i] ^ v[i + 8];
                }
            }
        }
    };
}

blake2!(
    blake2s,
    u32,
    64,
    10,
    [16, 12, 8, 7],
    crate::sha2::START_256,
    // A count of octets has two words.
    |n: u64| {
        let [a, b, c, d, rest @ ..] = n.to_le_bytes();
        [u32::from_le_bytes([a, b, c, d]), u32::from_le_bytes(rest)]
    }
);
blake2!(
    blake2b,
    u64,
    128,
    12,
    [32, 24, 16, 63],
    crate::sha2::START_512,
    |n: u64| [n, 0]
);
