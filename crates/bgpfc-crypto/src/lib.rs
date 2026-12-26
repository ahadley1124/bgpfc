//! The hash functions that routing protocols authenticate their packets with, and signatures,
//! written here as shipped crates use std only (AGENTS.md §1.1).
//!
//! Implements: RFC 1321 (MD5), RFC 3174 (SHA-1), RFC 6234 (SHA-2), RFC 2104
//! (HMAC), RFC 7693 (BLAKE2 with a key, [`Mac`]); and signatures for `BGPsec` ([`p256`]).
//!
//! MD5 and SHA-1 are broken as hashes of documents. Protocols that have nothing
//! else use them still, in ways that the attacks on them do not reach (RFC 6151
//! §2, RFC 6194 §3).
#![forbid(unsafe_code)]

mod blake2;
mod md5;
mod modular;
pub mod p256;
mod sha1;
mod sha2;

/// The block of the largest hash, SHA-512.
const LARGEST_BLOCK: usize = 128;

/// A hash function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Hash {
    /// RFC 1321.
    Md5,
    /// RFC 3174.
    Sha1,
    /// RFC 6234, and so the others.
    Sha224,
    /// 256 bits.
    Sha256,
    /// 384 bits.
    Sha384,
    /// 512 bits.
    Sha512,
}

/// What a hash function makes of a message.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Digest {
    octets: [u8; 64],
    len: usize,
}

impl Digest {
    fn of<const N: usize>(words: impl IntoIterator<Item = [u8; N]>, len: usize) -> Digest {
        let mut octets = [0; 64];
        for (to, word) in octets.as_chunks_mut::<N>().0.iter_mut().zip(words) {
            *to = word;
        }
        Digest { octets, len }
    }

    /// Its octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.octets[..self.len]
    }

    /// Whether `other` is the same, in a time that does not tell how much of it
    /// is.
    #[must_use]
    pub fn matches(&self, other: &[u8]) -> bool {
        let differ = self.as_bytes().iter().zip(other);
        other.len() == self.len && differ.fold(0, |all, (a, b)| all | (a ^ b)) == 0
    }
}

impl std::fmt::Debug for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.as_bytes()
            .iter()
            .try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// `parts` as one message, padded to whole blocks of `N` octets: a one bit,
/// zeros, and the length in bits, which has an eighth of a block.
fn blocks<const N: usize>(parts: &[&[u8]], little: bool, mut each: impl FnMut(&[u8; N])) {
    let mut block = [0; N];
    let mut filled = 0;
    let mut total: u64 = 0;
    let mut add = |octets: &[u8]| {
        let mut rest = octets;
        while !rest.is_empty() {
            let n = rest.len().min(N - filled);
            block[filled..filled + n].copy_from_slice(&rest[..n]);
            filled += n;
            rest = &rest[n..];
            if filled == N {
                each(&block);
                filled = 0;
            }
        }
        filled
    };
    let mut at = 0;
    for part in parts {
        at = add(part);
        total += part.len() as u64;
    }
    let length = N / 8;
    let zeros = (2 * N - length - 1 - at) % N;
    add(&[0x80]);
    add(&[0; LARGEST_BLOCK][..zeros]);
    // No message has 2^61 octets, so that the upper half of a longer field is 0.
    add(&[0; 8][..length - 8]);
    let bits = total * 8;
    add(&if little {
        bits.to_le_bytes()
    } else {
        bits.to_be_bytes()
    });
}

impl Hash {
    /// Octets of a digest.
    #[must_use]
    pub const fn len(self) -> usize {
        match self {
            Hash::Md5 => 16,
            Hash::Sha1 => 20,
            Hash::Sha224 => 28,
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    /// Never: there is no hash of nothing.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }

    /// Octets of a block, the B of RFC 2104.
    #[must_use]
    pub const fn block_len(self) -> usize {
        match self {
            Hash::Sha384 | Hash::Sha512 => 128,
            _ => 64,
        }
    }

    /// The digest of `parts`, one after the other.
    #[must_use]
    pub fn digest(self, parts: &[&[u8]]) -> Digest {
        match self {
            Hash::Md5 => md5::digest(parts),
            Hash::Sha1 => sha1::digest(parts),
            Hash::Sha224 => sha2::digest_256(sha2::START_224, parts, self.len()),
            Hash::Sha256 => sha2::digest_256(sha2::START_256, parts, self.len()),
            Hash::Sha384 => sha2::digest_512(sha2::START_384, parts, self.len()),
            Hash::Sha512 => sha2::digest_512(sha2::START_512, parts, self.len()),
        }
    }

    /// The HMAC of `parts` with `key` (RFC 2104 §2).
    #[must_use]
    pub fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Digest {
        let block = self.block_len();
        let mut inner = [0x36; LARGEST_BLOCK];
        let mut outer = [0x5c; LARGEST_BLOCK];
        // "keys longer than B bytes are first hashed using H".
        let hashed = self.digest(&[key]);
        let key = if key.len() > block {
            hashed.as_bytes()
        } else {
            key
        };
        for ((i, o), k) in inner.iter_mut().zip(&mut outer).zip(key) {
            *i ^= k;
            *o ^= k;
        }
        let mut all = vec![&inner[..block]];
        all.extend(parts);
        let digest = self.digest(&all);
        self.digest(&[&outer[..block], digest.as_bytes()])
    }
}

/// What makes a code of a message and a secret, by which who has the secret too knows that
/// the message is as it was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Mac {
    /// RFC 2104, with this hash.
    Hmac(Hash),
    /// RFC 7693 §2.9, `BLAKE2s` with 128 bits.
    Blake2s128,
    /// `BLAKE2s` with 256 bits.
    Blake2s256,
    /// `BLAKE2b` with 256 bits.
    Blake2b256,
    /// `BLAKE2b` with 512 bits.
    Blake2b512,
}

impl Mac {
    /// Octets of a code.
    #[must_use]
    pub const fn len(self) -> usize {
        match self {
            Mac::Hmac(hash) => hash.len(),
            Mac::Blake2s128 => 16,
            Mac::Blake2s256 | Mac::Blake2b256 => 32,
            Mac::Blake2b512 => 64,
        }
    }

    /// Never: there is no code of nothing.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }

    /// The octets that a key may have at most; `None` for any number. What a longer one has
    /// over that does not count.
    #[must_use]
    pub const fn longest_key(self) -> Option<usize> {
        match self {
            Mac::Hmac(_) => None,
            Mac::Blake2s128 | Mac::Blake2s256 => Some(32),
            Mac::Blake2b256 | Mac::Blake2b512 => Some(64),
        }
    }

    /// The code of `parts`, one after the other, with `key`.
    #[must_use]
    pub fn of(self, key: &[u8], parts: &[&[u8]]) -> Digest {
        match self {
            Mac::Hmac(hash) => hash.hmac(key, parts),
            Mac::Blake2s128 | Mac::Blake2s256 => blake2::blake2s::mac(key, parts, self.len()),
            Mac::Blake2b256 | Mac::Blake2b512 => blake2::blake2b::mac(key, parts, self.len()),
        }
    }
}

#[cfg(test)]
mod tests;
