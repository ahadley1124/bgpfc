//! The checksum of ISO 8473, which LSAs and LSPs have.
//!
//! Implements: RFC 1008; RFC 2328 §12.1.7; ISO 10589 §7.3.11 (RFC 1142).

/// The two sums of the checksum of ISO 8473, modulo 255.
fn sums(octets: &[u8]) -> (u32, u32) {
    let (mut a, mut b) = (0u32, 0u32);
    // So many can be added before the second sum could overflow.
    for part in octets.chunks(4096) {
        for octet in part {
            a += u32::from(*octet);
            b += a;
        }
        a %= 255;
        b %= 255;
    }
    (a, b)
}

/// The checksum of `octets`, with two octets of zero at `at` for it (RFC
/// 2328 §12.1.7, RFC 1008 §7).
#[must_use]
pub fn of(octets: &[u8], at: usize) -> u16 {
    let (a, b) = sums(octets);
    let after = u32::try_from((octets.len() - at - 1) % 255).unwrap_or(0);
    let x = (after * a + 255 - b) % 255;
    let x = if x == 0 { 255 } else { x };
    let y = (510 - a - x) % 255;
    let y = if y == 0 { 255 } else { y };
    let octet = |n: u32| u8::try_from(n).unwrap_or(0);
    u16::from_be_bytes([octet(x), octet(y)])
}

/// Whether the checksum at `at` in `octets` is right; one of zero is none.
#[must_use]
pub fn is_right(octets: &[u8], at: usize) -> bool {
    sums(octets) == (0, 0) && octets.get(at..at + 2).is_some_and(|c| c != [0, 0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_checksum_makes_both_sums_zero() {
        for len in [4, 5, 20, 253, 254, 255, 256, 9000] {
            for at in [0, len / 2, len - 2] {
                let octets = (0..=250u8).cycle().map(|i| i.wrapping_mul(7));
                let mut octets: Vec<u8> = octets.take(len).collect();
                octets[at..at + 2].fill(0);
                let sum = of(&octets, at);
                octets[at..at + 2].copy_from_slice(&sum.to_be_bytes());
                assert!(is_right(&octets, at), "{len} {at}");
                octets[(at + 5) % len] ^= 1;
                assert!(!is_right(&octets, at), "{len} {at}");
            }
        }
    }
}
