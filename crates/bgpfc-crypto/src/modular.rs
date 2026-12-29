//! Numbers modulo a prime of 256 bits, in Montgomery form: `a` is kept as `a * 2^256`.
//!
//! What is done here takes the same steps whatever the numbers are, as some of them are
//! secret: there is no branch on one and no look-up by one.

/// 256 bits, the lowest 64 first.
pub(crate) type Limbs = [u64; 4];

/// A prime modulus, with what multiplying needs of it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Modulus {
    pub(crate) prime: Limbs,
    /// `-prime^-1` modulo 2^64.
    inverse: u64,
    /// 2^256 and 2^512 modulo the prime: 1 in Montgomery form, and what brings a number into
    /// it.
    pub(crate) one: Limbs,
    square: Limbs,
}

/// The lower and the upper half.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the halves are what is asked for"
)]
const fn split(v: u128) -> (u64, u64) {
    (v as u64, (v >> 64) as u64)
}

/// `a + b + carry`, and the carry.
const fn add(a: u64, b: u64, carry: u64) -> (u64, u64) {
    split(a as u128 + b as u128 + carry as u128)
}

/// `a - b - borrow`, and the borrow, 0 or 1.
const fn sub(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let (v, high) = split((a as u128).wrapping_sub(b as u128 + borrow as u128));
    (v, high & 1)
}

/// `a` where `take` is 1, and `b` where it is 0.
pub(crate) const fn select(take: u64, a: Limbs, b: Limbs) -> Limbs {
    let mask = 0u64.wrapping_sub(take);
    let (mut out, mut i) = ([0; 4], 0);
    while i < 4 {
        out[i] = b[i] ^ (mask & (a[i] ^ b[i]));
        i += 1;
    }
    out
}

/// `a - b`, and whether that is below 0.
pub(crate) const fn less(a: Limbs, b: Limbs) -> (Limbs, u64) {
    let (mut out, mut borrow, mut i) = ([0; 4], 0, 0);
    while i < 4 {
        (out[i], borrow) = sub(a[i], b[i], borrow);
        i += 1;
    }
    (out, borrow)
}

impl Modulus {
    pub(crate) const fn new(prime: Limbs) -> Modulus {
        // Each step doubles the bits that are right, from one.
        let (mut inverse, mut i) = (1u64, 0);
        while i < 6 {
            let two = 2u64.wrapping_sub(prime[0].wrapping_mul(inverse));
            inverse = inverse.wrapping_mul(two);
            i += 1;
        }
        let mut m = Modulus {
            prime,
            inverse: 0u64.wrapping_sub(inverse),
            one: [0; 4],
            square: [0; 4],
        };
        // 1, doubled 256 times and 512 times.
        let (mut v, mut i) = ([1, 0, 0, 0], 0);
        while i < 512 {
            v = m.add(v, v);
            i += 1;
            if i == 256 {
                m.one = v;
            }
        }
        m.square = v;
        m
    }

    /// `v`, with a fifth limb `top`, less the prime if it is not below it.
    const fn reduced(&self, v: Limbs, top: u64) -> Limbs {
        let (less, borrow) = less(v, self.prime);
        let (_, below) = sub(top, 0, borrow);
        select(below, v, less)
    }

    pub(crate) const fn add(&self, a: Limbs, b: Limbs) -> Limbs {
        let (mut out, mut carry, mut i) = ([0; 4], 0, 0);
        while i < 4 {
            (out[i], carry) = add(a[i], b[i], carry);
            i += 1;
        }
        self.reduced(out, carry)
    }

    pub(crate) const fn sub(&self, a: Limbs, b: Limbs) -> Limbs {
        let (v, borrow) = less(a, b);
        let more = select(borrow, self.prime, [0; 4]);
        let (mut out, mut carry, mut i) = ([0; 4], 0, 0);
        while i < 4 {
            (out[i], carry) = add(v[i], more[i], carry);
            i += 1;
        }
        out
    }

    /// The product of numbers in Montgomery form, in that form.
    pub(crate) const fn mul(&self, a: Limbs, b: Limbs) -> Limbs {
        // Five limbs, and a carry above them while a row is added.
        let (mut sum, mut top, mut row) = ([0u64; 4], 0u64, 0);
        while row < 4 {
            let (mut high, mut i) = (0, 0);
            while i < 4 {
                let v = a[row] as u128 * b[i] as u128 + sum[i] as u128 + high as u128;
                (sum[i], high) = split(v);
                i += 1;
            }
            let (fifth, sixth) = add(top, high, 0);
            // A multiple of the prime that makes the lowest limb 0, which goes.
            let times = sum[0].wrapping_mul(self.inverse);
            let lowest = times as u128 * self.prime[0] as u128 + sum[0] as u128;
            (_, high) = split(lowest);
            i = 1;
            while i < 4 {
                let v = times as u128 * self.prime[i] as u128 + sum[i] as u128 + high as u128;
                (sum[i - 1], high) = split(v);
                i += 1;
            }
            let (last, carry) = add(fifth, high, 0);
            sum[3] = last;
            top = sixth + carry;
            row += 1;
        }
        self.reduced(sum, top)
    }

    /// A number below 2^256 in Montgomery form.
    pub(crate) const fn enter(&self, v: Limbs) -> Limbs {
        self.mul(self.reduced(v, 0), self.square)
    }

    /// The number itself.
    pub(crate) const fn leave(&self, v: Limbs) -> Limbs {
        self.mul(v, [1, 0, 0, 0])
    }

    /// The inverse, and 0 of 0: by Fermat, `v^(prime - 2)`. The exponent is no secret.
    pub(crate) fn invert(&self, v: Limbs) -> Limbs {
        let (exponent, _) = less(self.prime, [2, 0, 0, 0]);
        let mut out = self.one;
        for limb in exponent.iter().rev() {
            for bit in (0..64).rev() {
                out = self.mul(out, out);
                if limb >> bit & 1 == 1 {
                    out = self.mul(out, v);
                }
            }
        }
        out
    }
}

/// The number of 32 octets, the highest first.
pub(crate) fn read(octets: [u8; 32]) -> Limbs {
    let mut out = [0; 4];
    for (limb, o) in out.iter_mut().rev().zip(octets.as_chunks::<8>().0) {
        *limb = u64::from_be_bytes(*o);
    }
    out
}

/// The reverse of [`read`].
pub(crate) fn write(v: Limbs) -> [u8; 32] {
    let mut out = [0; 32];
    for (o, limb) in out.as_chunks_mut::<8>().0.iter_mut().zip(v.iter().rev()) {
        *o = limb.to_be_bytes();
    }
    out
}
