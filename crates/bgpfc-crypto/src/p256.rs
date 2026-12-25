//! ECDSA signatures with the curve P-256 and SHA-256.
//!
//! Implements: FIPS 186-4 §6 and appendix D.1.2.3 (the curve), as RFC 6090 §2 and §5.3 and SEC 1
//! §4.1 have it; RFC 6979 §3.2 (the number that has to be another for each signature, from
//! the key and the message, so that no source of randomness can give it away); RFC 5480 §2 and
//! RFC 5915 §3 (how keys are written).
//!
//! Nobody but its authors has reviewed this code (`docs/config.md`, "`BGPsec`"). What it does
//! with a private key takes the same steps for every key: points are added by formulas without
//! exceptions (Renes, Costello and Batina, "Complete addition formulas for prime order
//! elliptic curves", algorithm 4), and tables are read whole. What the compiler and the
//! processor make of that is not checked.

use std::fmt;
use std::sync::OnceLock;

use crate::Hash;
use crate::modular::{Limbs, Modulus, less, read, select, write};

/// The field of the coordinates: 2^256 - 2^224 + 2^192 + 2^96 - 1.
const P: Modulus = Modulus::new([
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0,
    0xffff_ffff_0000_0001,
]);
/// The number of points, which scalars are modulo.
const N: Modulus = Modulus::new([
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
]);
/// The curve is `y^2 = x^3 - 3x + b`.
const B: Limbs = P.enter([
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
]);
const BASE: Point = Point {
    x: P.enter([
        0xf4a1_3945_d898_c296,
        0x7703_7d81_2deb_33a0,
        0xf8bc_e6e5_63a4_40f2,
        0x6b17_d1f2_e12c_4247,
    ]),
    y: P.enter([
        0xcbb6_4068_37bf_51f5,
        0x2bce_3357_6b31_5ece,
        0x8ee7_eb4a_7c0f_9e16,
        0x4fe3_42e2_fe1a_7f9b,
    ]),
    z: P.one,
};

/// A point in homogeneous coordinates: `(x/z, y/z)`.
#[derive(Clone, Copy, Debug)]
struct Point {
    x: Limbs,
    y: Limbs,
    z: Limbs,
}

/// The multiples 0 to 15 of a point.
type Window = [Point; 16];

impl Point {
    /// The neutral element, "at infinity".
    const ZERO: Point = Point {
        x: [0; 4],
        y: P.one,
        z: [0; 4],
    };

    /// The sum of any two points, the same one twice included.
    fn plus(&self, other: &Point) -> Point {
        let three = |v| P.add(P.add(v, v), v);
        // (a + b)(c + d) - ac - bd
        let cross = |a, b, c, d, ac, bd| P.sub(P.mul(P.add(a, b), P.add(c, d)), P.add(ac, bd));
        let xx = P.mul(self.x, other.x);
        let yy = P.mul(self.y, other.y);
        let zz = P.mul(self.z, other.z);
        let xy = cross(self.x, self.y, other.x, other.y, xx, yy);
        let yz = cross(self.y, self.z, other.y, other.z, yy, zz);
        let xz = cross(self.x, self.z, other.x, other.z, xx, zz);
        let m = three(P.sub(xz, P.mul(B, zz)));
        let (minus, plus) = (P.sub(yy, m), P.add(yy, m));
        let zz3 = three(zz);
        let w = three(P.sub(P.sub(P.mul(B, xz), zz3), xx));
        let xx3 = P.sub(three(xx), zz3);
        Point {
            x: P.sub(P.mul(xy, plus), P.mul(yz, w)),
            y: P.add(P.mul(plus, minus), P.mul(xx3, w)),
            z: P.add(P.mul(yz, minus), P.mul(xy, xx3)),
        }
    }

    fn window(&self) -> Window {
        let mut out = [Point::ZERO; 16];
        for i in 1..16 {
            out[i] = out[i - 1].plus(self);
        }
        out
    }

    /// The multiple `digit` of a window's, which is read whole.
    fn pick(window: &Window, digit: u64) -> Point {
        let mut out = Point::ZERO;
        for (i, p) in (0u64..).zip(window) {
            // 1 where they are equal: only then is the difference less 1 below 0.
            let is = std::hint::black_box((i ^ digit).wrapping_sub(1) >> 63);
            out = Point {
                x: select(is, p.x, out.x),
                y: select(is, p.y, out.y),
                z: select(is, p.z, out.z),
            };
        }
        out
    }

    /// `scalar` times the point.
    fn times(&self, scalar: Limbs) -> Point {
        let window = self.window();
        let mut out = Point::ZERO;
        for digit in digits(scalar).rev() {
            for _ in 0..4 {
                out = out.plus(&out);
            }
            out = out.plus(&Point::pick(&window, digit));
        }
        out
    }

    /// `scalar` times the base point: from the multiples 0 to 15 of each of its multiples by a
    /// power of 16, with no doubling.
    fn times_base(scalar: Limbs) -> Point {
        static TABLE: OnceLock<Vec<Window>> = OnceLock::new();
        let table = TABLE.get_or_init(|| {
            let mut base = BASE;
            let mut window = || {
                let window = base.window();
                base = window[15].plus(&base);
                window
            };
            (0..64).map(|_| window()).collect()
        });
        let all = table.iter().zip(digits(scalar));
        all.fold(Point::ZERO, |sum, (window, digit)| {
            sum.plus(&Point::pick(window, digit))
        })
    }

    /// Its coordinates, not in Montgomery form; `None` at infinity.
    fn affine(&self) -> Option<(Limbs, Limbs)> {
        if self.z == [0; 4] {
            return None;
        }
        let z = P.invert(self.z);
        Some((P.leave(P.mul(self.x, z)), P.leave(P.mul(self.y, z))))
    }

    /// The point with these coordinates, if it is on the curve.
    fn at(x: [u8; 32], y: [u8; 32]) -> Option<Point> {
        let (x, y) = (read(x), read(y));
        let fits = |v| less(v, P.prime).1 == 1;
        let (px, py) = (P.enter(x), P.enter(y));
        let cube = P.mul(P.mul(px, px), px);
        let three = P.add(P.add(px, px), px);
        let on = P.mul(py, py) == P.add(P.sub(cube, three), B);
        (fits(x) && fits(y) && on).then_some(Point {
            x: px,
            y: py,
            z: P.one,
        })
    }
}

/// The digits of `v` to the base 16, the lowest first.
fn digits(v: Limbs) -> impl DoubleEndedIterator<Item = u64> {
    (0..64).map(move |i| v[i / 16] >> (4 * (i % 16)) & 0xf)
}

/// A `SubjectPublicKeyInfo` of the curve up to the coordinates (RFC 5480 §2): the algorithm
/// `id-ecPublicKey` with `secp256r1`, and a bit string that begins with 4, for a point with
/// both.
const SPKI: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// A key to check signatures with.
#[derive(Clone, Copy)]
pub struct PublicKey {
    point: Point,
    octets: [u8; 64],
}

impl PublicKey {
    /// The key in the `SubjectPublicKeyInfo` `der`; `None` if it is none of the curve.
    #[must_use]
    pub fn from_spki(der: &[u8]) -> Option<PublicKey> {
        let octets: [u8; 64] = der.strip_prefix(&SPKI)?.try_into().ok()?;
        let (x, y) = octets.split_first_chunk::<32>()?;
        Some(PublicKey {
            point: Point::at(*x, y.try_into().ok()?)?,
            octets,
        })
    }

    fn of(point: Point) -> Option<PublicKey> {
        let (x, y) = point.affine()?;
        let mut octets = [0; 64];
        octets[..32].copy_from_slice(&write(x));
        octets[32..].copy_from_slice(&write(y));
        Some(PublicKey { point, octets })
    }

    /// Its `SubjectPublicKeyInfo`.
    #[must_use]
    pub fn spki(&self) -> Vec<u8> {
        [&SPKI[..], &self.octets].concat()
    }

    /// What certificates name it by: the SHA-1 of the bit string (RFC 5280 §4.2.1.2 (1), RFC
    /// 6487 §4.8.2).
    #[must_use]
    pub fn identifier(&self) -> [u8; 20] {
        let digest = Hash::Sha1.digest(&[&[4], &self.octets]);
        // invariant: SHA-1 has 20 octets.
        digest.as_bytes().try_into().unwrap_or([0; 20])
    }

    /// Whether `signature`, a DER `ECDSA-Sig-Value` (RFC 3279 §2.2.3), is one of `parts`, one
    /// after the other, with the key.
    #[must_use]
    pub fn verifies(&self, parts: &[&[u8]], signature: &[u8]) -> bool {
        let Some((r, s)) = signature_parts(signature) else {
            return false;
        };
        let hash = hashed(parts);
        let inverse = N.invert(N.enter(s));
        // Leaving once undoes the form of both factors but one.
        let by = |v| N.leave(N.mul(N.enter(v), inverse));
        let sum = Point::times_base(by(hash)).plus(&self.point.times(by(r)));
        sum.affine().is_some_and(|(x, _)| N.leave(N.enter(x)) == r)
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &PublicKey) -> bool {
        self.octets == other.octets
    }
}

impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey(")?;
        self.identifier()
            .iter()
            .try_for_each(|b| write!(f, "{b:02x}"))?;
        write!(f, ")")
    }
}

/// The SHA-256 of `parts` as a number.
fn hashed(parts: &[&[u8]]) -> Limbs {
    let digest = Hash::Sha256.digest(parts);
    // invariant: SHA-256 has 32 octets.
    read(digest.as_bytes().try_into().unwrap_or([0; 32]))
}

/// Whether `v` is from 1 to the number of points less 1.
fn is_scalar(v: Limbs) -> bool {
    v != [0; 4] && less(v, N.prime).1 == 1
}

/// The two numbers of a signature: a sequence of two integers, each as short as it can be.
fn signature_parts(der: &[u8]) -> Option<(Limbs, Limbs)> {
    fn element(der: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        let (head, rest) = der.split_first_chunk::<2>()?;
        // No longer length is needed.
        (head[0] == tag && head[1] < 0x80).then_some(())?;
        rest.split_at_checked(head[1].into())
    }
    fn integer(der: &[u8]) -> Option<(Limbs, &[u8])> {
        let (value, rest) = element(der, 2)?;
        let digits = match value {
            [0, next, ..] if *next >= 0x80 => &value[1..],
            [0 | 0x80..=0xff, ..] | [] => return None,
            _ => value,
        };
        let mut out = [0; 32];
        out.get_mut(32usize.checked_sub(digits.len())?..)?
            .copy_from_slice(digits);
        Some((read(out), rest)).filter(|(v, _)| is_scalar(*v))
    }
    let (both, []) = element(der, 0x30)? else {
        return None;
    };
    let (r, rest) = integer(both)?;
    let (s, []) = integer(rest)? else {
        return None;
    };
    Some((r, s))
}

/// The reverse of [`signature_parts`].
fn signature_of(r: Limbs, s: Limbs) -> Vec<u8> {
    let integer = |v| {
        let octets = write(v);
        let zeros = octets.iter().take_while(|o| **o == 0).count().min(31);
        let digits = &octets[zeros..];
        let sign: &[u8] = if digits[0] >= 0x80 { &[0] } else { &[] };
        // invariant: 33 octets at most.
        let len = u8::try_from(sign.len() + digits.len()).unwrap_or(0);
        [&[2, len], sign, digits].concat()
    };
    let both = [integer(r), integer(s)].concat();
    // invariant: 70 octets at most.
    let len = u8::try_from(both.len()).unwrap_or(0);
    [&[0x30, len][..], &both].concat()
}

/// A key to sign with.
#[derive(Clone)]
pub struct SigningKey {
    scalar: Limbs,
    public: PublicKey,
}

impl fmt::Debug for SigningKey {
    /// Of which public key it is, and no more.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey(of {:?})", self.public)
    }
}

impl SigningKey {
    /// The key that is this number; `None` if it is 0 or too large.
    #[must_use]
    pub fn new(octets: [u8; 32]) -> Option<SigningKey> {
        let scalar = read(octets);
        if !is_scalar(scalar) {
            return None;
        }
        Some(SigningKey {
            scalar,
            public: PublicKey::of(Point::times_base(scalar))?,
        })
    }

    /// The key in `text`, PEM as `openssl ecparam -genkey` and `openssl genpkey` write it: an
    /// `ECPrivateKey` (RFC 5915 §3), by itself or in a `PrivateKeyInfo` (RFC 5208 §5).
    #[must_use]
    pub fn from_pem(text: &str) -> Option<SigningKey> {
        let after = |s: &str, mark: &str| s.split_once(mark).map(|(_, rest)| rest.to_owned());
        let body = after(text, "-----BEGIN EC PRIVATE KEY-----")
            .or_else(|| after(text, "-----BEGIN PRIVATE KEY-----"))?;
        let der = base64(body.split_once("-----END")?.0)?;
        // `ecPrivkeyVer1`, then the key, an octet string of 32.
        let start = [2, 1, 1, 4, 32];
        let at = der.windows(5).position(|w| w == start)? + 5;
        // The curve is told of one way or the other, or the public key is, or none of it.
        SigningKey::new(der.get(at..at + 32)?.try_into().ok()?)
    }

    /// The key that checks its signatures.
    #[must_use]
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The signature of `parts`, one after the other, a DER `ECDSA-Sig-Value`.
    #[must_use]
    pub fn sign(&self, parts: &[&[u8]]) -> Vec<u8> {
        let hash = hashed(parts);
        for nonce in Nonces::new(self.scalar, hash) {
            if let Some((r, s)) = self.sign_with(nonce, hash) {
                return signature_of(r, s);
            }
        }
        unreachable!("invariant: there are always more")
    }

    /// The signature of `hash` with the number `nonce`; `None` where that gives none, which is
    /// for one in 2^255.
    fn sign_with(&self, nonce: Limbs, hash: Limbs) -> Option<(Limbs, Limbs)> {
        let (x, _) = Point::times_base(nonce).affine()?;
        let r = N.enter(x);
        let product = N.mul(r, N.enter(self.scalar));
        let sum = N.add(N.enter(hash), product);
        let s = N.leave(N.mul(N.invert(N.enter(nonce)), sum));
        let r = N.leave(r);
        (r != [0; 4] && s != [0; 4]).then_some((r, s))
    }
}

/// The numbers for signatures of one hash with one key (RFC 6979 §3.2), in the order they are
/// to be tried.
struct Nonces {
    key: [u8; 32],
    value: [u8; 32],
    begun: bool,
}

impl Nonces {
    fn new(scalar: Limbs, hash: Limbs) -> Nonces {
        let mut out = Nonces {
            key: [0; 32],
            value: [1; 32],
            begun: false,
        };
        // §2.3.4, `bits2octets`: the hash modulo the number of points.
        let hash = write(N.leave(N.enter(hash)));
        let scalar = write(scalar);
        for step in [0, 1] {
            out.key = out.mac(&[&out.value, &[step], &scalar, &hash]);
            out.value = out.mac(&[&out.value]);
        }
        out
    }

    fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let digest = Hash::Sha256.hmac(&self.key, parts);
        // invariant: SHA-256 has 32 octets.
        digest.as_bytes().try_into().unwrap_or([0; 32])
    }
}

impl Iterator for Nonces {
    type Item = Limbs;

    fn next(&mut self) -> Option<Limbs> {
        loop {
            if std::mem::replace(&mut self.begun, true) {
                self.key = self.mac(&[&self.value, &[0]]);
                self.value = self.mac(&[&self.value]);
            }
            self.value = self.mac(&[&self.value]);
            let nonce = read(self.value);
            if is_scalar(nonce) {
                return Some(nonce);
            }
        }
    }
}

/// The octets of `text`, base 64 (RFC 4648 §4) with white space in it.
#[must_use]
pub fn base64(text: &str) -> Option<Vec<u8>> {
    let (mut out, mut bits, mut n) = (Vec::new(), 0u32, 0);
    let mut chars = text.chars().filter(|c| !c.is_whitespace());
    for c in chars.by_ref() {
        let digit = match c {
            'A'..='Z' => u32::from(c) - 65,
            'a'..='z' => u32::from(c) - 97 + 26,
            '0'..='9' => u32::from(c) - 48 + 52,
            '+' => 62,
            '/' => 63,
            '=' => break,
            _ => return None,
        };
        bits = bits << 6 | digit;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push(u8::try_from(bits >> n & 0xff).ok()?);
        }
    }
    chars.all(|c| c == '=').then_some(out)
}

// Not under Miri, which has nothing to find in arithmetic and takes minutes for a signature.
#[cfg(all(test, not(miri)))]
mod tests;
