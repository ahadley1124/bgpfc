//! Who may take part: the Authentication Information of PDUs.
//!
//! Implements: RFC 1142 §9.5 (code 10, type 1); RFC 5304 §2 (HMAC-MD5); RFC 5310 §3
//! (HMAC-SHA).

use bgpfc_crypto::Hash;
use bgpfc_igp::pad;
pub use bgpfc_igp::{Key, Refused};
use bgpfc_wire::reader::Reader;

use crate::pdu::{Frame, Kind, still};
use crate::tlv::{self, AUTH};

/// How PDUs are authenticated.
#[derive(Clone, Default, PartialEq, Eq)]
pub enum Auth {
    /// They are not.
    #[default]
    None,
    /// By octets that all can read, 254 at most.
    Password(Vec<u8>),
    /// By digests. The first key signs, and all of them are taken.
    Keys(Vec<Key>),
}

impl std::fmt::Debug for Auth {
    /// Without the secrets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Auth::None => f.write_str("none"),
            Auth::Password(_) => f.write_str("password"),
            Auth::Keys(keys) => f.debug_list().entries(keys).finish(),
        }
    }
}

/// The Authentication Types of a password, of RFC 5310 and of RFC 5304.
const PASSWORD: u8 = 1;
const GENERIC: u8 = 3;
const HMAC_MD5: u8 = 54;

/// What fills the place of the digest while it is worked out: "with the Authentication
/// Value field ... set to zero" (RFC 5304 §2), or "with the value Apad" (RFC 5310 §3.3
/// (2)).
fn blank(hash: Hash) -> Vec<u8> {
    if hash == Hash::Md5 {
        vec![0; hash.len()]
    } else {
        pad(hash.len())
    }
}

/// The digest of a whole PDU, whose own place is blank.
fn digest(key: &Key, kind: Kind, pdu: &[u8]) -> bgpfc_crypto::Digest {
    let lsp;
    let pdu = if matches!(kind, Kind::Lsp(_)) {
        lsp = still(pdu);
        &lsp[..]
    } else {
        pdu
    };
    if key.hash == Hash::Md5 {
        key.hash.hmac(&key.secret, &[pdu])
    } else {
        key.hash.hmac(&key.sized(&[]), &[pdu])
    }
}

/// Where the digest is in the value of TLV [`AUTH`]: after the type, and the Key ID if it
/// has one.
fn skip(hash: Hash) -> usize {
    if hash == Hash::Md5 { 1 } else { 3 }
}

impl Auth {
    /// Whether nothing is asked of a PDU.
    #[must_use]
    pub fn is_none(&self) -> bool {
        matches!(self, Auth::None)
    }

    /// Append the TLV that `pdu` needs, which goes before all others, with nothing in
    /// the place of the digest.
    pub(crate) fn begin(&self, pdu: &mut Vec<u8>) {
        match self {
            Auth::None => {}
            Auth::Password(p) => tlv::push(pdu, AUTH, &[&[PASSWORD], &p[..]].concat()),
            Auth::Keys(keys) => {
                let Some(key) = keys.first() else {
                    return;
                };
                let mut value = vec![HMAC_MD5];
                if key.hash != Hash::Md5 {
                    value = vec![GENERIC];
                    value.extend(key.id.to_be_bytes());
                }
                value.extend(blank(key.hash));
                tlv::push(pdu, AUTH, &value);
            }
        }
    }

    /// Octets that [`Auth::begin`] appends.
    pub(crate) fn len(&self) -> usize {
        let mut out = Vec::new();
        self.begin(&mut out);
        out.len()
    }

    /// Fill in the digest of `pdu`, which is whole but for that, after what
    /// [`Auth::begin`] put behind the header.
    pub(crate) fn sign(&self, kind: Kind, pdu: &mut [u8]) {
        let Auth::Keys(keys) = self else {
            return;
        };
        let Some(key) = keys.first() else {
            return;
        };
        let digest = digest(key, kind, pdu);
        let at = kind.header() + 2 + skip(key.hash);
        crate::pdu::put(pdu, at..at + key.hash.len(), digest.as_bytes());
    }

    /// Whether `frame` is authentic.
    ///
    /// # Errors
    /// It is not, for this reason.
    pub fn verify(&self, frame: &Frame<'_>) -> Result<(), Refused> {
        let value = frame.tlvs.of(AUTH).next();
        match self {
            Auth::None => Ok(()),
            Auth::Password(ours) => match value.and_then(|v| v.split_first()) {
                Some((&PASSWORD, theirs)) if theirs == ours => Ok(()),
                Some((&PASSWORD, _)) => Err(Refused::Digest),
                _ => Err(Refused::Type),
            },
            Auth::Keys(keys) => verify(keys, frame, value.ok_or(Refused::Type)?),
        }
    }
}

/// Whether one of `keys` made the digest in `value`, which is of `frame`.
fn verify(keys: &[Key], frame: &Frame<'_>, value: &[u8]) -> Result<(), Refused> {
    let mut r = Reader::new(value);
    let id = match r.u8() {
        Ok(HMAC_MD5) => None,
        Ok(GENERIC) => Some(r.u16().map_err(|_| Refused::Type)?),
        _ => return Err(Refused::Type),
    };
    let theirs = r.rest();
    // `value` is a part of `frame.octets`.
    let at = theirs.as_ptr().addr() - frame.octets.as_ptr().addr();
    let mut why = Refused::Key;
    for key in keys {
        let ours = if key.hash == Hash::Md5 {
            None
        } else {
            Some(key.id)
        };
        if id != ours {
            continue;
        }
        why = Refused::Digest;
        if theirs.len() != key.hash.len() {
            continue;
        }
        let mut pdu = frame.octets.to_vec();
        crate::pdu::put(&mut pdu, at..at + theirs.len(), &blank(key.hash));
        if digest(key, frame.kind, &pdu).matches(theirs) {
            return Ok(());
        }
    }
    Err(why)
}
