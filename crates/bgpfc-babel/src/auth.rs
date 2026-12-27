//! Authentication of packets (RFC 8967): codes of the whole packet and of who it is from and
//! for, made with secrets that all on a link share, and a counter against packets that are sent
//! again by somebody else.

use std::net::Ipv6Addr;
use std::ops::Range;

use bgpfc_crypto::Mac;
use bgpfc_wire::reader::Reader;

use crate::packet::{Sequence, Split, kind, put, seal};

/// Octets of the index that we choose (§7: 8 are enough; as many as there may be).
pub const INDEX: usize = 32;
/// Octets of a nonce of ours.
pub const NONCE: usize = 10;
/// §6.3: "a node MAY ignore a nonce that is of size strictly larger than 192 octets".
const LONGEST_NONCE: usize = 192;

/// A secret, and how codes are made with it.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    /// The algorithm.
    pub mac: Mac,
    /// The secret.
    pub secret: Vec<u8>,
    /// While it signs, in seconds since 1970.
    pub signs: Range<u64>,
    /// While what it has signed is taken.
    pub accepted: Range<u64>,
}

/// Always, for a [`Key`].
pub const EVER: Range<u64> = 0..u64::MAX;

impl std::fmt::Debug for Key {
    /// Without the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key({:?}", self.mac)?;
        for (what, when) in [("signs", &self.signs), ("accepted", &self.accepted)] {
            if *when != EVER {
                write!(f, ", {what} {when:?}")?;
            }
        }
        f.write_str(")")
    }
}

/// How packets of an interface are authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Auth {
    /// Each signs what goes out, and any lets in what comes (§5), while its time is.
    pub keys: Vec<Key>,
    /// What does not pass is let in all the same (§5), while keys come to all on a link.
    pub permissive: bool,
}

/// From which address and port to which a packet goes, which its codes are of too (§4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ends {
    /// The sender.
    pub from: Ipv6Addr,
    /// The port that it sent from.
    pub from_port: u16,
    /// The receiver, or the group.
    pub to: Ipv6Addr,
    /// The port that it is for.
    pub to_port: u16,
}

impl Ends {
    /// The pseudo-header of §4.1.
    fn octets(&self) -> [u8; 36] {
        let mut out = [0; 36];
        out[..16].copy_from_slice(&self.from.octets());
        out[16..18].copy_from_slice(&self.from_port.to_be_bytes());
        out[18..34].copy_from_slice(&self.to.octets());
        out[34..].copy_from_slice(&self.to_port.to_be_bytes());
        out
    }
}

/// What a packet has for the checks of §4.3, from a first look at it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Seen<'a> {
    /// The counter and the index.
    pub(crate) counter: Option<(u32, &'a [u8])>,
    /// The nonce of the last challenge.
    pub(crate) challenge: Option<&'a [u8]>,
    /// The nonces that are said again.
    pub(crate) replies: Vec<&'a [u8]>,
}

impl Auth {
    /// Octets that it adds to a packet at most.
    #[must_use]
    pub fn overhead(&self) -> usize {
        let codes = self.keys.iter().map(|k| 2 + k.mac.len()).sum::<usize>();
        2 + 4 + INDEX + codes
    }

    /// §4.2: put the counter in `packet`, and its codes after it, those of the keys for the time
    /// `wall`. Whether there is any.
    pub(crate) fn sign(
        &self,
        packet: &mut Vec<u8>,
        (counter, index): (u32, &[u8]),
        ends: &Ends,
        wall: u64,
    ) -> bool {
        put(packet, kind::COUNTER, &[&counter.to_be_bytes(), index]);
        seal(packet);
        let head = ends.octets();
        let keys = self.keys.iter().filter(|k| k.signs.contains(&wall));
        let codes: Vec<_> = keys
            .map(|k| k.mac.of(&k.secret, &[&head, packet]))
            .collect();
        for code in &codes {
            put(packet, kind::MAC, &[code.as_bytes()]);
        }
        !codes.is_empty()
    }

    /// §4.3: whether one of the codes after a packet is that of one of the keys for the time `wall`. Each key makes
    /// one code, whatever there is to compare it with.
    pub(crate) fn passes(&self, packet: &Split<'_>, ends: &Ends, wall: u64) -> bool {
        // §4.3: in the trailer alone; anything else there is ignored (RFC 8966 §4.2).
        let codes: Vec<&[u8]> = Sequence::new(packet.trailer)
            .filter(|(kind, ..)| *kind == kind::MAC)
            .filter_map(|(_, _, value)| value.ok())
            .collect();
        if codes.is_empty() {
            return false;
        }
        let head = ends.octets();
        let mut keys = self.keys.iter().filter(|k| k.accepted.contains(&wall));
        keys.any(|k| {
            let code = k.mac.of(&k.secret, &[&head, packet.signed]);
            codes.iter().any(|c| code.matches(c))
        })
    }
}

/// The first look at a packet that passed (§4.3), `to_us` if it was sent to nobody else.
pub(crate) fn preparse(body: &[u8], to_us: bool) -> Seen<'_> {
    let mut seen = Seen::default();
    for (kind, _, value) in Sequence::new(body) {
        let Ok(value) = value else { break };
        match kind {
            // "If multiple PCs are found [...], only the first one is processed".
            kind::COUNTER if seen.counter.is_none() => {
                let mut r = Reader::new(value);
                let counter = r.u32();
                // §6.2: "a node MAY ignore a PC TLV with an index of length strictly larger
                // than 32 octets".
                seen.counter = counter.ok().map(|c| (c, r.rest()));
                seen.counter = seen.counter.filter(|c| c.1.len() <= INDEX);
            }
            // §4.3.1.2: "A challenge sent to a multicast address MUST be silently ignored."
            kind::CHALLENGE_REQUEST if to_us && value.len() <= LONGEST_NONCE => {
                seen.challenge = Some(value);
            }
            kind::CHALLENGE_REPLY => seen.replies.push(value),
            _ => {}
        }
    }
    seen
}
