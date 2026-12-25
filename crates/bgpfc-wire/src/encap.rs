//! What a packet to a route's destination is put into on its way to the next hop.
//!
//! Implements: RFC 3032 §2.1 (a stack of MPLS labels, the last marked as such), RFC 8986
//! §5.1 with one segment (an IPv6 header to an `SRv6` SID).

use std::fmt;
use std::net::Ipv6Addr;

use crate::vpn::Label;

/// The most labels of a [`Stack`]: more than routes with a label of their own over the label
/// path of an IGP have.
pub const MAX_LABELS: usize = 6;

/// Labels for one packet, the outermost first. No label is implicit null, which stands for
/// none (RFC 3032 §2.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stack(
    /// The labels one after the other, 20 bits each, then how many there are in the last
    /// octet. The kernel's routes are kept with one each, so it is small, and of octets, which
    /// need no room around them.
    [u8; 16],
);

const _: () = assert!(MAX_LABELS * 20 + 8 == 128);

impl Stack {
    /// `labels`, the outermost first; `None` if there are more than [`MAX_LABELS`].
    #[must_use]
    pub fn new(labels: &[Label]) -> Option<Stack> {
        let (mut bits, mut len) = (0, 0);
        for label in labels.iter().filter(|l| **l != Label::IMPLICIT_NULL) {
            if len == MAX_LABELS {
                return None;
            }
            len += 1;
            bits |= u128::from(label.to_u32()) << (128 - 20 * len);
        }
        // invariant: at most `MAX_LABELS`.
        Some(Stack((bits | len as u128).to_be_bytes()))
    }

    /// The labels, the outermost first.
    pub fn iter(&self) -> impl Iterator<Item = Label> + '_ {
        let bits = u128::from_be_bytes(self.0);
        // invariant: 20 bits are a label.
        (1..=self.len())
            .filter_map(move |n| Label::new(u32::try_from(bits >> (128 - 20 * n) & 0xf_ffff).ok()?))
    }

    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0[15].into()
    }

    /// Whether it has none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0[15] == 0
    }

    /// `outer` around these; `None` if they are too many.
    #[must_use]
    pub fn within(&self, outer: &Stack) -> Option<Stack> {
        Stack::new(&outer.iter().chain(self.iter()).collect::<Vec<_>>())
    }

    /// As a packet has them (RFC 3032 §2.1), with a class and a TTL of 0, which is how the
    /// kernel is told of them.
    #[must_use]
    pub fn octets(&self) -> Vec<u8> {
        let last = self.len().saturating_sub(1);
        let entry =
            |(i, l): (usize, Label)| (l.to_u32() << 12 | u32::from(i == last) << 8).to_be_bytes();
        self.iter().enumerate().flat_map(entry).collect()
    }

    /// The labels of `octets`, as [`Stack::octets`] writes them; `None` if they are none or too
    /// many.
    #[must_use]
    pub fn read(octets: &[u8]) -> Option<Stack> {
        let (entries, rest) = octets.as_chunks::<4>();
        let labels: Option<Vec<Label>> = (entries.iter())
            .map(|e| Label::new(u32::from_be_bytes(*e) >> 12))
            .collect();
        Stack::new(&labels?).filter(|_| rest.is_empty())
    }
}

impl fmt::Display for Stack {
    /// `100`, `100/200`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, label) in self.iter().enumerate() {
            write!(f, "{}{label}", if i == 0 { "" } else { "/" })?;
        }
        Ok(())
    }
}

/// What a packet is put into.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Encap {
    /// Nothing.
    #[default]
    None,
    /// MPLS, with these labels. None of them is not nothing: the next hop gave a label for the
    /// destination, but wants to see none.
    Mpls(Stack),
    /// IPv6, to this SID.
    Srv6(Ipv6Addr),
}

impl Encap {
    /// What the NLRI of a route to an IP prefix has besides: the labels of RFC 8277 §2.2,
    /// three octets each, or a SID.
    #[must_use]
    pub fn read(rest: &[u8]) -> Encap {
        if rest.is_empty() {
            return Encap::None;
        }
        if let Ok(sid) = <[u8; 16]>::try_from(rest) {
            return Encap::Srv6(sid.into());
        }
        let labels: Vec<Label> = (rest.as_chunks::<3>().0.iter())
            .map(|l| Label::from_octets(*l))
            .collect();
        Stack::new(&labels).map_or(Encap::None, Encap::Mpls)
    }

    /// Whether packets go as they are.
    #[must_use]
    pub const fn is_nothing(&self) -> bool {
        match self {
            Encap::None => true,
            Encap::Mpls(stack) => stack.is_empty(),
            Encap::Srv6(_) => false,
        }
    }
}

impl fmt::Display for Encap {
    /// `label 100/200`, `sid 2001:db8::1`, or nothing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Encap::None => Ok(()),
            Encap::Mpls(stack) if stack.is_empty() => f.write_str("label implicit-null"),
            Encap::Mpls(stack) => write!(f, "label {stack}"),
            Encap::Srv6(sid) => write!(f, "sid {sid}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn label(n: u32) -> Label {
        Label::new(n).unwrap()
    }

    #[test]
    fn a_stack_is_as_in_rfc_3032() {
        let stack = Stack::new(&[label(17), label(100)]).unwrap();
        assert_eq!(stack.octets(), [0, 1, 0x10, 0, 0, 6, 0x41, 0]);
        assert_eq!(Stack::read(&stack.octets()), Some(stack));
        assert_eq!(stack.to_string(), "17/100");
        assert_eq!(Stack::read(&[0; 3]), None);
        let outer = Stack::new(&[label(16)]).unwrap();
        assert_eq!(stack.within(&outer).unwrap().to_string(), "16/17/100");
        assert_eq!(Stack::new(&[label(16); MAX_LABELS + 1]), None);
        assert!(Stack::new(&[Label::IMPLICIT_NULL]).unwrap().is_empty());
    }

    #[test]
    fn an_nlri_says_a_label_or_a_sid() {
        let two = [label(16).octets(), label(17).octets()].concat();
        for (rest, text, nothing) in [
            (&[][..], "", true),
            (&label(100).octets(), "label 100", false),
            (&two, "label 16/17", false),
            (&Label::IMPLICIT_NULL.octets(), "label implicit-null", true),
            (
                &[0x20; 16],
                "sid 2020:2020:2020:2020:2020:2020:2020:2020",
                false,
            ),
        ] {
            let encap = Encap::read(rest);
            assert_eq!(
                (encap.to_string().as_str(), encap.is_nothing()),
                (text, nothing)
            );
        }
    }
}
