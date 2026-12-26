//! What the RIB thread hands the peer threads to write: UPDATEs for one peer, or for
//! many at once, which share the octets.
//!
//! Peers of a group are sent the same but for the routes that came from them
//! (`bgpfc-rib`, `groups.rs`). What several inputs make for them is put together in
//! one buffer, with what is not for one of them, or for one of them alone, noted
//! beside it. A peer thread writes the buffer, most often whole.

use std::net::IpAddr;
use std::ops::Range;
use std::sync::Arc;

/// Framed UPDATEs for the peer whose thread gets it, in order.
#[derive(Clone, Debug)]
pub(crate) enum Sending {
    /// For it alone, a message each.
    Own(Vec<Vec<u8>>),
    /// For others too.
    Shared(Arc<Shared>),
}

impl Sending {
    /// How much of the outbox it takes up.
    pub(crate) fn octets(&self) -> usize {
        match self {
            Sending::Own(messages) => messages.iter().map(Vec::len).sum(),
            Sending::Shared(s) => s.octets.len(),
        }
    }
}

/// Framed UPDATEs for several peers.
#[derive(Debug, Default)]
pub(crate) struct Shared {
    octets: Vec<u8>,
    messages: usize,
    /// In the order of `octets`.
    cuts: Vec<Cut>,
}

/// Where what one peer is sent differs.
#[derive(Debug)]
struct Cut {
    peer: IpAddr,
    /// What is not for it.
    not: Range<usize>,
    /// What it is sent there instead.
    own: Vec<u8>,
    /// Messages in the one and in the other.
    messages: (usize, usize),
}

impl Shared {
    /// How long it is.
    pub(crate) fn len(&self) -> usize {
        self.octets.len()
    }

    /// Add `messages` for all but `but`.
    pub(crate) fn add(&mut self, messages: &[Vec<u8>], but: Option<IpAddr>) {
        let from = self.octets.len();
        for m in messages {
            self.octets.extend_from_slice(m);
        }
        self.messages += messages.len();
        let Some(peer) = but else {
            return;
        };
        let to = self.octets.len();
        // Most often one input after the other is from the same peer.
        match self.cuts.iter_mut().rev().find(|c| c.peer == peer) {
            Some(c) if c.not.end == from && c.own.is_empty() => {
                c.not.end = to;
                c.messages.0 += messages.len();
            }
            _ => self.cuts.push(Cut {
                peer,
                not: from..to,
                own: Vec::new(),
                messages: (messages.len(), 0),
            }),
        }
    }

    /// Add `messages` for `peer` alone.
    pub(crate) fn add_for(&mut self, peer: IpAddr, messages: &[Vec<u8>]) {
        let at = self.octets.len();
        let last = self.cuts.iter_mut().rev().find(|c| c.peer == peer);
        let c = match last {
            Some(c) if c.not.end == at => c,
            _ => {
                self.cuts.push(Cut {
                    peer,
                    not: at..at,
                    own: Vec::new(),
                    messages: (0, 0),
                });
                // invariant: just pushed.
                self.cuts.last_mut().unwrap()
            }
        };
        c.own.extend(messages.iter().flatten());
        c.messages.1 += messages.len();
    }

    /// What `peer` is sent, in pieces, none of them empty.
    pub(crate) fn pieces(&self, peer: IpAddr) -> impl Iterator<Item = &[u8]> {
        let mut at = 0;
        let cuts = self.cuts.iter().filter(move |c| c.peer == peer);
        // The end is a cut of nothing.
        let end = self.octets.len();
        cuts.map(|c| (c.not.clone(), &c.own[..]))
            .chain(std::iter::once((end..end, &[][..])))
            .flat_map(move |(not, own)| {
                // invariant: cuts are in order, within the octets.
                let before = &self.octets[at..not.start];
                at = not.end;
                [before, own]
            })
            .filter(|piece| !piece.is_empty())
    }

    /// How many messages those are.
    #[cfg(any(test, feature = "profiling"))]
    pub(crate) fn messages(&self, peer: IpAddr) -> usize {
        (self.cuts.iter().filter(|c| c.peer == peer)).fold(self.messages, |n, c| {
            // invariant: what is cut out is among them.
            n - c.messages.0 + c.messages.1
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn addr(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    proptest! {
        /// Each of three peers gets what it would if it had a buffer of its own.
        #[test]
        fn each_peer_is_sent_its_own_in_order(
            steps in prop::collection::vec((0u8..4, any::<bool>(), 0usize..3), 0..40),
        ) {
            let mut shared = Shared::default();
            let mut model = vec![Vec::<Vec<u8>>::new(); 3];
            for (i, (peer, own, n)) in steps.into_iter().enumerate() {
                let messages: Vec<Vec<u8>> =
                    (0..n).map(|k| vec![u8::try_from(i).unwrap(); k + 1]).collect();
                if own && peer < 3 {
                    shared.add_for(addr(peer), &messages);
                    model[usize::from(peer)].extend(messages);
                } else {
                    shared.add(&messages, (peer < 3).then(|| addr(peer)));
                    for (p, m) in model.iter_mut().enumerate() {
                        if p != usize::from(peer) {
                            m.extend(messages.iter().cloned());
                        }
                    }
                }
            }
            for (p, m) in model.iter().enumerate() {
                let to = addr(u8::try_from(p).unwrap());
                prop_assert_eq!(shared.pieces(to).collect::<Vec<_>>().concat(), m.concat());
                prop_assert!(shared.pieces(to).all(|p| !p.is_empty()));
                prop_assert_eq!(shared.messages(to), m.len());
            }
        }
    }
}
