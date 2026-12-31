//! Connection reader thread: frames and decodes messages from one TCP
//! connection and has the peer deal with them ([`crate::seat`]).
//!
//! Implements: RFC 4271 §4.1 framing via `bgpfc-wire`; RFC 8654 §4 (the
//! message size limit follows the Extended Message capability of our OPEN, which
//! the peer thread says as it sends that).
//!
//! UPDATEs come many at a time. Those that one read of the socket brought are dealt with
//! together: a system call and a thread to wake for each would take longer than what is done
//! with it. How much is read at once follows what there is: most
//! connections have nothing to say most of the time, and there may be thousands.

use std::io::{ErrorKind, Read};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};

use bgpfc_wire::error::DecodeError;
use bgpfc_wire::header::{HEADER_LEN, Header, MessageType};
use bgpfc_wire::notification::NotificationMessage;
use bgpfc_wire::open::OpenMessage;

use crate::messages::{Bodies, ConnId, Inbound, PeerInput};

/// Octets read at once at the least.
const READ_LEAST: usize = 1 << 12;

/// And at the most: a hundred UPDATEs or so.
const READ_MOST: usize = 1 << 14;

/// Reads one after the other that [`READ_LEAST`] was enough for, before a larger buffer goes.
const SMALL_READS: u32 = 16;

/// Read messages from `stream` until it closes or a message cannot be
/// framed, telling `hear` each outcome, and whether there is likely more to read already. Runs on its own thread; returns
/// when the connection ends or nobody hears it.
pub(crate) fn run(
    stream: TcpStream,
    conn: ConnId,
    extended: &AtomicBool,
    hear: &dyn Fn(PeerInput, bool) -> bool,
) {
    let mut stream = Buffered::new(stream);
    let mut header = [0u8; HEADER_LEN];
    let mut body = Vec::new();
    let mut updates = Bodies::default();
    loop {
        // What there is goes on before there may be a wait for more.
        if !updates.is_empty() && !has_message(stream.buffer()) {
            let bodies = std::mem::take(&mut updates);
            if !hear(
                PeerInput::UpdatesReceived { conn, bodies },
                stream.had_much(),
            ) {
                return;
            }
        }
        if stream.read_exact(&mut header).is_err() {
            hear(PeerInput::Closed { conn }, false);
            return;
        }
        #[cfg(feature = "profiling")]
        bgpfc_prof::metrics::BYTES_RECEIVED.add(HEADER_LEN);
        let message = match Header::decode(&header, extended.load(Ordering::Relaxed)) {
            Ok(h) => {
                body.resize(h.body_len(), 0);
                if stream.read_exact(&mut body).is_err() {
                    hear(PeerInput::Closed { conn }, false);
                    return;
                }
                #[cfg(feature = "profiling")]
                bgpfc_prof::metrics::BYTES_RECEIVED.add(body.len());
                if h.kind == MessageType::Update {
                    updates.push(&body);
                    continue;
                }
                decode(h.kind, &body)
            }
            Err(e) => Err(e),
        };
        let fatal = message.is_err();
        if !updates.is_empty() {
            let bodies = std::mem::take(&mut updates);
            if !hear(
                PeerInput::UpdatesReceived { conn, bodies },
                stream.had_much(),
            ) {
                return;
            }
        }
        if !hear(PeerInput::Message { conn, message }, false) {
            return;
        }
        if fatal {
            // The peer has sent the NOTIFICATION and closed; nothing
            // after a framing error can be trusted (RFC 4271 §6.1).
            return;
        }
    }
}

/// What was read from a connection and not looked at yet. As [`std::io::BufReader`], but
/// that its room grows while reads fill it, and goes again once they are small.
struct Buffered<R> {
    from: R,
    room: Box<[u8]>,
    /// Where in `room` it begins.
    at: usize,
    /// And ends.
    end: usize,
    /// Reads since one that [`READ_LEAST`] was too little for.
    small: u32,
}

impl<R: Read> Buffered<R> {
    fn new(from: R) -> Buffered<R> {
        Buffered {
            from,
            room: vec![0; READ_LEAST].into(),
            at: 0,
            end: 0,
            small: 0,
        }
    }

    fn buffer(&self) -> &[u8] {
        // invariant: `fill` and `read_exact` keep `at <= end <= room.len()`.
        &self.room[self.at..self.end]
    }

    /// Whether the last read brought as much as a neighbor sends that has a table to send.
    fn had_much(&self) -> bool {
        self.end >= READ_LEAST
    }

    /// Fill all of `to`, or fail.
    fn read_exact(&mut self, mut to: &mut [u8]) -> std::io::Result<()> {
        while !to.is_empty() {
            if self.at == self.end {
                // What is longer than the room goes where it belongs at once.
                if to.len() >= self.room.len() {
                    return self.from.read_exact(to);
                }
                self.fill()?;
            }
            let there = self.buffer();
            let n = there.len().min(to.len());
            let (now, later) = to.split_at_mut(n);
            now.copy_from_slice(&there[..n]);
            self.at += n;
            to = later;
        }
        Ok(())
    }

    /// Read once, when everything read before was looked at.
    fn fill(&mut self) -> std::io::Result<()> {
        if self.end == self.room.len() && self.end < READ_MOST {
            self.room = vec![0; 2 * self.end].into();
        } else if self.small >= SMALL_READS && self.room.len() > READ_LEAST {
            self.room = vec![0; READ_LEAST].into();
        }
        (self.at, self.end) = (0, 0);
        self.end = loop {
            match self.from.read(&mut self.room) {
                Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
                Ok(n) => break n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        };
        self.small = if self.end < READ_LEAST {
            self.small.saturating_add(1)
        } else {
            0
        };
        Ok(())
    }
}

/// Whether `octets` begin with a whole message, by the length it says it has.
fn has_message(octets: &[u8]) -> bool {
    let length = octets.get(HEADER_LEN - 3..HEADER_LEN - 1);
    let length = length.and_then(|l| Some(u16::from_be_bytes(l.try_into().ok()?)));
    length.is_some_and(|l| octets.len() >= usize::from(l).max(HEADER_LEN))
}

/// Decode a body into the typed message its header announced. UPDATEs and
/// ROUTE-REFRESHes are left raw for the peer thread, which has the session
/// context their errors depend on (RFC 7606, RFC 7313 §5).
fn decode(kind: MessageType, body: &[u8]) -> Result<Inbound, DecodeError> {
    Ok(match kind {
        MessageType::Open => Inbound::Open(OpenMessage::decode(body)?, body.to_vec()),
        MessageType::Update => Inbound::Update(body.to_vec()),
        MessageType::Notification => {
            // The header's 21-octet minimum guarantees two octets.
            NotificationMessage::decode(body).map_or(Inbound::Keepalive, Inbound::Notification)
        }
        MessageType::Keepalive => Inbound::Keepalive,
        MessageType::RouteRefresh => Inbound::RouteRefresh(body.to_vec()),
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Gives what it has in reads of these sizes at the most, over and over.
    struct Pieces {
        octets: Vec<u8>,
        at: usize,
        sizes: Vec<usize>,
        reads: usize,
    }

    impl Read for Pieces {
        fn read(&mut self, to: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            if self.reads.is_multiple_of(7) {
                return Err(ErrorKind::Interrupted.into());
            }
            let left = &self.octets[self.at..];
            let n = self.sizes[self.reads % self.sizes.len()].min(left.len());
            let n = n.min(to.len());
            to[..n].copy_from_slice(&left[..n]);
            self.at += n;
            Ok(n)
        }
    }

    fn pieces(length: usize, sizes: Vec<usize>) -> Pieces {
        Pieces {
            octets: (0..length)
                .map(|i| u8::try_from(i % 251).unwrap())
                .collect(),
            at: 0,
            sizes,
            reads: 0,
        }
    }

    proptest! {
        /// However the connection gives them, and in whatever pieces they are asked for: the
        /// octets are those that were sent, and then there is an end.
        #[test]
        fn octets_come_as_they_were_sent(
            sizes in prop::collection::vec(1usize..40_000, 1..8),
            asked in prop::collection::vec(prop_oneof![0usize..300, 0usize..70_000], 1..40),
        ) {
            let length = asked.iter().sum();
            let mut stream = Buffered::new(pieces(length, sizes));
            let sent = pieces(length, vec![1]).octets;
            let mut at = 0;
            for n in asked {
                let mut got = vec![0; n];
                stream.read_exact(&mut got).unwrap();
                prop_assert!(got == sent[at..at + n]);
                at += n;
                prop_assert!(sent[at..].starts_with(stream.buffer()));
                prop_assert!((READ_LEAST..=READ_MOST).contains(&stream.room.len()));
            }
            prop_assert!(stream.read_exact(&mut [0]).is_err());
        }
    }

    /// The room grows while there is more than fits, and goes once there is little.
    #[test]
    fn the_room_follows_what_there_is() {
        let mut stream = Buffered::new(pieces(1 << 20, vec![usize::MAX]));
        let mut some = [0; 100];
        assert_eq!(stream.room.len(), READ_LEAST);
        for _ in 0..500 {
            stream.read_exact(&mut some).unwrap();
        }
        assert_eq!(stream.room.len(), READ_MOST);
        stream.from.sizes = vec![100];
        for _ in 0..500 {
            stream.read_exact(&mut some).unwrap();
        }
        assert_eq!(stream.room.len(), READ_LEAST);
    }
}
