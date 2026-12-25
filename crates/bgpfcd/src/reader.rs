//! Connection reader thread: frames and decodes messages from one TCP
//! connection and hands them to the peer thread.
//!
//! Implements: RFC 4271 §4.1 framing via `bgpfc-wire`; RFC 8654 §4 (the
//! message size limit follows the negotiated Extended Message flag, which
//! the peer thread flips once the session is up).
//!
//! UPDATEs come many at a time. Those that one read of the socket brought go to the
//! peer thread together: a system call and a thread to wake for each would take
//! longer than what is done with it.

use std::io::{BufReader, Read};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;

use bgpfc_wire::error::DecodeError;
use bgpfc_wire::header::{HEADER_LEN, Header, MessageType};
use bgpfc_wire::notification::NotificationMessage;
use bgpfc_wire::open::OpenMessage;

use crate::messages::{Bodies, ConnId, Inbound, PeerInput};

/// Octets read at once at the most: a hundred UPDATEs or so.
const READ_AT_ONCE: usize = 1 << 14;

/// Read messages from `stream` until it closes or a message cannot be
/// framed, sending each outcome to `tx`. Runs on its own thread; returns
/// when the connection ends or the peer thread is gone.
pub(crate) fn run(
    stream: TcpStream,
    conn: ConnId,
    extended: &AtomicBool,
    tx: &SyncSender<PeerInput>,
) {
    let mut stream = BufReader::with_capacity(READ_AT_ONCE, stream);
    let mut header = [0u8; HEADER_LEN];
    let mut body = Vec::new();
    let mut updates = Bodies::default();
    loop {
        // What there is goes on before there may be a wait for more.
        if !updates.is_empty() && !has_message(stream.buffer()) {
            let bodies = std::mem::take(&mut updates);
            if tx
                .send(PeerInput::UpdatesReceived { conn, bodies })
                .is_err()
            {
                return;
            }
        }
        if stream.read_exact(&mut header).is_err() {
            let _ = tx.send(PeerInput::Closed { conn });
            return;
        }
        #[cfg(feature = "profiling")]
        bgpfc_prof::metrics::BYTES_RECEIVED.add(HEADER_LEN);
        let message = match Header::decode(&header, extended.load(Ordering::Relaxed)) {
            Ok(h) => {
                body.resize(h.body_len(), 0);
                if stream.read_exact(&mut body).is_err() {
                    let _ = tx.send(PeerInput::Closed { conn });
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
            if tx
                .send(PeerInput::UpdatesReceived { conn, bodies })
                .is_err()
            {
                return;
            }
        }
        if tx.send(PeerInput::Message { conn, message }).is_err() {
            return;
        }
        if fatal {
            // The peer thread will send the NOTIFICATION and close; nothing
            // after a framing error can be trusted (RFC 4271 §6.1).
            return;
        }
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
