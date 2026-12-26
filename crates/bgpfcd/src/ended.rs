//! Why a session ended last, in the words that BIRD's commands have for it (`docs/bird.md`):
//! programs that read `show protocols` know those.

use std::borrow::Cow;

use bgpfc_rib::Counted;
use bgpfc_wire::error::ErrorCode;
use bgpfc_wire::notification::NotificationMessage;
use bgpfc_wire::types::AddressFamily;

use crate::link::Loss;

/// The last thing that went wrong with a session, until the next is up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    /// The connection: it could not be made, or was closed.
    Connection(String),
    /// By a NOTIFICATION of the neighbor.
    Received(ErrorCode, u8),
    /// By one of ours, for what the neighbor did or did not do.
    Sent(ErrorCode, u8),
    /// Its BFD session went down.
    Path,
    /// The link that it goes over failed.
    Link(Loss),
    /// There were more routes than this limit allows. It is down until it may start again.
    Limit(AddressFamily, Counted),
}

impl Ended {
    pub(crate) fn received(n: &NotificationMessage) -> Ended {
        Ended::Received(n.code, n.subcode)
    }

    /// The error that `n`, which we send, is about. A Cease is none: that is for what
    /// happened here.
    pub(crate) fn sent(n: &NotificationMessage) -> Option<Ended> {
        (n.code != ErrorCode::Cease).then_some(Ended::Sent(n.code, n.subcode))
    }

    /// As BIRD says it.
    pub(crate) fn text(&self) -> String {
        match self {
            // Without the number that Rust puts after it.
            Ended::Connection(e) => {
                let text = e.split(" (os error").next().unwrap_or_default();
                format!("Socket: {text}")
            }
            Ended::Received(code, subcode) => format!("Received: {}", name(*code, *subcode)),
            Ended::Sent(code, subcode) => format!("BGP Error: {}", name(*code, *subcode)),
            Ended::Path => "Error: BFD session down".to_owned(),
            Ended::Link(loss) => format!("Error: {}", loss.as_str()),
            Ended::Limit(..) => "Automatic shutdown: Route limit exceeded".to_owned(),
        }
    }
}

/// An error of RFC 4271 §4.5 and the RFCs that have added to it.
fn name(code: ErrorCode, subcode: u8) -> Cow<'static, str> {
    let known = match (code.to_u8(), subcode) {
        (1, 0) => "Invalid message header",
        (1, 1) => "Connection not synchronized",
        (1, 2) => "Bad message length",
        (1, 3) => "Bad message type",
        (2, 0) => "Invalid OPEN message",
        (2, 1) => "Unsupported version number",
        (2, 2) => "Bad peer AS",
        (2, 3) => "Bad BGP identifier",
        (2, 4) => "Unsupported optional parameter",
        (2, 5) => "Authentication failure",
        (2, 6) => "Unacceptable hold time",
        (2, 7) => "Required capability missing",
        (2, 8) => "No supported AFI/SAFI",
        (2, 11) => "Role mismatch",
        (3, 0) => "Invalid UPDATE message",
        (3, 1) => "Malformed attribute list",
        (3, 2) => "Unrecognized well-known attribute",
        (3, 3) => "Missing mandatory attribute",
        (3, 4) => "Invalid attribute flags",
        (3, 5) => "Invalid attribute length",
        (3, 6) => "Invalid ORIGIN attribute",
        (3, 7) => "AS routing loop",
        (3, 8) => "Invalid NEXT_HOP attribute",
        (3, 9) => "Optional attribute error",
        (3, 10) => "Invalid network field",
        (3, 11) => "Malformed AS_PATH",
        (4, 0) => "Hold timer expired",
        (5, 0) => "Finite state machine error",
        (5, 1) => "Unexpected message in OpenSent state",
        (5, 2) => "Unexpected message in OpenConfirm state",
        (5, 3) => "Unexpected message in Established state",
        (6, 0) => "Cease",
        (6, 1) => "Maximum number of prefixes reached",
        (6, 2) => "Administrative shutdown",
        (6, 3) => "Peer de-configured",
        (6, 4) => "Administrative reset",
        (6, 5) => "Connection rejected",
        (6, 6) => "Other configuration change",
        (6, 7) => "Connection collision resolution",
        (6, 8) => "Out of Resources",
        (7, 0) => "Invalid ROUTE-REFRESH message",
        (7, 1) => "Invalid ROUTE-REFRESH message length",
        (code, subcode) => return format!("Unknown error {code}.{subcode}").into(),
    };
    known.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bgpfc_wire::error::CeaseSubcode;

    #[test]
    fn it_is_said_as_bird_says_it() {
        let cease = NotificationMessage::cease(CeaseSubcode::AdministrativeShutdown);
        let text = Ended::received(&cease).text();
        assert_eq!(text, "Received: Administrative shutdown");
        assert_eq!(Ended::sent(&cease), None);
        let refused = "Connection refused (os error 111)".to_owned();
        assert_eq!(
            Ended::Connection(refused).text(),
            "Socket: Connection refused"
        );
        let odd = Ended::Received(ErrorCode::from_u8(9), 3);
        assert_eq!(odd.text(), "Received: Unknown error 9.3");
        let ours = Ended::Sent(ErrorCode::HoldTimerExpired, 0);
        assert_eq!(ours.text(), "BGP Error: Hold timer expired");
    }
}
