//! The malformed UPDATEs of one neighbor: what was done about each, one
//! error line with the message itself, and the last one kept for
//! `bgpfcctl show neighbor`.
//!
//! Implements: RFC 7606 §6 ("a BGP speaker must provide debugging
//! facilities to permit issues caused by a malformed attribute to be
//! diagnosed. At a minimum, such facilities must include logging an error
//! listing the NLRI involved and containing the entire malformed UPDATE
//! message when such an attribute is detected").
//!
//! A line may be long, twice the message's 65535 octets with RFC 8654, and
//! a neighbor can send malformed UPDATEs as fast as the link allows. So the
//! first is logged at once and then at most one each [`LOG_INTERVAL`]; the
//! next line says how many went without one, and the counter and the last
//! message are always current in `show neighbor`.

use std::fmt;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use bgpfc_wire::Prefix;
use bgpfc_wire::error::{DecodeError, subcode_name};
use bgpfc_wire::header::{MessageType, frame};
use bgpfc_wire::update::{DecodedUpdate, DiscardReason};

/// The least time between two error lines with a malformed UPDATE of one
/// neighbor (`docs/control.md`, "Malformed UPDATEs").
const LOG_INTERVAL: Duration = Duration::from_secs(60);

/// What was done about a malformed UPDATE (RFC 7606 §2), strongest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Approach {
    /// The session ended.
    SessionReset,
    /// The routes of an address family are ignored from then on.
    DisableFamily,
    /// Its routes were withdrawn.
    TreatAsWithdraw,
    /// The attribute was dropped and the rest used.
    AttributeDiscard,
}

impl fmt::Display for Approach {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Approach::SessionReset => "session-reset",
            Approach::DisableFamily => "afi-safi-disable",
            Approach::TreatAsWithdraw => "treat-as-withdraw",
            Approach::AttributeDiscard => "attribute-discard",
        })
    }
}

/// One malformed UPDATE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MalformedUpdate {
    /// What was done about it.
    pub(crate) approach: Approach,
    /// Every error found in it.
    pub(crate) error: String,
    /// The NLRI involved: what it announced, and with treat-as-withdraw
    /// all it withdrew. Empty where the error is that none can be read.
    pub(crate) nlri: Vec<Prefix>,
    /// The message, header included.
    pub(crate) message: Vec<u8>,
}

impl MalformedUpdate {
    /// The message in hexadecimal.
    pub(crate) fn hex(&self) -> String {
        let mut s = String::with_capacity(self.message.len() * 2);
        for b in &self.message {
            // Writing to a `String` cannot fail.
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    /// The NLRI, comma-separated, or `-`.
    pub(crate) fn nlri_text(&self) -> String {
        if self.nlri.is_empty() {
            return "-".to_owned();
        }
        let all: Vec<String> = self.nlri.iter().map(ToString::to_string).collect();
        all.join(",")
    }
}

/// What the control plane shows of a neighbor's malformed UPDATEs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct MalformedReport {
    /// How many came since bgpfcd started with the neighbor.
    pub(crate) count: u64,
    /// The last one, and how long ago it came.
    pub(crate) last: Option<(MalformedUpdate, Duration)>,
}

/// The malformed UPDATEs of one neighbor, over all its sessions.
#[derive(Debug, Default)]
pub(crate) struct Malformed {
    count: u64,
    last: Option<(MalformedUpdate, Instant)>,
    /// When the last line was written.
    logged: Option<Instant>,
    /// How many came since without one.
    unlogged: u64,
}

impl Malformed {
    /// Note an UPDATE that decoded, if anything in it was malformed.
    pub(crate) fn decoded(&mut self, peer: IpAddr, u: &DecodedUpdate, body: &[u8], now: Instant) {
        if let Some((approach, error)) = judge(u) {
            let nlri = if approach == Approach::TreatAsWithdraw {
                u.withdrawals().map(|(_, p)| p).collect()
            } else {
                u.announcements().map(|(_, p)| p).collect()
            };
            self.note(peer, (approach, error, nlri), body, now);
        }
    }

    /// Note an UPDATE whose error resets the session.
    pub(crate) fn reset(&mut self, peer: IpAddr, error: &DecodeError, body: &[u8], now: Instant) {
        let what = (Approach::SessionReset, describe(error), Vec::new());
        self.note(peer, what, body, now);
    }

    fn note(
        &mut self,
        peer: IpAddr,
        (approach, error, nlri): (Approach, String, Vec<Prefix>),
        body: &[u8],
        now: Instant,
    ) {
        self.count += 1;
        let update = MalformedUpdate {
            approach,
            error,
            nlri,
            // The body came in a frame, so it fits one.
            message: frame(MessageType::Update, body).unwrap_or_else(|_| body.to_vec()),
        };
        if self.due(now) {
            let unlogged = std::mem::take(&mut self.unlogged);
            bgpfc_log::error!(
                "malformed update",
                peer = peer,
                action = update.approach,
                error = update.error,
                prefixes = update.nlri.len(),
                nlri = update.nlri_text(),
                unlogged = unlogged,
                update = update.hex()
            );
            self.logged = Some(now);
        } else {
            self.unlogged += 1;
        }
        self.last = Some((update, now));
    }

    fn due(&self, now: Instant) -> bool {
        self.logged
            .is_none_or(|at| now.saturating_duration_since(at) >= LOG_INTERVAL)
    }

    /// What `show neighbor` tells.
    pub(crate) fn report(&self, now: Instant) -> MalformedReport {
        MalformedReport {
            count: self.count,
            last: self
                .last
                .as_ref()
                .map(|(u, at)| (u.clone(), now.saturating_duration_since(*at))),
        }
    }
}

/// `Malformed AS_PATH (3/11)`: the error as the NOTIFICATION that would
/// carry it says it (RFC 4271 §6.3).
fn describe(e: &DecodeError) -> String {
    let name = subcode_name(e.code, e.subcode).unwrap_or("Unspecific");
    format!("{name} ({}/{})", e.code.to_u8(), e.subcode)
}

/// The strongest approach taken for `u` (RFC 7606 §3 h) and all its
/// errors; `None` when nothing was malformed. An attribute that is fine and
/// only not for us, such as a `LOCAL_PREF` from an external neighbor (§7.5),
/// is none.
fn judge(u: &DecodedUpdate) -> Option<(Approach, String)> {
    let mut approach = None;
    let mut errors = Vec::new();
    for d in &u.disabled {
        approach.get_or_insert(Approach::DisableFamily);
        errors.push(format!("{}: {}", d.family, describe(&d.error)));
    }
    if let Some(e) = &u.treated_as_withdraw {
        approach.get_or_insert(Approach::TreatAsWithdraw);
        errors.push(describe(e));
    }
    for d in &u.discarded {
        let why = match &d.reason {
            DiscardReason::Malformed(e) => describe(e),
            DiscardReason::Duplicate => "repeated".to_owned(),
            DiscardReason::FromExternalPeer | DiscardReason::FromNewSpeaker => continue,
        };
        approach.get_or_insert(Approach::AttributeDiscard);
        errors.push(format!("attribute {} discarded: {why}", d.code));
    }
    approach.map(|a| (a, errors.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bgpfc_wire::error::UpdateSubcode;
    use bgpfc_wire::types::AddressFamily;
    use bgpfc_wire::update::{DisabledFamily, DiscardedAttribute, UpdateMessage};

    fn error() -> DecodeError {
        DecodeError::update(UpdateSubcode::MalformedAsPath, vec![0x40, 2, 1, 9])
    }

    fn update() -> DecodedUpdate {
        DecodedUpdate {
            message: UpdateMessage {
                nlri: vec!["192.0.2.0/24".parse().unwrap()],
                withdrawn: vec!["198.51.100.0/24".parse().unwrap()],
                ..UpdateMessage::default()
            },
            ..DecodedUpdate::default()
        }
    }

    fn noted(u: &DecodedUpdate) -> Option<MalformedUpdate> {
        let mut m = Malformed::default();
        let now = Instant::now();
        m.decoded("192.0.2.1".parse().unwrap(), u, &[0, 0, 0, 0], now);
        let r = m.report(now);
        assert_eq!(r.count, u64::from(r.last.is_some()));
        r.last.map(|(u, _)| u)
    }

    #[test]
    fn the_strongest_approach_and_every_error_are_told() {
        assert_eq!(noted(&update()), None);
        // Not an error of the neighbor's (RFC 7606 §7.5, RFC 6793 §6).
        let mut u = update();
        for reason in [
            DiscardReason::FromExternalPeer,
            DiscardReason::FromNewSpeaker,
        ] {
            u.discarded.push(DiscardedAttribute { code: 5, reason });
        }
        assert_eq!(noted(&u), None);
        // RFC 7606 §3 g: a repeated attribute is an error, and discarded.
        u.discarded.push(DiscardedAttribute {
            code: 6,
            reason: DiscardReason::Duplicate,
        });
        let m = noted(&u).unwrap();
        assert_eq!(m.approach, Approach::AttributeDiscard);
        assert_eq!(m.error, "attribute 6 discarded: repeated");
        assert_eq!(m.nlri_text(), "192.0.2.0/24");
        u.treated_as_withdraw = Some(error());
        let m = noted(&u).unwrap();
        assert_eq!(m.approach, Approach::TreatAsWithdraw);
        assert_eq!(
            m.error,
            "Malformed AS_PATH (3/11); attribute 6 discarded: repeated"
        );
        assert_eq!(m.nlri.len(), 2, "{m:?}");
        u.disabled.push(DisabledFamily {
            family: AddressFamily::IPV6_UNICAST,
            ends_session: false,
            error: error(),
        });
        assert_eq!(noted(&u).unwrap().approach, Approach::DisableFamily);
    }

    #[test]
    fn the_whole_message_is_kept_with_its_header() {
        let mut m = Malformed::default();
        let now = Instant::now();
        m.reset("192.0.2.1".parse().unwrap(), &error(), &[0, 1, 0, 0], now);
        let (u, ago) = m.report(now + Duration::from_secs(3)).last.unwrap();
        assert_eq!(ago, Duration::from_secs(3));
        // RFC 4271 §4.1: the marker, the length and the type.
        assert_eq!(u.hex(), format!("{}00170200010000", "ff".repeat(16)));
        assert_eq!(
            (u.approach, u.nlri_text()),
            (Approach::SessionReset, "-".to_owned())
        );
    }

    #[test]
    fn a_flood_gets_one_line_a_minute_and_is_counted() {
        let mut m = Malformed::default();
        let t0 = Instant::now();
        let peer = "192.0.2.1".parse().unwrap();
        let mut lines = Vec::new();
        for ms in (0..150_000).step_by(10) {
            let now = t0 + Duration::from_millis(ms);
            let before = m.logged;
            m.reset(peer, &error(), &[0, 1, 0, 0], now);
            if m.logged != before {
                lines.push(ms);
            }
        }
        assert_eq!(lines, [0, 60_000, 120_000]);
        assert_eq!(m.count, 15_000);
        assert_eq!(m.unlogged, 2_999);
    }
}
