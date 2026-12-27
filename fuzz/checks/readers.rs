//! The readers of MRT files and BMP messages: what is malformed is an error, never a panic.

use bgpfc_mrt::{Records, parse_record};

/// Check the property above for one input.
pub(crate) fn check(data: &[u8]) {
    let mut records = Records::new(data);
    while let Ok(Some((kind, subtype, body))) = records.next_record() {
        let _ = parse_record(kind, subtype, body);
    }
    if let [kind, subtype, body @ ..] = data {
        let _ = parse_record((*kind).into(), (*subtype).into(), body);
    }
    let _ = bgpfc_mrt::next_hop_of(data);
    let mut rest = data;
    while let Ok(Some((_, len))) = bgpfc_bmp::parse(rest) {
        rest = &rest[len..];
    }
}
