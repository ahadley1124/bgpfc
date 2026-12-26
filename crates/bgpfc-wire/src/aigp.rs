//! The Accumulated IGP Metric attribute (RFC 7311 §3): what a route has cost
//! so far, summed over the networks of one administration.

use std::fmt;

use crate::reader::{Reader, WriteBytes as _};

/// The type of the one TLV there is.
const AIGP: u8 = 1;
/// Its length, with the type and the length itself: "Length: 11".
const AIGP_LEN: usize = 11;
/// The octets of a TLV before its value.
const HEADER: usize = 3;

/// The value of the attribute, with a metric or without one. Whatever else is
/// in it is kept as it came: "any other AIGP TLVs in the AIGP attribute MUST be
/// passed along unchanged if the AIGP attribute is passed along".
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Aigp {
    /// The value of the first AIGP TLV.
    metric: Option<u64>,
    /// All the TLVs.
    tlvs: Box<[u8]>,
}

impl Aigp {
    /// An attribute of one TLV.
    #[must_use]
    pub fn new(metric: u64) -> Aigp {
        let mut tlvs = Vec::with_capacity(AIGP_LEN);
        tlvs.put_u8(AIGP);
        tlvs.put_u16(11);
        tlvs.put_bytes(&metric.to_be_bytes());
        Aigp {
            metric: Some(metric),
            tlvs: tlvs.into_boxed_slice(),
        }
    }

    /// The metric: "the value of the first AIGP TLV in the AIGP attribute".
    /// `None` where there is no such TLV, which does not make the attribute
    /// malformed (§3.2).
    #[must_use]
    pub const fn metric(&self) -> Option<u64> {
        self.metric
    }

    /// The attribute with `by` more in its metric. §3.4.3: "the AIGP value
    /// MUST be capped at its maximum unsigned value".
    #[must_use]
    pub fn plus(&self, by: u64) -> Aigp {
        let mut out = self.clone();
        let (Some(metric), Some(at)) = (self.metric, first(&self.tlvs).ok().flatten()) else {
            return out;
        };
        let metric = metric.saturating_add(by);
        out.metric = Some(metric);
        if let Some(value) = out.tlvs.get_mut(at..at + 8) {
            value.copy_from_slice(&metric.to_be_bytes());
        }
        out
    }

    /// The attribute's value.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.tlvs
    }

    /// Read the attribute's value. `None` for a malformed one, which "MUST be
    /// quietly ignored and not passed along" (§3.2): TLVs that do not fill it, or
    /// a first AIGP TLV of another length.
    ///
    /// NOTE(interop): one with the highest value there is "SHOULD be considered to be malformed".
    /// BIRD takes it as the greatest metric, and passes it on, which it is where a sum is
    /// capped (§3.4), and so do we.
    #[must_use]
    pub fn decode(value: &[u8]) -> Option<Aigp> {
        let metric = match first(value).ok()? {
            Some(at) => Some(u64::from_be_bytes(*value.get(at..)?.first_chunk()?)),
            None => None,
        };
        Some(Aigp {
            metric,
            tlvs: value.into(),
        })
    }
}

impl fmt::Debug for Aigp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aigp")
            .field("metric", &self.metric)
            .field("octets", &self.tlvs.len())
            .finish()
    }
}

/// Where the value of the first AIGP TLV in `value` begins, if there is one;
/// an error if `value` is not made of TLVs, or that one has another length.
fn first(value: &[u8]) -> Result<Option<usize>, ()> {
    let mut r = Reader::new(value);
    let mut found = None;
    let mut at = 0;
    while !r.is_empty() {
        let kind = r.u8().map_err(|_| ())?;
        let len = usize::from(r.u16().map_err(|_| ())?);
        r.take(len.checked_sub(HEADER).ok_or(())?).map_err(|_| ())?;
        if kind == AIGP && found.is_none() {
            if len != AIGP_LEN {
                return Err(());
            }
            found = Some(at + HEADER);
        }
        at += len;
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7311 figure 1: type 1, length 11, eight octets.
    const TLV: [u8; 11] = [1, 0, 11, 0, 0, 0, 0, 0, 0, 1, 44];

    #[test]
    fn one_tlv_as_in_the_figure() {
        let a = Aigp::decode(&TLV).unwrap();
        assert_eq!(a.metric(), Some(300));
        assert_eq!(a, Aigp::new(300));
        assert_eq!(a.as_bytes(), TLV);
    }

    #[test]
    fn the_first_metric_counts_and_the_rest_is_kept() {
        // An unknown TLV, ours, one without a value, and a second metric.
        let all = [&[9, 0, 5, 7, 7][..], &TLV, &[200, 0, 3], &Aigp::new(5).tlvs].concat();
        let a = Aigp::decode(&all).unwrap();
        assert_eq!(a.metric(), Some(300));
        let more = a.plus(20);
        assert_eq!(more.metric(), Some(320));
        let want = [
            &[9, 0, 5, 7, 7][..],
            &Aigp::new(320).tlvs,
            &[200, 0, 3],
            &Aigp::new(5).tlvs,
        ];
        assert_eq!(more.as_bytes(), want.concat());
        assert_eq!(Aigp::decode(more.as_bytes()), Some(more));
        // Without one there is nothing to add to.
        let none = Aigp::decode(&[9, 0, 5, 7, 7]).unwrap();
        assert_eq!((none.metric(), none.plus(3)), (None, none.clone()));
        assert_eq!(Aigp::decode(&[]).unwrap().metric(), None);
    }

    #[test]
    fn a_metric_is_capped() {
        assert_eq!(Aigp::new(u64::MAX - 1).plus(9).metric(), Some(u64::MAX));
        let most = Aigp::new(u64::MAX);
        assert_eq!(Aigp::decode(most.as_bytes()), Some(most));
    }

    #[test]
    fn malformed_values_are_refused() {
        for bad in [
            &TLV[..10],
            &TLV[..2],
            &[1, 0, 10, 0, 0, 0, 0, 0, 0, 1],
            &[1, 0, 2],
            &[9, 0, 0],
            &[TLV.as_slice(), &[9]].concat(),
        ] {
            assert_eq!(Aigp::decode(bad), None, "{bad:?}");
        }
    }
}
