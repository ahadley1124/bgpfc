//! What a cache gives the router to validate with: its VRPs and, where it
//! has them, its ASPA records.
//!
//! Implements: RFC 6811 §2 and draft-ietf-sidrops-aspa-verification-29 §5
//! through [`VrpSet`] and [`AspaSet`].

use std::sync::Arc;

use bgpfc_wire::as_path::PathRef;
use bgpfc_wire::prefix::Prefix;

use crate::aspa::{AspaSet, PathDirection};
use crate::keys::RouterKeys;
use crate::origin::RouteOrigin;
use crate::set::VrpSet;
use crate::source::ValidationSource;
use crate::state::{AspaState, RovState};

/// The validation data of one cache at one serial.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidationData {
    /// The VRPs, for route origin validation.
    pub vrps: Arc<VrpSet>,
    /// The ASPA records, for path verification. `None` where path
    /// verification is off or the cache does not send any (before RTR
    /// version 2), which is another thing than a cache that has none.
    pub aspas: Option<Arc<AspaSet>>,
    /// The keys of routers, for signatures of paths. Version 0 of RTR has none.
    pub keys: Arc<RouterKeys>,
}

impl ValidationSource for ValidationData {
    fn rov(&self, prefix: Prefix, origin: RouteOrigin) -> RovState {
        self.vrps.validate(prefix, origin)
    }

    fn aspa(&self, path: PathRef<'_>, direction: PathDirection) -> AspaState {
        self.aspas
            .as_ref()
            .map_or(AspaState::Disabled, |set| set.verify(&path, direction))
    }

    fn aspas(&self) -> Option<&AspaSet> {
        self.aspas.as_deref()
    }

    fn router_keys(&self) -> Option<Arc<RouterKeys>> {
        Some(Arc::clone(&self.keys))
    }
}

#[cfg(test)]
mod tests {
    use bgpfc_wire::types::Asn;

    use super::*;

    #[test]
    fn no_records_and_no_verification_are_different() {
        let path = bgpfc_wire::as_path::AsPath::sequence(&[Asn(3), Asn(2), Asn(1)]);
        let mut data = ValidationData::default();
        let aspa = |d: &ValidationData| d.aspa(path.by_ref(), PathDirection::Downstream);
        assert_eq!(aspa(&data), AspaState::Disabled);
        data.aspas = Some(Arc::default());
        assert_eq!(aspa(&data), AspaState::Unknown);
        let prefix = "192.0.2.0/24".parse().unwrap();
        assert_eq!(
            data.rov(prefix, RouteOrigin::As(Asn(1))),
            RovState::NotFound
        );
    }
}
