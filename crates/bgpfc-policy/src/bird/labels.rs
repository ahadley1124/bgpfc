//! What filters see and set of labels and of destinations that are no IP prefixes.

use bgpfc_filter::nets::Flow;
use bgpfc_filter::value::constant;
use bgpfc_filter::{Known, Net, Value};
use bgpfc_rib::fec::{LabelPolicy, Labeling};
use bgpfc_rib::{AttrSet, Forward};
use bgpfc_wire::evpn;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::vpn::{Label, labeled_parts};

/// The destination that `key` names in `family`, as filters have it, if they have such ones.
///
/// Time: O(1).
#[must_use]
pub fn net(family: AddressFamily, key: &[u8]) -> Option<Net> {
    match family {
        AddressFamily::IPV4_VPN | AddressFamily::IPV6_VPN => {
            let (rd, prefix) = labeled_parts(key, family.afi, true)?;
            Some(Net::Vpn(u64::from_be_bytes(rd?.0), prefix))
        }
        AddressFamily::LABELS => key.first_chunk().map(|l| Net::Mpls(u32::from_be_bytes(*l))),
        AddressFamily::EVPN => {
            let (rd, route) = evpn::route(key)?;
            Some(Net::Evpn(u64::from_be_bytes(rd.0), route))
        }
        AddressFamily::IPV4_FLOW | AddressFamily::IPV6_FLOW => Some(Net::Flow(Flow {
            v6: family == AddressFamily::IPV6_FLOW,
            rule: key.into(),
        })),
        _ => None,
    }
}

/// The value of an `mpls_...` attribute.
pub(super) fn read(of: Labeling, k: Known) -> Value {
    let int = |n: Option<u32>| n.map_or(Value::Void, Value::Int);
    match k {
        Known::MplsLabel => int(of.label),
        Known::MplsClass => int(of.class),
        _ => of.policy.map_or(Value::Void, |p| {
            let name = match p {
                LabelPolicy::None => "MPLS_POLICY_NONE",
                LabelPolicy::Static => "MPLS_POLICY_STATIC",
                LabelPolicy::Prefix => "MPLS_POLICY_PREFIX",
                LabelPolicy::Aggregate => "MPLS_POLICY_AGGREGATE",
                LabelPolicy::Vrf => "MPLS_POLICY_VRF",
            };
            constant(name).unwrap_or(Value::Void)
        }),
    }
}

/// What a command shows of `of`: each attribute by its name, and its value.
#[must_use]
pub fn shown(of: Labeling) -> Vec<(&'static str, String)> {
    let number = |n: Option<u32>| n.map(|n| n.to_string());
    let all = [
        // NOTE(interop): BIRD has no text for its values, and shows the number of their type.
        ("mpls_policy", of.policy.map(|_| "<type 35>".to_owned())),
        ("mpls_class", number(of.class)),
        ("mpls_label", number(of.label)),
    ];
    let has = all.into_iter().filter_map(|(name, v)| Some((name, v?)));
    has.collect()
}

/// Set an `mpls_...` attribute; [`Value::Void`] takes it away.
pub(super) fn write(of: &mut Labeling, k: Known, value: &Value) {
    let int = match value {
        Value::Int(n) => Some(*n),
        _ => None,
    };
    match (k, value) {
        (Known::MplsLabel, _) => of.label = int,
        (Known::MplsClass, _) => of.class = int,
        (_, Value::Enum(_, n)) => of.policy = LabelPolicy::ALL.get(usize::from(*n)).copied(),
        _ => of.policy = None,
    }
}

/// The labels that a route came with, as `bgp_mpls_label_stack` has them.
#[must_use]
pub fn stack(attrs: &AttrSet) -> Vec<u32> {
    let rest = attrs.nlri_rest();
    match attrs.forward() {
        Forward::NextHop | Forward::Loose => {
            let labels = rest.as_chunks::<3>().0.iter();
            labels.map(|l| Label::from_octets(*l).to_u32()).collect()
        }
        // After the segment of a MAC address, and the gateway of a prefix. They may be numbers of
        // virtual networks (RFC 8365 §5.1.3), whole octets.
        Forward::Overlay => {
            let labels = match rest.len() {
                // One of our own has none yet.
                10 | 13 | 16 => &rest[10..],
                17 | 29 => &rest[rest.len() - 3..],
                _ => rest,
            };
            let labels = labels.as_chunks::<3>().0.iter();
            labels.map(|l| evpn::label_or_vni(*l, true)).collect()
        }
        _ => Vec::new(),
    }
}

/// The Ethernet segment that a route to a MAC address came with, if it is on one.
#[must_use]
pub fn segment(rest: &[u8]) -> Option<[u8; 10]> {
    let segment = rest.first_chunk::<10>().filter(|s| **s != [0; 10])?;
    Some(*segment)
}
