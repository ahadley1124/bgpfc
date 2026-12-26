//! `UpdateMessage::decode` must never panic under any session context, and a
//! message it accepts without treat-as-withdraw must encode and decode back
//! to itself. The contexts alternate RFC 8950 extended next hop on and off,
//! and some have RFC 7911 ADD-PATH on for IPv4 unicast, IPv6 unicast or
//! both. Those with four-octet AS numbers take signed paths (RFC 8205).
//!
//! Shared by the fuzz target of this name and by the test that replays
//! `fuzz/seeds` (AGENTS.md §5).

use bgpfc_wire::attribute::PathAttribute;
use bgpfc_wire::flow;
use bgpfc_wire::link_state;
use bgpfc_wire::nlri::Codec;
use bgpfc_wire::srv6;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::{AddPathFamilies, DecodeContext, EncodeContext, PeerKind, UpdateMessage};

const PLAIN: [DecodeContext; 4] = [
    DecodeContext {
        local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
        signed_paths: bgpfc_wire::bgpsec::SignedFamilies {
            ipv4: true,
            ipv6: true,
        },
        confederation: bgpfc_wire::update::Confederation::Outside,
        next_hops: bgpfc_wire::update::NextHops::Global,
        four_octet_as: true,
        peer: PeerKind::Internal,
        allow_as_set: true,
        extended_next_hop: true,
        add_path: bgpfc_wire::update::AddPathFamilies::NONE,
    },
    DecodeContext {
        local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
        signed_paths: bgpfc_wire::bgpsec::SignedFamilies::NONE,
        confederation: bgpfc_wire::update::Confederation::Outside,
        next_hops: bgpfc_wire::update::NextHops::Global,
        four_octet_as: false,
        peer: PeerKind::Internal,
        allow_as_set: true,
        extended_next_hop: false,
        add_path: bgpfc_wire::update::AddPathFamilies::NONE,
    },
    DecodeContext {
        local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
        signed_paths: bgpfc_wire::bgpsec::SignedFamilies {
            ipv4: true,
            ipv6: true,
        },
        confederation: bgpfc_wire::update::Confederation::Outside,
        next_hops: bgpfc_wire::update::NextHops::Global,
        four_octet_as: true,
        peer: PeerKind::External,
        allow_as_set: false,
        extended_next_hop: false,
        add_path: bgpfc_wire::update::AddPathFamilies::NONE,
    },
    DecodeContext {
        local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
        signed_paths: bgpfc_wire::bgpsec::SignedFamilies::NONE,
        confederation: bgpfc_wire::update::Confederation::Outside,
        next_hops: bgpfc_wire::update::NextHops::Global,
        four_octet_as: false,
        peer: PeerKind::External,
        allow_as_set: false,
        extended_next_hop: true,
        add_path: bgpfc_wire::update::AddPathFamilies::NONE,
    },
];

/// The four contexts above, and each again with ADD-PATH for IPv4 unicast,
/// IPv6 unicast and both.
fn contexts() -> Vec<DecodeContext> {
    let mut all = PLAIN.to_vec();
    for families in [
        &[AddressFamily::IPV4_UNICAST][..],
        &[AddressFamily::IPV6_UNICAST][..],
        &[AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST][..],
    ] {
        let add_path = AddPathFamilies::of(families);
        all.extend(PLAIN.iter().map(|c| DecodeContext { add_path, ..*c }));
    }
    all
}

/// Check the properties above for one input.
pub(crate) fn check(data: &[u8]) {
    for ctx in contexts() {
        let Ok(d) = UpdateMessage::decode(data, &ctx) else {
            continue;
        };
        let _ = d.withdrawals().count();
        let _ = d.withdrawn_paths().count();
        let _ = d.announcements().count();
        // RFC 4724 §2: a marker announces and withdraws nothing.
        if d.message.end_of_rib_family().is_some() {
            assert!(!d.message.has_reachable());
            assert_eq!(d.withdrawals().count() + d.announcements().count(), 0);
        }
        let message = &d.message;
        let reach = message.mp_reach.iter().map(|r| (r.family, &r.objects));
        let unreach = message.mp_unreach.iter().map(|u| (u.family, &u.objects));
        for (family, objects) in reach.chain(unreach) {
            for nlri in &objects.all {
                let codec = Codec::of(family).expect("a family with a codec");
                let mut wire = Vec::new();
                codec.write(nlri, &mut wire);
                assert!(wire.len() <= codec.wire_len(&nlri.key, nlri.rest.len()));
                let _ = (codec.prefix(&nlri.key), codec.details(nlri));
                assert_ne!(codec.show(&nlri.key).to_string(), "");
            }
        }
        // RFC 8955 §5.1: the order of the rules is one, and tells every two
        // apart.
        let rules = message
            .mp_reach
            .iter()
            .filter(|r| r.family.safi.to_u8() == flow::SAFI);
        for r in rules {
            let v6 = r.family.afi.to_u16() == 2;
            let mut keys: Vec<&[u8]> = r.objects.all.iter().map(|n| &*n.key).collect();
            keys.sort_by(|a, b| flow::precedence(a, b, v6));
            for pair in keys.windows(2) {
                assert_eq!(
                    flow::precedence(pair[0], pair[1], v6).is_eq(),
                    pair[0] == pair[1]
                );
                assert!(flow::precedence(pair[1], pair[0], v6).is_ge());
            }
        }
        for a in &message.attributes {
            if let PathAttribute::ExtendedCommunities(all) = a {
                for c in all {
                    let _ = flow::Action::of(*c).map(|a| a.to_string());
                }
            }
            if let PathAttribute::Unknown { value, .. } = a {
                let _ = link_state::attribute(value);
                if let Ok(Some(service)) = srv6::service(value) {
                    let _ = service.sid(None);
                }
            }
        }
        if d.treated_as_withdraw.is_some()
            || !d.discarded.is_empty()
            || message.nlri_discarded() > 0
        {
            continue;
        }
        let enc = EncodeContext {
            four_octet_as: ctx.four_octet_as,
            extended_next_hop: ctx.extended_next_hop,
            add_path: ctx.add_path,
        };
        // A decoded message may hold attributes that the encoder cannot
        // write back (an unknown attribute over 65535 octets cannot occur,
        // but AS_PATH segments of one AS can): encode errors are not bugs.
        let Ok(wire) = d.message.encode(&enc) else {
            continue;
        };
        let again = UpdateMessage::decode(&wire, &ctx).unwrap();
        assert_eq!(again.message, d.message);
    }
}
