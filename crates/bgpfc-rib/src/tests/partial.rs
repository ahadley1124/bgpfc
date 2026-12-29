//! The Partial bit of the optional transitive attributes that are known (RFC 4271 §5).

use bgpfc_wire::attribute::{Partial, code, parse_raw};
use bgpfc_wire::community::{Community, LargeCommunity};
use bgpfc_wire::reader::Reader;

use super::*;
use crate::{Network, Origination};

const NET: [u8; 4] = [24, 203, 0, 113];

/// The UPDATE body from 10.0.0.1 of AS 65001 with ORIGIN, `AS_PATH`, `NEXT_HOP` and
/// `more`.
fn body(more: &[u8]) -> Vec<u8> {
    let mut list = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1, 0, 0, 0xfd, 0xe9];
    list.extend([0x40, 3, 4, 10, 0, 0, 1]);
    list.extend(more);
    let len = u16::try_from(list.len()).unwrap().to_be_bytes();
    [&[0, 0], &len[..], &list, &NET].concat()
}

/// AGGREGATOR, COMMUNITIES, OTC, extended and large communities, all with `flags`.
fn five(flags: u8) -> Vec<u8> {
    let mut all = vec![flags, 7, 8, 0, 0, 0xfd, 0xe9, 192, 0, 2, 9];
    all.extend([flags, 8, 4, 0xfd, 0xe9, 0, 1]);
    all.extend([flags, 16, 8, 0, 2, 0xfd, 0xe9, 0, 0, 0, 1]);
    all.extend([flags, 32, 12, 0, 0, 0xfd, 0xe9, 0, 0, 0, 1, 0, 0, 0, 2]);
    all.extend([flags, 35, 4, 0, 0, 0xfd, 0xe9]);
    all
}

fn received(more: &[u8]) -> DecodedUpdate {
    let ctx = DecodeContext {
        local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
        signed_paths: bgpfc_wire::bgpsec::SignedFamilies::NONE,
        confederation: bgpfc_wire::update::Confederation::Outside,
        next_hops: bgpfc_wire::update::NextHops::Global,
        four_octet_as: true,
        peer: PeerKind::External,
        allow_as_set: false,
        extended_next_hop: false,
        add_path: bgpfc_wire::update::AddPathFamilies::NONE,
    };
    UpdateMessage::decode(&body(more), &ctx).unwrap()
}

/// The flags of the attributes with the type codes of [`Partial::CODES`] in the one message
/// that `to` is sent, by the octets.
fn sent(out: &[Output], to: &PeerInfo) -> Vec<(u8, u8)> {
    let messages = sends(out, to.addr).concat();
    assert_eq!(messages.len(), 1);
    // No route is withdrawn: the attributes come after two empty lengths.
    let mut r = Reader::new(&messages[0][HEADER_LEN + 2..]);
    let len = usize::from(r.u16().unwrap());
    let mut r = Reader::new(r.take(len).unwrap());
    let mut all = Vec::new();
    while !r.is_empty() {
        let a = parse_raw(&mut r).unwrap();
        all.push((a.code, a.flags));
    }
    all.retain(|(c, _)| Partial::CODES.contains(c));
    all
}

/// Policy that adds a community of each kind, on import or on export.
struct Adds {
    import: bool,
}

impl Adds {
    fn verdict(attrs: &AttrSet, on: bool) -> Verdict {
        if !on {
            return Verdict::Accept;
        }
        let mut a = attrs.unpack();
        a.add_community(Community::new(65_000, 1));
        let large = LargeCommunity {
            global: 65_000,
            local1: 1,
            local2: 1,
        };
        a.large_communities = [&a.large_communities[..], &[large]].concat().into();
        a.normalise();
        Verdict::Modified(a.into())
    }
}

impl Policies for Adds {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> Imported {
        Adds::verdict(attrs, self.import).into()
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> Verdict {
        Adds::verdict(attrs, !self.import)
    }
}

fn rib(policies: Box<dyn Policies>) -> (Rib, [PeerInfo; 2]) {
    let mut rib = Rib::with_policies(LOCAL_AS, policies);
    let peers = [peer("10.0.0.1", 65_001, 1), peer("10.0.0.2", 65_002, 2)];
    for p in &peers {
        outputs(|o| rib.peer_up(p.clone(), now(), o));
    }
    (rib, peers)
}

/// "If the Partial bit in the Attribute Flags octet is set to 1 by some previous AS, it MUST
/// NOT be set back to 0 by the current AS." Nor is it set where it was not.
#[test]
fn a_partial_bit_goes_on_as_it_came() {
    let (mut rib, [from, to]) = rib(Box::new(crate::AcceptAll));
    for flags in [0xe0, 0xc0, 0xe0] {
        let out = outputs(|o| rib.update(from.addr, &received(&five(flags)), now(), o));
        let all = [7, 8, 16, 32, 35].map(|code| (code, flags));
        // Another flag is another set of attributes, and told again.
        assert_eq!(sent(&out, &to), all);
        let kept = rib.routes(V4, p("203.0.113.0/24"));
        assert_eq!(kept[0].attrs.partial() != Partial::NONE, flags == 0xe0);
    }
    let out = outputs(|o| rib.update(from.addr, &received(&five(0xe0)), now(), o));
    assert!(sends(&out, to.addr).is_empty(), "{out:?}");
}

/// Of new optional transitive attributes: "If they are not attached by the originator, the
/// Partial bit in the Attribute Flags octet is set to 1." One that is there keeps its bit.
#[test]
fn what_policy_attaches_to_a_learned_route_is_partial() {
    for import in [true, false] {
        for (flags, community) in [(0xc0, 0xc0), (0xe0, 0xe0), (0, 0xe0)] {
            let (mut rib, [from, to]) = rib(Box::new(Adds { import }));
            let mut more = Vec::new();
            if flags != 0 {
                more.extend([flags, 8, 4, 0xfd, 0xe9, 0, 1]);
            }
            let out = outputs(|o| rib.update(from.addr, &received(&more), now(), o));
            assert_eq!(sent(&out, &to), [(8, community), (32, 0xe0)]);
        }
    }
}

/// We are the originator of our own routes.
#[test]
fn what_policy_attaches_to_a_route_of_ours_is_not() {
    let (mut rib, [_, to]) = rib(Box::new(Adds { import: false }));
    let ours = Origination {
        networks: [(p("203.0.113.0/24"), Network::default())].into(),
        ..Origination::default()
    };
    let out = outputs(|o| rib.set_origination(ours, now(), o));
    assert_eq!(sent(&out, &to), [(8, 0xc0), (32, 0xc0)]);
}

/// A set with the bits takes four octets more, and one without them none.
#[test]
fn sets_grow_with_the_bits_alone() {
    // As many words as fit in what malloc gives for them: one more takes the next size.
    let mut a = attrs(&[65_001, 65_002, 65_003], "10.0.0.1");
    a.communities = vec![Community::new(65_001, 1)].into();
    let plain = a.pack();
    // Of what is not there it says nothing.
    a.partial.set(code::LARGE_COMMUNITIES);
    assert_eq!(a.pack(), plain);
    a.partial.set(code::COMMUNITIES);
    let marked = a.pack();
    assert_ne!(marked, plain);
    assert_eq!(marked.partial(), Partial::those(|c| c == code::COMMUNITIES));
    assert_eq!(marked.heap_size() - plain.heap_size(), 16);
}
