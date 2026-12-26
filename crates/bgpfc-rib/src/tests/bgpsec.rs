//! Routes with signed paths (`bgpsec.rs`): who is sent which path, and what comes of a verdict.

use std::sync::Arc;

use bgpfc_wire::bgpsec::{SecurePath, Signed, SignedFamilies, Verdict};
use bgpfc_wire::types::PathId;

use super::*;
use crate::bgpsec::{PathSigning, SignedRoute};
use crate::{Held, Imported, Policies};

const BOTH: SignedFamilies = SignedFamilies {
    ipv4: true,
    ipv6: true,
};

/// A neighbor that signed paths go to.
fn signing(n: u32, remote_as: u32) -> PeerInfo {
    let mut info = peer(&format!("10.0.0.{n}"), remote_as, n);
    info.options.signing.sends = BOTH;
    info
}

/// A path through `ases`, the last one first, with something for each signature.
fn path(ases: &[u32]) -> SecurePath {
    let mut path = SecurePath::default();
    for asn in ases.iter().rev() {
        path = path.passed_on(Asn(*asn), 1);
        path.blocks[0].signatures[0].octets = vec![u8::try_from(*asn % 251).unwrap(); 71].into();
    }
    path
}

fn signed(ases: &[u32], next_hop: &str, verdict: Verdict) -> PathAttrs {
    PathAttrs {
        signed: Some(Box::new(Signed {
            verdict,
            ..path(ases).into()
        })),
        ..attrs(ases, next_hop)
    }
}

fn up(peers: &[&PeerInfo]) -> Rib {
    with(Box::new(crate::AcceptAll), peers)
}

fn with(policies: Box<dyn Policies>, peers: &[&PeerInfo]) -> Rib {
    let mut rib = Rib::with_policies(LOCAL_AS, policies);
    for info in peers {
        outputs(|o| rib.peer_up((*info).clone(), now(), o));
    }
    rib
}

/// The messages in `out` to `to`, as it reads them.
fn sent(out: &[Output], to: &PeerInfo) -> Vec<UpdateMessage> {
    let ctx = DecodeContext {
        local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
        confederation: bgpfc_wire::update::Confederation::Outside,
        next_hops: bgpfc_wire::update::NextHops::Global,
        four_octet_as: true,
        peer: to.kind,
        allow_as_set: false,
        extended_next_hop: false,
        add_path: bgpfc_wire::update::AddPathFamilies::NONE,
        signed_paths: to.options.signing.sends,
    };
    let to_it = (out.iter().filter_map(Output::updates))
        .filter(|(peers, _)| peers.contains(&to.addr))
        .map(|(_, messages)| messages);
    let read = |m: &Vec<u8>| {
        let d = UpdateMessage::decode(&m[HEADER_LEN..], &ctx).unwrap();
        assert_eq!(d.treated_as_withdraw, None);
        d.message
    };
    to_it.flatten().map(read).collect()
}

fn path_in(m: &UpdateMessage) -> Option<&SecurePath> {
    m.attributes.iter().find_map(|a| match a {
        PathAttribute::BgpsecPath(s) => Some(&*s.path),
        _ => None,
    })
}

#[test]
fn a_signed_path_goes_on_with_us_in_front() {
    let from = peer("10.0.0.1", 65_001, 1);
    let (to, plain) = (signing(2, 65_002), peer("10.0.0.3", 65_003, 3));
    let (inside, inside_plain) = (signing(4, LOCAL_AS.0), peer("10.0.0.5", LOCAL_AS.0, 5));
    let mut rib = up(&[&from, &to, &plain, &inside, &inside_plain]);
    let a = signed(&[65_001, 65_009], "10.0.0.1", Verdict::Valid);
    let out = outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
    // RFC 8205 §4.2, §4.1: in an MP_REACH_NLRI, with the signature of ours to be made.
    let [m] = &sent(&out, &to)[..] else {
        panic!("{out:?}")
    };
    assert_eq!(m.mp_reach.as_ref().unwrap().nlri, [p("192.0.2.0/24")]);
    let on = path_in(m).unwrap();
    let ases: Vec<u32> = on.segments.iter().map(|s| s.asn.0).collect();
    assert_eq!(ases, [65_000, 65_001, 65_009]);
    assert_eq!(on.blocks[0].signatures[0].octets.len(), 0);
    let before = &path(&[65_001, 65_009]).blocks[0].signatures;
    assert_eq!(&on.blocks[0].signatures[1..], &before[..]);
    // To our own AS as it came; to who does not know it, with an AS_PATH.
    let [m] = &sent(&out, &inside)[..] else {
        panic!("{out:?}")
    };
    assert_eq!(path_in(m), Some(&path(&[65_001, 65_009])));
    for (to, want) in [
        (&plain, "65000 65001 65009"),
        (&inside_plain, "65001 65009"),
    ] {
        let [m] = &sent(&out, to)[..] else {
            panic!("{out:?}")
        };
        assert_eq!(path_in(m), None);
        assert_eq!(m.nlri, [p("192.0.2.0/24")]);
        assert_eq!(m.as_path().unwrap().to_string(), want);
    }
}

/// RFC 8205 §3 has the attribute not transitive. One that says it is, from a neighbor without
/// `BGPsec`, is one that nobody here knows; a neighbor with it would take the route for
/// withdrawn (§5.2).
#[test]
fn an_unknown_attribute_of_its_code_is_not_for_who_knows_it() {
    let from = peer("10.0.0.1", 65_001, 1);
    let (to, plain) = (signing(2, 65_002), peer("10.0.0.3", 65_003, 3));
    let mut rib = up(&[&from, &to, &plain]);
    let mut a = attrs(&[65_001], "10.0.0.1");
    let stray = |flags| crate::attrs::UnknownAttribute {
        flags,
        code: 33,
        value: vec![0, 2],
    };
    a.unknown = [stray(0xc0)].into();
    let out = outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
    for (to, unknown) in [(&to, vec![]), (&plain, vec![stray(0xe0)])] {
        let [m] = &sent(&out, to)[..] else {
            panic!("{out:?}")
        };
        let got = PathAttrs::from_update(m, NextHop::None).unknown;
        assert_eq!(got.to_vec(), unknown, "{}", to.addr);
    }
}

/// RFC 8205 §4.1: "If a `BGPsec` router has received only a non-BGPsec UPDATE message ... then it
/// MUST NOT attach a `BGPsec_PATH` attribute"; what comes from our own AS with an empty path is
/// signed.
#[test]
fn only_our_own_routes_get_a_path_that_they_had_not() {
    let (from, inside) = (peer("10.0.0.1", 65_001, 1), signing(4, LOCAL_AS.0));
    let to = signing(2, 65_002);
    let mut rib = up(&[&from, &inside, &to]);
    let a = attrs(&[65_001], "10.0.0.1");
    let out = outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
    assert_eq!(path_in(&sent(&out, &to)[0]), None);
    let mut own = attrs(&[], "10.0.0.4");
    own.local_pref = Some(100);
    let two = ["198.51.100.0/24", "203.0.113.0/24"];
    let out = outputs(|o| rib.update(inside.addr, &announce(&two, &own), now(), o));
    let messages = sent(&out, &to);
    // "A BGPsec UPDATE message MUST advertise a route to only a single prefix."
    assert_eq!(messages.len(), 2);
    for m in &messages {
        assert_eq!(m.mp_reach.as_ref().unwrap().nlri.len(), 1);
        let path = path_in(m).unwrap();
        assert_eq!(path.segments.len(), 1);
        assert_eq!(
            (path.segments[0].asn, path.segments[0].pcount),
            (LOCAL_AS, 1)
        );
    }
}

/// Export policy that puts our AS in front twice more, or another.
#[derive(Debug)]
struct Prepend(u32);

impl Policies for Prepend {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Imported {
        crate::Verdict::Accept.into()
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        a: &AttrSet,
        _: RovState,
    ) -> crate::Verdict {
        let mut a = a.unpack();
        a.as_path = a.as_path.prepend(Asn(self.0)).prepend(Asn(self.0));
        crate::Verdict::Modified(a.into())
    }
}

#[test]
fn prepending_is_counting_and_any_other_change_loses_the_signatures() {
    let from = peer("10.0.0.1", 65_001, 1);
    let (to, inside) = (signing(2, 65_002), signing(4, LOCAL_AS.0));
    let a = signed(&[65_001], "10.0.0.1", Verdict::Valid);
    for (asn, count) in [(65_000, Some(3)), (65_077, None)] {
        let mut rib = with(Box::new(Prepend(asn)), &[&from, &to, &inside]);
        let out = outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
        let m = &sent(&out, &to)[0];
        assert_eq!(path_in(m).map(|p| p.segments[0].pcount), count);
        assert_eq!(m.as_path().unwrap().hop_count(), 4);
        // "the BGPsec_PATH attribute SHALL NOT be modified".
        assert_eq!(path_in(&sent(&out, &inside)[0]), None);
    }
}

#[test]
fn a_client_of_a_route_server_is_sent_it_not_counted() {
    let from = peer("10.0.0.1", 65_001, 1);
    let mut to = signing(2, 65_002);
    to.options.route_server = crate::RouteServer::ForClient;
    let mut rib = up(&[&from, &to]);
    let a = signed(&[65_001], "10.0.0.1", Verdict::Valid);
    let out = outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
    let sent = sent(&out, &to);
    let path = path_in(&sent[0]).unwrap();
    assert_eq!(
        (path.segments[0].asn, path.segments[0].pcount),
        (LOCAL_AS, 0)
    );
    assert_eq!(sent[0].as_path().unwrap().to_string(), "65001");
}

/// A path with so many signatures that the message would be too long goes without them.
#[test]
fn a_path_that_does_not_fit_goes_unsigned() {
    let (from, to) = (peer("10.0.0.1", 65_001, 1), signing(2, 65_002));
    let mut rib = up(&[&from, &to]);
    let ases: Vec<u32> = (65_001..65_041).collect();
    let a = signed(&ases, "10.0.0.1", Verdict::Valid);
    let out = outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
    let [m] = &sent(&out, &to)[..] else {
        panic!("{out:?}")
    };
    assert_eq!(path_in(m), None);
    assert_eq!(m.as_path().unwrap().hop_count(), 41);
}

fn held(rib: &Rib, from: &PeerInfo) -> Option<Held> {
    let all = routes(rib, V4, p("192.0.2.0/24"));
    all.iter().find(|r| r.0 == from.addr).unwrap().1.held
}

/// RFC 8205 §5: "the `BGPsec` speaker MUST rerun validation on all affected UPDATE messages stored
/// in its Adj-RIB-In".
#[test]
fn another_verdict_judges_a_route_again() {
    let mut from = peer("10.0.0.1", 65_001, 1);
    from.options.signing = PathSigning {
        drops: true,
        ..PathSigning::default()
    };
    let to = signing(2, 65_002);
    let mut rib = up(&[&from, &to]);
    let a = signed(&[65_001], "10.0.0.1", Verdict::NotValid);
    let out = outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
    assert_eq!(out, []);
    assert_eq!(held(&rib, &from), Some(Held::Bgpsec));
    // By who signed, and with which key: the names are 0 here.
    assert_eq!(rib.signed_with(&|asn, _| asn == Asn(7)), []);
    let of = |rib: &Rib| rib.signed_with(&|asn, ski| asn == Asn(65_001) && *ski == [0; 20]);
    let [route] = &of(&rib)[..] else {
        panic!("one route")
    };
    assert_eq!((route.peer, route.id), (from.addr, PathId(0)));
    let mut change = |route: &SignedRoute, verdict| {
        let mut n = 0;
        let out = outputs(|o| n = rib.verified(vec![(route.clone(), verdict)], now(), o));
        (n, out, held(&rib, &from))
    };
    // Of another path, or the same verdict: nothing.
    let mut other = route.clone();
    other.path = Arc::new(path(&[65_001, 65_002]));
    assert_eq!(
        change(&other, Verdict::Valid),
        (0, vec![], Some(Held::Bgpsec))
    );
    assert_eq!(
        change(route, Verdict::NotValid),
        (0, vec![], Some(Held::Bgpsec))
    );
    let (n, out, now_held) = change(route, Verdict::Valid);
    assert_eq!((n, now_held), (1, None));
    assert_eq!(sent(&out, &to).len(), 1);
    let (n, out, now_held) = change(route, Verdict::NotValid);
    assert_eq!((n, now_held), (1, Some(Held::Bgpsec)));
    assert_eq!(sent(&out, &to)[0].withdrawn, [p("192.0.2.0/24")]);
    // A verdict that changes nothing about its use is news to nobody.
    let (_, _, _) = change(route, Verdict::Valid);
    let (n, out, _) = change(route, Verdict::Unverified);
    assert_eq!((n, sent(&out, &to)), (1, vec![]));
}

/// Import policy that takes what is valid alone.
#[derive(Debug)]
struct ValidOnly;

impl Policies for ValidOnly {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        a: &AttrSet,
        _: RovState,
    ) -> Imported {
        match a.signed().map(|s| s.verdict) {
            Some(Verdict::Valid) => crate::Verdict::Accept.into(),
            _ => crate::Verdict::Reject.into(),
        }
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> crate::Verdict {
        crate::Verdict::Accept
    }
}

#[test]
fn a_route_that_policy_wants_valid_waits_for_that() {
    let from = peer("10.0.0.1", 65_001, 1);
    let mut rib = with(Box::new(ValidOnly), &[&from]);
    let a = signed(&[65_001], "10.0.0.1", Verdict::Unverified);
    outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
    assert_eq!(held(&rib, &from), Some(Held::Policy));
    let all = rib.signed_with(&|_, _| true);
    let all = all.into_iter().map(|r| (r, Verdict::Valid)).collect();
    outputs(|o| assert_eq!(rib.verified(all, now(), o), 1));
    assert_eq!(held(&rib, &from), None);
    // An unsigned one can never be.
    let a = attrs(&[65_001], "10.0.0.1");
    outputs(|o| rib.update(from.addr, &announce(&["192.0.2.0/24"], &a), now(), o));
    assert!(routes(&rib, V4, p("192.0.2.0/24")).is_empty());
}
