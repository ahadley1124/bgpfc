//! The graceful shutdown of a session (RFC 8326 §4.2).

use std::collections::BTreeSet;

use bgpfc_wire::community::Community;

use super::*;

const NET: &str = "192.0.2.0/24";
const OTHER: &str = "198.51.100.0/24";

/// What `to` is sent in `out`: each prefix announced with its communities
/// and `LOCAL_PREF`; nothing may be withdrawn.
fn announced(out: &[Output], to: &PeerInfo) -> Vec<(Prefix, Vec<Community>, Option<u32>)> {
    let mut all = Vec::new();
    for m in sends(out, to.addr)
        .into_iter()
        .flat_map(|messages| decode_sent(messages, to))
    {
        assert!(m.withdrawn.is_empty(), "{m:?}");
        let a = PathAttrs::from_update(&m, NextHop::Ipv4([0, 0, 0, 0].into()));
        all.extend(
            m.nlri
                .iter()
                .map(|p| (*p, a.communities.to_vec(), a.local_pref)),
        );
    }
    all.sort();
    all
}

/// The best route to [`NET`]: who sent it, and its attributes.
fn best(rib: &Rib) -> (IpAddr, PathAttrs) {
    rib.loc_rib(V4)
        .find(|(prefix, _)| *prefix == p(NET))
        .map(|(_, r)| (r.peer, r.attrs.unpack()))
        .unwrap()
}

/// `from` announces `prefix` over `path`.
fn send(rib: &mut Rib, from: &PeerInfo, path: &[u32], prefix: &str, out: &mut Vec<Output>) {
    let a = attrs(path, &from.addr.to_string());
    rib.update(from.addr, &announce(&[prefix], &a), now(), out);
}

const TAG: [Community; 1] = [Community::GRACEFUL_SHUTDOWN];

/// §4.2: draining a peer sends it every route again with the community,
/// and nothing else changed; the routes it sent are used with the community
/// and `LOCAL_PREF` 0, so that another path takes over where there is one,
/// and is announced, with no withdrawal, where the drained one was. Taking
/// the peer off the list undoes both.
#[test]
fn draining_a_peer_tags_what_it_is_sent_and_demotes_what_it_sent() {
    let mut rib = Rib::new(LOCAL_AS);
    let drained = peer("10.0.0.1", 65_001, 1);
    let other = peer("10.0.0.2", 65_002, 2);
    let internal = peer("10.0.0.3", LOCAL_AS.0, 3);
    let mut out = Vec::new();
    for p in [&drained, &other, &internal] {
        rib.peer_up(p.clone(), now(), &mut out);
    }
    // Both external peers have NET, the drained one with the shorter path;
    // OTHER comes from the other one alone.
    send(&mut rib, &drained, &[65_001], NET, &mut out);
    send(&mut rib, &other, &[65_002, 65_009], NET, &mut out);
    send(&mut rib, &other, &[65_002], OTHER, &mut out);
    assert_eq!(best(&rib).0, drained.addr);

    out.clear();
    let set = BTreeSet::from([drained.addr, internal.addr]);
    rib.set_draining(set.clone(), now(), &mut out);
    assert_eq!(best(&rib).0, other.addr);
    let demoted = rib.routes(V4, p(NET));
    let demoted = demoted.iter().find(|r| r.peer == drained.addr).unwrap();
    assert_eq!(demoted.attrs.local_pref(), Some(0));
    assert_eq!(demoted.attrs.communities().collect::<Vec<_>>(), TAG);
    // RFC 4271 §5: we attached the attribute, and did not originate the route.
    assert!(demoted.attrs.partial().has(8));
    // OTHER goes to the drained peer again, tagged, and now NET does.
    assert_eq!(
        announced(&out, &drained),
        [(p(NET), TAG.to_vec(), None), (p(OTHER), TAG.to_vec(), None)]
    );
    // The internal peer moves to the other path with an announcement; being
    // in the set changes nothing for it.
    assert_eq!(announced(&out, &internal), [(p(NET), vec![], Some(100))]);

    // The same set again is no change.
    out.clear();
    rib.set_draining(set, now(), &mut out);
    assert!(out.is_empty(), "{out:?}");
    // A route that arrives meanwhile is treated alike.
    send(&mut rib, &drained, &[65_001], "203.0.113.0/24", &mut out);
    assert_eq!(
        announced(&out, &internal),
        [(p("203.0.113.0/24"), TAG.to_vec(), Some(0))]
    );

    out.clear();
    rib.set_draining(BTreeSet::new(), now(), &mut out);
    let (from, a) = best(&rib);
    assert_eq!(from, drained.addr);
    assert!(a.communities.is_empty() && a.local_pref.is_none(), "{a:?}");
    assert_eq!(announced(&out, &internal).len(), 2, "{out:?}");
}

/// The set is of addresses: it holds for a session that comes up later, and
/// new policies do not end it.
#[test]
fn draining_outlives_the_session_and_the_policies() {
    let mut rib = Rib::new(LOCAL_AS);
    let drained = peer("10.0.0.1", 65_001, 1);
    let other = peer("10.0.0.2", 65_002, 2);
    let mut out = Vec::new();
    rib.set_draining(BTreeSet::from([drained.addr]), now(), &mut out);
    assert!(out.is_empty(), "{out:?}");
    rib.peer_up(other.clone(), now(), &mut out);
    send(&mut rib, &other, &[65_002], NET, &mut out);
    out.clear();
    rib.peer_up(drained.clone(), now(), &mut out);
    assert_eq!(announced(&out, &drained), [(p(NET), TAG.to_vec(), None)]);
    out.clear();
    rib.set_policies(Box::new(crate::AcceptAll), &[drained.addr], now(), &mut out);
    assert!(out.is_empty(), "{out:?}");
    send(&mut rib, &other, &[65_002], OTHER, &mut out);
    assert_eq!(announced(&out, &drained), [(p(OTHER), TAG.to_vec(), None)]);
}
