//! Route reflection (RFC 4456): who is sent whose routes, the attributes
//! reflected routes carry, and the routes ignored for having been here.

use super::*;
use crate::{AcceptAll, Imported, PathLimit, Policies, Verdict};

const CLUSTER: ClusterId = ClusterId(0x0a0a_0a0a);

/// What `internal` makes of a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Client,
    NonClient,
    External,
}

/// Peer `n` of a reflector, `10.0.0.n` with BGP Identifier `n`.
fn of_reflector(n: u32, kind: Kind) -> PeerInfo {
    let remote_as = match kind {
        Kind::External => 65_000 + n,
        _ => LOCAL_AS.0,
    };
    let mut info = peer(&format!("10.0.0.{n}"), remote_as, n);
    if kind != Kind::External {
        info.reflector = Some(Reflector {
            router_id: RouterId::new(1).unwrap(),
            cluster_id: CLUSTER,
            client: kind == Kind::Client,
            client_to_client: true,
        });
    }
    info
}

/// A RIB with those peers up, and our BGP Identifier 99.
fn rib_with(peers: &[&PeerInfo], policies: Box<dyn Policies>) -> Rib {
    let mut rib = Rib::with_policies(LOCAL_AS, policies);
    rib.set_router_id(RouterId::new(99).unwrap());
    for info in peers {
        outputs(|o| rib.peer_up((*info).clone(), now(), o));
    }
    rib
}

fn id(n: u32) -> Option<RouterId> {
    RouterId::new(n)
}

/// The attributes an internal peer sends a route with: `path` and the next
/// hop of the border router, 192.0.2.1.
fn internal(path: &[u32], originator: Option<u32>, clusters: &[u32]) -> PathAttrs {
    let mut a = attrs(path, "192.0.2.1");
    a.local_pref = Some(150);
    a.med = Some(7);
    if originator.is_some() || !clusters.is_empty() {
        a.reflection = Some(Box::new(Reflection {
            originator: originator.and_then(RouterId::new),
            clusters: clusters.iter().map(|c| ClusterId(*c)).collect(),
            from: None,
        }));
    }
    a
}

/// The attributes of the one route announced to `to`, if any was.
fn sent(out: &[Output], to: &PeerInfo) -> Option<PathAttrs> {
    let updates: Vec<_> = sends(out, to.addr)
        .into_iter()
        .flat_map(|m| decode_sent(m, to))
        .collect();
    assert!(updates.len() <= 1, "{updates:?}");
    let d = DecodedUpdate {
        message: updates.into_iter().next()?,
        ..DecodedUpdate::default()
    };
    let next_hop = announced(&d).next()?.next_hop;
    Some(PathAttrs::from_update(&d.message, next_hop))
}

/// Clients of ours in two clusters: a route goes through that of the client it is from, and through
/// that of the client it is for if that is another.
#[test]
fn a_route_goes_through_the_clusters_of_its_client_and_of_the_next() {
    let in_cluster = |n: u32, kind, cluster| {
        let mut info = of_reflector(n, kind);
        info.reflector.as_mut().unwrap().cluster_id = ClusterId(cluster);
        info
    };
    let all = [
        in_cluster(1, Kind::Client, 1),
        in_cluster(2, Kind::Client, 2),
        in_cluster(3, Kind::Client, 1),
        in_cluster(4, Kind::NonClient, 9),
    ];
    // What each hears of a route from each, with 7 in the list that it came with.
    for (from, heard) in [
        (
            0,
            [
                None,
                Some(vec![2, 1, 7]),
                Some(vec![1, 7]),
                Some(vec![1, 7]),
            ],
        ),
        (
            1,
            [
                Some(vec![1, 2, 7]),
                None,
                Some(vec![1, 2, 7]),
                Some(vec![2, 7]),
            ],
        ),
        (
            3,
            [Some(vec![1, 7]), Some(vec![2, 7]), Some(vec![1, 7]), None],
        ),
    ] {
        let peers: Vec<&PeerInfo> = all.iter().collect();
        let mut rib = rib_with(&peers, Box::new(AcceptAll));
        let a = internal(&[64_496], None, &[7]);
        let out = outputs(|o| {
            rib.update(
                all[from].addr,
                &announce(&["198.51.100.0/24"], &a),
                now(),
                o,
            );
        });
        for (to, expected) in all.iter().zip(heard) {
            let got = sent(&out, to).and_then(|a| a.reflection);
            let list = got.map(|r| r.clusters.iter().map(|c| c.0).collect::<Vec<_>>());
            assert_eq!(list, expected, "{from} to {}", to.addr);
        }
    }
}

#[test]
fn routes_are_reflected_as_the_table_of_section_6_says() {
    // RFC 4456 §6: "A route from an EBGP peer: Reflect to all the client
    // and non-client peers"; "from a non-client: Reflect to all the
    // clients"; "from a client: Reflect to all the non-client peers and
    // also to the client peers". And everything to external peers (RFC 4271
    // §9.2).
    use Kind::{Client, External, NonClient};
    for from in [Client, NonClient, External] {
        for to in [Client, NonClient, External] {
            for meshed in [false, true] {
                let mut source = of_reflector(1, from);
                let mut target = of_reflector(2, to);
                for info in [&mut source, &mut target] {
                    if let Some(r) = &mut info.reflector {
                        r.client_to_client = !meshed;
                    }
                }
                let mut rib = rib_with(&[&source, &target], Box::new(AcceptAll));
                let a = match from {
                    External => attrs(&[65_001], "10.0.0.1"),
                    _ => internal(&[64_496], None, &[]),
                };
                let out = outputs(|o| {
                    rib.update(source.addr, &announce(&["198.51.100.0/24"], &a), now(), o);
                });
                let expected = match (from, to) {
                    // `client-to-client no`: the clients are meshed.
                    (Client, Client) => !meshed,
                    (NonClient, NonClient) => false,
                    (_, _) => true,
                };
                let got = sent(&out, &target);
                assert_eq!(got.is_some(), expected, "{from:?} to {to:?}");
                // The attributes mark a reflected route and no other.
                let reflected = got.and_then(|a| a.reflection);
                assert_eq!(
                    reflected.is_some(),
                    expected && from != External && to != External,
                    "{from:?} to {to:?}"
                );
                // Never back to where it came from.
                assert_eq!(sent(&out, &source), None);
                // And withdrawn from whom it was sent to.
                let out = outputs(|o| {
                    rib.update(source.addr, &withdraw(&["198.51.100.0/24"]), now(), o);
                });
                assert_eq!(sends(&out, target.addr).len(), usize::from(expected));
            }
        }
    }
}

#[test]
fn a_router_that_is_no_reflector_reflects_nothing() {
    // RFC 4271 §9.2.
    let (a, b) = (peer("10.0.0.1", 65_000, 1), peer("10.0.0.2", 65_000, 2));
    let mut rib = rib_with(&[&a, &b], Box::new(AcceptAll));
    let out = outputs(|o| {
        let route = announce(&["198.51.100.0/24"], &internal(&[64_496], Some(5), &[6]));
        rib.update(a.addr, &route, now(), o);
    });
    assert_eq!(sent(&out, &b), None);
    // The route is used all the same.
    assert_eq!(fib(&out).len(), 1);
}

#[test]
fn a_reflected_route_carries_its_originator_and_the_cluster() {
    // RFC 4456 §8. §10: NEXT_HOP, AS_PATH, LOCAL_PREF and MED unchanged.
    let (from, to) = (of_reflector(1, Kind::Client), of_reflector(2, Kind::Client));
    let external = of_reflector(3, Kind::External);
    let mut rib = rib_with(&[&from, &to, &external], Box::new(AcceptAll));
    let mut announce_it = |a: &PathAttrs| {
        outputs(|o| {
            rib.update(from.addr, &announce(&["198.51.100.0/24"], a), now(), o);
        })
    };
    // Fresh from its originator, the client: both attributes are created.
    let mut expected = internal(&[64_496], Some(1), &[CLUSTER.0]);
    let out = announce_it(&internal(&[64_496], None, &[]));
    assert_eq!(sent(&out, &to), Some(expected.clone()));
    // External peers see neither.
    assert_eq!(sent(&out, &external).unwrap().reflection, None);
    // Reflected before, by another cluster: the ORIGINATOR_ID stays, "if
    // one already exists", and ours goes before the clusters there are.
    let out = announce_it(&internal(&[64_496], Some(42), &[8, 9]));
    expected = internal(&[64_496], Some(42), &[CLUSTER.0, 8, 9]);
    assert_eq!(sent(&out, &to), Some(expected.clone()));
    // A CLUSTER_LIST alone gets the sender's identifier.
    let out = announce_it(&internal(&[64_496], None, &[8, 9]));
    expected = internal(&[64_496], Some(1), &[CLUSTER.0, 8, 9]);
    assert_eq!(sent(&out, &to), Some(expected));
    // The external peer, which cannot tell the three apart, heard once.
    assert_eq!(sends(&out, external.addr).len(), 0);
}

#[test]
fn routes_that_have_been_here_are_ignored() {
    // RFC 4456 §8: our BGP Identifier as the ORIGINATOR_ID, or, from a client,
    // our CLUSTER_ID in the CLUSTER_LIST. The route the peer sent before goes.
    let client = of_reflector(1, Kind::Client);
    let other = of_reflector(2, Kind::NonClient);
    // Where we are no reflector.
    let plain = peer("10.0.0.3", 65_000, 3);
    for (from, a, ignored) in [
        (&client, internal(&[64_496], Some(99), &[8]), true),
        (
            &client,
            internal(&[64_496], Some(42), &[8, CLUSTER.0]),
            true,
        ),
        (&client, internal(&[64_496], Some(42), &[8]), false),
        // NOTE(interop): as with BIRD.
        (&other, internal(&[64_496], Some(99), &[8]), true),
        (
            &other,
            internal(&[64_496], Some(42), &[8, CLUSTER.0]),
            false,
        ),
        // The receiving half is a client's too, but it has no cluster.
        (&plain, internal(&[64_496], Some(99), &[8]), true),
        (
            &plain,
            internal(&[64_496], Some(42), &[8, CLUSTER.0]),
            false,
        ),
        // Our identifier in a CLUSTER_LIST is a cluster's name.
        (&plain, internal(&[64_496], Some(42), &[99]), false),
    ] {
        let mut rib = rib_with(&[from], Box::new(AcceptAll));
        let update = |rib: &mut Rib, a: &PathAttrs| {
            outputs(|o| rib.update(from.addr, &announce(&["198.51.100.0/24"], a), now(), o))
        };
        update(&mut rib, &internal(&[64_496], None, &[]));
        update(&mut rib, &a);
        let kept = usize::from(!ignored);
        assert_eq!(rib.loc_rib(V4).count(), kept, "{:?}", a.reflection);
        assert_eq!(routes(&rib, V4, p("198.51.100.0/24")).len(), kept);
    }
}

#[test]
fn two_reflectors_do_not_loop() {
    // RFC 4456 §7: a client with two reflectors, which peer with each other
    // as non-clients. Each takes what the other reflected and prefers the
    // client's own route. In one cluster it does not go to the clients again.
    for same_cluster in [true, false] {
        let other = ClusterId(if same_cluster { CLUSTER.0 } else { 5 });
        let client = of_reflector(1, Kind::Client);
        let to_other = of_reflector(2, Kind::NonClient);
        let mut first = rib_with(&[&client, &to_other], Box::new(AcceptAll));
        let mut to_first = of_reflector(3, Kind::NonClient);
        to_first.reflector.as_mut().unwrap().cluster_id = other;
        let mut client_of_other = client.clone();
        client_of_other.reflector.as_mut().unwrap().cluster_id = other;
        let mut second = rib_with(&[&client_of_other, &to_first], Box::new(AcceptAll));

        let route = announce(&["198.51.100.0/24"], &internal(&[64_496], None, &[]));
        let out = outputs(|o| first.update(client.addr, &route, now(), o));
        let a = sent(&out, &to_other).unwrap();
        let reflected = announce(&["198.51.100.0/24"], &a);
        // The second hears of it from the first alone, for now.
        let out = outputs(|o| second.update(to_first.addr, &reflected, now(), o));
        let got = sent(&out, &client_of_other);
        if same_cluster {
            assert_eq!(second.loc_rib(V4).count(), 1);
            assert_eq!(got, None);
            let offered = second.offered_after(client.addr, V4, None).count();
            assert_eq!(offered, 0);
        } else {
            let r = got.unwrap().reflection.unwrap();
            // The client knows its own route by the ORIGINATOR_ID.
            assert_eq!(r.originator, id(1));
            assert_eq!(*r.clusters, [other, CLUSTER]);
        }
        // Then from the client itself: the same originator, and the
        // shorter CLUSTER_LIST wins (RFC 4456 §9).
        outputs(|o| second.update(client.addr, &route, now(), o));
        let best: Vec<_> = second.loc_rib(V4).map(|(_, r)| r.peer).collect();
        assert_eq!(best, [client.addr]);
        // Withdrawn everywhere, nothing is left going round.
        outputs(|o| second.update(client.addr, &withdraw(&["198.51.100.0/24"]), now(), o));
        outputs(|o| second.update(to_first.addr, &withdraw(&["198.51.100.0/24"]), now(), o));
        assert_eq!(second.loc_rib(V4).count(), 0);
    }
}

/// An export policy that changes everything RFC 4456 §10 names, and a
/// community; `all` is `set next-hop self all`.
struct Meddling {
    all: bool,
}

impl Policies for Meddling {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        a: &AttrSet,
        _: RovState,
    ) -> Imported {
        // Import policy reaches the reflection attributes no more.
        let mut a = a.unpack();
        a.reflection = None;
        a.marks.next_hop = true;
        Verdict::Modified(a.into()).into()
    }

    fn export(
        &self,
        to: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        a: &AttrSet,
        _: RovState,
    ) -> Verdict {
        let mut a = a.unpack();
        let IpAddr::V4(us) = to.local_addr else {
            return Verdict::Reject;
        };
        a.next_hop = NextHop::Ipv4(us);
        a.marks.next_hop = self.all;
        a.as_path = a.as_path.prepend(Asn(65_000));
        a.local_pref = Some(1);
        a.med = Some(1);
        a.communities = Box::new([Community(5)]);
        a.reflection = None;
        Verdict::Modified(a.into())
    }
}

#[test]
fn export_policy_cannot_change_what_a_reflector_must_leave_alone() {
    for all in [false, true] {
        let (from, to) = (of_reflector(1, Kind::Client), of_reflector(2, Kind::Client));
        let external = of_reflector(3, Kind::External);
        let mut rib = rib_with(&[&from, &to, &external], Box::new(Meddling { all }));
        let out = outputs(|o| {
            let route = announce(&["198.51.100.0/24"], &internal(&[64_496], None, &[]));
            rib.update(from.addr, &route, now(), o);
        });
        let mut expected = internal(&[64_496], Some(1), &[CLUSTER.0]);
        // What §10 does not name is policy's.
        expected.communities = Box::new([Community(5)]);
        // RFC 4271 §5: attached by another than the originator.
        expected
            .partial
            .set(bgpfc_wire::attribute::code::COMMUNITIES);
        if all {
            expected.next_hop = NextHop::Ipv4(Ipv4Addr::new(10, 0, 0, 254));
        }
        assert_eq!(sent(&out, &to), Some(expected));
        // A route from an external peer is not reflected: all of policy
        // holds for it.
        let out = outputs(|o| {
            let route = announce(&["203.0.113.0/24"], &attrs(&[65_003], "10.0.0.3"));
            rib.update(external.addr, &route, now(), o);
        });
        let got = sent(&out, &to).unwrap();
        assert_eq!(got.next_hop, NextHop::Ipv4(Ipv4Addr::new(10, 0, 0, 254)));
        assert_eq!((got.local_pref, got.med), (Some(1), Some(1)));
        assert_eq!(got.reflection, None);
    }
}

#[test]
fn a_client_with_add_path_gets_every_path_of_the_others() {
    // RFC 7911 with RFC 4456: the paths of two clients to one prefix, each
    // with its own originator; the ones a single best path would hide.
    let (a, b) = (of_reflector(1, Kind::Client), of_reflector(2, Kind::Client));
    let mut c = of_reflector(3, Kind::Client);
    c.add_path_send = vec![(V4, PathLimit::All)];
    let mut rib = rib_with(&[&a, &b, &c], Box::new(AcceptAll));
    for from in [&a, &b] {
        outputs(|o| {
            let route = announce(&["198.51.100.0/24"], &internal(&[64_496], None, &[]));
            rib.update(from.addr, &route, now(), o);
        });
    }
    let originators: Vec<_> = rib
        .sent_paths(c.addr, V4)
        .iter()
        .map(|(_, _, a)| a.reflection().unwrap().originator)
        .collect();
    assert_eq!(originators, [id(1), id(2)]);
}
