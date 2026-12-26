//! A route server (RFC 7947): what a client is sent of the others' routes.

use bgpfc_wire::community::ExtendedCommunity;

use super::*;
use crate::{Imported, Policies, Verdict};

const NET: &str = "203.0.113.0/24";

/// Client `n`, or an external peer that is none.
fn peer(n: u8, client: bool) -> PeerInfo {
    let mut info = super::peer(&format!("10.0.0.{n}"), 65_000 + u32::from(n), u32::from(n));
    if client {
        info.options.route_server = crate::peer::RouteServer::ForClient;
    }
    info.advertisement_interval = Duration::ZERO;
    info
}

/// What client `n` sends: the path is `n`'s AS and `more`.
fn route(n: u8, more: &[u32]) -> PathAttrs {
    let path: Vec<u32> = [&[65_000 + u32::from(n)], more].concat();
    let mut a = attrs(&path, &format!("10.0.0.{n}"));
    a.med = Some(u32::from(n));
    a
}

/// BIRD does what the communities say towards the clients of a route server too, unless it is told
/// not to interpret any, and keeps non-transitive ones to itself.
#[test]
fn communities_of_clients_may_be_heeded() {
    use crate::peer::Communities;
    let from = Source::of(&peer(1, true));
    let mut a = route(1, &[]);
    a.communities = [Community::new(65_001, 7)].into();
    a.ext_communities = vec![ExtendedCommunity([0x40, 2, 0, 1, 0, 0, 0, 1])].into();
    let mut stays = a.clone();
    stays.communities = [Community::NO_EXPORT].into();
    let sent = |a: &PathAttrs, communities| {
        let mut to = peer(2, true);
        to.options.passes.communities = communities;
        let sent = export(LOCAL_AS, V4, from, &a.pack(), &to)?;
        Some((sent.communities.len(), sent.ext_communities.len()))
    };
    assert_eq!(sent(&a, Communities::Usual), Some((1, 1)));
    assert_eq!(sent(&stays, Communities::Usual), Some((1, 1)));
    assert_eq!(sent(&a, Communities::Heeded), Some((1, 0)));
    assert_eq!(sent(&stays, Communities::Heeded), None);
    assert_eq!(sent(&stays, Communities::Passed), Some((1, 0)));
}

/// Lets no route with the community `0:AS` through to the client of that AS, as
/// exchanges have it.
struct Blocks;

impl Policies for Blocks {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Imported {
        Verdict::Accept.into()
    }

    fn export(
        &self,
        to: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        a: &AttrSet,
        _: RovState,
    ) -> Verdict {
        let asn = u16::try_from(to.remote_as.0).unwrap();
        if a.has_community(Community::new(0, asn)) {
            Verdict::Reject
        } else {
            Verdict::Accept
        }
    }
}

fn server(peers: &[PeerInfo]) -> Rib {
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(Blocks));
    for p in peers {
        outputs(|o| rib.peer_up(p.clone(), now(), o));
    }
    rib
}

#[test]
fn a_client_is_sent_the_route_as_it_came() {
    let clients = [peer(1, true), peer(2, true), peer(3, false)];
    let mut rib = server(&clients);
    let mut a = route(1, &[64_511]);
    a.communities = vec![Community::NO_EXPORT, Community::new(65_001, 7)].into();
    // A non-transitive one.
    a.ext_communities = vec![ExtendedCommunity([0x40, 2, 0, 1, 0, 0, 0, 1])].into();
    a.normalise();
    let out = outputs(|o| rib.update(clients[0].addr, &announce(&[NET], &a), now(), o));
    let sent = &decode_sent(sends(&out, clients[1].addr)[0], &clients[1])[0];
    let next_hop = NextHop::Ipv4(sent.next_hop().unwrap());
    // RFC 7947 §2.2.1 to §2.2.4: all of it.
    assert_eq!(PathAttrs::from_update(sent, next_hop), a);
    // And NO_EXPORT holds for a neighbor that is no client.
    assert_eq!(sends(&out, clients[2].addr).len(), 0);

    // One of our own has our AS and address, or it would lead nowhere.
    let networks = [(p("198.51.100.0/24"), crate::Network::default())];
    let own = crate::Origination {
        networks: networks.into_iter().collect(),
        ..crate::Origination::default()
    };
    let out = outputs(|o| rib.set_origination(own, now(), o));
    let sent = &decode_sent(sends(&out, clients[1].addr)[0], &clients[1])[0];
    assert_eq!(sent.as_path().unwrap(), &AsPath::sequence(&[LOCAL_AS]));
    assert_eq!(
        IpAddr::from(sent.next_hop().unwrap()),
        clients[1].local_addr
    );
}

#[test]
fn no_path_is_hidden_from_a_client() {
    let clients: Vec<PeerInfo> = (1..=4).map(|n| peer(n, true)).collect();
    let mut rib = server(&clients);
    let told = |rib: &Rib, n: usize| -> Option<Asn> {
        let mut has = rib.adj_rib_out(clients[n - 1].addr, V4);
        has.next().map(|(_, a)| a.as_path().first_asn().unwrap())
    };
    let send = |rib: &mut Rib, n: u8, a: &PathAttrs| {
        let u = announce(&[NET], a);
        outputs(|o| rib.update(clients[usize::from(n) - 1].addr, &u, now(), o))
    };
    // 1 has the best, 2 the next, 3 the worst. 1's is not for 4.
    let mut best = route(1, &[]);
    best.communities = vec![Community::new(0, 65_004)].into();
    send(&mut rib, 3, &route(3, &[64_511, 64_512]));
    send(&mut rib, 2, &route(2, &[64_511]));
    let out = send(&mut rib, 1, &best);
    assert_eq!(told(&rib, 4), Some(Asn(65_002)));
    // It had that before: nothing to say to it.
    assert_eq!(sends(&out, clients[3].addr).len(), 0);
    assert_eq!(told(&rib, 3), Some(Asn(65_001)));
    // The best client's own route is not sent back, but the next is there for
    // it too.
    assert_eq!(told(&rib, 1), Some(Asn(65_002)));

    // A change behind the best reaches those that have it, and them alone.
    let out = send(&mut rib, 2, &route(2, &[64_511, 64_512, 64_513]));
    assert_eq!(told(&rib, 4), Some(Asn(65_003)));
    assert_eq!(sends(&out, clients[3].addr).len(), 1);
    assert_eq!(sends(&out, clients[2].addr).len(), 0);
    // One that is let through no longer goes, with nothing else left: gone.
    let mut none = route(2, &[64_511]);
    none.communities = vec![Community::new(0, 65_004)].into();
    send(&mut rib, 2, &none);
    assert_eq!(told(&rib, 4), Some(Asn(65_003)));
    outputs(|o| rib.peer_down(clients[2].addr, now(), o));
    assert_eq!(told(&rib, 4), None);
    // The best that is let through again takes over.
    send(&mut rib, 1, &route(1, &[]));
    assert_eq!(told(&rib, 4), Some(Asn(65_001)));

    // Nothing is kept once the clients are gone.
    for c in &clients {
        outputs(|o| rib.peer_down(c.addr, now(), o));
    }
    assert_eq!(rib.s.nexthops.pool.len(), 0);
}

/// BIRD without `secondary`: a client that the best route is kept from has nothing.
#[test]
fn a_client_may_be_for_the_best_route_alone() {
    let clients: Vec<PeerInfo> = (1..=4)
        .map(|n| {
            let mut p = peer(n, true);
            p.options.route_server = crate::peer::RouteServer::BestOnly;
            p
        })
        .collect();
    let mut rib = server(&clients);
    let told = |rib: &Rib, n: usize| -> Option<Asn> {
        let mut has = rib.adj_rib_out(clients[n - 1].addr, V4);
        has.next().map(|(_, a)| a.as_path().first_asn().unwrap())
    };
    let mut best = route(1, &[]);
    best.communities = vec![Community::new(0, 65_004)].into();
    for (n, a) in [(2, &route(2, &[64_511])), (1, &best)] {
        let u = announce(&[NET], a);
        outputs(|o| rib.update(clients[n - 1].addr, &u, now(), o));
    }
    // It is 1's own, for 2 and 3, and not for 4. Our AS is on no path all the same.
    let has: Vec<_> = (1..=4).map(|n| told(&rib, n)).collect();
    assert_eq!(has, [None, Some(Asn(65_001)), Some(Asn(65_001)), None]);
}
