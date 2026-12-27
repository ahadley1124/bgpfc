//! What a monitoring station is told of the RIB (RFC 7854 §5, RFC 8671
//! §5.1, RFC 9069 §5): that following the changes gives the tables.

use std::collections::BTreeMap;

use bgpfc_wire::types::PathId;
use proptest::prelude::*;

use super::restart::{gr_peer, retention, secs};
use super::*;
use crate::monitor::Page;
use crate::nexthop::{KernelRoute, KernelUpdate, Via};
use crate::{Change, Policies, Verdict, Watch};

/// Import policy by the third octet of the prefix: it rejects one in five,
/// marks another, and with `strict` rejects two.
struct ByPrefix {
    strict: bool,
}

impl Policies for ByPrefix {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        p: Prefix,
        a: &AttrSet,
        _: RovState,
    ) -> crate::Imported {
        let IpAddr::V4(addr) = p.addr() else {
            return Verdict::Accept.into();
        };
        match addr.octets()[2] % 5 {
            0 => Verdict::Reject.into(),
            1 if self.strict => Verdict::Reject.into(),
            2 => {
                let mut a = a.unpack();
                a.local_pref = Some(if self.strict { 50 } else { 200 });
                Verdict::Modified(a.into()).into()
            }
            _ => Verdict::Accept.into(),
        }
    }
    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        _: &AttrSet,
        _: RovState,
    ) -> Verdict {
        Verdict::Accept
    }
}

type InKey = (IpAddr, Prefix, Option<PathId>);

/// What a station that follows the changes has.
#[derive(Debug, Default, PartialEq)]
struct Mirror {
    adj_in: BTreeMap<InKey, PathAttrs>,
    loc: BTreeMap<Prefix, PathAttrs>,
}

fn put<K: Ord>(map: &mut BTreeMap<K, PathAttrs>, key: K, attrs: Option<&Arc<AttrSet>>) {
    match attrs {
        Some(a) => map.insert(key, a.unpack()),
        None => map.remove(&key),
    };
}

impl Mirror {
    fn follow(&mut self, rib: &mut Rib) {
        rib.changes(|c| match c {
            Change::AdjRibIn {
                peer,
                prefix,
                path_id,
                attrs,
                removed,
                ..
            } => {
                assert!(!(removed && attrs.is_some()));
                put(&mut self.adj_in, (peer.addr, prefix, path_id), attrs);
            }
            Change::LocRib { prefix, attrs, .. } => put(&mut self.loc, prefix, attrs),
        });
    }

    /// What the tables say: a dump.
    fn dump(rib: &Rib) -> Mirror {
        Mirror {
            adj_in: rib
                .adj_ribs_in_after(V4, None)
                .flat_map(|(p, routes)| {
                    routes
                        .filter_map(move |r| {
                            let a = r.post_policy()?.unpack();
                            Some(((r.peer, p, r.path_id), a))
                        })
                        .collect::<Vec<_>>()
                })
                .collect(),
            loc: rib
                .loc_rib(V4)
                .map(|(p, r)| (p, r.attrs.unpack()))
                .collect(),
        }
    }
}

const WATCH: Watch = Watch {
    adj_ribs_in: true,
    loc_rib: true,
};

fn nth(i: u8) -> Prefix {
    p(&format!("10.1.{i}.0/24"))
}

#[test]
fn nothing_is_noted_unless_it_is_watched() {
    let mut rib = Rib::new(LOCAL_AS);
    let e1 = peer("10.0.0.1", 65_001, 1);
    let route = announce(&["192.0.2.0/24"], &attrs(&[65_001], "10.0.0.1"));
    outputs(|o| rib.peer_up(e1.clone(), now(), o));
    outputs(|o| rib.update(e1.addr, &route, now(), o));
    rib.watch(WATCH);
    rib.changes(|c| panic!("{c:?}"));
    // The same route again is no change.
    outputs(|o| rib.update(e1.addr, &route, now(), o));
    rib.changes(|c| panic!("{c:?}"));
    outputs(|o| rib.update(e1.addr, &withdraw(&["192.0.2.0/24"]), now(), o));
    let mut n = 0;
    rib.changes(|_| n += 1);
    assert_eq!(n, 2);
    rib.changes(|c| panic!("{c:?}"));
    // Nor is there anything left to withdraw.
    outputs(|o| rib.update(e1.addr, &withdraw(&["192.0.2.0/24"]), now(), o));
    let input = rib.peer_stats(e1.addr).unwrap().input;
    assert_eq!((input.announced, input.duplicate_announcements), (2, 1));
    assert_eq!((input.withdrawn, input.withdrawn_in_vain), (2, 1));
}

#[test]
fn a_route_the_rib_removed_by_itself_is_told_apart() {
    let mut rib = Rib::new(LOCAL_AS);
    let e1 = gr_peer("10.0.0.1", 65_001, 1);
    let two = announce(
        &["192.0.2.0/24", "198.51.100.0/24"],
        &attrs(&[65_001], "10.0.0.1"),
    );
    let t0 = now();
    outputs(|o| rib.peer_up(e1.clone(), t0, o));
    outputs(|o| rib.update(e1.addr, &two, t0, o));
    outputs(|o| {
        rib.peer_retain(e1.addr, &retention(false), t0, o);
    });
    outputs(|o| rib.peer_up(e1.clone(), t0, o));
    rib.watch(WATCH);
    let one = announce(&["192.0.2.0/24"], &attrs(&[65_001], "10.0.0.1"));
    outputs(|o| rib.update(e1.addr, &one, t0, o));
    outputs(|o| rib.end_of_rib(e1.addr, V4, t0, o));
    let mut gone = Vec::new();
    rib.changes(|c| {
        if let Change::AdjRibIn {
            prefix,
            attrs,
            removed,
            ..
        } = c
        {
            gone.push((prefix, attrs.is_some(), removed));
        }
    });
    assert_eq!(gone, [(p("198.51.100.0/24"), false, true)]);
}

#[test]
fn the_reasons_routes_are_not_kept_are_counted() {
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(ByPrefix { strict: false }));
    rib.set_router_id(RouterId::new(99).unwrap());
    let i1 = peer("10.0.0.1", 65_000, 1);
    outputs(|o| rib.peer_up(i1.clone(), now(), o));
    let mut own = attrs(&[], "10.0.0.1");
    own.reflection = Some(Box::new(crate::Reflection {
        originator: RouterId::new(99),
        clusters: Box::default(),
        from: None,
    }));
    for update in [
        announce(&["10.1.0.0/24", "10.1.1.0/24"], &attrs(&[7], "10.0.0.1")),
        announce(&["10.1.2.0/24"], &attrs(&[7, 65_000], "10.0.0.1")),
        announce(&["10.1.3.0/24"], &own),
    ] {
        outputs(|o| rib.update(i1.addr, &update, now(), o));
    }
    let input = rib.peer_stats(i1.addr).unwrap().input;
    assert_eq!(
        (input.rejected, input.as_loops, input.originator_loops),
        (1, 1, 1)
    );
    assert_eq!(input.cluster_loops, 0);
}

/// Everything a page at a time.
fn paged(rib: &Rib, to: IpAddr, scan: usize) -> Vec<(Prefix, Option<PathId>, PathAttrs)> {
    let mut all = Vec::new();
    let mut from = None;
    loop {
        let Page { routes, next } = rib.adj_rib_out_after(to, V4, from, scan);
        all.extend(routes.into_iter().map(|(p, i, a)| (p, i, a.unpack())));
        from = next;
        if from.is_none() {
            return all;
        }
    }
}

#[derive(Clone, Debug)]
enum Op {
    Announce(usize, Vec<u8>, u8, u32),
    Withdraw(usize, Vec<u8>, u32),
    Down(usize),
    Retain(usize),
    Up(usize),
    EndOfRib(usize),
    Policy(bool),
    Disable(usize),
    Kernel(bool),
    Flush(u64),
}

fn op() -> impl Strategy<Value = Op> {
    let who = 0usize..4;
    let some = || proptest::collection::vec(0u8..12, 1..5);
    prop_oneof![
        8 => (who.clone(), some(), 0u8..4, 1u32..3)
            .prop_map(|(w, v, k, i)| Op::Announce(w, v, k, i)),
        4 => (who.clone(), some(), 1u32..3).prop_map(|(w, v, i)| Op::Withdraw(w, v, i)),
        1 => who.clone().prop_map(Op::Down),
        1 => who.clone().prop_map(Op::Retain),
        3 => who.clone().prop_map(Op::Up),
        1 => who.clone().prop_map(Op::EndOfRib),
        1 => any::<bool>().prop_map(Op::Policy),
        1 => who.prop_map(Op::Disable),
        1 => any::<bool>().prop_map(Op::Kernel),
        1 => (1u64..200).prop_map(Op::Flush),
    ]
}

/// Four peers: the third sends and takes several paths of a prefix, and the
/// fourth's routes are paced.
fn four() -> Vec<PeerInfo> {
    let mut peers: Vec<PeerInfo> = (1..=4)
        .map(|i| gr_peer(&format!("10.0.0.{i}"), 65_000 + i, i))
        .collect();
    peers[2].add_path_receive = vec![V4];
    peers[2].add_path_send = vec![(V4, crate::PathLimit::All)];
    peers[3].advertisement_interval = secs(30);
    peers
}

fn update_of(op: &Op, peers: &[PeerInfo]) -> DecodedUpdate {
    let mut update = match op {
        Op::Announce(w, which, kind, _) => {
            let mut a = attrs(&[65_001 + u32::try_from(*w).unwrap()], "10.0.0.77");
            a.med = Some(u32::from(*kind));
            let mut u = announce(&["10.1.0.0/24"], &a);
            u.message.nlri = which.iter().map(|i| nth(*i)).collect();
            u
        }
        Op::Withdraw(_, which, _) => {
            let mut u = withdraw(&["10.1.0.0/24"]);
            u.message.withdrawn = which.iter().map(|i| nth(*i)).collect();
            u
        }
        _ => disabling(V4, withdraw(&["10.1.0.0/24"])),
    };
    if let Op::Announce(w, _, _, id) | Op::Withdraw(w, _, id) = op
        && !peers[*w].add_path_receive.is_empty()
    {
        let ids = |n: usize| vec![PathId(*id); n];
        update.message.path_ids = Some(Box::new(bgpfc_wire::update::PathIds {
            nlri: ids(update.message.nlri.len()),
            withdrawn: ids(update.message.withdrawn.len()),
            ..Default::default()
        }));
    }
    update
}

/// Do `op`, and to the mirror what a station does by itself: forget the
/// routes of a peer that went down, and take the table of one that came up.
fn act(rib: &mut Rib, op: &Op, peers: &[PeerInfo], t: Instant, mirror: &mut Mirror) {
    let mut out = Vec::new();
    match op {
        Op::Announce(w, ..) | Op::Withdraw(w, ..) | Op::Disable(w) => {
            rib.update(peers[*w].addr, &update_of(op, peers), t, &mut out);
        }
        Op::Down(w) | Op::Retain(w) => {
            let addr = peers[*w].addr;
            if matches!(op, Op::Down(_)) {
                rib.peer_down(addr, t, &mut out);
            } else if rib.peer(addr).is_some() {
                rib.peer_retain(addr, &retention(false), t, &mut out);
            }
            mirror.follow(rib);
            mirror.adj_in.retain(|(a, ..), _| *a != addr);
        }
        Op::Up(w) => {
            if rib.peer(peers[*w].addr).is_none() {
                rib.peer_up(peers[*w].clone(), t, &mut out);
                mirror.follow(rib);
                let stale = Mirror::dump(rib).adj_in;
                let theirs = stale
                    .into_iter()
                    .filter(|((a, ..), _)| *a == peers[*w].addr);
                mirror.adj_in.extend(theirs);
            }
        }
        Op::EndOfRib(w) => {
            rib.end_of_rib(peers[*w].addr, V4, t, &mut out);
        }
        Op::Policy(strict) => {
            let all: Vec<IpAddr> = peers.iter().map(|p| p.addr).collect();
            rib.set_policies(Box::new(ByPrefix { strict: *strict }), &all, t, &mut out);
            rib.reimport(&all, t, &mut out);
        }
        Op::Kernel(there) => {
            let connected = KernelRoute {
                is_shared: false,
                protocol: 4,
                prefix: p("10.0.0.0/24"),
                metric: 0,
                via: Via::Unicast {
                    gateway: None,
                    oif: 2,
                    onlink: false,
                    labels: bgpfc_wire::encap::Stack::default(),
                },
            };
            let table = KernelUpdate::Table {
                faults: Vec::new(),
                networks: Vec::new(),
                link_locals: Vec::new(),
                addresses: Vec::new(),
                routes: Vec::from_iter(there.then_some(connected)),
                links: Vec::new(),
            };
            rib.kernel(table, t, &mut out);
        }
        Op::Flush(_) => rib.flush(t, &mut out),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn following_the_changes_gives_the_tables(ops in proptest::collection::vec(op(), 1..60)) {
        let mut rib = Rib::with_policies(LOCAL_AS, Box::new(ByPrefix { strict: false }));
        rib.watch(WATCH);
        let peers = four();
        let mut mirror = Mirror::default();
        let mut t = now();
        for op in &ops {
            if let Op::Flush(n) = op {
                t += secs(*n);
            }
            act(&mut rib, op, &peers, t, &mut mirror);
            mirror.follow(&mut rib);
            // Of the peers whose session is up, which is all a station knows.
            let mut want = Mirror::dump(&rib);
            want.adj_in.retain(|(a, ..), _| rib.peer(*a).is_some());
            mirror.adj_in.retain(|(a, ..), _| rib.peer(*a).is_some());
            prop_assert_eq!(&mirror, &want, "after {:?}", op);
            for peer in &peers {
                let whole: Vec<_> = if peer.add_path_send.is_empty() {
                    rib.adj_rib_out(peer.addr, V4).map(|(p, a)| (p, None, a)).collect()
                } else {
                    rib.sent_paths(peer.addr, V4)
                        .into_iter()
                        .map(|(p, i, a)| (p, Some(i), a))
                        .collect()
                };
                let whole: Vec<_> = whole
                    .into_iter()
                    .map(|(p, i, a)| (p, i, a.unpack()))
                    .collect();
                prop_assert_eq!(paged(&rib, peer.addr, 3), whole);
            }
        }
    }
}

/// What a monitoring station is told of routes is what they are, whatever
/// the session they came over could carry: four-octet AS numbers with no
/// `AS4_PATH`, IPv4 routes with an IPv6 next hop, and Path Identifiers where
/// the routes have them.
#[test]
fn a_batch_is_described_as_it_is() {
    use bgpfc_wire::as_path::AsPath;
    use bgpfc_wire::update::{AddPathFamilies, DecodeContext};
    let v4 = AddressFamily::IPV4_UNICAST;
    let mut attrs = PathAttrs::from_update(
        &UpdateMessage::default(),
        NextHop::Ipv4("192.0.2.1".parse().unwrap()),
    );
    attrs.as_path = AsPath::sequence(&[Asn(4_200_000_000)]);
    let native = attrs.pack();
    attrs.next_hop = NextHop::Ipv6 {
        global: "2001:db8::1".parse().unwrap(),
        link_local: None,
    };
    let over_v6 = attrs.pack();
    let ctx = |add_path| DecodeContext {
        local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
        signed_paths: bgpfc_wire::bgpsec::SignedFamilies::NONE,
        confederation: bgpfc_wire::update::Confederation::Outside,
        next_hops: bgpfc_wire::update::NextHops::Global,
        four_octet_as: true,
        peer: PeerKind::Internal,
        allow_as_set: false,
        extended_next_hop: true,
        add_path,
    };
    let decode = |m: &[u8], add_path| UpdateMessage::decode(&m[19..], &ctx(add_path)).unwrap();

    let mut plain = crate::Batch::default();
    plain.withdraw.push(nth(1));
    plain.announce(&native, nth(2));
    plain.announce(&over_v6, nth(3));
    let messages = plain
        .describe(v4, &crate::Names::default())
        .unwrap()
        .messages;
    assert_eq!(messages.len(), 3);
    let updates: Vec<_> = (messages.iter())
        .map(|m| decode(m, AddPathFamilies::NONE))
        .collect();
    assert_eq!(updates[0].message.withdrawn, [nth(1)]);
    for (update, (set, prefix)) in updates[1..]
        .iter()
        .zip([(&native, nth(2)), (&over_v6, nth(3))])
    {
        let part = crate::attrs::announced(update).next().unwrap();
        let (next_hop, prefixes, ids) = (part.next_hop, part.prefixes, part.ids);
        assert_eq!(
            (next_hop, prefixes, ids.len()),
            (set.next_hop(), &[prefix][..], 0)
        );
        assert_eq!(update.discarded, []);
        assert_eq!(update.message.as_path(), Some(&set.as_path().to_owned()));
    }

    let mut paths = crate::Batch::default();
    paths.withdraw_path(nth(1), PathId(7));
    paths.announce_path(&native, nth(2), PathId(8));
    let messages = paths
        .describe(v4, &crate::Names::default())
        .unwrap()
        .messages;
    let with_ids = AddPathFamilies::of(&[v4]);
    let gone = decode(&messages[0], with_ids);
    assert_eq!(
        gone.withdrawn_paths().collect::<Vec<_>>(),
        [(v4, nth(1), PathId(7))]
    );
    let come = decode(&messages[1], with_ids);
    assert_eq!(come.message.nlri_ids(), [PathId(8)]);
}
