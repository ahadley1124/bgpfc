//! Property: what each peer has been sent adds up to the RIB's view of
//! its Adj-RIB-Out. The RIB does not store an Adj-RIB-Out per peer; it
//! works out what a peer was last told from the Loc-RIB and export, which
//! is right only if every change reached the peer as an UPDATE. So: run
//! random announcements, withdrawals, session resets and policy changes,
//! exported again and imported again from the Adj-RIBs-In as a reload
//! does (RFC 4271 §3), over four peers, apply the UPDATEs each peer is
//! sent to a table of its own, and compare it at the end with the export
//! of the Loc-RIB, rewritten for the session (RFC 4271 §5.1).
#![cfg(not(miri))]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bgpfc_rib::attrs::announced;
use bgpfc_rib::export::rewrite;
use bgpfc_rib::{
    AttrSet, Damping, Imported, Output, PathAttrs, PeerInfo, Policies, Rib, RovState, Sink, Verdict,
};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::community::Community;
use bgpfc_wire::header::HEADER_LEN;
use bgpfc_wire::orf::{self, FilterMessage, PrefixEntry, When};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::{DecodeContext, DecodedUpdate, PeerKind, UpdateMessage};
use proptest::prelude::*;

const LOCAL_AS: Asn = Asn(65_000);
const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

fn peers() -> Vec<PeerInfo> {
    (0..4u8)
        .map(|i| PeerInfo {
            damping: None,
            filters: Vec::new(),
            addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, i + 1)),
            local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
            remote_as: if i < 2 {
                Asn(65_001 + u32::from(i))
            } else {
                LOCAL_AS
            },
            router_id: RouterId::new(u32::from(i) + 1).unwrap(),
            kind: if i < 2 {
                PeerKind::External
            } else {
                PeerKind::Internal
            },
            families: vec![V4],
            receive_families: vec![V4],
            four_octet_as: true,
            extended_messages: false,
            route_refresh: true,
            extended_next_hop: Vec::new(),
            // Pacing off: the property is about what is sent, which pacing
            // only delays; tests/pacing.rs is about when.
            advertisement_interval: Duration::ZERO,
            prefix_limits: Vec::new(),
            add_path_receive: Vec::new(),
            add_path_send: Vec::new(),
            role: None,
            restart: None,
            enhanced_refresh: None,
            reflector: None,
            options: bgpfc_rib::SessionOptions::default(),
        })
        .collect()
}

fn prefix(i: u8) -> Prefix {
    Prefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, i, 0)), 24).unwrap()
}

/// Policies that depend on the prefix and the peer: one of two, so that a
/// change between them exports and imports again. The second rejects some
/// routes on import, which the RIB then does not keep, and changes the
/// `LOCAL_PREF` of others, which decides between routes.
struct Picky(bool);

/// The third octet of `p` and the last of `peer`'s address.
fn octets(p: Prefix, peer: &PeerInfo) -> (u8, u8) {
    let octet = match p.addr() {
        IpAddr::V4(a) => a.octets()[2],
        IpAddr::V6(_) => 0,
    };
    let last = match peer.addr {
        IpAddr::V4(a) => a.octets()[3],
        IpAddr::V6(_) => 0,
    };
    (octet, last)
}

impl Policies for Picky {
    fn import(
        &self,
        peer: &PeerInfo,
        _: AddressFamily,
        p: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> Imported {
        if !self.0 {
            return Verdict::Accept.into();
        }
        let (octet, last) = octets(p, peer);
        match (octet + last) % 3 {
            0 => Verdict::Reject.into(),
            1 => {
                let mut a = attrs.unpack();
                a.local_pref = Some(100 + u32::from(last) * 50);
                Verdict::Modified(a.into()).into()
            }
            _ => Verdict::Accept.into(),
        }
    }

    fn export(
        &self,
        peer: &PeerInfo,
        _: AddressFamily,
        p: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> Verdict {
        let (octet, last) = octets(p, peer);
        // By the route too, so that one of several may be rejected.
        let ases = u8::try_from(attrs.as_path().asns().count()).unwrap();
        match (octet + last + ases + u8::from(self.0)) % 4 {
            0 => Verdict::Reject,
            1 => {
                let mut a = attrs.unpack();
                a.communities = [Community::new(65_000, u16::from(octet))].into();
                Verdict::Modified(a.into())
            }
            _ => Verdict::Accept,
        }
    }
}

#[derive(Clone, Debug)]
enum Step {
    Announce {
        peer: u8,
        prefix: u8,
        path: Vec<u16>,
        med: Option<u32>,
    },
    Withdraw {
        peer: u8,
        prefix: u8,
    },
    Reset {
        peer: u8,
    },
    Policy(bool),
    /// A ROUTE-REFRESH from the peer (RFC 2918 §4).
    Refresh {
        peer: u8,
    },
    /// A ROUTE-REFRESH with filters (RFC 5291), once for each.
    Filter {
        peer: u8,
        defer: bool,
        /// Prefix, whether it is wanted, and whether the entry is added; `None`
        /// removes them all.
        change: Option<(u8, bool, bool)>,
    },
    /// The peer has room for another page of the table it is sent.
    More {
        peer: u8,
    },
    /// So much waits for the peer that it counts as behind.
    Behind {
        peer: u8,
    },
    /// It has read that.
    CatchUp {
        peer: u8,
    },
}

/// Where the outputs go, and who is behind by them.
#[derive(Default)]
struct Queue {
    out: Vec<Output>,
    behind: Vec<IpAddr>,
}

impl Sink for Queue {
    fn put(&mut self, output: Output) {
        self.out.push(output);
    }

    fn behind(&mut self) -> Vec<IpAddr> {
        std::mem::take(&mut self.behind)
    }
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        6 => (0u8..4, 0u8..4, proptest::collection::vec(1u16..4, 0..3), proptest::option::of(0u32..2))
            .prop_map(|(peer, prefix, path, med)| Step::Announce { peer, prefix, path, med }),
        3 => (0u8..4, 0u8..4).prop_map(|(peer, prefix)| Step::Withdraw { peer, prefix }),
        1 => (0u8..4).prop_map(|peer| Step::Reset { peer }),
        1 => any::<bool>().prop_map(Step::Policy),
        1 => (0u8..4).prop_map(|peer| Step::Refresh { peer }),
        4 => (0u8..4).prop_map(|peer| Step::More { peer }),
        2 => (0u8..4).prop_map(|peer| Step::Behind { peer }),
        2 => (0u8..4).prop_map(|peer| Step::CatchUp { peer }),
        3 => (0u8..4, any::<bool>(), proptest::option::weighted(0.8, (0u8..4, any::<bool>(), any::<bool>())))
            .prop_map(|(peer, defer, change)| Step::Filter { peer, defer, change }),
    ]
}

fn update(info: &PeerInfo, prefix: Prefix, path: &[u16], med: Option<u32>) -> DecodedUpdate {
    let mut asns: Vec<Asn> = path.iter().map(|a| Asn(u32::from(*a))).collect();
    if info.kind == PeerKind::External {
        asns.insert(0, info.remote_as);
    }
    let IpAddr::V4(next_hop) = info.addr else {
        unreachable!()
    };
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath::sequence(&asns)),
        PathAttribute::NextHop(next_hop),
    ];
    if let Some(m) = med {
        attributes.push(PathAttribute::MultiExitDisc(m));
    }
    if info.kind == PeerKind::Internal {
        attributes.push(PathAttribute::LocalPref(100));
    }
    DecodedUpdate {
        message: UpdateMessage {
            attributes,
            nlri: vec![prefix],
            ..UpdateMessage::default()
        },
        treated_as_withdraw: None,
        discarded: Vec::new(),
        disabled: Vec::new(),
    }
}

/// What a peer announced to us: path and MED per prefix.
type Announced = BTreeMap<u8, (Vec<u16>, Option<u32>)>;

/// Apply what the RIB asked to send to each peer to that peer's table.
fn deliver(out: &[Output], infos: &[PeerInfo], views: &mut [BTreeMap<Prefix, PathAttrs>]) {
    let each = |(peers, messages): (Vec<IpAddr>, &[Vec<u8>])| {
        let messages = messages.to_vec();
        peers.into_iter().map(move |peer| (peer, messages.clone()))
    };
    for (peer, messages) in out.iter().filter_map(Output::updates).flat_map(each) {
        let i = infos.iter().position(|p| p.addr == peer).unwrap();
        let ctx = DecodeContext {
            local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
            signed_paths: bgpfc_wire::bgpsec::SignedFamilies::NONE,
            confederation: bgpfc_wire::update::Confederation::Outside,
            next_hops: bgpfc_wire::update::NextHops::Global,
            four_octet_as: true,
            peer: infos[i].kind,
            allow_as_set: false,
            extended_next_hop: false,
            add_path: bgpfc_wire::update::AddPathFamilies::NONE,
        };
        for m in messages {
            let d = UpdateMessage::decode(&m[HEADER_LEN..], &ctx).unwrap();
            for (_, p) in d.withdrawals() {
                views[i].remove(&p);
            }
            for part in announced(&d) {
                let (next_hop, prefixes) = (part.next_hop, part.prefixes);
                for &p in prefixes {
                    views[i].insert(p, PathAttrs::from_update(&d.message, next_hop));
                }
            }
        }
    }
}

/// A message with one change of a filter.
fn filter(defer: bool, change: Option<(u8, bool, bool)>) -> FilterMessage {
    let changes = change.map_or(vec![orf::Change::RemoveAll], |(n, permit, add)| {
        let entry = PrefixEntry {
            sequence: u32::from(n),
            permit,
            prefix: prefix(n),
            min: 0,
            max: 0,
        };
        vec![if add {
            orf::Change::Add(entry)
        } else {
            orf::Change::Remove(entry)
        }]
    });
    FilterMessage {
        family: V4,
        when: if defer { When::Defer } else { When::Immediate },
        changes: Some(changes),
    }
}

/// What the RIB says that `info`'s peer has been sent.
fn has(rib: &Rib, info: &PeerInfo) -> BTreeMap<Prefix, PathAttrs> {
    rib.adj_rib_out(info.addr, V4)
        .map(|(p, a)| (p, rewrite(LOCAL_AS, V4, &a, info)))
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn what_peers_were_sent_is_what_the_rib_says_they_have(
        steps in proptest::collection::vec(step(), 0..32),
        page in prop_oneof![1usize..4, Just(usize::MAX)],
        route_server in any::<bool>(),
        filters in any::<bool>(),
        damping in any::<bool>(),
    ) {
        let mut infos = peers();
        for info in infos.iter_mut().filter(|p| p.kind == PeerKind::External) {
            if route_server {
                info.options.route_server = bgpfc_rib::RouteServer::ForClient;
            }
        }
        // Two withdrawals are too many.
        for info in infos.iter_mut().filter(|p| damping && p.kind == PeerKind::External) {
            info.damping = Some(Damping {
                suppress: 1500,
                reuse: 750,
                half_life: 60,
                max_suppress: 300,
            });
        }
        for info in infos.iter_mut().filter(|_| filters) {
            info.filters = vec![(V4, 3)];
        }
        let now = Instant::now();
        let mut rib = Rib::with_policies(LOCAL_AS, Box::new(Picky(false)));
        rib.set_page(page);
        let mut views = vec![BTreeMap::new(); infos.len()];
        for (i, info) in infos.iter().enumerate() {
            let mut out = Vec::new();
            rib.peer_up(info.clone(), now, &mut out);
            views[i].clear();
            deliver(&out, &infos, &mut views);
        }
        let everyone: Vec<IpAddr> = infos.iter().map(|p| p.addr).collect();
        // What each peer has announced to us, for a ROUTE-REFRESH to send
        // again (RFC 2918 §4).
        let mut theirs: Vec<Announced> = vec![BTreeMap::new(); infos.len()];
        let mut behind = Vec::new();
        for s in &steps {
            let mut out = Queue { out: Vec::new(), behind: std::mem::take(&mut behind) };
            let were_behind: Vec<IpAddr> = rib.behind().collect();
            match s {
                Step::Announce { peer, prefix: n, path, med } => {
                    let info = &infos[usize::from(*peer)];
                    theirs[usize::from(*peer)].insert(*n, (path.clone(), *med));
                    rib.update(info.addr, &update(info, prefix(*n), path, *med), now, &mut out);
                }
                Step::Withdraw { peer, prefix: n } => {
                    let u = DecodedUpdate {
                        message: UpdateMessage {
                            withdrawn: vec![prefix(*n)],
                            ..UpdateMessage::default()
                        },
                        treated_as_withdraw: None,
                        discarded: Vec::new(),
                        disabled: Vec::new(),
                    };
                    theirs[usize::from(*peer)].remove(n);
                    rib.update(infos[usize::from(*peer)].addr, &u, now, &mut out);
                }
                Step::Reset { peer } => {
                    // The session goes down and comes back: the peer
                    // starts from nothing and is sent the table again.
                    let i = usize::from(*peer);
                    rib.peer_down(infos[i].addr, now, &mut out);
                    theirs[i].clear();
                    views[i].clear();
                    deliver(&std::mem::take(&mut out.out), &infos, &mut views);
                    views[i].clear();
                    rib.peer_up(infos[i].clone(), now, &mut out);
                }
                Step::Refresh { peer } => {
                    rib.refresh(infos[usize::from(*peer)].addr, V4, now, &mut out);
                }
                Step::Filter { peer, defer, change } => {
                    let sent = rib.filter(infos[usize::from(*peer)].addr, &filter(*defer, *change), now, &mut out);
                    prop_assert_eq!(sent.is_some(), filters);
                }
                Step::More { peer } => {
                    rib.more(infos[usize::from(*peer)].addr, now, &mut out);
                }
                Step::Behind { peer } => out.behind.push(infos[usize::from(*peer)].addr),
                Step::CatchUp { peer } => {
                    rib.catch_up(infos[usize::from(*peer)].addr, now, &mut out);
                }
                Step::Policy(which) => {
                    // A reload: export again, then import again, and the
                    // peers asked send what they announced again.
                    rib.set_policies(Box::new(Picky(*which)), &everyone, now, &mut out);
                    rib.reimport(&everyone, now, &mut out);
                    while rib.is_importing() {
                        rib.import_more(now, &mut out);
                    }
                    let asked: Vec<IpAddr> = out
                        .out
                        .iter()
                        .filter_map(|o| match o {
                            Output::RequestRoutes { peer, .. } => Some(*peer),
                            _ => None,
                        })
                        .collect();
                    for peer in asked {
                        let i = infos.iter().position(|p| p.addr == peer).unwrap();
                        for (n, (path, med)) in &theirs[i] {
                            let u = update(&infos[i], prefix(*n), path, *med);
                            rib.update(peer, &u, now, &mut out);
                        }
                    }
                }
            }
            // One that is behind hears of what is withdrawn alone.
            let is_change = matches!(s, Step::Announce { .. } | Step::Withdraw { .. });
            let before = views.clone();
            deliver(&out.out, &infos, &mut views);
            behind = out.behind;
            for (i, info) in infos.iter().enumerate() {
                if is_change && were_behind.contains(&info.addr) {
                    let has_it = |(p, a): (&Prefix, &PathAttrs)| before[i].get(p) == Some(a);
                    prop_assert!(views[i].iter().all(has_it), "{} after {:?}", info.addr, s);
                }
            }
            // Of a table on its way too: what of it the peer has so far.
            for (i, info) in infos.iter().enumerate() {
                prop_assert_eq!(&views[i], &has(&rib, info), "peer {} after {:?}", info.addr, s);
            }
        }
        // The peers that have said nothing are waited for no longer, and what
        // was deferred is asked for.
        let later = now + Duration::from_secs(10);
        let mut out = Vec::new();
        rib.flush(later, &mut out);
        for info in &infos {
            rib.refresh(info.addr, V4, later, &mut out);
        }
        deliver(&out, &infos, &mut views);
        // The routes at rest are used again, and what they did forgotten: it is
        // as if there were no damping.
        while let Some(at) = rib.next_deadline() {
            let mut out = Vec::new();
            rib.flush(at, &mut out);
            deliver(&out, &infos, &mut views);
        }
        prop_assert_eq!(rib.damped(None, later), vec![]);
        let policy = steps.iter().rev().find_map(|s| match s {
            Step::Policy(which) => Some(*which),
            _ => None,
        });
        let mut fresh = Rib::with_policies(LOCAL_AS, Box::new(Picky(policy.unwrap_or(false))));
        for (info, theirs) in infos.iter().zip(&theirs) {
            let info = PeerInfo { damping: None, ..info.clone() };
            fresh.peer_up(info.clone(), now, &mut Vec::new());
            for (n, (path, med)) in theirs {
                let u = update(&info, prefix(*n), path, *med);
                fresh.update(info.addr, &u, now, &mut Vec::new());
            }
        }
        let best = |rib: &Rib| -> Vec<_> {
            rib.loc_rib(V4).map(|(p, r)| (p, r.peer, Arc::clone(r.attrs))).collect()
        };
        prop_assert_eq!(best(&rib), best(&fresh));
        loop {
            let next = rib.behind().next();
            let Some(addr) = next else { break };
            let mut out = Vec::new();
            rib.catch_up(addr, now, &mut out);
            deliver(&out, &infos, &mut views);
        }
        loop {
            let next = rib.unfinished().chain(rib.changing()).next();
            let Some(addr) = next else { break };
            let mut out = Vec::new();
            rib.more(addr, now, &mut out);
            deliver(&out, &infos, &mut views);
        }
        for (i, info) in infos.iter().enumerate() {
            let expected = has(&rib, info);
            // RFC 7947 §2.3.1: none hidden from a client.
            if info.options.is_client() && !filters {
                let policy = Picky(steps.iter().rev().find_map(|s| match s {
                    Step::Policy(which) => Some(*which),
                    _ => None,
                }).unwrap_or(false));
                for n in 0..4 {
                    let lets_through = |r: &bgpfc_rib::RouteRef<'_>| {
                        let v = policy.export(info, V4, prefix(n), r.attrs, RovState::Disabled);
                        r.peer != info.addr && v != Verdict::Reject
                    };
                    let any = rib.candidates(V4, prefix(n)).iter().any(lets_through);
                    prop_assert_eq!(any, expected.contains_key(&prefix(n)));
                }
            }
            // And that is all there is, as a new session is told it at once.
            let mut fresh = Vec::new();
            rib.set_page(usize::MAX);
            rib.refresh(info.addr, V4, now, &mut fresh);
            let mut again = vec![BTreeMap::new(); infos.len()];
            deliver(&fresh, &infos, &mut again);
            prop_assert_eq!(&again[i], &expected);
            prop_assert_eq!(&views[i], &expected, "peer {}", info.addr);
            let advertised = rib.peer_stats(info.addr).unwrap().advertised;
            prop_assert_eq!(advertised, vec![(V4, expected.len())]);
        }
    }
}
