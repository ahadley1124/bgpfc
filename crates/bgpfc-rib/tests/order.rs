//! Loc-RIB is a function of the Adj-RIBs-In alone: whatever order the
//! same announcements and withdrawals arrive in, the best routes and the
//! final Adj-RIBs-Out are the same (AGENTS.md §5, `bgpfc-rib` row). With
//! policy that acts on the validation state, it is a function of the
//! Adj-RIBs-In, policy, the enforcement mode, the startup setting, the ASPA
//! mode and the current validation source, whatever the interleaving of UPDATEs,
//! validation changes (RFC 6811 §4) and changes of mode or setting, and
//! after a change of import policy applied from the Adj-RIBs-In (RFC 4271
//! §3) with the ROUTE-REFRESH it asks for answered. The FIB changes on
//! the way chain up
//! to the same routes, and the count of held routes each peer has is
//! right after every input.
#![cfg(not(miri))]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bgpfc_rib::{
    AspaMode, AspaState, AttrSet, Enforcement, Held, Hops, Imported, Multipath, Output, PathAttrs,
    PeerInfo, Policies, Rib, RovState, Startup, Verdict,
};
use bgpfc_rpki::{AffectedPrefixes, Aspa, AspaSet, ValidationChange, ValidationData, Vrp};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::community::Community;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::role::Role;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::{DecodedUpdate, PeerKind, UpdateMessage};
use proptest::prelude::*;

/// Run one RIB input and collect what it produced.
fn outputs(input: impl FnOnce(&mut Vec<Output>)) -> Vec<Output> {
    let mut out = Vec::new();
    input(&mut out);
    out
}

const LOCAL_AS: Asn = Asn(65_000);
const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

#[derive(Clone, Debug)]
struct Step {
    peer: u8,
    prefix: u8,
    /// `None` withdraws.
    route: Option<Route>,
}

#[derive(Clone, Debug)]
struct Route {
    path: Vec<u16>,
    origin: u8,
    med: Option<u32>,
    local_pref: Option<u32>,
}

fn peers() -> Vec<PeerInfo> {
    (0..4u8)
        .map(|i| PeerInfo {
            damping: None,
            filters: Vec::new(),
            addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, i + 1)),
            local_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
            // Peers 0 and 1 are external (different ASes), 2 and 3 internal.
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
            // Unpaced, so the Adj-RIBs-Out are final after the last step;
            // tests/pacing.rs covers the paced case.
            advertisement_interval: Duration::ZERO,
            prefix_limits: Vec::new(),
            add_path_receive: Vec::new(),
            add_path_send: Vec::new(),
            // Peer 0 is our provider and peer 1 our customer, so that
            // their paths are verified, each in its direction.
            role: [Some(Role::Customer), Some(Role::Provider)]
                .get(usize::from(i))
                .copied()
                .flatten(),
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

fn update(step: &Step, info: &PeerInfo) -> DecodedUpdate {
    let mut message = UpdateMessage::default();
    match &step.route {
        None => message.withdrawn = vec![prefix(step.prefix)],
        Some(r) => {
            message.nlri = vec![prefix(step.prefix)];
            let mut path: Vec<Asn> = r.path.iter().map(|a| Asn(u32::from(*a))).collect();
            if info.kind == PeerKind::External {
                path.insert(0, info.remote_as);
            }
            message.attributes = vec![
                PathAttribute::Origin(Origin::from_u8(r.origin).unwrap()),
                PathAttribute::AsPath(AsPath::sequence(&path)),
                PathAttribute::NextHop(match info.addr {
                    IpAddr::V4(a) => a,
                    IpAddr::V6(_) => unreachable!(),
                }),
            ];
            if let Some(m) = r.med {
                message.attributes.push(PathAttribute::MultiExitDisc(m));
            }
            if info.kind == PeerKind::Internal {
                message
                    .attributes
                    .push(PathAttribute::LocalPref(r.local_pref.unwrap_or(100)));
            }
        }
    }
    DecodedUpdate {
        message,
        treated_as_withdraw: None,
        discarded: Vec::new(),
        disabled: Vec::new(),
    }
}

fn route() -> impl Strategy<Value = Route> {
    (
        proptest::collection::vec(1u16..5, 0..3),
        0u8..3,
        proptest::option::of(0u32..3),
        proptest::option::of(prop_oneof![Just(50u32), Just(100), Just(200)]),
    )
        .prop_map(|(path, origin, med, local_pref)| Route {
            path,
            origin,
            med,
            local_pref,
        })
}

fn step() -> impl Strategy<Value = Step> {
    (0u8..4, 0u8..3, proptest::option::weighted(0.8, route())).prop_map(|(peer, prefix, route)| {
        Step {
            peer,
            prefix,
            route,
        }
    })
}

/// How many routes the FIB gets, and of which neighboring ASes.
fn multipath() -> impl Strategy<Value = Multipath> {
    (1u8..4, 1u8..4, any::<bool>()).prop_map(|(external, internal, relax)| Multipath {
        external,
        internal,
        relax,
    })
}

/// What a RIB ends with: the best route per prefix, the hops the FIB
/// has, and each peer's Adj-RIB-Out.
type End = (Vec<(Prefix, IpAddr)>, Vec<(Prefix, Hops)>, Vec<Vec<Prefix>>);

/// The final state with `multipath`, turned on after `late` steps.
/// On the way, checks that the FIB changes chain: each names as previous
/// the next hop the one before gave the prefix, and together they end at
/// the routes a full reconcile gets.
fn run(steps: &[Step], multipath: Multipath, late: usize) -> End {
    let infos = peers();
    let now = Instant::now();
    let mut rib = Rib::new(LOCAL_AS);
    for info in &infos {
        outputs(|o| rib.peer_up(info.clone(), now, o));
    }
    let mut fib = BTreeMap::new();
    let late = late.min(steps.len());
    for (i, s) in steps.iter().map(Some).chain([None]).enumerate() {
        let mut out = Vec::new();
        if i == late {
            rib.set_multipath(multipath, &mut out);
        }
        if let Some(s) = s {
            let info = &infos[usize::from(s.peer)];
            rib.update(info.addr, &update(s, info), now, &mut out);
        }
        for o in out {
            if let Output::Fib(c) = o {
                assert_eq!(c.previous.as_ref(), fib.get(&c.prefix), "{c:?}");
                match c.next_hop {
                    Some(n) => fib.insert(c.prefix, n),
                    None => fib.remove(&c.prefix),
                };
            }
        }
    }
    let hops: Vec<(Prefix, Hops)> = rib.fib_routes().collect();
    assert_eq!(hops, fib.into_iter().collect::<Vec<_>>());
    let best = rib.loc_rib(V4).map(|(p, b)| (p, b.peer)).collect();
    let outs = infos
        .iter()
        .map(|i| {
            let mut v: Vec<Prefix> = rib.adj_rib_out(i.addr, V4).map(|(p, _)| p).collect();
            v.sort();
            v
        })
        .collect();
    (best, hops, outs)
}

/// Keep only each peer's last word on each prefix, in the given order.
fn last_words(steps: &[Step]) -> Vec<Step> {
    let mut out: Vec<Step> = Vec::new();
    for s in steps {
        out.retain(|o| !(o.peer == s.peer && o.prefix == s.prefix));
        out.push(s.clone());
    }
    out
}

/// Policy that acts on the validation state, so that the Loc-RIB and the
/// Adj-RIBs-Out depend on it (RFC 6811 §3). Import rejects Invalid routes
/// to prefix 0 (held for policy), uses Invalid routes to prefix 2 as
/// Valid and `NotFound` routes to prefix 1 as Invalid, and gives every route
/// a `LOCAL_PREF` by the state it is used with, Valid 300 and Invalid 50;
/// export tags the routes it is given as Valid.
struct ByState;

impl Policies for ByState {
    fn import(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        p: Prefix,
        a: &AttrSet,
        rov: RovState,
    ) -> Imported {
        if p == prefix(0) && rov == RovState::Invalid {
            return Verdict::Reject.into();
        }
        let set = match rov {
            RovState::Invalid if p == prefix(2) => Some(RovState::Valid),
            RovState::NotFound if p == prefix(1) => Some(RovState::Invalid),
            _ => None,
        };
        let local_pref = match set.unwrap_or(rov) {
            RovState::Valid => Some(300),
            RovState::Invalid => Some(50),
            RovState::NotFound | RovState::Disabled => None,
        };
        let verdict = match local_pref {
            Some(lp) => {
                let mut a = a.unpack();
                a.local_pref = Some(lp);
                Verdict::Modified(a.into())
            }
            None => Verdict::Accept,
        };
        Imported {
            undamped: false,
            verdict,
            rov: set,
        }
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        a: &AttrSet,
        rov: RovState,
    ) -> Verdict {
        if rov != RovState::Valid {
            return Verdict::Accept;
        }
        let mut a = a.unpack();
        a.communities = a
            .communities
            .iter()
            .copied()
            .chain([Community::new(65_000, 1)])
            .collect();
        a.normalise();
        Verdict::Modified(a.into())
    }
}

/// What acts on the verdicts beyond policy: an enforcement mode, a startup
/// setting and an ASPA mode.
type Acting = (Enforcement, Startup, AspaMode);

fn acting() -> impl Strategy<Value = Acting> {
    (
        prop_oneof![
            Just(Enforcement::DropInvalid),
            Just(Enforcement::PreferValid),
            Just(Enforcement::Off),
        ],
        prop_oneof![Just(Startup::Accept), Just(Startup::Hold)],
        proptest::sample::select(AspaMode::ALL.to_vec()),
    )
}

/// Apply `acting` to `rib`, the enforcement mode first.
fn set_acting(rib: &mut Rib, (enforcement, startup, aspa): Acting, now: Instant) {
    outputs(|o| rib.set_enforcement(enforcement, now, o));
    outputs(|o| rib.set_startup(startup, now, o));
    outputs(|o| rib.set_aspa(aspa, now, o));
}

/// A VRP over the prefixes the steps use: one of them, or 192.0.0.0/16
/// (index 3) which covers all three, with a maximum length that may be
/// too short for them, for an AS the paths use.
fn vrp() -> impl Strategy<Value = Vrp> {
    (
        0u8..4,
        any::<bool>(),
        prop_oneof![1u32..5, Just(65_001), Just(65_002), Just(LOCAL_AS.0)],
    )
        .prop_map(|(i, short, asn)| {
            let (prefix, len) = if i == 3 {
                (
                    Prefix::new(IpAddr::V4(Ipv4Addr::new(192, 0, 0, 0)), 16).unwrap(),
                    16,
                )
            } else {
                (prefix(i), 24)
            };
            let max_len = if short { len } else { 24 };
            Vrp::new(prefix, max_len, Asn(asn)).unwrap()
        })
}

/// An ASPA record of one of the ASes the paths use, naming some of the
/// others.
fn aspa() -> impl Strategy<Value = Aspa> {
    let ases = || proptest::sample::select(vec![1u32, 2, 3, 4, 65_000, 65_001, 65_002]);
    (ases(), proptest::collection::btree_set(ases(), 1..4)).prop_filter_map(
        "its own provider",
        |(customer, providers)| {
            Aspa::new(Asn(customer), providers.into_iter().map(Asn).collect()).ok()
        },
    )
}

/// What a cache may hold: VRPs, and ASPA records if it sends any.
fn data() -> impl Strategy<Value = ValidationData> {
    (
        proptest::collection::vec(vrp(), 0..4),
        proptest::option::weighted(0.9, proptest::collection::vec(aspa(), 0..5)),
    )
        .prop_map(|(vrps, aspas)| ValidationData {
            keys: Arc::default(),
            vrps: Arc::new(vrps.into_iter().collect()),
            aspas: aspas.map(|list| {
                let mut set = AspaSet::default();
                for aspa in list {
                    set.insert(aspa);
                }
                Arc::new(set)
            }),
        })
}

/// One route the Adj-RIB-In holds: peer, looked-up state, the state
/// policy set, its ASPA verdict, why it is held, attributes.
type Kept = (
    IpAddr,
    RovState,
    Option<RovState>,
    AspaState,
    Option<Held>,
    PathAttrs,
);

/// What a RIB ends with: each destination's routes, candidates and held
/// ones, its best route, and each peer's Adj-RIB-Out.
type Outcome = (
    Vec<Vec<Kept>>,
    Vec<(Prefix, IpAddr, RovState)>,
    Vec<Vec<(Prefix, PathAttrs)>>,
);

fn outcome(rib: &Rib, infos: &[PeerInfo]) -> Outcome {
    let candidates = (0..3)
        .map(|i| {
            let mut c: Vec<_> = rib
                .routes(V4, prefix(i))
                .iter()
                .map(|c| (c.peer, c.rov, c.rov_set, c.aspa, c.held, c.attrs.unpack()))
                .collect();
            c.sort_by_key(|c| c.0);
            c
        })
        .collect();
    let best = rib.loc_rib(V4).map(|(p, b)| (p, b.peer, b.rov)).collect();
    let outs = infos
        .iter()
        .map(|i| {
            let mut v: Vec<_> = rib
                .adj_rib_out(i.addr, V4)
                .map(|(p, a)| (p, a.unpack()))
                .collect();
            v.sort_by_key(|e| e.0);
            v
        })
        .collect();
    (candidates, best, outs)
}

/// What the RIB counts of each peer's routes, received and held, against
/// the routes it holds (RFC 4271 §6.7, design §D1.4): after every input.
fn check_counts(rib: &Rib, infos: &[PeerInfo]) {
    assert_eq!(rib.misplaced(), None);
    for info in infos {
        let routes: Vec<_> = (0..3)
            .flat_map(|i| rib.routes(V4, prefix(i)))
            .filter(|r| r.peer == info.addr)
            .collect();
        let held = routes.iter().filter(|r| r.held.is_some()).count();
        let stats = rib.peer_stats(info.addr).unwrap();
        let chosen = rib.loc_rib(V4).filter(|(_, r)| r.peer == info.addr);
        assert_eq!(stats.chosen, [(V4, chosen.count())], "{}", info.addr);
        assert_eq!(stats.received, vec![(V4, routes.len())], "{}", info.addr);
        assert_eq!(stats.held, vec![(V4, held)], "{}", info.addr);
        let listed = rib.held(V4).filter(|(_, r)| r.peer == info.addr).count();
        assert_eq!(listed, held, "{}", info.addr);
    }
}

/// Apply `steps` with the validation sources `sources` given in order
/// between them: source `k` after the first `at[k]` steps; and the
/// enforcement modes and startup settings `modes` likewise, `k` after the
/// first `mode_at[k]` steps, after the sources due then. The first change of
/// source affects every route, as one from the null source must; each
/// later one only the prefixes its VRPs differ in from the last, and every
/// path if its ASPA records differ, and a
/// change marked in `merged` is held back and given together with the
/// next, as a consumer that fell behind would (`ValidationChange`). The
/// counts of held routes are checked after every input.
fn interleaved(
    steps: &[Step],
    (sources, at, merged): (&[ValidationData], &[usize], &[bool]),
    (modes, mode_at): (&[Acting], &[usize]),
) -> Outcome {
    let infos = peers();
    let now = Instant::now();
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(ByState));
    for info in &infos {
        outputs(|o| rib.peer_up(info.clone(), now, o));
    }
    let mut pending: Option<(AffectedPrefixes, bool)> = None;
    let (mut next, mut next_mode) = (0, 0);
    let mut give = |rib: &mut Rib, k: usize| {
        let (mut affected, mut aspa) = if k == 0 {
            (AffectedPrefixes::All, true)
        } else {
            let (old, new) = (&sources[k - 1], &sources[k]);
            (
                AffectedPrefixes::between(&old.vrps, &new.vrps),
                old.aspas != new.aspas,
            )
        };
        if let Some((earlier, paths)) = pending.take() {
            affected.merge(earlier);
            aspa |= paths;
        }
        if merged[k] && k + 1 < sources.len() {
            pending = Some((affected, aspa));
            return;
        }
        outputs(|o| {
            rib.validation_changed(
                ValidationChange {
                    keys: false,
                    source: Arc::new(sources[k].clone()),
                    affected,
                    aspa,
                },
                now,
                o,
            );
        });
    };
    for i in 0..=steps.len() {
        while next < sources.len() && (at[next] <= i || i == steps.len()) {
            give(&mut rib, next);
            next += 1;
            check_counts(&rib, &infos);
        }
        while next_mode < modes.len() && (mode_at[next_mode] <= i || i == steps.len()) {
            set_acting(&mut rib, modes[next_mode], now);
            next_mode += 1;
            check_counts(&rib, &infos);
        }
        let Some(s) = steps.get(i) else {
            break;
        };
        let info = &infos[usize::from(s.peer)];
        outputs(|o| rib.update(info.addr, &update(s, info), now, o));
        check_counts(&rib, &infos);
    }
    outcome(&rib, &infos)
}

/// The enforcement mode, the startup setting and the final validation
/// source first, then the decisive steps.
fn source_first(steps: &[Step], source: Option<&ValidationData>, mode: Acting) -> Outcome {
    source_first_under(Box::new(ByState), steps, source, mode)
}

/// [`source_first`] under `policies`.
fn source_first_under(
    policies: Box<dyn Policies>,
    steps: &[Step],
    source: Option<&ValidationData>,
    mode: Acting,
) -> Outcome {
    let infos = peers();
    let now = Instant::now();
    let mut rib = Rib::with_policies(LOCAL_AS, policies);
    set_acting(&mut rib, mode, now);
    if let Some(source) = source {
        outputs(|o| {
            rib.validation_changed(
                ValidationChange {
                    keys: false,
                    source: Arc::new(source.clone()),
                    affected: AffectedPrefixes::All,
                    aspa: true,
                },
                now,
                o,
            );
        });
    }
    for info in &infos {
        outputs(|o| rib.peer_up(info.clone(), now, o));
    }
    for s in steps {
        let info = &infos[usize::from(s.peer)];
        outputs(|o| rib.update(info.addr, &update(s, info), now, o));
    }
    outcome(&rib, &infos)
}

/// One peer's import policy, among a few that differ in what they make of
/// a route: those to the prefixes in `reject` (a bit each) are rejected
/// whatever their state, then [`ByState`] decides, or, without
/// `by_state`, the route is taken with `LOCAL_PREF` `pref` if given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Variant {
    reject: u8,
    by_state: bool,
    pref: Option<u32>,
}

fn variant() -> impl Strategy<Value = Variant> {
    (
        0u8..8,
        any::<bool>(),
        proptest::option::of(prop_oneof![Just(50u32), Just(150), Just(300)]),
    )
        .prop_map(|(reject, by_state, pref)| Variant {
            reject,
            by_state,
            pref,
        })
}

/// Import policy per peer, by the last octet of its address; export as
/// [`ByState`] for every peer.
struct PerPeer([Variant; 4]);

impl Policies for PerPeer {
    fn import(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        p: Prefix,
        a: &AttrSet,
        rov: RovState,
    ) -> Imported {
        let IpAddr::V4(addr) = peer.addr else {
            unreachable!()
        };
        let v = self.0[usize::from(addr.octets()[3] - 1)];
        let i = (0..3).find(|i| prefix(*i) == p).unwrap();
        if v.reject & (1 << i) != 0 {
            return Verdict::Reject.into();
        }
        if v.by_state {
            return ByState.import(peer, family, p, a, rov);
        }
        match v.pref {
            Some(pref) => {
                let mut a = a.unpack();
                a.local_pref = Some(pref);
                Verdict::Modified(a.into()).into()
            }
            None => Verdict::Accept.into(),
        }
    }

    fn export(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        p: Prefix,
        a: &AttrSet,
        rov: RovState,
    ) -> Verdict {
        ByState.export(peer, family, p, a, rov)
    }
}

/// `steps` under `before`, then the import policies `after` for the peers
/// marked in `changed`, applied from the Adj-RIBs-In (`Rib::reimport`):
/// each peer asked for its routes again sends its last word on each
/// prefix again, as a ROUTE-REFRESH has it do (RFC 2918 §4). Counts are
/// checked after every input. It is done `page` destinations at a time, and the
/// last `late` steps come one after each.
fn reimported(
    steps: &[Step],
    (page, late): (usize, usize),
    (source, mode): (&ValidationData, Acting),
    before: [Variant; 4],
    after: [Variant; 4],
    changed: [bool; 4],
) -> Outcome {
    let infos = peers();
    let now = Instant::now();
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(PerPeer(before)));
    set_acting(&mut rib, mode, now);
    let source = ValidationChange {
        keys: false,
        source: Arc::new(source.clone()),
        affected: AffectedPrefixes::All,
        aspa: true,
    };
    outputs(|o| rib.validation_changed(source, now, o));
    for info in &infos {
        outputs(|o| rib.peer_up(info.clone(), now, o));
    }
    let (steps_before, late) = steps.split_at(steps.len().saturating_sub(late));
    let mut late = late.iter();
    let take = |rib: &mut Rib, s: &Step| {
        let info = &infos[usize::from(s.peer)];
        outputs(|o| rib.update(info.addr, &update(s, info), now, o));
    };
    for s in steps_before {
        take(&mut rib, s);
    }
    let names: Vec<IpAddr> = infos
        .iter()
        .zip(changed)
        .filter(|(_, c)| *c)
        .map(|(i, _)| i.addr)
        .collect();
    outputs(|o| rib.set_policies(Box::new(PerPeer(after)), &[], now, o));
    rib.set_page(page);
    let mut out = outputs(|o| rib.reimport(&names, now, o));
    check_counts(&rib, &infos);
    while rib.is_importing() {
        if let Some(s) = late.next() {
            take(&mut rib, s);
        }
        rib.import_more(now, &mut out);
        check_counts(&rib, &infos);
    }
    let reports = out.iter().filter(|o| matches!(o, Output::Reimported(_)));
    assert_eq!(reports.count(), usize::from(!names.is_empty()));
    late.for_each(|s| take(&mut rib, s));
    let words = last_words(steps);
    for o in out {
        let Output::RequestRoutes { peer, families } = o else {
            continue;
        };
        assert!(names.contains(&peer), "{peer} asked, not named");
        assert_eq!(families, vec![V4]);
        let i = infos.iter().position(|p| p.addr == peer).unwrap();
        for s in words.iter().filter(|s| usize::from(s.peer) == i) {
            if s.route.is_some() {
                outputs(|o| rib.update(peer, &update(s, &infos[i]), now, o));
            }
        }
        check_counts(&rib, &infos);
    }
    outcome(&rib, &infos)
}

/// `items` in an order drawn from `seed`.
fn shuffle<T>(items: &mut [T], seed: u64) {
    let mut x = seed | 1;
    for i in (1..items.len()).rev() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let j = usize::try_from(x % (i as u64 + 1)).unwrap();
        items.swap(i, j);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn loc_rib_follows_the_validation_source_in_any_interleaving(
        steps in proptest::collection::vec(step(), 0..12),
        sources in proptest::collection::vec(data(), 0..4),
        at in proptest::collection::vec(0usize..13, 4),
        merged in proptest::collection::vec(any::<bool>(), 4),
        mode in acting(),
        seed in any::<u64>(),
    ) {
        // Under each enforcement mode and startup setting, set before
        // anything arrives.
        let mut at = at[..sources.len()].to_vec();
        at.sort_unstable();
        let got = interleaved(&steps, (&sources, &at, &merged), (&[mode], &[0]));
        let mut decisive = last_words(&steps);
        shuffle(&mut decisive, seed);
        let expected = source_first(&decisive, sources.last(), mode);
        prop_assert_eq!(got, expected);
    }

    #[test]
    fn held_counts_equal_the_held_routes(
        steps in proptest::collection::vec(step(), 0..12),
        sources in proptest::collection::vec(data(), 0..4),
        at in proptest::collection::vec(0usize..13, 4),
        merged in proptest::collection::vec(any::<bool>(), 4),
        modes in proptest::collection::vec(acting(), 0..4),
        mode_at in proptest::collection::vec(0usize..13, 4),
    ) {
        // Changes of mode and setting at any point too: `interleaved`
        // checks the counts after every input, and the end is what the
        // last source, mode and setting give.
        let mut at = at[..sources.len()].to_vec();
        at.sort_unstable();
        let mut mode_at = mode_at[..modes.len()].to_vec();
        mode_at.sort_unstable();
        let got = interleaved(&steps, (&sources, &at, &merged), (&modes, &mode_at));
        let last = modes
            .last()
            .copied()
            .unwrap_or((Enforcement::Off, Startup::Accept, AspaMode::Off));
        let expected = source_first(&last_words(&steps), sources.last(), last);
        prop_assert_eq!(got, expected);
    }

    #[test]
    fn loc_rib_after_a_reimport_equals_a_fresh_rib(
        steps in proptest::collection::vec(step(), 0..12),
        source in data(),
        mode in acting(),
        before in proptest::array::uniform4(variant()),
        new in proptest::array::uniform4(variant()),
        changed in proptest::array::uniform4(any::<bool>()),
        page in prop_oneof![1usize..4, Just(usize::MAX)],
        late in 0usize..5,
    ) {
        // RFC 4271 §3: a RIB whose import policy changed for some peers,
        // imported again from what it kept and given again what it asked
        // for, ends as one built under the new policies from the start:
        // routes kept and held, Loc-RIB, Adj-RIBs-Out. The peers not named
        // keep their policy.
        let mut after = before;
        for i in 0..4 {
            if changed[i] {
                after[i] = new[i];
            }
        }
        let got = reimported(&steps, (page, late), (&source, mode), before, after, changed);
        let fresh = source_first_under(
            Box::new(PerPeer(after)),
            &last_words(&steps),
            Some(&source),
            mode,
        );
        prop_assert_eq!(got, fresh);
    }

    #[test]
    fn loc_rib_after_set_enforcement_equals_a_fresh_rib(
        steps in proptest::collection::vec(step(), 0..12),
        source in data(),
        from in acting(),
        to in acting(),
    ) {
        // A RIB switched to a mode and setting ends as one built under
        // them from the start: Loc-RIB, held routes and Adj-RIBs-Out.
        let switched = interleaved(
            &steps,
            (std::slice::from_ref(&source), &[0], &[false]),
            (&[from, to], &[0, steps.len()]),
        );
        let fresh = source_first(&last_words(&steps), Some(&source), to);
        prop_assert_eq!(switched, fresh);
    }
}

/// A peer, and the neighboring AS and the MED of its route, if it still has one.
type Said = (u8, Option<(u32, Option<u32>)>);

/// What four internal peers say of one destination, one after another: each route through one
/// of three neighboring ASes, all level but for their MED (RFC 4271 §9.1.2.2 c)).
fn through_ases() -> impl Strategy<Value = Vec<Said>> {
    let route = (65_101u32..65_104, proptest::option::of(0u32..3));
    let step = (0u8..4, proptest::option::weighted(0.9, route));
    proptest::collection::vec(step, 1..16)
}

/// Whose route is the best after `steps`.
fn best_after(steps: &[Said]) -> Option<IpAddr> {
    let internal = &peers()[2];
    let infos: Vec<PeerInfo> = (0..4u8)
        .map(|i| PeerInfo {
            addr: IpAddr::V4(Ipv4Addr::new(10, 0, 1, i + 1)),
            router_id: RouterId::new(u32::from(i) + 1).unwrap(),
            ..internal.clone()
        })
        .collect();
    let now = Instant::now();
    let mut rib = Rib::new(LOCAL_AS);
    for info in &infos {
        outputs(|o| rib.peer_up(info.clone(), now, o));
    }
    for (peer, route) in steps {
        let info = &infos[usize::from(*peer)];
        let step = Step {
            peer: *peer,
            prefix: 0,
            route: route.map(|(asn, med)| Route {
                path: vec![u16::try_from(asn).unwrap()],
                origin: 0,
                med,
                local_pref: None,
            }),
        };
        outputs(|o| rib.update(info.addr, &update(&step, info), now, o));
    }
    rib.loc_rib(V4).map(|(_, b)| b.peer).next()
}

/// A route that comes again through another AS no longer keeps those of the AS it came through
/// from being the best.
#[test]
fn a_route_through_another_as_frees_those_its_med_held_back() {
    let steps = [
        // The lowest router ID, but the MED of the third is lower.
        (0, Some((65_101, Some(2)))),
        (1, Some((65_102, None))),
        (2, Some((65_101, Some(1)))),
    ];
    assert_eq!(best_after(&steps), Some("10.0.1.2".parse().unwrap()));
    let mut again = steps.to_vec();
    again.push((2, Some((65_103, None))));
    assert_eq!(best_after(&again), Some("10.0.1.1".parse().unwrap()));
    // As when its MED is no longer the lower one.
    *again.last_mut().unwrap() = (2, Some((65_101, Some(2))));
    assert_eq!(best_after(&again), Some("10.0.1.1".parse().unwrap()));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn the_best_route_is_independent_of_the_ases_routes_came_through(steps in through_ases()) {
        let mut last = Vec::new();
        for s in &steps {
            last.retain(|(peer, _)| *peer != s.0);
            last.push(*s);
        }
        last.sort_by_key(|(peer, _)| *peer);
        prop_assert_eq!(best_after(&steps), best_after(&last));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn loc_rib_is_independent_of_arrival_order(
        steps in proptest::collection::vec(step(), 0..12),
        seed in any::<u64>(),
        multipath in multipath(),
        late in 0usize..12,
    ) {
        let reference = run(&steps, multipath, 0);
        // The same final Adj-RIBs-In, reached by a different order of
        // the decisive updates.
        let mut shuffled = last_words(&steps);
        shuffle(&mut shuffled, seed);
        let other = run(&shuffled, multipath, late);
        prop_assert_eq!(reference, other);
    }
}
