//! Filters in BIRD's language may ask for the validity of any origin and of any path
//! (`roa_check`, `aspa_check`). Whenever the VRPs or the ASPA records change, the routes and
//! what the neighbors and the kernel have been told must be what they would be had the new ones
//! been there from the start.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bgpfc_policy::Engine;
use bgpfc_rib::attrs::announced;
use bgpfc_rib::{Hops, Network, Origination, Output, PeerInfo, Rib, SessionOptions};
use bgpfc_rpki::{AffectedPrefixes, Aspa, AspaSet, ValidationChange, ValidationData, Vrp, VrpSet};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::header::HEADER_LEN;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::{
    AddPathFamilies, Confederation, DecodeContext, DecodedUpdate, ExternalLocalPref, NextHops,
    PeerKind, UpdateMessage,
};
use proptest::prelude::*;

const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

const FILTERS: [&str; 10] = [
    "all",
    "where aspa_check_upstream(a) != ASPA_INVALID",
    "where aspa_check_downstream(a) = ASPA_VALID",
    "where roa_check(r) != ROA_INVALID && aspa_check_upstream(a) != ASPA_INVALID",
    "where roa_check(r, net, 3) != ROA_VALID",
    "filter { bgp_path.delete(4); if roa_check(r) = ROA_VALID then bgp_med = 5; accept; }",
    "filter { bgp_path.prepend(2); if roa_check(r, net, bgp_path.last) = ROA_INVALID then reject; accept; }",
    "filter { case aspa_check(a, bgp_path, false) { ASPA_VALID: bgp_med = 1; ASPA_UNKNOWN: bgp_med = 2; else: reject; } accept; }",
    "filter { if roa_check(r) = ROA_VALID then bgp_local_pref = 200; accept; }",
    "filter { if roa_check(r, net, 4) = ROA_INVALID then bgp_med = 9; accept; }",
];

/// The one neighbor in our AS, whose routes may have no path.
const INTERNAL: u8 = 13;

/// The filters of the neighbors, of the kernel and of the static routes, and these: to the networks
/// that others have routes to as well, with paths that braces give them.
fn engine(filters: &[(usize, usize)], kernel: usize, own: usize) -> (Engine, Origination) {
    let mut text = format!(
        "router id 192.0.2.1; roa4 table r; aspa table a;
         protocol kernel {{ ipv4 {{ export {}; }}; }}
         protocol static {{ ipv4 {{ import {}; }}; route 10.0.0.0/24 blackhole;
           route 10.0.1.0/24 blackhole {{ bgp_path.prepend(4); }};
           route 10.0.2.0/24 blackhole {{ bgp_path.prepend(4); bgp_path.prepend(3); }};
           route 10.0.3.0/24 blackhole {{ bgp_path.prepend(1); bgp_path.prepend(5);
             bgp_path.prepend(2); }}; }}\n",
        FILTERS[kernel], FILTERS[own]
    );
    for (n, (import, export)) in (11u8..).zip(filters) {
        let one = format!(
            "protocol bgp {{ local as 65000; neighbor 192.0.2.{n} as {}; allow local as 9;
             ipv4 {{ import {}; export {}; }}; }}\n",
            peer(n).remote_as.0,
            FILTERS[*import],
            FILTERS[*export]
        );
        text.push_str(&one);
    }
    let config = bgpfc_config::parse_str("test", &text).unwrap_or_else(|e| panic!("{e}"));
    let network = |n: &bgpfc_config::ast::Network| {
        let network = Network {
            discard: true,
            source: n.source,
            ..Network::default()
        };
        (n.prefix, network)
    };
    let networks = &config.originate.as_ref().unwrap().networks;
    let own = Origination {
        networks: networks.iter().map(network).collect(),
        ..Origination::default()
    };
    (Engine::new(&config).unwrap(), own)
}

fn peer(n: u8) -> PeerInfo {
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: IpAddr::from([192, 0, 2, n]),
        local_addr: IpAddr::from([192, 0, 2, 1]),
        remote_as: Asn(if n == INTERNAL { 65_000 } else { n.into() }),
        router_id: RouterId::new(n.into()).unwrap(),
        kind: if n == INTERNAL {
            PeerKind::Internal
        } else {
            PeerKind::External
        },
        families: vec![V4],
        receive_families: vec![V4],
        four_octet_as: true,
        extended_messages: false,
        route_refresh: false,
        extended_next_hop: Vec::new(),
        advertisement_interval: Duration::ZERO,
        prefix_limits: Vec::new(),
        add_path_receive: Vec::new(),
        add_path_send: Vec::new(),
        role: None,
        restart: None,
        enhanced_refresh: None,
        reflector: None,
        options: SessionOptions::default(),
    }
}

fn prefix(n: u8) -> Prefix {
    Prefix::new(IpAddr::from([10, 0, n, 0]), 24).unwrap()
}

#[derive(Clone, Debug)]
enum Step {
    Route(u8, u8, Vec<u32>),
    Gone(u8, u8),
    /// Each VRP is of a /23, or a /24, for an AS.
    Roas(Vec<(u8, bool, u32)>),
    Aspas(Vec<(u32, Vec<u32>)>),
}

fn step() -> impl Strategy<Value = Step> {
    let path = prop::collection::vec(1u32..6, 0..4);
    let vrps = prop::collection::vec((0u8..6, any::<bool>(), 0u32..6), 0..5);
    let aspas = prop::collection::vec(
        (
            prop_oneof![1u32..6, 11u32..14],
            prop::collection::vec(prop_oneof![1u32..6, 11u32..14], 1..4),
        ),
        0..6,
    );
    prop_oneof![
        6 => (11u8..14, 0u8..6, path).prop_map(|(p, n, path)| Step::Route(p, n, path)),
        1 => (11u8..14, 0u8..6).prop_map(|(p, n)| Step::Gone(p, n)),
        2 => vrps.prop_map(Step::Roas),
        2 => aspas.prop_map(Step::Aspas),
    ]
}

/// What a neighbor has been told: by prefix, the attributes.
type View = BTreeMap<(IpAddr, Prefix), String>;

fn deliver(out: &[Output], view: &mut View) {
    let external = DecodeContext {
        local_pref: ExternalLocalPref::Discarded,
        signed_paths: bgpfc_wire::bgpsec::SignedFamilies::NONE,
        confederation: Confederation::Outside,
        next_hops: NextHops::Global,
        four_octet_as: true,
        peer: PeerKind::External,
        allow_as_set: false,
        extended_next_hop: false,
        add_path: AddPathFamilies::NONE,
    };
    let internal = DecodeContext {
        peer: PeerKind::Internal,
        ..external
    };
    let ours = peer(INTERNAL).addr;
    for (peers, messages) in out.iter().filter_map(Output::updates) {
        for m in messages {
            let ctx = if peers.contains(&ours) {
                &internal
            } else {
                &external
            };
            let d = UpdateMessage::decode(&m[HEADER_LEN..], ctx).unwrap();
            for peer in &peers {
                for (_, p) in d.withdrawals() {
                    view.remove(&(*peer, p));
                }
                for p in announced(&d).flat_map(|part| part.prefixes) {
                    view.insert((*peer, *p), format!("{:?}", d.message.attributes));
                }
            }
        }
    }
}

struct Run {
    rib: Rib,
    data: ValidationData,
    view: View,
    /// What the kernel has been given.
    kernel: BTreeMap<Prefix, Hops>,
}

impl Run {
    fn new(filters: &[(usize, usize)], (kernel, own): (usize, usize), data: ValidationData) -> Run {
        let (engine, networks) = engine(filters, kernel, own);
        let mut run = Run {
            rib: Rib::with_policies(Asn(65_000), Box::new(engine)),
            data: ValidationData::default(),
            view: View::new(),
            kernel: BTreeMap::new(),
        };
        run.validate(data);
        run.with(|rib, out| rib.set_origination(networks, Instant::now(), out));
        for n in 11..14 {
            run.with(|rib, out| rib.peer_up(peer(n), Instant::now(), out));
        }
        run
    }

    fn with(&mut self, f: impl FnOnce(&mut Rib, &mut Vec<Output>)) {
        let mut out = Vec::new();
        f(&mut self.rib, &mut out);
        deliver(&out, &mut self.view);
        for o in out {
            if let Output::Fib(c) = o {
                match c.next_hop {
                    Some(hops) => self.kernel.insert(c.prefix, hops),
                    None => self.kernel.remove(&c.prefix),
                };
            }
        }
    }

    fn validate(&mut self, data: ValidationData) {
        let change = ValidationChange {
            source: Arc::new(data.clone()),
            affected: AffectedPrefixes::between(&self.data.vrps, &data.vrps),
            aspa: self.data.aspas != data.aspas,
            keys: false,
        };
        self.data = data;
        self.with(|rib, out| rib.validation_changed(change, Instant::now(), out));
    }

    fn step(&mut self, step: &Step) {
        let (from, nlri, withdrawn, path) = match step {
            Step::Route(from, n, path) => (*from, vec![prefix(*n)], vec![], &path[..]),
            Step::Gone(from, n) => (*from, vec![], vec![prefix(*n)], &[][..]),
            Step::Roas(..) | Step::Aspas(..) => {
                let data = changed(&self.data, step);
                return self.validate(data);
            }
        };
        let first = (from != INTERNAL).then_some(u32::from(from));
        let path: Vec<Asn> = (first.iter()).chain(path).map(|n| Asn(*n)).collect();
        let mut attributes = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath::sequence(&path)),
            PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, from)),
        ];
        if from == INTERNAL {
            attributes.push(PathAttribute::LocalPref(100));
        }
        let update = DecodedUpdate {
            message: UpdateMessage {
                withdrawn,
                attributes,
                nlri,
                ..UpdateMessage::default()
            },
            treated_as_withdraw: None,
            discarded: Vec::new(),
            disabled: Vec::new(),
        };
        self.with(|rib, out| rib.update(peer(from).addr, &update, Instant::now(), out));
    }
}

/// `data` with what `step` has in the place of what there was.
fn changed(data: &ValidationData, step: &Step) -> ValidationData {
    let mut data = data.clone();
    match step {
        Step::Roas(all) => {
            let vrp = |(n, is_short, asn): &(u8, bool, u32)| {
                let len = if *is_short { 23 } else { 24 };
                let p = Prefix::new(IpAddr::from([10, 0, n & !u8::from(*is_short), 0]), len);
                Vrp::new(p.unwrap(), 24, Asn(*asn)).unwrap()
            };
            data.vrps = Arc::new(all.iter().map(vrp).collect::<VrpSet>());
        }
        Step::Aspas(all) => {
            let mut set = AspaSet::new();
            for (customer, providers) in all {
                let mut providers: Vec<Asn> = providers.iter().map(|p| Asn(*p)).collect();
                providers.retain(|p| p.0 != *customer);
                providers.sort_unstable();
                providers.dedup();
                if !providers.is_empty() {
                    set.add(&Aspa::new(Asn(*customer), providers).unwrap());
                }
            }
            data.aspas = Some(Arc::new(set));
        }
        Step::Route(..) | Step::Gone(..) => {}
    }
    data
}

proptest! {
    #[test]
    fn new_data_counts_as_if_it_had_been_there(
        filters in prop::collection::vec((0..FILTERS.len(), 0..FILTERS.len()), 3),
        others in (0..FILTERS.len(), 0..FILTERS.len()),
        steps in prop::collection::vec(step(), 1..40),
    ) {
        let first = ValidationData { aspas: Some(Arc::default()), ..ValidationData::default() };
        let last = steps.iter().fold(first.clone(), |data, s| changed(&data, s));
        let mut run = Run::new(&filters, others, first);
        let mut model = Run::new(&filters, others, last);
        for s in &steps {
            run.step(s);
            if matches!(s, Step::Route(..) | Step::Gone(..)) {
                model.step(s);
            }
        }
        for n in 0..6 {
            // The best one, and the others, which have no order.
            let routes = |r: &Run| {
                let all = r.rib.routes(V4, prefix(n));
                let is_used = all.first().is_some_and(|r| r.held.is_none());
                let mut all: Vec<String> = all.iter().map(|r| format!("{r:?}")).collect();
                all[usize::from(is_used)..].sort_unstable();
                (is_used, all)
            };
            prop_assert_eq!(routes(&run), routes(&model));
        }
        prop_assert_eq!(run.view, model.view);
        prop_assert_eq!(run.kernel, model.kernel);
    }
}
