//! The RIB takes what a policy made of the attributes of one route for the next with the
//! same ([`Policies::import_next`], [`Policies::export_next`]). It must come out as if the
//! policy were asked to do it for each.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use bgpfc_policy::Engine;
use bgpfc_rib::{
    AttrSet, Egress, Imported, Output, PeerInfo, Policies, Rib, RovState, SessionOptions, Verdict,
};

use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Origin, PathAttribute};
use bgpfc_wire::community::Community;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::{DecodedUpdate, PeerKind, UpdateMessage};
use proptest::prelude::*;

/// With terms that change routes by destination, path and community, one after the other
/// and alone, of three neighbors two that export alike.
const CONFIG: &str = "
router-id 192.0.2.1; local-as 65000;
prefix-list LOW { 10.0.0.0/8 le 32; }
policy IN {
  term one { match prefix-list LOW; match community 65001:1; set local-pref 50; action accept; }
  term two { match community 65001:2; set med 7; action next; }
  term three { match prefix-list LOW; set community add 65000:3; action accept; }
  term four { match as-path-length ge 4; action reject; }
  term five { set local-pref 200; set community add 65000:5; action accept; }
}
policy OUT {
  term one { match prefix-list LOW; set community add 65000:11; set med 3; action accept; }
  term two { match community 65000:5; set community remove 65000:5; action accept; }
  term three { match community 65001:2; action reject; }
  term four { action accept; }
}
policy OTHER {
  term one { match community 65000:3; set as-path prepend 65000 65000; action accept; }
  term two { match prefix-list LOW; action reject; }
  term three { set community add 65000:12; action accept; }
}
neighbor 192.0.2.11 { remote-as 65011; import IN; export OUT; }
neighbor 192.0.2.12 { remote-as 65012; import IN; export OUT; }
neighbor 192.0.2.13 { remote-as 65013; import OTHER; export OTHER; }
neighbor 192.0.2.14 { remote-as 65000; import IN; export OTHER; }
";

fn engine() -> Engine {
    let config = bgpfc_config::parse_str("test", CONFIG).unwrap_or_else(|e| panic!("{e:?}"));
    Engine::new(&config).unwrap()
}

/// The same policies, asked for each route.
struct EachTime(Engine);

impl Policies for EachTime {
    fn import(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        rov: RovState,
    ) -> Imported {
        self.0.import(peer, family, prefix, attrs, rov)
    }

    fn export(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        rov: RovState,
    ) -> Verdict {
        self.0.export(peer, family, prefix, attrs, rov)
    }

    fn export_validated(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        egress: &Egress<'_>,
    ) -> Verdict {
        self.0.export_validated(peer, family, prefix, attrs, egress)
    }

    fn export_reads_rov(&self, peer: &PeerInfo) -> bool {
        self.0.export_reads_rov(peer)
    }

    fn exports_alike(&self, a: &PeerInfo, b: &PeerInfo) -> bool {
        self.0.exports_alike(a, b)
    }

    fn import_reads_rov(&self, peer: &PeerInfo) -> bool {
        self.0.import_reads_rov(peer)
    }
}

fn peer(n: u8) -> PeerInfo {
    let internal = n == 14;
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: IpAddr::from([192, 0, 2, n]),
        local_addr: IpAddr::from([192, 0, 2, 1]),
        remote_as: Asn(if internal {
            65_000
        } else {
            65_000 + u32::from(n)
        }),
        router_id: RouterId::new(u32::from(n)).unwrap(),
        kind: if internal {
            PeerKind::Internal
        } else {
            PeerKind::External
        },
        families: vec![AddressFamily::IPV4_UNICAST],
        receive_families: vec![AddressFamily::IPV4_UNICAST],
        four_octet_as: true,
        extended_messages: false,
        route_refresh: true,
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
    // Half of them in the list.
    Prefix::new(IpAddr::from([10 + n % 2, 0, n, 0]), 24).unwrap()
}

#[derive(Clone, Debug)]
enum Step {
    Update {
        peer: u8,
        prefixes: Vec<u8>,
        withdrawn: Vec<u8>,
        ases: u32,
        communities: Vec<u16>,
        med: Option<u32>,
    },
    Reset(u8),
    /// The sessions with some are drained (RFC 8326).
    Drain(Vec<u8>),
}

fn step() -> impl Strategy<Value = Step> {
    let update = (
        11u8..15,
        prop::collection::vec(0u8..16, 0..12),
        prop::collection::vec(0u8..16, 0..4),
        1u32..5,
        prop::collection::vec(1u16..4, 0..3),
        prop::option::of(0u32..3),
    );
    let update =
        update.prop_map(
            |(peer, prefixes, withdrawn, ases, communities, med)| Step::Update {
                peer,
                prefixes,
                withdrawn,
                ases,
                communities,
                med,
            },
        );
    let drain = prop::collection::vec(11u8..15, 0..3).prop_map(Step::Drain);
    prop_oneof![18 => update, 2 => (11u8..15).prop_map(Step::Reset), 1 => drain]
}

fn apply(rib: &mut Rib, step: &Step, now: Instant) -> Vec<Output> {
    let mut out = Vec::new();
    match step {
        Step::Drain(peers) => {
            let peers = peers.iter().map(|n| peer(*n).addr).collect();
            rib.set_draining(peers, now, &mut out);
        }
        Step::Reset(n) => {
            rib.peer_down(peer(*n).addr, now, &mut out);
            rib.peer_up(peer(*n), now, &mut out);
        }
        Step::Update {
            peer: n,
            prefixes,
            withdrawn,
            ases,
            communities,
            med,
        } => {
            let from = peer(*n);
            let path: Vec<Asn> = (Some(from.remote_as).filter(|a| a.0 != 65_000).into_iter())
                .chain((1..*ases).map(|k| Asn(64_600 + k)))
                .collect();
            let mut attributes = vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::sequence(&path)),
                PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, *n)),
                PathAttribute::Communities(
                    communities
                        .iter()
                        .map(|c| Community::new(65_001, *c))
                        .collect(),
                ),
            ];
            attributes.extend(med.map(PathAttribute::MultiExitDisc));
            let update = DecodedUpdate {
                message: UpdateMessage {
                    withdrawn: withdrawn.iter().map(|p| prefix(*p)).collect(),
                    attributes,
                    nlri: prefixes.iter().map(|p| prefix(*p)).collect(),
                    ..UpdateMessage::default()
                },
                treated_as_withdraw: None,
                discarded: Vec::new(),
                disabled: Vec::new(),
            };
            rib.update(from.addr, &update, now, &mut out);
        }
    }
    out
}

proptest! {
    #[test]
    fn what_is_taken_again_is_what_policy_would_make(
        steps in prop::collection::vec(step(), 1..40),
    ) {
        let now = Instant::now();
        let mut again = Rib::with_policies(Asn(65_000), Box::new(engine()));
        let mut each = Rib::with_policies(Asn(65_000), Box::new(EachTime(engine())));
        for n in 11..15 {
            for rib in [&mut again, &mut each] {
                rib.peer_up(peer(n), now, &mut Vec::new());
            }
        }
        for s in &steps {
            prop_assert_eq!(apply(&mut again, s, now), apply(&mut each, s, now), "{:?}", s);
        }
        for n in 0..16 {
            let routes = |rib: &Rib| format!("{:?}", rib.routes(AddressFamily::IPV4_UNICAST, prefix(n)));
            prop_assert_eq!(routes(&again), routes(&each));
        }
    }
}
