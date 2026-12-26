//! [`Policies::import_tells_apart`] spares the RIB a question for each route when a cache comes or
//! goes. Where it says that two validation states are all the same to a policy, they are.

use std::net::Ipv4Addr;
use std::sync::Arc;

use bgpfc_policy::Engine;
use bgpfc_rib::{AttrSet, PeerInfo, Policies, Rib, RovState, SessionOptions, Verdict};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::PeerKind;

const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

fn peer() -> PeerInfo {
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: "192.0.2.2".parse().unwrap(),
        remote_as: Asn(65_001),
        local_addr: Ipv4Addr::new(192, 0, 2, 1).into(),
        router_id: RouterId::new(2).unwrap(),
        kind: PeerKind::External,
        four_octet_as: true,
        extended_messages: false,
        route_refresh: false,
        families: vec![V4],
        receive_families: vec![V4],
        extended_next_hop: Vec::new(),
        advertisement_interval: std::time::Duration::ZERO,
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

/// Which pairs of states the policy tells apart, having checked that it does the same with all
/// other pairs.
fn apart(config: &str) -> Vec<(RovState, RovState)> {
    let config = bgpfc_config::parse_str("test", config).unwrap_or_else(|e| panic!("{e}"));
    let engine = Engine::new(&config).unwrap();
    let peer = peer();
    // A route of our own has attributes enough.
    let mut rib = Rib::new(Asn(65_000));
    let own = bgpfc_rib::Origination {
        networks: [("10.0.0.0/8".parse().unwrap(), bgpfc_rib::Network::default())].into(),
        ..bgpfc_rib::Origination::default()
    };
    rib.set_origination(own, std::time::Instant::now(), &mut Vec::new());
    let prefix = "10.0.0.0/8".parse().unwrap();
    let candidates = rib.candidates(V4, prefix);
    // From another AS: one without a path is never spared.
    let mut attrs = candidates.first().unwrap().attrs.unpack();
    attrs.as_path = AsPath::sequence(&[Asn(65_001)]);
    let attrs = &Arc::<AttrSet>::from(attrs);
    let does = |state| {
        let i = engine.import(&peer, V4, prefix, attrs, state);
        match i.verdict {
            Verdict::Modified(a) => format!("{a:?} {:?}", i.rov),
            Verdict::Accept => format!("accept {:?}", i.rov),
            Verdict::Reject => "reject".to_owned(),
        }
    };
    let mut told = Vec::new();
    for a in RovState::ALL {
        for b in RovState::ALL {
            if engine.import_tells_apart(&peer, a, b) {
                told.push((a, b));
            } else {
                assert_eq!(does(a), does(b), "{a} {b}: {config:?}");
            }
        }
    }
    told
}

fn bird(filter: &str) -> String {
    format!(
        "router id 192.0.2.1; roa4 table r; protocol rpki {{ roa4 {{ table r; }}; \
         remote 192.0.2.9; }}\n\
         function bad() -> bool {{ return roa_check(r, net, bgp_path.last) = ROA_INVALID; }}\n\
         function state() -> int {{ case roa_check(r) {{ ROA_VALID: return 1; else: return 2; }} }}\n\
         protocol bgp {{ local as 65000; neighbor 192.0.2.2 as 65001; \
         ipv4 {{ import filter {{ {filter} }}; export none; }}; }}"
    )
}

#[test]
fn states_that_a_filter_does_not_ask_for_are_the_same_to_it() {
    use RovState::{Disabled, Invalid, NotFound, Valid};
    let of = |filter: &str| apart(&bird(filter));
    let with = |s: RovState| -> usize { RovState::ALL.iter().filter(|o| **o != s).count() * 2 };
    assert_eq!(of("accept;"), []);
    for filter in [
        "if roa_check(r) = ROA_INVALID then reject; accept;",
        "if bad() then reject; accept;",
        "if ROA_INVALID != roa_check(r) then bgp_med = 1; accept;",
    ] {
        let all = of(filter);
        assert_eq!(all.len(), with(Invalid), "{filter}");
        assert!(all.iter().all(|(a, b)| [*a, *b].contains(&Invalid)));
    }
    let all = of("if roa_check(r) = ROA_UNKNOWN then bgp_med = 1; accept;");
    assert!(!all.contains(&(Disabled, NotFound)));
    assert!(!all.contains(&(Valid, Invalid)));
    assert_eq!(all.len(), 8);
    // One that may do anything with it.
    for filter in [
        "bgp_med = state(); accept;",
        "if bad() then print \"bad\"; accept;",
    ] {
        assert!(of(filter).contains(&(Valid, Invalid)), "{filter}");
    }
    let own = |term: &str| {
        apart(&format!(
            "router-id 192.0.2.1; local-as 65000; policy P {{ term one {{ {term} action reject; }} \
             term two {{ action accept; }} }} \
             neighbor 192.0.2.2 {{ remote-as 65001; import P; export P; }}"
        ))
    };
    assert_eq!(own(""), []);
    assert_eq!(own("match rpki invalid;").len(), with(Invalid));
}
