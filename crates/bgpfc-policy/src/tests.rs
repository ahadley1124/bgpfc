//! Term evaluation: match clauses, set actions, actions and the
//! per-neighbor engine.

use std::net::IpAddr;

use bgpfc_rib::attrs::UnknownAttribute;
use bgpfc_rib::{AttrSet, Imported, PathAttrs, PeerInfo, Policies, RovState, Verdict};
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::Origin;
use bgpfc_wire::community::{Community, LargeCommunity};
use bgpfc_wire::mp::NextHop;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::update::{AddPathFamilies, EncodeContext, PeerKind};

use crate::{Engine, PolicySet, Route};

const V4: AddressFamily = AddressFamily::IPV4_UNICAST;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn attrs(path: &[u32]) -> PathAttrs {
    PathAttrs {
        signed: None,
        partial: bgpfc_wire::attribute::Partial::NONE,
        extra: None,
        nlri_rest: Box::default(),
        aigp: None,
        marks: bgpfc_rib::Marks::default(),
        origin: Origin::Igp,
        as_path: AsPath::sequence(&path.iter().map(|a| Asn(*a)).collect::<Vec<_>>()),
        next_hop: NextHop::Ipv4("10.0.0.1".parse().unwrap()),
        med: None,
        local_pref: None,
        atomic_aggregate: false,
        aggregator: None,
        communities: vec![Community::new(65_001, 1)].into(),
        ext_communities: Box::default(),
        large_communities: Box::default(),
        unknown: Box::default(),
        otc: None,
        reflection: None,
    }
}

fn set(text: &str) -> PolicySet {
    let cfg = bgpfc_config::parse_str(
        "t",
        &format!(
            "router-id 192.0.2.1; local-as 65000;
             prefix-list BOGONS {{ 10.0.0.0/8 le 32; 192.168.0.0/16 le 32; }}
             {text}"
        ),
    )
    .unwrap();
    PolicySet::compile(&cfg).unwrap()
}

fn route<'a>(prefix: &str, a: &'a AttrSet) -> Route<'a> {
    Route {
        egress: None,
        prefix: prefix.parse().unwrap(),
        family: V4,
        attrs: a,
        neighbor: ip("10.0.0.1"),
        kind: bgpfc_wire::update::PeerKind::External,
        remote_as: Asn(65_001),
        local_as: Asn(65_000),
        local_addr: ip("10.0.0.254"),
        extended_next_hop: false,
        rov: RovState::Disabled,
    }
}

#[test]
fn terms_run_in_order_and_undecided_rejects() {
    let s = set("policy P {
        term bogons { match prefix-list BOGONS; action reject; }
        term exact { match prefix 203.0.113.0/24; action accept; }
        term wide { match prefix 198.51.100.0/24 le 32; set med 7; action next; }
        term rest { match origin egp; action accept; }
    }");
    let a = attrs(&[65_001]);
    assert_eq!(
        s.evaluate("P", &route("10.1.0.0/16", &a.pack())),
        Verdict::Reject
    );
    assert_eq!(
        s.evaluate("P", &route("203.0.113.0/24", &a.pack())),
        Verdict::Accept
    );
    // `next` keeps the modification, then no term decides: rejected.
    assert_eq!(
        s.evaluate("P", &route("198.51.100.128/25", &a.pack())),
        Verdict::Reject
    );
    // Unknown policy.
    assert_eq!(
        s.evaluate("NOPE", &route("203.0.113.0/24", &a.pack())),
        Verdict::Reject
    );
    assert!(s.has("P"));
    assert!(!s.has("NOPE"));
    // Empty policy: nothing decides.
    let e = set("policy E { }");
    assert_eq!(
        e.evaluate("E", &route("203.0.113.0/24", &a.pack())),
        Verdict::Reject
    );
}

#[test]
fn one_policy_reads_what_each_member_is_kept_from() {
    let s = set("policy P {
        term large { match large-community 64500:0:peer-as; action reject; }
        term not { match community 0:peer-as; action reject; }
        term rest { action accept; }
    }");
    let mut a = attrs(&[65_009]);
    a.communities = vec![Community::new(0, 65_001)].into();
    a.large_communities = vec![LargeCommunity {
        global: 64_500,
        local1: 0,
        local2: 4_200_000_000,
    }]
    .into();
    let a = a.pack();
    let to = |asn| {
        let mut r = route("203.0.113.0/24", &a);
        r.remote_as = Asn(asn);
        s.evaluate("P", &r)
    };
    assert_eq!(to(65_001), Verdict::Reject);
    assert_eq!(to(65_002), Verdict::Accept);
    assert_eq!(to(4_200_000_000), Verdict::Reject);
    // What is left of it in two octets is another AS.
    assert_eq!(to(65_001 + (1 << 16)), Verdict::Accept);
}

#[test]
fn every_match_clause_kind() {
    let s = set("policy P {
        term a { match as-path \"^65001 .* 7$\"; match community 65001:1; action accept; }
        term b { match origin incomplete; action accept; }
        term c { match neighbor 10.0.0.9; action accept; }
        term d { match large-community 1:2:3; action accept; }
        term e { match ext-community as2:2:1:1; action accept; }
        term f { action reject; }
    }");
    let mut a = attrs(&[65_001, 5, 7]);
    assert_eq!(
        s.evaluate("P", &route("203.0.113.0/24", &a.pack())),
        Verdict::Accept
    );
    a.as_path = AsPath::sequence(&[Asn(65_001), Asn(8)]);
    assert_eq!(
        s.evaluate("P", &route("203.0.113.0/24", &a.pack())),
        Verdict::Reject
    );
    a.origin = Origin::Incomplete;
    assert_eq!(
        s.evaluate("P", &route("203.0.113.0/24", &a.pack())),
        Verdict::Accept
    );
    a.origin = Origin::Igp;
    let packed = a.pack();
    let mut r = route("203.0.113.0/24", &packed);
    r.neighbor = ip("10.0.0.9");
    assert_eq!(s.evaluate("P", &r), Verdict::Accept);
    a.large_communities = vec![LargeCommunity {
        global: 1,
        local1: 2,
        local2: 3,
    }]
    .into();
    assert_eq!(
        s.evaluate("P", &route("203.0.113.0/24", &a.pack())),
        Verdict::Accept
    );
    a.large_communities = Box::default();
    a.ext_communities = vec![bgpfc_wire::community::ExtendedCommunity::two_octet_as(
        2, true, 1, 1,
    )]
    .into();
    assert_eq!(
        s.evaluate("P", &route("203.0.113.0/24", &a.pack())),
        Verdict::Accept
    );
}

/// RFC 8642 §6, and docs/config.md, "Policies": `replace` takes away every
/// community, the well-known ones too, and leaves the other kinds alone.
#[test]
fn replacing_communities_spares_no_well_known_one() {
    let s = set("policy P { term t { set community replace 65000:5; action accept; } }");
    let mut a = attrs(&[65_001]);
    a.communities = vec![
        Community::new(65_001, 1),
        Community::GRACEFUL_SHUTDOWN,
        Community::NO_EXPORT,
        Community::NO_ADVERTISE,
        Community::NO_EXPORT_SUBCONFED,
    ]
    .into();
    a.large_communities = vec![LargeCommunity {
        global: 1,
        local1: 2,
        local2: 3,
    }]
    .into();
    let Verdict::Modified(m) = s.evaluate("P", &route("203.0.113.0/24", &a.pack())) else {
        panic!("expected a modification");
    };
    assert_eq!(*m.communities, [Community::new(65_000, 5)]);
    assert_eq!(m.large_communities, a.large_communities);
}

#[test]
fn paths_are_matched_by_what_they_count_for_in_route_selection() {
    let s = set("policy P {
        term none { match as-path-length 0; set local-pref 1; action accept; }
        term short { match as-path-length le 2; set local-pref 2; action accept; }
        term some { match as-path-length ge 3 le 4; set local-pref 3; action accept; }
        term long { match as-path-length ge 5; set local-pref 4; action accept; }
    }");
    let run = |a: &PathAttrs| match s.evaluate("P", &route("203.0.113.0/24", &a.pack())) {
        Verdict::Modified(a) => a.local_pref.unwrap(),
        other => panic!("{other:?}"),
    };
    let lengths = [0, 1, 2, 3, 4, 5, 400].map(|n| run(&attrs(&vec![65_001; n])));
    assert_eq!(lengths, [1, 2, 2, 3, 3, 4, 4]);
}

#[test]
fn attributes_that_are_only_passed_on_can_be_matched_and_removed() {
    let s = set("policy P {
        term edge { set attribute remove 23 40; action next; }
        term odd { match attribute 99; set local-pref 1; action accept; }
        term gone { match attribute 23; action reject; }
        term rest { action accept; }
    }");
    let with = |codes: &[u8]| {
        let mut a = attrs(&[65_001]);
        a.unknown = (codes.iter())
            .map(|&code| UnknownAttribute {
                flags: 0xc0,
                code,
                value: vec![code],
            })
            .collect();
        a
    };
    let run = |codes: &[u8]| {
        let a = with(codes);
        match s.evaluate("P", &route("203.0.113.0/24", &a.pack())) {
            Verdict::Modified(a) => {
                let left: Vec<u8> = a.unknown.iter().map(|u| u.code).collect();
                (left, a.local_pref)
            }
            other => panic!("{codes:?}: {other:?}"),
        }
    };
    assert_eq!(run(&[23, 39, 40, 99]), (vec![39, 99], Some(1)));
    assert_eq!(run(&[23, 40]), (vec![], None));
    assert_eq!(run(&[39]), (vec![39], None));
}

#[test]
fn private_asns_are_removed_before_a_prepend_of_the_same_term() {
    let s = set("policy P {
        term a { match prefix 203.0.113.0/24; set as-path remove-private all; set as-path prepend 64512; action accept; }
        term b { match prefix 198.51.100.0/24; set as-path remove-private leading replace; action accept; }
        term c { match as-path \"<private>\"; set as-path remove-private leading; action accept; }
        term d { match as-path \"^<reserved>+$\"; action reject; }
        term e { action accept; }
    }");
    let run = |prefix, path: &[u32]| match s.evaluate("P", &route(prefix, &attrs(path).pack())) {
        Verdict::Modified(a) => a.as_path.asns().map(|a| a.0).collect(),
        Verdict::Accept => path.to_vec(),
        Verdict::Reject => vec![],
    };
    let path = [64_700, 8, 4_200_000_001];
    assert_eq!(run("203.0.113.0/24", &path), [64_512, 8]);
    assert_eq!(run("198.51.100.0/24", &path), [65_000, 8, 4_200_000_001]);
    assert_eq!(run("192.0.2.0/24", &path), [8, 4_200_000_001]);
    assert_eq!(run("192.0.2.0/24", &[8, 23_456]), [8, 23_456]);
    assert_eq!(run("192.0.2.0/24", &[0, 64_511, 65_551]), []);
}

/// RFC 6996 §4 names `AS4_PATH`, which a neighbor with two-octet AS numbers
/// gets: it is made from the path that policy leaves.
#[test]
fn a_path_cleaned_by_policy_leaves_no_private_as_in_as4_path() {
    let s = set("policy P { term a { set as-path remove-private all; action accept; } }");
    let has_as4_path = |a: &PathAttrs| {
        let update = a.to_update(V4, vec!["203.0.113.0/24".parse().unwrap()]);
        let ctx = EncodeContext {
            four_octet_as: false,
            extended_next_hop: false,
            add_path: AddPathFamilies::NONE,
        };
        let sent = update.encode(&ctx).unwrap();
        let as4_path = [0xc0, 17];
        sent.windows(2).any(|w| w == as4_path)
    };
    let a = attrs(&[4_200_000_001, 7]);
    assert!(has_as4_path(&a));
    let Verdict::Modified(clean) = s.evaluate("P", &route("203.0.113.0/24", &a.pack())) else {
        panic!("the policy changes the path");
    };
    assert!(!has_as4_path(&clean));
}

#[test]
fn community_sets_match_remove_and_keep() {
    let s = set("community-set OWN { 65000:*; 65010:100-199; no-peer; }
        large-community-set OWN { 65000:1:*; }
        ext-community-set RT { as2:2:65000:*; }
        policy P {
            term big { match large-community-set OWN; set large-community keep set OWN; action accept; }
            term rt { match ext-community-set RT; set ext-community remove set RT; action accept; }
            term scrub { match community-set OWN; set community remove set OWN; set community add 65000:7; action accept; }
            term keep { match community 1:1; set community keep set OWN; action accept; }
            term rest { action reject; }
        }");
    let run = |a: &PathAttrs| match s.evaluate("P", &route("203.0.113.0/24", &a.pack())) {
        Verdict::Modified(a) => Some(a),
        Verdict::Accept => panic!("each term changes the route"),
        Verdict::Reject => None,
    };
    let standard = |list: &[&str]| PathAttrs {
        communities: list.iter().map(|c| c.parse().unwrap()).collect(),
        ..attrs(&[65_001])
    };
    // An edge takes its own communities off what comes in, then adds one.
    let out = run(&standard(&["65000:1", "65010:99", "65010:150", "no-peer"]));
    assert_eq!(
        *out.unwrap().communities,
        ["65000:7", "65010:99"].map(|c| c.parse().unwrap())
    );
    assert_eq!(*run(&standard(&["1:1", "2:2"])).unwrap().communities, []);
    assert!(run(&standard(&["65010:200", "no-export"])).is_none());
    let mut a = standard(&["65000:1"]);
    a.large_communities = ["65000:1:9", "65000:2:9"]
        .map(|c| c.parse().unwrap())
        .into();
    let out = run(&a).unwrap();
    assert_eq!(
        *out.large_communities,
        ["65000:1:9"].map(|c| c.parse().unwrap())
    );
    // Each kind is a list of its own.
    assert_eq!(out.communities, a.communities);
    let mut a = attrs(&[65_001]);
    a.ext_communities = ["as2:2:65000:1", "as2:3:65000:1"]
        .map(|c| c.parse().unwrap())
        .into();
    let out = run(&a).unwrap();
    assert_eq!(
        *out.ext_communities,
        ["as2:3:65000:1"].map(|c| c.parse().unwrap())
    );
}

/// A list may have a community twice, as its neighbor sent it. To add one that is there adds
/// none, and to remove it takes each; what we name twice is there once.
#[test]
fn repeated_communities_are_removed_together() {
    let s = set("community-set OWN { 65000:*; }
        policy ADD { term t { set community add 1:1 2:2 2:2; action accept; } }
        policy REMOVE { term t { set community remove 1:1; action accept; } }
        policy FILTER { term t { set community remove set OWN; action accept; } }
        policy REPLACE { term t { set community replace 3:3 3:3; action accept; } }");
    let list =
        |all: &[&str]| -> Vec<Community> { all.iter().map(|c| c.parse().unwrap()).collect() };
    let a = PathAttrs {
        communities: list(&["1:1", "1:1", "65000:1", "65000:1"]).into(),
        ..attrs(&[65_001])
    };
    for (policy, left) in [
        ("ADD", &["1:1", "1:1", "2:2", "65000:1", "65000:1"][..]),
        ("REMOVE", &["65000:1", "65000:1"]),
        ("FILTER", &["1:1", "1:1"]),
        ("REPLACE", &["3:3"]),
    ] {
        let Verdict::Modified(m) = s.evaluate(policy, &route("203.0.113.0/24", &a.pack())) else {
            panic!("expected a modification");
        };
        assert_eq!(m.communities.to_vec(), list(left), "{policy}");
    }
}

#[test]
fn set_actions_modify_a_copy() {
    let s = set("policy P {
        term t {
            set local-pref 200; set med 10;
            set community add 65000:5 no-export;
            set community remove 65001:1;
            set large-community replace 9:9:9;
            set as-path prepend 65000 65000;
            set next-hop self;
            action accept;
        }
    }");
    let a = attrs(&[65_001]);
    let Verdict::Modified(m) = s.evaluate("P", &route("203.0.113.0/24", &a.pack())) else {
        panic!("expected a modification");
    };
    assert_eq!(m.local_pref, Some(200));
    assert_eq!(m.med, Some(10));
    assert_eq!(
        *m.communities,
        [Community::new(65_000, 5), Community::NO_EXPORT]
    );
    assert_eq!(m.large_communities.len(), 1);
    assert_eq!(
        m.as_path.asns().collect::<Vec<_>>(),
        vec![Asn(65_000), Asn(65_000), Asn(65_001)]
    );
    assert_eq!(m.next_hop, NextHop::Ipv4("10.0.0.254".parse().unwrap()));
    // The original is untouched.
    assert_eq!(a.local_pref, None);
    // next-hop self with no address of the family keeps the next hop.
    let packed = a.pack();
    let mut r6 = route("203.0.113.0/24", &packed);
    r6.local_addr = ip("2001:db8::1");
    let Verdict::Modified(m) = s.evaluate("P", &r6) else {
        panic!("expected a modification");
    };
    assert_eq!(m.next_hop, a.next_hop);
    // RFC 8950 §5: with the capability negotiated, our IPv6 address on the
    // session is a next hop the IPv4 route may carry.
    r6.extended_next_hop = true;
    let Verdict::Modified(m) = s.evaluate("P", &r6) else {
        panic!("expected a modification");
    };
    assert_eq!(
        m.next_hop,
        NextHop::Ipv6 {
            global: "2001:db8::1".parse().unwrap(),
            link_local: None
        }
    );
    // RFC 4456 §10: only `all` holds for a route that is reflected; the
    // last action of the kind decides.
    assert!(!m.marks.next_hop);
    for (sets, all) in [
        ("set next-hop self all;", true),
        ("set next-hop self all; set next-hop self;", false),
    ] {
        let s = set(&format!(
            "policy P {{ term t {{ {sets} action accept; }} }}"
        ));
        let Verdict::Modified(m) = s.evaluate("P", &route("203.0.113.0/24", &a.pack())) else {
            panic!("expected a modification");
        };
        assert_eq!(m.next_hop, NextHop::Ipv4("10.0.0.254".parse().unwrap()));
        assert_eq!(m.marks.next_hop, all, "{sets}");
    }
    // Modifications accumulate across `next` terms, and the later term
    // sees them.
    let s = set("policy Q {
        term one { set community add 65000:1; action next; }
        term two { match community 65000:1; set med 3; action accept; }
    }");
    let Verdict::Modified(m) = s.evaluate("Q", &route("203.0.113.0/24", &a.pack())) else {
        panic!("expected a modification");
    };
    assert_eq!(m.med, Some(3));
    assert!(m.marks.med);
    assert!(m.has_community(Community::new(65_000, 1)));
    // RFC 4271 §5.1.4: a MED can be removed from a route.
    let s = set("policy N { term t { set med none; action accept; } }");
    let mut with_med = attrs(&[65_001]);
    with_med.med = Some(5);
    let Verdict::Modified(m) = s.evaluate("N", &route("203.0.113.0/24", &with_med.pack())) else {
        panic!("expected a modification");
    };
    assert_eq!((m.med, m.marks.med), (None, false));
}

#[test]
fn regex_errors_point_at_the_term() {
    let cfg = bgpfc_config::parse_str(
        "t",
        "router-id 192.0.2.1; local-as 65000;
         policy P {
             term ok { action accept; }
             term bad { match as-path \"(1\"; action accept; }
         }",
    )
    .unwrap();
    let errs = PolicySet::compile(&cfg).unwrap_err();
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].pos.line, 4);
    assert!(errs[0].message.contains("term `bad`"), "{}", errs[0]);
    assert!(errs[0].to_string().starts_with("4:"));
}

#[test]
fn match_rpki_sees_each_state_and_not_found_holds_for_disabled() {
    // RFC 6811 §3: policy matches the validation state. Each term marks
    // the route with a MED of its own.
    let s = set("policy P {
        term d { match rpki disabled; set med 4; action accept; }
        term v { match rpki valid; set med 1; action accept; }
        term i { match rpki invalid; set med 2; action accept; }
        term n { match rpki not-found; set med 3; action accept; }
    }");
    let a = attrs(&[65_001]);
    let med = |rov: RovState| {
        let packed = a.pack();
        let mut r = route("203.0.113.0/24", &packed);
        r.rov = rov;
        match s.run("P", &r) {
            Imported {
                verdict: Verdict::Modified(m),
                rov: None,
                undamped: false,
            } => m.med,
            other => panic!("{rov}: {other:?}"),
        }
    };
    assert_eq!(med(RovState::Valid), Some(1));
    assert_eq!(med(RovState::Invalid), Some(2));
    assert_eq!(med(RovState::NotFound), Some(3));
    // `disabled` is told apart where asked for first...
    assert_eq!(med(RovState::Disabled), Some(4));
    // ...and otherwise reads as NotFound (RFC 6811 §2).
    let s = set("policy Q {
        term n { match rpki not-found; action accept; }
        term rest { action reject; }
    }");
    for rov in RovState::ALL {
        let packed = a.pack();
        let mut r = route("203.0.113.0/24", &packed);
        r.rov = rov;
        let accepted = matches!(rov, RovState::NotFound | RovState::Disabled);
        assert_eq!(
            s.evaluate("Q", &r),
            if accepted {
                Verdict::Accept
            } else {
                Verdict::Reject
            },
            "{rov}"
        );
    }
}

#[test]
fn set_rpki_is_seen_by_later_terms_and_returned() {
    let s = set("policy P {
        term allow { match prefix 198.51.100.0/24; match rpki invalid; set rpki valid; action next; }
        term mark { match community 65000:666; set rpki invalid; action next; }
        term v { match rpki valid; set local-pref 200; action accept; }
        term i { match rpki invalid; action reject; }
        term rest { action accept; }
    }");
    let a = attrs(&[65_001]);
    let run = |prefix: &str, a: &PathAttrs, rov: RovState| {
        let packed = a.pack();
        let mut r = route(prefix, &packed);
        r.rov = rov;
        s.run("P", &r)
    };
    let local_pref = |i: &Imported| match &i.verdict {
        Verdict::Modified(m) => m.local_pref,
        _ => None,
    };
    // The later term sees the state the earlier one set, and it is
    // returned with the verdict.
    let i = run("198.51.100.0/24", &a, RovState::Invalid);
    assert_eq!((local_pref(&i), i.rov), (Some(200), Some(RovState::Valid)));
    // Elsewhere the looked-up state stands, and none is returned.
    let i = run("192.0.2.0/24", &a, RovState::Valid);
    assert_eq!((local_pref(&i), i.rov), (Some(200), None));
    assert_eq!(
        run("192.0.2.0/24", &a, RovState::Invalid),
        Verdict::Reject.into()
    );
    assert_eq!(
        run("192.0.2.0/24", &a, RovState::NotFound),
        Verdict::Accept.into()
    );
    // A later `set rpki` replaces an earlier one; a rejected route has no
    // state set.
    let mut marked = a.clone();
    marked.communities = vec![Community::new(65_000, 666)].into();
    assert_eq!(
        run("198.51.100.0/24", &marked, RovState::Invalid),
        Verdict::Reject.into()
    );
    // Within a term the clauses are tested first, so `set rpki` is seen
    // by later terms only, and the last one in a term wins.
    let s = set("policy Q {
        term t { match rpki valid; set rpki invalid; set rpki not-found; action next; }
        term u { match rpki valid; action reject; }
        term rest { action accept; }
    }");
    let packed = a.pack();
    let mut r = route("192.0.2.0/24", &packed);
    r.rov = RovState::Valid;
    assert_eq!(
        s.run("Q", &r),
        Imported {
            undamped: false,
            verdict: Verdict::Accept,
            rov: Some(RovState::NotFound)
        }
    );
}

#[test]
fn a_term_that_only_sets_the_state_keeps_the_attributes() {
    let s = set("policy P {
        term t { set rpki valid; action accept; }
    }");
    let a = attrs(&[65_001]);
    let packed = a.pack();
    let mut r = route("203.0.113.0/24", &packed);
    r.rov = RovState::Invalid;
    // No copy of the attributes, so the RIB keeps the received set.
    assert_eq!(
        s.run("P", &r),
        Imported {
            undamped: false,
            verdict: Verdict::Accept,
            rov: Some(RovState::Valid)
        }
    );
    // With an attribute change too, both.
    let both = set("policy P {
        term t { set rpki valid; set med 5; action accept; }
    }");
    let imported = both.run("P", &r);
    assert_eq!(imported.rov, Some(RovState::Valid));
    let Verdict::Modified(modified) = imported.verdict else {
        panic!("{imported:?}");
    };
    assert_eq!(modified.med, Some(5));
    // `evaluate` is the verdict alone.
    assert_eq!(both.evaluate("P", &r), Verdict::Modified(modified));
}

#[test]
fn engine_applies_each_neighbors_policies() {
    let cfg = bgpfc_config::parse_str(
        "t",
        "router-id 192.0.2.1; local-as 65000;
         policy IN { term t { set local-pref 50; action accept; } }
         policy OUT { term t { match prefix 203.0.113.0/24; action accept; } }
         neighbor 10.0.0.1 { remote-as 65001; import IN; export OUT; }",
    )
    .unwrap();
    let engine = Engine::new(&cfg).unwrap();
    assert!(engine.policies().has("IN"));
    let peer = PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: ip("10.0.0.1"),
        local_addr: ip("10.0.0.254"),
        remote_as: Asn(65_001),
        router_id: RouterId::new(1).unwrap(),
        kind: PeerKind::External,
        families: vec![V4],
        receive_families: vec![V4],
        four_octet_as: true,
        extended_messages: false,
        route_refresh: true,
        extended_next_hop: Vec::new(),
        advertisement_interval: std::time::Duration::ZERO,
        prefix_limits: Vec::new(),
        add_path_receive: Vec::new(),
        add_path_send: Vec::new(),
        role: None,
        restart: None,
        enhanced_refresh: None,
        reflector: None,
        options: bgpfc_rib::SessionOptions::default(),
    };
    let a = attrs(&[65_001]);
    let p: Prefix = "203.0.113.0/24".parse().unwrap();
    let Verdict::Modified(m) = engine
        .import(&peer, V4, p, &a.pack(), RovState::Disabled)
        .verdict
    else {
        panic!("import should set local-pref");
    };
    assert_eq!(m.local_pref, Some(50));
    assert_eq!(
        engine.export(&peer, V4, p, &a.pack(), RovState::Disabled),
        Verdict::Accept
    );
    let other: Prefix = "198.51.100.0/24".parse().unwrap();
    assert_eq!(
        engine.export(&peer, V4, other, &a.pack(), RovState::Disabled),
        Verdict::Reject
    );
    // An unconfigured peer gets nothing.
    let mut stranger = peer.clone();
    stranger.addr = ip("10.0.0.2");
    assert_eq!(
        engine
            .import(&stranger, V4, p, &a.pack(), RovState::Disabled)
            .verdict,
        Verdict::Reject
    );
    assert_eq!(
        engine.export(&stranger, V4, p, &a.pack(), RovState::Disabled),
        Verdict::Reject
    );
    // The engine is given each route's RFC 6811 validation state, and no
    // clause of these policies matches on it: every state gets the same
    // verdicts.
    for rov in RovState::ALL {
        for prefix in [p, other] {
            assert_eq!(
                engine.import(&peer, V4, prefix, &a.pack(), rov).verdict,
                engine
                    .import(&peer, V4, prefix, &a.pack(), RovState::Disabled)
                    .verdict,
                "{rov} {prefix}"
            );
            assert_eq!(
                engine.export(&peer, V4, prefix, &a.pack(), rov),
                engine.export(&peer, V4, prefix, &a.pack(), RovState::Disabled),
                "{rov} {prefix}"
            );
        }
    }
}

fn peer_at(addr: &str) -> PeerInfo {
    PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: ip(addr),
        local_addr: ip("10.0.0.254"),
        remote_as: Asn(65_001),
        router_id: RouterId::new(1).unwrap(),
        kind: PeerKind::External,
        families: vec![V4],
        receive_families: vec![V4],
        four_octet_as: true,
        extended_messages: false,
        route_refresh: true,
        extended_next_hop: Vec::new(),
        advertisement_interval: std::time::Duration::ZERO,
        prefix_limits: Vec::new(),
        add_path_receive: Vec::new(),
        add_path_send: Vec::new(),
        role: None,
        restart: None,
        enhanced_refresh: None,
        reflector: None,
        options: bgpfc_rib::SessionOptions::default(),
    }
}

#[test]
fn engine_finds_the_policies_of_dynamic_neighbors_by_range() {
    let cfg = bgpfc_config::parse_str(
        "t",
        "router-id 192.0.2.1; local-as 65000;
         policy NONE { term t { action reject; } }
         policy ALL { term t { action accept; } }
         dynamic-neighbors 10.0.0.0/8 { remote-as 65001; import NONE; export NONE; }
         dynamic-neighbors 10.1.0.0/16 { remote-as 65001; import ALL; export NONE; }
         neighbor 10.1.0.1 { remote-as 65001; import NONE; export NONE; }",
    )
    .unwrap();
    let engine = Engine::new(&cfg).unwrap();
    let a = attrs(&[65_001]);
    let p: Prefix = "198.51.100.0/24".parse().unwrap();
    for (from, verdict) in [
        ("10.2.0.1", Verdict::Reject),
        ("10.1.0.1", Verdict::Reject),
        ("10.1.0.2", Verdict::Accept),
        // Asked again after another, as the last one found is remembered.
        ("10.1.0.1", Verdict::Reject),
        ("192.0.2.9", Verdict::Reject),
    ] {
        let got = engine.import(&peer_at(from), V4, p, &a.pack(), RovState::Disabled);
        assert_eq!(got, verdict.into(), "{from}");
    }
}

#[test]
fn engine_import_matches_the_looked_up_state_and_returns_the_set_one() {
    let cfg = bgpfc_config::parse_str(
        "t",
        "router-id 192.0.2.1; local-as 65000;
         policy IN {
             term allow { match prefix 198.51.100.0/24; match rpki invalid; set rpki valid; action accept; }
             term i { match rpki invalid; action reject; }
             term rest { action accept; }
         }
         policy OUT { term t { action accept; } }
         neighbor 10.0.0.1 { remote-as 65001; import IN; export OUT; }",
    )
    .unwrap();
    let engine = Engine::new(&cfg).unwrap();
    let peer = peer_at("10.0.0.1");
    let a = attrs(&[65_001]);
    let p = |s: &str| -> Prefix { s.parse().unwrap() };
    assert_eq!(
        engine.import(
            &peer,
            V4,
            p("198.51.100.0/24"),
            &a.pack(),
            RovState::Invalid
        ),
        Imported {
            undamped: false,
            verdict: Verdict::Accept,
            rov: Some(RovState::Valid)
        }
    );
    assert_eq!(
        engine.import(&peer, V4, p("192.0.2.0/24"), &a.pack(), RovState::Invalid),
        Verdict::Reject.into()
    );
    for rov in [RovState::Valid, RovState::NotFound, RovState::Disabled] {
        assert_eq!(
            engine.import(&peer, V4, p("192.0.2.0/24"), &a.pack(), rov),
            Verdict::Accept.into(),
            "{rov}"
        );
    }
}

/// One policy makes the same of a route for any neighbor, unless it asks who that is.
#[test]
fn neighbors_with_one_policy_are_exported_to_alike_unless_it_reads_them() {
    let cfg = bgpfc_config::parse_str(
        "t",
        "router-id 1.1.1.1; local-as 65000;
         policy ALL { term a { set community add 65000:1; action accept; } }
         policy SAME { term a { set community add 65000:1; action accept; } }
         policy WHO { term a { match neighbor 10.0.0.1; action accept; } }
         policy AS { term a { match community 65000:peer-as; action reject; }
                     term b { action accept; } }
         policy PRIVATE { term a { set as-path remove-private all; action accept; } }
         neighbor 10.0.0.1 { remote-as 65001; import ALL; export ALL; }
         neighbor 10.0.0.2 { remote-as 65002; import WHO; export ALL; }
         neighbor 10.0.0.3 { remote-as 65003; import ALL; export SAME; }
         neighbor 10.0.0.4 { remote-as 65004; import ALL; export WHO; }
         neighbor 10.0.0.5 { remote-as 65005; import ALL; export WHO; }
         neighbor 10.0.0.6 { remote-as 65006; import ALL; export AS; }
         neighbor 10.0.0.7 { remote-as 65007; import ALL; export AS; }
         neighbor 10.0.0.8 { remote-as 65008; import ALL; export PRIVATE; }
         neighbor 10.0.0.9 { remote-as 65009; import ALL; export PRIVATE; }",
    )
    .unwrap();
    let engine = Engine::new(&cfg).unwrap();
    let alike = |a: &str, b: &str| engine.exports_alike(&peer_at(a), &peer_at(b));
    assert!(alike("10.0.0.1", "10.0.0.2"));
    assert!(!alike("10.0.0.1", "10.0.0.3"));
    for (a, b) in [("4", "5"), ("6", "7"), ("8", "9")] {
        assert!(
            !alike(&format!("10.0.0.{a}"), &format!("10.0.0.{b}")),
            "{a}"
        );
    }
}

#[test]
fn engine_reads_rov_only_with_a_match_rpki_clause() {
    let cfg = bgpfc_config::parse_str(
        "t",
        "router-id 192.0.2.1; local-as 65000;
         policy PLAIN { term t { match prefix 192.0.2.0/24; action reject; } term r { action accept; } }
         policy SETS { term t { match prefix 192.0.2.0/24; set rpki valid; action accept; } }
         policy READS { term t { action next; } term u { match rpki invalid; action reject; } }
         policy OUT { term t { match rpki invalid; action reject; } }
         neighbor 10.0.0.1 { remote-as 65001; import PLAIN; export OUT; }
         neighbor 10.0.0.2 { remote-as 65001; import SETS; export OUT; }
         neighbor 10.0.0.3 { remote-as 65001; import READS; export PLAIN; }",
    )
    .unwrap();
    let engine = Engine::new(&cfg).unwrap();
    let set = engine.policies();
    assert!(!set.reads_rov("PLAIN"));
    // Setting the state is no reading of it.
    assert!(!set.reads_rov("SETS"));
    assert!(set.reads_rov("READS"));
    assert!(set.reads_rov("OUT"));
    assert!(!set.reads_rov("NOPE"));
    // Per neighbor, its import policy's; an unknown peer is rejected
    // whatever the state.
    let reads = |addr: &str| engine.import_reads_rov(&peer_at(addr));
    assert!(!reads("10.0.0.1"));
    assert!(!reads("10.0.0.2"));
    assert!(reads("10.0.0.3"));
    assert!(!reads("10.0.0.9"));
    // And it holds: where the flag is false, every state gets the same
    // answer.
    let a = attrs(&[65_001]);
    for addr in ["10.0.0.1", "10.0.0.2", "10.0.0.9"] {
        for prefix in ["192.0.2.0/24", "203.0.113.0/24"] {
            let prefix: Prefix = prefix.parse().unwrap();
            let answers: Vec<Imported> = RovState::ALL
                .into_iter()
                .map(|rov| engine.import(&peer_at(addr), V4, prefix, &a.pack(), rov))
                .collect();
            assert!(answers.iter().all(|i| *i == answers[0]), "{addr} {prefix}");
        }
    }
}

#[test]
fn export_sees_the_state_it_is_given() {
    // The RIB passes the state the route is used with; export policy
    // matches it and returns a verdict alone.
    let cfg = bgpfc_config::parse_str(
        "t",
        "router-id 192.0.2.1; local-as 65000;
         policy IN { term t { action accept; } }
         policy OUT {
             term i { match rpki invalid; action reject; }
             term n { match rpki not-found; set med 7; action accept; }
             term rest { action accept; }
         }
         neighbor 10.0.0.1 { remote-as 65001; import IN; export OUT; }",
    )
    .unwrap();
    let engine = Engine::new(&cfg).unwrap();
    let peer = peer_at("10.0.0.1");
    let a = attrs(&[65_001]);
    let p: Prefix = "203.0.113.0/24".parse().unwrap();
    assert_eq!(
        engine.export(&peer, V4, p, &a.pack(), RovState::Invalid),
        Verdict::Reject
    );
    assert_eq!(
        engine.export(&peer, V4, p, &a.pack(), RovState::Valid),
        Verdict::Accept
    );
    for rov in [RovState::NotFound, RovState::Disabled] {
        let Verdict::Modified(m) = engine.export(&peer, V4, p, &a.pack(), rov) else {
            panic!("{rov}");
        };
        assert_eq!(m.med, Some(7), "{rov}");
    }
}

#[test]
fn rejecting_not_found_without_validation_holds_every_route() {
    // docs/config.md, `match rpki`: without an `rpki` block every route
    // is `disabled`, which `match rpki not-found` matches (RFC 6811 §2:
    // "SHOULD initialize the validation state of such a route to
    // "NotFound""). A policy that rejects it there and accepts another
    // state holds the route for policy, whatever the `enforcement`, so
    // nothing is used; `match rpki disabled` placed first takes
    // unvalidated routes apart.
    use std::time::Instant;

    use bgpfc_rib::{Held, Output, Rib};
    use bgpfc_wire::attribute::PathAttribute;
    use bgpfc_wire::update::{DecodedUpdate, UpdateMessage};

    let prefix: Prefix = "192.0.2.0/24".parse().unwrap();
    let update = DecodedUpdate {
        message: UpdateMessage {
            nlri: vec![prefix],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::sequence(&[Asn(65_001)])),
                PathAttribute::NextHop("10.0.0.1".parse().unwrap()),
            ],
            ..UpdateMessage::default()
        },
        ..DecodedUpdate::default()
    };
    // The state and hold of the route the RIB keeps, and the Loc-RIB's
    // size, with `terms` as the import policy.
    let run = |terms: &str| -> (Vec<(RovState, Option<Held>)>, usize) {
        let cfg = bgpfc_config::parse_str(
            "t",
            &format!(
                "router-id 192.0.2.1; local-as 65000;
                 policy IN {{ {terms} }}
                 policy OUT {{ term t {{ action accept; }} }}
                 neighbor 10.0.0.1 {{ remote-as 65001; import IN; export OUT; }}"
            ),
        )
        .unwrap();
        let mut rib = Rib::with_policies(Asn(65_000), Box::new(Engine::new(&cfg).unwrap()));
        let mut out: Vec<Output> = Vec::new();
        let now = Instant::now();
        // As bgpfcd starts it: the block's `enforcement`, here the
        // default.
        rib.set_enforcement(cfg.rpki.enforcement, now, &mut out);
        let peer = peer_at("10.0.0.1");
        rib.peer_up(peer.clone(), now, &mut out);
        rib.update(peer.addr, &update, now, &mut out);
        let kept = rib
            .routes(V4, prefix)
            .iter()
            .map(|r| (r.rov, r.held))
            .collect();
        (kept, rib.loc_rib(V4).count())
    };
    assert_eq!(
        run("term nf { match rpki not-found; action reject; } term rest { action accept; }"),
        (vec![(RovState::Disabled, Some(Held::Policy))], 0)
    );
    assert_eq!(
        run("term off { match rpki disabled; action accept; }
             term nf { match rpki not-found; action reject; }
             term rest { action accept; }"),
        (vec![(RovState::Disabled, None)], 1)
    );
}

#[test]
fn engine_tells_next_hop_self_what_the_session_negotiated() {
    // RFC 8950 §5 through the Engine: the peer's negotiated families
    // decide whether an IPv4 route may take our IPv6 session address.
    let cfg = bgpfc_config::parse_str(
        "t",
        "router-id 192.0.2.1; local-as 65000;
         policy SELF { term t { set next-hop self; action accept; } }
         neighbor 2001:db8::2 { remote-as 65000; import SELF; export SELF; }",
    )
    .unwrap();
    let engine = Engine::new(&cfg).unwrap();
    let mut peer = PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: ip("2001:db8::2"),
        local_addr: ip("2001:db8::1"),
        remote_as: Asn(65_000),
        router_id: RouterId::new(2).unwrap(),
        kind: PeerKind::Internal,
        families: vec![V4],
        receive_families: vec![V4],
        four_octet_as: true,
        extended_messages: false,
        route_refresh: true,
        extended_next_hop: Vec::new(),
        advertisement_interval: std::time::Duration::ZERO,
        prefix_limits: Vec::new(),
        add_path_receive: Vec::new(),
        add_path_send: Vec::new(),
        role: None,
        restart: None,
        enhanced_refresh: None,
        reflector: None,
        options: bgpfc_rib::SessionOptions::default(),
    };
    let a = attrs(&[65_001]);
    let p: Prefix = "203.0.113.0/24".parse().unwrap();
    let Verdict::Modified(m) = engine.export(&peer, V4, p, &a.pack(), RovState::Disabled) else {
        panic!("next-hop self modifies");
    };
    assert_eq!(m.next_hop, a.next_hop);
    peer.extended_next_hop = vec![V4];
    let Verdict::Modified(m) = engine.export(&peer, V4, p, &a.pack(), RovState::Disabled) else {
        panic!("next-hop self modifies");
    };
    assert_eq!(
        m.next_hop,
        NextHop::Ipv6 {
            global: "2001:db8::1".parse().unwrap(),
            link_local: None
        }
    );
}

#[test]
fn engine_keeps_each_neighbors_policies_apart() {
    let cfg = bgpfc_config::parse_str(
        "t",
        "router-id 192.0.2.1; local-as 65000;
         policy LOW { term t { set local-pref 50; action accept; } }
         policy HIGH { term t { set local-pref 200; action accept; } }
         policy NONE { term t { action reject; } }
         neighbor 10.0.0.1 { remote-as 65001; import LOW; export NONE; }
         neighbor 10.0.0.2 { remote-as 65002; import HIGH; export NONE; }",
    )
    .unwrap();
    let engine = Engine::new(&cfg).unwrap();
    let peer = |addr: &str| PeerInfo {
        damping: None,
        filters: Vec::new(),
        addr: ip(addr),
        local_addr: ip("10.0.0.254"),
        remote_as: Asn(65_001),
        router_id: RouterId::new(1).unwrap(),
        kind: PeerKind::External,
        families: vec![V4],
        receive_families: vec![V4],
        four_octet_as: true,
        extended_messages: false,
        route_refresh: true,
        extended_next_hop: Vec::new(),
        advertisement_interval: std::time::Duration::ZERO,
        prefix_limits: Vec::new(),
        add_path_receive: Vec::new(),
        add_path_send: Vec::new(),
        role: None,
        restart: None,
        enhanced_refresh: None,
        reflector: None,
        options: bgpfc_rib::SessionOptions::default(),
    };
    let local_pref = |v: Verdict| match v {
        Verdict::Modified(m) => m.local_pref,
        other => panic!("{other:?}"),
    };
    let a = attrs(&[65_001]);
    let p: Prefix = "203.0.113.0/24".parse().unwrap();
    // Alternate, and go through an unknown peer in between: each
    // neighbor's own policy every time.
    for _ in 0..2 {
        assert_eq!(
            local_pref(
                engine
                    .import(&peer("10.0.0.1"), V4, p, &a.pack(), RovState::Disabled)
                    .verdict
            ),
            Some(50)
        );
        assert_eq!(
            local_pref(
                engine
                    .import(&peer("10.0.0.1"), V4, p, &a.pack(), RovState::Disabled)
                    .verdict
            ),
            Some(50)
        );
        assert_eq!(
            engine
                .import(&peer("10.0.0.9"), V4, p, &a.pack(), RovState::Disabled)
                .verdict,
            Verdict::Reject
        );
        assert_eq!(
            local_pref(
                engine
                    .import(&peer("10.0.0.2"), V4, p, &a.pack(), RovState::Disabled)
                    .verdict
            ),
            Some(200)
        );
        assert_eq!(
            engine.export(&peer("10.0.0.2"), V4, p, &a.pack(), RovState::Disabled),
            Verdict::Reject
        );
    }
}
