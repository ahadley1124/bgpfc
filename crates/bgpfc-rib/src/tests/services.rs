//! Routes to IP prefixes over `SRv6` (`services.rs`), from the RIB of one router to another's.

use bgpfc_wire::srv6::{Behavior, attribute, service};
use bgpfc_wire::tunnel::PREFIX_SID;

use super::edge::installed;
use super::nexthop::{connected, table};
use super::*;
use crate::attrs::UnknownAttribute;
use crate::local::{Network, Origination};
use crate::nexthop::{KernelChange, KernelUpdate};
use crate::peer::SrDomain;
use crate::services::Services;

fn router(n: u32, domain: SrDomain) -> PeerInfo {
    let mut info = peer(&format!("2001:db8:{n}::1"), LOCAL_AS.0, n);
    info.families = vec![V4, V6];
    info.receive_families = vec![V4, V6];
    info.extended_next_hop = vec![V4];
    info.local_addr = ip("2001:db8:9::1");
    info.options.sr_domain = domain;
    info
}

/// A RIB with that `sid`, and the routers 1 (of the domain), 2 (outside) and a customer's.
fn rib(sid: Option<&str>) -> (Rib, [PeerInfo; 3]) {
    let mut rib = Rib::new(LOCAL_AS);
    rib.set_services(Services {
        sid: sid.map(|s| s.parse().unwrap()),
    });
    let near = ["2001:db8:1::/48", "2001:db8:2::/48", "2001:db8:7::/48"];
    let kernel: Vec<_> = near.iter().map(|n| connected(n, 2)).collect();
    outputs(|out| rib.kernel(table(&kernel), now(), out));
    let mut customer = peer("2001:db8:7::1", 65_007, 7);
    customer.families = vec![V6];
    customer.receive_families = vec![V6];
    customer.local_addr = ip("2001:db8:7::2");
    let all = [
        router(1, SrDomain::Inside),
        router(2, SrDomain::Outside),
        customer,
    ];
    for info in &all {
        outputs(|out| rib.peer_up(info.clone(), now(), out));
    }
    (rib, all)
}

/// A route to `prefix` through router 1, with `value` for its Prefix-SID attribute.
fn with(prefix: &str, value: Vec<u8>) -> DecodedUpdate {
    let mut a = attrs(&[65_001], "2001:db8:1::1");
    a.unknown = vec![UnknownAttribute {
        flags: 0xc0,
        code: PREFIX_SID,
        value,
    }]
    .into();
    announce(&[prefix], &a)
}

fn sid_of(sent: &UpdateMessage) -> Option<String> {
    match sent.attribute(PREFIX_SID)? {
        PathAttribute::Unknown { value, .. } => {
            let read = service(value).unwrap()?;
            read.sid(None).map(|sid| sid.to_string())
        }
        _ => None,
    }
}

/// RFC 9252 §5.3 and §5.4.
#[test]
fn a_route_with_a_service_goes_to_its_sid() {
    let (mut rib, [inside, outside, customer]) = rib(None);
    let there = attribute(Behavior::EndDt46, "2001:db8:1:100::".parse().unwrap());
    for prefix in ["192.0.2.0/24", "2001:db8:a::/48"] {
        let update = with(prefix, there.clone());
        let out = outputs(|out| rib.update(inside.addr, &update, now(), out));
        assert_eq!(
            installed(&out),
            [format!(
                "{prefix} via 2001:db8:1:100:: sid 2001:db8:1:100::"
            )]
        );
        // The customer knows nothing of it, and has no SID from us, as there is none.
        if prefix.contains(':') {
            let sent = decode_sent(sends(&out, customer.addr)[0], &customer);
            assert_eq!(sent[0].attribute(PREFIX_SID), None);
        }
    }
    // From outside the domain it is a route like any other.
    let update = with("2001:db8:b::/48", there.clone());
    let out = outputs(|out| rib.update(outside.addr, &update, now(), out));
    assert_eq!(installed(&out), ["2001:db8:b::/48 via 2001:db8:1::1 "]);
    // The way to the SID goes, and so do the routes.
    let gone = KernelUpdate::Changes(vec![KernelChange::Gone {
        prefix: p("2001:db8:1::/48"),
        metric: 0,
    }]);
    let mut out = installed(&outputs(|out| rib.kernel(gone, now(), out)));
    out.sort();
    assert_eq!(
        out,
        ["192.0.2.0/24 -", "2001:db8:a::/48 -", "2001:db8:b::/48 -"]
    );
    rib.check_next_hops();
}

/// RFC 9252 §7: neither a malformed one nor one without a valid SID is used, and the route that
/// was there goes.
#[test]
fn a_service_that_is_none_withdraws() {
    let (mut rib, [inside, ..]) = rib(None);
    let good = attribute(Behavior::EndDt6, "2001:db8:1:100::".parse().unwrap());
    for bad in [vec![5, 0, 9], vec![5, 0, 1, 0]] {
        let update = with("2001:db8:a::/48", good.clone());
        let out = outputs(|out| rib.update(inside.addr, &update, now(), out));
        assert_eq!(installed(&out).len(), 1);
        let update = with("2001:db8:a::/48", bad.clone());
        let out = outputs(|out| rib.update(inside.addr, &update, now(), out));
        assert!(
            matches!(
                out[0],
                Output::BadTunnels {
                    family: V6,
                    routes: 1,
                    ..
                }
            ),
            "{bad:?}: {out:?}"
        );
        assert_eq!(installed(&out), ["2001:db8:a::/48 -"]);
        assert!(rib.routes(V6, p("2001:db8:a::/48")).is_empty());
    }
}

/// RFC 9252 §2: ours goes with the routes that we are the next hop of, to those of the domain,
/// and what a route came with stays where the next hop does.
#[test]
fn our_sid_goes_with_the_routes_that_go_through_us() {
    let (mut rib, [inside, outside, customer]) = rib(Some("2001:db8:9:200::"));
    let a = attrs(&[65_007], "2001:db8:7::1");
    // The next hop of a route to an internal neighbor stays, unless policy or we say so.
    let update = announce(&["2001:db8:c::/48"], &a);
    let out = outputs(|out| rib.update(customer.addr, &update, now(), out));
    for (to, want) in [(&inside, None), (&outside, None)] {
        let sent = decode_sent(sends(&out, to.addr)[0], to);
        assert_eq!(sid_of(&sent[0]), want, "{}", to.addr);
    }
    // A route of our own.
    let own = Origination {
        networks: [(p("2001:db8:d::/48"), Network::default())].into(),
        ..Origination::default()
    };
    let out = outputs(|out| rib.set_origination(own, now(), out));
    for (to, want) in [
        (&inside, Some("2001:db8:9:200::".to_owned())),
        (&outside, None),
        (&customer, None),
    ] {
        let sent = decode_sent(sends(&out, to.addr)[0], to);
        assert_eq!(sid_of(&sent[0]), want, "{}", to.addr);
    }
}
