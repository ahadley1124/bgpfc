//! `bgpfcd` as the route server of an exchange with three BIRDs on one network
//! (RFC 7947).
//!
//! `#[ignore]`: it needs root, `iproute2`, `bird` and a built `bgpfcd`.

use std::net::Ipv4Addr;
use std::time::Duration;

use interop::{BgpfcdOpts, Bird, BirdOpts, Lab, NeighborOpts, bgpfcctl, start_bgpfcd, wait_for};

const WAIT: Duration = Duration::from_secs(40);
const NET: &str = "203.0.113.0/24";

/// The members' ASes.
const AS: [u32; 3] = [1_001, 1_002, 1_003];

#[test]
#[ignore = "needs root, bird and iproute2"]
fn members_of_an_exchange_see_each_other_and_not_the_server() {
    let lab = Lab::new("rs", 33);
    let members: Vec<_> = (0..3).map(|i| lab.add_b_addr(11 + i)).collect();
    // The next hops are none of the addresses, which would be local to the other
    // members here.
    let next_hop = |i: usize| {
        let [a, b, c, d] = members[i].octets();
        Ipv4Addr::new(a, b, c, d + 100)
    };
    // The first has the better path, and keeps it from the third.
    let better = format!(
        "filter {{ bgp_community.add((0, 1003)); bgp_med = 7; bgp_next_hop = {}; accept; }}",
        next_hop(0)
    );
    let longer = format!(
        "filter {{ bgp_path.prepend(1002); bgp_next_hop = {}; accept; }}",
        next_hop(1)
    );
    let birds: Vec<Bird> = [
        (vec![NET], better),
        (vec![NET], longer),
        (vec![], String::new()),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (statics, export))| {
        let opts = BirdOpts {
            local_as: AS[i],
            local: members[i],
            local_port: 179,
            neighbor: lab.a_addr,
            neighbor_port: 179,
            remote_as: 64_500,
            hold_time: 30,
            passive: true,
            statics: statics.into_iter().map(str::to_owned).collect(),
            channel: String::new(),
            // One port, three speakers on it.
            protocol: "strict bind yes;".to_owned(),
            export,
        };
        Bird::start_named(&lab, &lab.b.clone(), &format!("m{i}"), &opts, "")
    })
    .collect();
    let neighbors = (members.iter().zip(AS))
        .map(|(addr, asn)| NeighborOpts {
            advertisement_interval: Some(0),
            export: "MEMBER".to_owned(),
            extra: "connect-retry-time 5; route-server-client yes; role rs;".to_owned(),
            ..NeighborOpts::new(*addr, asn)
        })
        .collect();
    let socket = lab.dir.join("ctl.sock");
    let bgpfcd = start_bgpfcd(
        &lab,
        &lab.a.clone(),
        &BgpfcdOpts {
            neighbors,
            extra: format!(
                "control {{ socket {}; }}
                 policy MEMBER {{
                   term not {{ match community 0:peer-as; action reject; }}
                   term rest {{ action accept; }}
                 }}",
                socket.display()
            ),
            ..BgpfcdOpts::single(64_500, lab.a_addr, NeighborOpts::new(members[0], AS[0]))
        },
    );
    let has = |i: usize| birds[i].birdc(&lab, &["show", "route", "all", NET, "protocol", "peer"]);
    // Whether `seen` is the route of member `i`, with `path`, as it sent it.
    let from = |i: usize, path: &str, seen: &str| {
        seen.contains(&format!("BGP.as_path: {path}\n"))
            && seen.contains(&format!("BGP.next_hop: {}\n", next_hop(i)))
    };
    // The third has the second's, next hop, path and all, and the second the
    // first's, with the MED it was given.
    let ok = wait_for(WAIT, || {
        from(1, "1002 1002", &has(2)) && from(0, "1001", &has(1)) && has(1).contains("BGP.med: 7")
    });
    let (ours, _) = bgpfcctl(&socket, &["show", "routes"]);
    assert!(ok, "{}\n{}\n{ours}\n{}", has(1), has(2), bgpfcd.log_text());
    // The first has the best itself, and learns of the second's.
    assert!(from(1, "1002 1002", &has(0)), "{}", has(0));
    // Without the second there is one route left, which is not for the third.
    let _ = birds[1].birdc(&lab, &["disable", "peer"]);
    let gone = wait_for(WAIT, || !has(2).contains("BGP.as_path"));
    assert!(gone, "{}\n{}", has(2), bgpfcd.log_text());
}
