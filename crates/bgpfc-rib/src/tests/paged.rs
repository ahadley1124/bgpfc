//! What a change of policy or of validation data comes to in pages, with other inputs in between,
//! is what it comes to at once.

use std::collections::BTreeMap;

use bgpfc_rpki::RouteOrigin;
use bgpfc_wire::community::Community;
use proptest::prelude::*;

use super::groups::{Step, peers, read, run_with, step};
use super::validation::{all, vrps};
use super::*;
use crate::{Egress, Policies, Sink, Verdict};

/// Policies that differ by a number, on import and on export. No route is rejected whatever its
/// state, as the peer alone has such a route again.
struct Numbered(u32);

impl Numbered {
    fn marked(&self, attrs: &AttrSet, more: u32) -> Verdict {
        let mut a = attrs.unpack();
        a.add_community(Community(0xfe00_0000 + more + self.0));
        Verdict::Modified(a.into())
    }
}

impl Policies for Numbered {
    fn import(
        &self,
        peer: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        rov: RovState,
    ) -> crate::Imported {
        let odd = peer.router_id.to_u32() % 2 == 1;
        match (self.0, rov) {
            (0 | 2, RovState::Invalid) => Verdict::Reject.into(),
            (1 | 2, _) if odd => self.marked(attrs, 100).into(),
            _ => Verdict::Accept.into(),
        }
    }

    fn export(
        &self,
        _: &PeerInfo,
        _: AddressFamily,
        _: Prefix,
        attrs: &AttrSet,
        _: RovState,
    ) -> Verdict {
        match (self.0, attrs.med()) {
            (1, Some(1)) | (2, Some(2)) => Verdict::Reject,
            (_, Some(3)) => self.marked(attrs, 200),
            _ => Verdict::Accept,
        }
    }

    fn export_validated(
        &self,
        peer: &PeerInfo,
        family: AddressFamily,
        prefix: Prefix,
        attrs: &AttrSet,
        egress: &Egress<'_>,
    ) -> Verdict {
        let origin = RouteOrigin::from_as_path(&attrs.as_path(), LOCAL_AS);
        if self.export_reads_rov(peer) && egress.origin(prefix, origin) == RovState::Valid {
            return Verdict::Reject;
        }
        self.export(peer, family, prefix, attrs, egress.used)
    }

    fn export_reads_rov(&self, peer: &PeerInfo) -> bool {
        peer.router_id.to_u32() >= 6
    }

    fn exports_alike(&self, a: &PeerInfo, b: &PeerInfo) -> bool {
        self.export_reads_rov(a) == self.export_reads_rov(b)
    }
}

#[derive(Clone, Debug)]
enum Input {
    Of(Step),
    /// Other policies, by their number.
    Policies(u32),
    /// Other validation data.
    Records(usize),
    /// Where the work is done in pages, the next one of what is imported again, or for a peer.
    Import,
    More(usize),
}

fn input() -> impl Strategy<Value = Input> {
    prop_oneof![
        8 => step().prop_map(Input::Of),
        2 => (0u32..3).prop_map(Input::Policies),
        2 => (0usize..3).prop_map(Input::Records),
        4 => Just(Input::Import),
        6 => (0usize..7).prop_map(Input::More),
    ]
}

/// What a peer has: what it was sent, one after another.
type Has = BTreeMap<String, String>;

fn take(has: &mut Has, out: &[Output], to: &PeerInfo) {
    for messages in sends(out, to.addr) {
        for m in messages {
            // One at a time, for a destination may come several times.
            let one = [Output::Send {
                peer: to.addr,
                messages: vec![m.clone()],
            }];
            for line in read(&one, to) {
                if let Some(gone) = line.strip_prefix("no ") {
                    has.remove(gone);
                } else if let Some((prefix, with)) = line.split_once(' ') {
                    has.insert(prefix.to_owned(), with.to_owned());
                }
            }
        }
    }
}

/// One RIB with all that came of it.
struct Side {
    rib: Rib,
    has: Vec<Has>,
    fib: BTreeMap<Prefix, String>,
}

impl Side {
    fn new(page: Option<usize>) -> Side {
        let mut rib = Rib::with_policies(LOCAL_AS, Box::new(Numbered(0)));
        if let Some(page) = page {
            rib.set_page(page);
        }
        Side {
            rib,
            has: vec![Has::new(); 7],
            fib: BTreeMap::new(),
        }
    }

    fn run(&mut self, infos: &[PeerInfo], input: impl FnOnce(&mut Rib) -> Vec<Output>) {
        let out = input(&mut self.rib);
        for c in fib(&out) {
            match c.next_hop {
                Some(hop) => self.fib.insert(c.prefix, format!("{hop:?}")),
                None => self.fib.remove(&c.prefix),
            };
        }
        for (has, info) in self.has.iter_mut().zip(infos) {
            take(has, &out, info);
        }
        for (has, info) in self.has.iter_mut().zip(infos) {
            if self.rib.peer(info.addr).is_none() {
                has.clear();
            }
        }
    }

    /// Everything that is still to be done.
    fn finish(&mut self, infos: &[PeerInfo], at: &mut Instant) {
        for _ in 0..200 {
            let waits: Vec<IpAddr> = (self.rib.unfinished().chain(self.rib.changing())).collect();
            self.run(infos, |rib| {
                outputs(|o| {
                    rib.import_more(*at, o);
                    for p in &waits {
                        rib.more(*p, *at, o);
                    }
                })
            });
            if waits.is_empty() && !self.rib.is_importing() {
                break;
            }
        }
        assert!(!self.rib.is_importing() && self.rib.changing().next().is_none());
        for _ in 0..3 {
            *at += Duration::from_secs(40);
            self.run(infos, |rib| outputs(|o| rib.flush(*at, o)));
        }
    }

    fn routes(&self) -> Vec<String> {
        let each = [V4, V6].into_iter().flat_map(|f| {
            self.rib.adj_ribs_in_after(f, None).flat_map(|(p, routes)| {
                let one =
                    |r: crate::RouteRef<'_>| format!("{p} {} {} {:?}", r.peer, r.rov, r.attrs);
                routes.map(one).collect::<Vec<_>>()
            })
        });
        // Those that are not the best are in the order they came to be candidates.
        let mut all: Vec<String> = each.collect();
        all.sort_unstable();
        all
    }
}

proptest! {
    /// Whatever comes between the pages.
    #[test]
    fn pages_come_to_what_all_at_once_does(
        inputs in prop::collection::vec(input(), 1..60),
        page in 1usize..3,
    ) {
        let infos = peers();
        let records = [
            vrps(&[]),
            vrps(&[("192.0.2.0/24", 24, 65_001), ("198.51.100.0/24", 24, 65_200)]),
            vrps(&[("192.0.2.0/24", 24, 65_200), ("2001:db8:1::/48", 48, 65_100)]),
        ];
        let mut sides: Vec<Side> = [None, Some(page)].into_iter().map(Side::new).collect();
        let mut at = now();
        for side in &mut sides {
            for info in &infos {
                side.run(&infos, |rib| outputs(|o| rib.peer_up(info.clone(), at, o)));
            }
        }
        let every: Vec<IpAddr> = infos.iter().map(|i| i.addr).collect();
        for i in &inputs {
            if let Input::Of(Step::Wait(secs)) = i {
                at += Duration::from_secs(*secs);
            }
            for side in &mut sides {
                side.run(&infos, |rib| match i {
                    Input::Of(s) => run_with(rib, s, &infos, at, &Some),
                    Input::Policies(n) => outputs(|o| {
                        rib.set_policies(Box::new(Numbered(*n)), &every, at, o);
                        rib.reimport(&every, at, o);
                    }),
                    Input::Records(n) => outputs(|o| {
                        rib.validation_changed(all(records[*n].clone()), at, o);
                    }),
                    Input::Import => outputs(|o| rib.import_more(at, o)),
                    Input::More(p) => outputs(|o| rib.more(infos[*p].addr, at, o)),
                });
            }
        }
        for side in &mut sides {
            let mut at = at;
            side.finish(&infos, &mut at);
        }
        let [a, b] = &sides[..] else {
            unreachable!("two sides");
        };
        prop_assert_eq!(a.routes(), b.routes());
        prop_assert_eq!(&a.fib, &b.fib);
        for (n, info) in infos.iter().enumerate() {
            prop_assert_eq!(&a.has[n], &b.has[n], "{}", info.addr);
            let advertised = [a, b].map(|s| s.rib.peer_stats(info.addr).map(|s| s.advertised));
            prop_assert_eq!(&advertised[0], &advertised[1], "{}", info.addr);
        }
    }
}

/// The startup setting holds the routes that have no state: they are not let go before each has
/// one.
#[test]
fn no_route_is_released_before_it_is_validated() {
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(Numbered(0)));
    rib.set_page(1);
    outputs(|o| rib.set_startup(crate::Startup::Hold, now(), o));
    outputs(|o| rib.set_enforcement(crate::Enforcement::DropInvalid, now(), o));
    let info = &peers()[0];
    outputs(|o| rib.peer_up(info.clone(), now(), o));
    let nets = ["192.0.2.0/24", "198.51.100.0/24"];
    let a = attrs(&[65_001], "10.0.0.1");
    outputs(|o| rib.update(info.addr, &announce(&nets, &a), now(), o));
    assert_eq!(rib.loc_rib(V4).count(), 0);
    // Another AS may announce the second.
    let set = vrps(&[(nets[0], 24, 65_001), (nets[1], 24, 65_009)]);
    let mut out = outputs(|o| {
        rib.validation_changed(all(set), now(), o);
        rib.set_startup(crate::Startup::Accept, now(), o);
    });
    while rib.is_importing() {
        out.extend(outputs(|o| rib.import_more(now(), o)));
    }
    let used: Vec<_> = fib(&out)
        .iter()
        .map(|c| (c.prefix, c.next_hop.is_some()))
        .collect();
    assert_eq!(used, [(p(nets[0]), true)]);
    assert_eq!(rib.loc_rib(V4).count(), 1);
}

/// Where the outputs go, with a peer that is behind.
struct Slow(Vec<Output>, Vec<IpAddr>);

impl Sink for Slow {
    fn put(&mut self, output: Output) {
        self.0.push(output);
    }

    fn behind(&mut self) -> Vec<IpAddr> {
        std::mem::take(&mut self.1)
    }
}

/// The octets of the UPDATEs in `out`.
fn sent(out: &[Output]) -> usize {
    let of = |o: &Output| match o {
        Output::Send { messages, .. } | Output::SendAll { messages, .. } => {
            messages.iter().map(Vec::len).sum()
        }
        _ => 0,
    };
    out.iter().map(of).sum()
}

/// A page has few destinations if each has much to say: neither a table nor what a peer missed
/// while it was behind is too much for the queue of the peer.
#[test]
fn a_page_ends_where_its_routes_have_much_to_say() {
    const ROUTES: u8 = 200;
    let mut rib = Rib::with_policies(LOCAL_AS, Box::new(Numbered(0)));
    rib.set_page(4096);
    let [from, to] = [&peers()[0], &peers()[1]];
    outputs(|o| rib.peer_up(from.clone(), now(), o));
    let prefix = |n: u8| format!("11.0.{n}.0/24");
    let tell = |rib: &mut Rib, version: u16, out: &mut Slow| {
        for n in 0..ROUTES {
            let mut a = attrs(&[65_001], "10.0.0.1");
            let first = u32::from(version) << 24 | u32::from(n) << 16;
            a.communities = (0..900).map(|c| Community(first + c)).collect();
            rib.update(from.addr, &announce(&[&prefix(n)], &a), now(), out);
        }
    };
    tell(&mut rib, 1, &mut Slow(Vec::new(), Vec::new()));
    // A page with room for all of them, by their number.
    let page = 3600 * usize::from(ROUTES) / 4;
    let mut out = outputs(|o| rib.peer_up(to.clone(), now(), o));
    let (mut all, mut pages) = (0, 0);
    loop {
        assert!(sent(&out) < page, "{}", sent(&out));
        all += sent(&out);
        pages += 1;
        if rib.unfinished().next().is_none() {
            break;
        }
        out = outputs(|o| rib.more(to.addr, now(), o));
    }
    assert!(
        pages > 4 && all > 3600 * usize::from(ROUTES),
        "{pages} {all}"
    );
    let advertised = rib.peer_stats(to.addr).unwrap().advertised;
    assert!(advertised.contains(&(V4, ROUTES.into())), "{advertised:?}");

    let mut slow = Slow(Vec::new(), vec![to.addr]);
    tell(&mut rib, 2, &mut slow);
    // The first may have been on the way already.
    assert!(sent(&slow.0) < 2 * 4096, "{}", sent(&slow.0));
    let (mut all, mut pages) = (0, 0);
    while rib.behind().next().is_some() {
        let out = outputs(|o| rib.catch_up(to.addr, now(), o));
        assert!(sent(&out) < page, "{}", sent(&out));
        all += sent(&out);
        pages += 1;
    }
    assert!(
        pages > 4 && all > 3600 * (usize::from(ROUTES) - 1),
        "{pages} {all}"
    );
}
