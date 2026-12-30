//! What changed between two configurations, so a reload can apply only
//! that (AGENTS.md §3, "Config": reset only the sessions whose session
//! parameters changed; policy-only changes re-evaluate routes).

use std::collections::HashMap;
use std::net::IpAddr;

use bgpfc_wire::types::AddressFamily;

use crate::ast::{Aggregate, Config, Neighbor};
use crate::bird::Labeler;
use crate::error::Pos;

/// The difference between an old and a new configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigDiff {
    /// Neighbors only the new configuration has: start them.
    pub added: Vec<IpAddr>,
    /// Neighbors only the old configuration has: stop them (Cease / Peer
    /// De-configured, RFC 4486 §4).
    pub removed: Vec<IpAddr>,
    /// Neighbors in both whose session parameters differ: reset them
    /// (Cease / Other Configuration Change, RFC 4486 §4).
    pub reset: Vec<IpAddr>,
    /// Neighbors in both, not reset, whose import or export policy (or
    /// anything those policies reference) changed: the union of
    /// `import_changed` and `export_changed`, in file order.
    pub policy_changed: Vec<IpAddr>,
    /// Those of `policy_changed` whose import policy changed: the routes
    /// they sent are put through it again, from the Adj-RIB-In (RFC 4271
    /// §3: "retain the current version of the routes advertised to it"),
    /// with route refresh (RFC 2918) only for the families of what it did
    /// not keep.
    pub import_changed: Vec<IpAddr>,
    /// Those of `policy_changed` whose export policy changed: what they
    /// are sent is exported again from the Loc-RIB, with no route
    /// refresh.
    pub export_changed: Vec<IpAddr>,
    /// Neighbors in both, not reset, whose `advertisement-interval`
    /// changed: the RIB paces the running session with the new value
    /// (RFC 4271 §9.2.1.1), no reset needed. A neighbor may be here and
    /// in `policy_changed` too.
    pub interval_changed: Vec<IpAddr>,
    /// Neighbors in both, not reset, whose `maximum-prefix` limits
    /// changed: the RIB applies them to the running session (RFC 4271
    /// §6.7), which ends at once if it already holds more routes than a
    /// new limit allows. A neighbor may be in the lists above too.
    pub prefix_limit_changed: Vec<IpAddr>,
    /// Neighbors in both, not reset, that `add-path send` sends a different
    /// number of paths to for some family (RFC 7911 §5): the RIB applies it
    /// to the running session and sends what the change adds or takes
    /// away. A neighbor may be in the lists above too.
    pub add_path_send_changed: Vec<IpAddr>,
    /// Neighbors whose `graceful-shutdown` changed: they are drained, or no
    /// longer, without a reset (RFC 8326 §4.2).
    pub graceful_shutdown_changed: Vec<IpAddr>,
    /// Neighbors in both, not reset, whose `bfd` changed, or whether it is
    /// multihop: bgpfcd changes the BFD session beside the running BGP one.
    /// Which file a key is in is a change; what is in it, bgpfcd compares.
    pub bfd_changed: Vec<IpAddr>,
    /// Neighbors in both, not reset, that are to be sent another list with
    /// `orf-prefix send` (RFC 5291 §6).
    pub filters_changed: Vec<IpAddr>,
    /// Neighbors in both with only a description change, or none.
    pub unchanged: Vec<IpAddr>,
    /// Which global settings changed.
    pub global: Vec<GlobalChange>,
}

/// A change outside the neighbor blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlobalChange {
    /// `router-id` or `local-as`: every session resets.
    Identity,
    /// The listen addresses.
    Listen,
    /// The `fib` block.
    Fib,
    /// `maximum-paths` or `multipath-relax`, an absent statement counting
    /// as its default: the FIB gets the destinations whose routes in use
    /// change, and no session notices.
    Multipath,
    /// `igp-cost` or `resolve-via-default`: route selection runs again, and no session notices.
    NextHops,
    /// `threads`: the table is taken apart at the start alone.
    Threads,
    /// `route-times`: from now on, and no session notices.
    RouteTimes,
    /// `originate`, `redistribute` or `aggregate`, or a policy or prefix
    /// list one of them names.
    Own,
    /// The `log` block.
    Log,
    /// The `control` block.
    Control,
    /// The `mrt` block: the files are changed at once.
    Mrt,
    /// The `convergence` block; its `startup-wait` counts at a start only.
    Convergence,
    /// The `flowspec` block: rules are enforced, or no longer, at once.
    Flowspec,
    /// A `bmp-station`: the BMP sessions of those that changed start over,
    /// and no BGP session notices.
    Bmp,
    /// A `dynamic-neighbors` block: who may connect from now on. What it
    /// changes for the neighbors there are is told of them, as of any other
    /// ([`Config::adopt_dynamic`]).
    Dynamic,
    /// The `netns` statement: the network namespace bgpfcd joined at
    /// startup, whose sockets it holds, so the change waits for the next
    /// restart.
    Netns,
    /// The `vrf` statement, likewise.
    Vrf,
    /// The `bgpsec` block: paths are signed with another key from now on.
    SigningKey,
    /// The `mpls` block, likewise: neighbors have labels of the range.
    Mpls,
    /// The `srv6` block, likewise.
    Srv6,
    /// The `rpki` block's mode, or the RTR client's or the sidecar's
    /// settings, an absent block counting as
    /// [`Rpki::implicit`](crate::ast::Rpki::implicit): the RTR client
    /// starts, stops or restarts, and with `mode sidecar` the sidecar too
    /// when its own settings changed. A block that only spells something
    /// differently, such as a default written out, a cache's host or a
    /// moved `sidecar` block, is no change, and nor are its `enforcement`,
    /// its `startup`, its `aspa` and its `tcp-keepalive`, which neither uses
    /// as a setting of its own (see [`Rpki::same_as`](crate::ast::Rpki::same_as));
    /// those are [`GlobalChange::RpkiEnforcement`],
    /// [`GlobalChange::RpkiStartup`], [`GlobalChange::RpkiAspa`] and
    /// [`GlobalChange::RpkiKeepalive`].
    Rpki,
    /// The `rpki` block's `enforcement`, an absent block or statement
    /// counting as the default: every route is judged again under the new
    /// mode (RFC 6811 §5), with no restart of the RTR client. It may come
    /// with [`GlobalChange::Rpki`] in one reload.
    RpkiEnforcement,
    /// The `rpki` block's `startup`, an absent block or statement counting
    /// as the default: the routes not validated yet are held or used as
    /// it now says (RFC 6811 §2), with no restart of the RTR client. It
    /// acts only while validation waits for its first full set, and never
    /// with `mode disabled`. It may come with the other two in one reload.
    RpkiStartup,
    /// The `rpki` block's `aspa`, an absent block or statement counting as
    /// `off`: every path is verified again and every route judged under the
    /// new mode. Turning it on or off changes the RTR version too, unless
    /// the block states one, and so comes with [`GlobalChange::Rpki`].
    RpkiAspa,
    /// The `rpki` block's `tcp-keepalive`, an absent block or statement
    /// counting as the defaults: the RTR client's connection in use gets
    /// the new values at once, and so does every later one, with no new
    /// connection and no restart of the client (RFC 8210 §9). It may come
    /// with the others in one reload.
    RpkiKeepalive,
}

impl ConfigDiff {
    /// Compare `old` with `new`.
    #[must_use]
    pub fn between<'c>(old: &'c Config, new: &'c Config) -> ConfigDiff {
        let identity_changed = identity_differs(old, new);
        let mut d = ConfigDiff {
            global: global_changes(old, new),
            ..ConfigDiff::default()
        };
        let (before, after) = (by_address(old), by_address(new));
        let clients = (old.has_clients(), new.has_clients());
        for n in &old.neighbors {
            if !after.contains_key(&n.addr) {
                d.removed.push(n.addr);
            }
        }
        // Many neighbors have the same policies, with lists that may be long.
        let mut compared: HashMap<(&str, &str), bool> = HashMap::new();
        let mut differs = |o: &'c str, n: &'c str| {
            *(compared.entry((o, n))).or_insert_with(|| policy_differs(old, o, new, n))
        };
        // And the same lists to send, which may be as long.
        let lists = |n: &'c Neighbor| (n.orf_prefix.send.as_deref(), &n.families[..]);
        let mut filters_of: HashMap<_, [bool; 2]> = HashMap::new();
        for n in &new.neighbors {
            let Some(&o) = before.get(&n.addr) else {
                d.added.push(n.addr);
                continue;
            };
            // RFC 4456 §6, §8: whether and how routes go between internal
            // neighbors, and the ORIGINATOR_ID a reflector gives a route
            // as it comes in. The first client added changes it for every
            // internal neighbor.
            let reflection = old.reflector_if(clients.0, o) != new.reflector_if(clients.1, n);
            let [filtered, filters] = *(filters_of.entry((lists(o), lists(n))))
                .or_insert_with(|| filters_differ(&old.filters(o), &new.filters(n)));
            // RFC 8205 §2.2: whether we are willing to send signed paths is in the OPEN.
            let signs =
                n.bgpsec.is_some() && old.signing_key.is_some() != new.signing_key.is_some();
            let labels = labels_of(old, o) != labels_of(new, n);
            let same = o.same_session(n) && !labels;
            if identity_changed || reflection || filtered || signs || !same {
                d.reset.push(n.addr);
                continue;
            }
            let import = differs(&o.import, &n.import);
            let export = differs(&o.export, &n.export);
            let policy = import || export;
            let interval = o.advertisement_interval != n.advertisement_interval;
            let limit = o.maximum_prefix != n.maximum_prefix;
            // `same_session` holds the families `add-path send` is on for
            // the same: only how many paths each sends can differ.
            let paths = o.add_path_send != n.add_path_send;
            if paths {
                d.add_path_send_changed.push(n.addr);
            }
            let shutdown = o.graceful_shutdown != n.graceful_shutdown;
            if shutdown {
                d.graceful_shutdown_changed.push(n.addr);
            }
            let bfd = o.bfd != n.bfd || old.bfd_multihop(o) != new.bfd_multihop(n);
            if bfd {
                d.bfd_changed.push(n.addr);
            }
            if filters {
                d.filters_changed.push(n.addr);
            }
            if policy {
                d.policy_changed.push(n.addr);
            }
            if import {
                d.import_changed.push(n.addr);
            }
            if export {
                d.export_changed.push(n.addr);
            }
            if interval {
                d.interval_changed.push(n.addr);
            }
            if limit {
                d.prefix_limit_changed.push(n.addr);
            }
            if !policy && !interval && !limit && !paths && !shutdown && !bfd && !filters {
                d.unchanged.push(n.addr);
            }
        }
        d
    }

    /// Reset the neighbor `addr` as well, one in both configurations, for a
    /// change this crate cannot see: that of a key in a file.
    pub fn reset_too(&mut self, addr: IpAddr) {
        for list in [
            &mut self.policy_changed,
            &mut self.import_changed,
            &mut self.export_changed,
            &mut self.interval_changed,
            &mut self.prefix_limit_changed,
            &mut self.add_path_send_changed,
            &mut self.graceful_shutdown_changed,
            &mut self.bfd_changed,
            &mut self.filters_changed,
            &mut self.unchanged,
        ] {
            list.retain(|a| *a != addr);
        }
        if !self.reset.contains(&addr) {
            self.reset.push(addr);
        }
    }

    /// Whether anything at all differs.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.reset.is_empty()
            && self.policy_changed.is_empty()
            && self.interval_changed.is_empty()
            && self.prefix_limit_changed.is_empty()
            && self.add_path_send_changed.is_empty()
            && self.graceful_shutdown_changed.is_empty()
            && self.bfd_changed.is_empty()
            && self.filters_changed.is_empty()
            && self.global.is_empty()
    }
}

/// Whether we are somebody else to every neighbor.
fn identity_differs(old: &Config, new: &Config) -> bool {
    old.router_id != new.router_id
        || old.local_as != new.local_as
        || old.confederation != new.confederation
}

/// Which labels the routes of `n` get, by a file in BIRD's language.
fn labels_of(c: &Config, n: &Neighbor) -> Option<Labeler> {
    let all = &c.bird.as_ref()?.labelers;
    let its = all.iter().find(|l| l.neighbor == Some(n.scope()))?;
    // Where the protocol stands in the file is of no account.
    Some(Labeler {
        source: 0,
        ..its.clone()
    })
}

/// Whether the addresses to listen on are others, or the VRFs that they are in.
fn listens_elsewhere(old: &Config, new: &Config) -> bool {
    let vrfs = |c: &Config| {
        let own = c.bird.as_ref();
        own.map_or_default(|b| (b.listen.clone(), b.free.clone()))
    };
    old.listen != new.listen || vrfs(old) != vrfs(new)
}

/// What differs outside the neighbor blocks.
fn global_changes(old: &Config, new: &Config) -> Vec<GlobalChange> {
    [
        (identity_differs(old, new), GlobalChange::Identity),
        (listens_elsewhere(old, new), GlobalChange::Listen),
        (old.fib != new.fib, GlobalChange::Fib),
        (old.multipath != new.multipath, GlobalChange::Multipath),
        (
            (old.igp_cost, old.resolve_via_default) != (new.igp_cost, new.resolve_via_default),
            GlobalChange::NextHops,
        ),
        (old.threads != new.threads, GlobalChange::Threads),
        (old.route_times != new.route_times, GlobalChange::RouteTimes),
        (own_differs(old, new), GlobalChange::Own),
        (
            old.log_level != new.log_level || old.logs != new.logs,
            GlobalChange::Log,
        ),
        (old.control != new.control, GlobalChange::Control),
        (
            old.convergence != new.convergence,
            GlobalChange::Convergence,
        ),
        (old.flowspec != new.flowspec, GlobalChange::Flowspec),
        (old.mrt != new.mrt, GlobalChange::Mrt),
        (old.bmp_stations != new.bmp_stations, GlobalChange::Bmp),
        (dynamic_differs(old, new), GlobalChange::Dynamic),
        (old.netns != new.netns, GlobalChange::Netns),
        (old.vrf != new.vrf, GlobalChange::Vrf),
        (old.mpls != new.mpls, GlobalChange::Mpls),
        (old.srv6 != new.srv6, GlobalChange::Srv6),
        (old.signing_key != new.signing_key, GlobalChange::SigningKey),
        (
            !old.rpki.same_as(&new.rpki) || !old.rpki.same_records(&new.rpki),
            GlobalChange::Rpki,
        ),
        (
            old.rpki.enforcement != new.rpki.enforcement,
            GlobalChange::RpkiEnforcement,
        ),
        (
            old.rpki.startup != new.rpki.startup,
            GlobalChange::RpkiStartup,
        ),
        (old.rpki.aspa != new.rpki.aspa, GlobalChange::RpkiAspa),
        (
            old.rpki.tcp_keepalive != new.rpki.tcp_keepalive,
            GlobalChange::RpkiKeepalive,
        ),
    ]
    .into_iter()
    .filter_map(|(changed, what)| changed.then_some(what))
    .collect()
}

/// Whether the `dynamic-neighbors` blocks say different things, wherever in
/// the file they are.
fn dynamic_differs(old: &Config, new: &Config) -> bool {
    let blocks = |c: &Config| {
        let mut all = c.dynamic.clone();
        for d in &mut all {
            d.neighbor.pos = Pos { line: 0, col: 0 };
        }
        all.sort_unstable_by_key(|d| d.prefix);
        all
    };
    blocks(old) != blocks(new)
}

/// Whether what the two say of our own routes differs, wherever in the file
/// it stands.
fn own_differs(old: &Config, new: &Config) -> bool {
    let networks = |c: &Config| c.originate.clone().map(|o| o.networks);
    let protocols = |c: &Config| c.redistribute.clone().map(|r| r.protocols);
    let policies = |c: &Config| -> Vec<_> {
        c.own_policies()
            .map(|(what, _, name)| {
                let filters = c.filtering(name).map(|f| f.channels.clone());
                (what, policy_fingerprint(c, name), filters)
            })
            .collect()
    };
    let aggregates = |c: &Config| -> Vec<_> {
        let entries = |a: &Aggregate| {
            let list = a.contributors.as_ref().and_then(|l| c.prefix_list(l));
            list.map(|l| l.entries.clone())
        };
        let mut all: Vec<_> = (c.aggregates.iter())
            .map(|a| {
                let mut same = a.clone();
                same.pos = Pos { line: 0, col: 0 };
                same.contributors = None;
                (entries(a), same)
            })
            .collect();
        all.sort_unstable_by_key(|(_, a)| a.prefix);
        all
    };
    let objects = |c: &Config| c.bird.as_ref().map(|b| b.objects.clone());
    let labelers = |c: &Config| {
        let all = c.bird.iter().flat_map(|b| b.labelers.clone());
        all.collect::<Vec<_>>()
    };
    aggregates(old) != aggregates(new)
        || objects(old) != objects(new)
        || labelers(old) != labelers(new)
        || networks(old) != networks(new)
        || protocols(old) != protocols(new)
        || policies(old) != policies(new)
}

/// Whether the policy a neighbor names `o` in `old` and `n` in `new`, its
/// import or its export policy, differs between the configurations,
/// prefix lists it uses included.
/// The neighbors of `config` by their addresses.
fn by_address(config: &Config) -> HashMap<IpAddr, &Neighbor> {
    // The first, if there are several, as `Config::neighbor` has it.
    let all = config.neighbors.iter().rev();
    all.map(|n| (n.addr, n)).collect()
}

/// Whether two neighbors are asked for filters of other families, which the capability says (RFC
/// 5291 §5), and whether for others at all.
fn filters_differ<T: PartialEq>(
    old: &[(AddressFamily, T)],
    new: &[(AddressFamily, T)],
) -> [bool; 2] {
    let families = |all: &[(AddressFamily, T)]| all.iter().map(|(f, _)| *f).collect::<Vec<_>>();
    [families(old) != families(new), old != new]
}

fn policy_differs(old: &Config, o: &str, new: &Config, n: &str) -> bool {
    match (old.filtering(o), new.filtering(n)) {
        (Some(a), Some(b)) => return a.channels != b.channels,
        (None, None) => {}
        _ => return true,
    }
    policy_fingerprint(old, o) != policy_fingerprint(new, n)
}

/// The policy's terms and every prefix list and community set they reference, with
/// positions stripped so that moving text around is not a change.
fn policy_fingerprint(cfg: &Config, name: &str) -> String {
    use std::fmt::Write as _;
    let Some(p) = cfg.policy(name) else {
        return String::new();
    };
    let mut s = String::new();
    for t in &p.terms {
        let _ = write!(s, "{}|{:?}|{:?}|{:?};", t.name, t.matches, t.sets, t.action);
        for (kind, name) in t.community_sets() {
            let entries = cfg.community_set(kind, name).map(|c| &c.entries);
            let _ = write!(s, "{kind} {name}={entries:?};");
        }
        for m in &t.matches {
            if let crate::ast::Match::PrefixList(l) = m {
                let entries = cfg.prefix_list(l).map(|p| &p.entries);
                let _ = write!(s, "{l}={entries:?};");
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const BASE: &str = "router-id 192.0.2.1; local-as 65000;
        listen { address ::; }
        prefix-list P { 10.0.0.0/8 le 24; }
        policy IN { term p { match prefix-list P; action reject; } term r { action accept; } }
        policy OUT { term all { action accept; } }
        neighbor 192.0.2.2 { remote-as 65001; description \"a\"; import IN; export OUT; }
        neighbor 192.0.2.3 { remote-as 65002; import IN; export OUT; }";

    fn cfg(text: &str) -> Config {
        crate::parse_str("t", text).unwrap()
    }

    fn addr(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// RFC 8205 §2.2: a session says at its start whether signed paths are sent on it.
    #[test]
    fn a_signing_key_that_comes_or_goes_resets_who_is_told_of_it() {
        let with = |block: &str| {
            let first = "neighbor 192.0.2.2 { bgpsec yes;";
            cfg(&format!(
                "{block} {}",
                BASE.replace("neighbor 192.0.2.2 {", first)
            ))
        };
        let (none, one) = (with(""), with("bgpsec { key-file \"/a\"; }"));
        for (old, new) in [(&none, &one), (&one, &none)] {
            let d = ConfigDiff::between(old, new);
            assert_eq!(d.reset, [addr("192.0.2.2")]);
            assert_eq!(d.global, [GlobalChange::SigningKey]);
        }
        let other = with("bgpsec { key-file \"/b\"; }");
        let d = ConfigDiff::between(&one, &other);
        assert_eq!((d.reset.len(), d.global.len()), (0, 1));
    }

    #[test]
    fn a_changed_community_set_changes_the_policies_that_name_it() {
        let with = |entries: &str, policy: &str| {
            let named = format!("community-set C {{ {entries} }} policy IN {{");
            let out = format!("policy OUT {{ {policy}");
            cfg(&BASE
                .replace("policy IN {", &named)
                .replace("policy OUT {", &out))
        };
        let term = "term c { set community remove set C; action next; }";
        let changed = |term| {
            let diff = ConfigDiff::between(&with("1:1;", term), &with("1:*;", term));
            diff.export_changed.len()
        };
        assert_eq!(changed(term), 2);
        assert_eq!(
            changed("term c { match community-set C; action reject; }"),
            2
        );
        assert_eq!(changed(""), 0);
    }

    #[test]
    fn identical_and_cosmetic_changes_are_empty() {
        let a = cfg(BASE);
        assert!(ConfigDiff::between(&a, &a).is_empty());
        // Comments, whitespace and a description are not changes.
        let b = cfg(&format!("# comment\n\n{}", BASE.replace("\"a\"", "\"b\"")));
        let d = ConfigDiff::between(&a, &b);
        assert!(d.is_empty(), "{d:?}");
        assert_eq!(d.unchanged, vec![addr("192.0.2.2"), addr("192.0.2.3")]);
    }

    #[test]
    fn bfd_changes_without_a_reset() {
        let a = cfg(BASE);
        let with =
            |bfd: &str| cfg(&BASE.replace("remote-as 65002;", &format!("remote-as 65002; {bfd}")));
        let d = ConfigDiff::between(&a, &with("bfd yes;"));
        assert_eq!(d.bfd_changed, vec![addr("192.0.2.3")]);
        assert_eq!(d.unchanged, vec![addr("192.0.2.2")]);
        assert_eq!(d.reset, Vec::<IpAddr>::new());
        let d = ConfigDiff::between(&with("bfd yes;"), &with("bfd { multiplier 3; }"));
        assert_eq!(d.bfd_changed, Vec::<IpAddr>::new());
    }

    /// Which file the key is in is no change by itself: bgpfcd compares the
    /// keys, and resets the neighbor if they differ.
    #[test]
    fn a_neighbor_is_reset_for_its_key_only_when_told() {
        let a = cfg(BASE);
        let b = cfg(&BASE.replace(
            "remote-as 65002;",
            "remote-as 65002; password-file k; advertisement-interval 1;",
        ));
        let mut d = ConfigDiff::between(&a, &b);
        assert_eq!((d.reset.len(), d.interval_changed.len()), (0, 1));
        d.reset_too(addr("192.0.2.3"));
        d.reset_too(addr("192.0.2.3"));
        assert_eq!(d.reset, vec![addr("192.0.2.3")]);
        assert_eq!(d.interval_changed, Vec::<IpAddr>::new());
        assert_eq!(d.unchanged, vec![addr("192.0.2.2")]);
    }

    #[test]
    fn neighbor_changes_are_classified() {
        let a = cfg(BASE);
        let b = cfg(&BASE
            .replace("remote-as 65001;", "remote-as 65001; hold-time 30;")
            .replace("neighbor 192.0.2.3", "neighbor 192.0.2.4"));
        let d = ConfigDiff::between(&a, &b);
        assert_eq!(d.reset, vec![addr("192.0.2.2")]);
        assert_eq!(d.removed, vec![addr("192.0.2.3")]);
        assert_eq!(d.added, vec![addr("192.0.2.4")]);
        assert_eq!(d.global, vec![]);
        assert!(!d.is_empty());
        // RFC 8950 §4: extended-next-hop changes the OPEN, so it is a
        // session parameter.
        let c = cfg(&BASE.replace(
            "remote-as 65002;",
            "remote-as 65002; extended-next-hop yes;",
        ));
        assert_eq!(ConfigDiff::between(&a, &c).reset, vec![addr("192.0.2.3")]);
        // The RFC 4486 §4 restart limit is the FSM's, like the timers: a
        // change resets the session, which also starts a peer it stopped.
        let unbounded =
            cfg(&BASE.replace("remote-as 65002;", "remote-as 65002; restart-limit off;"));
        assert_eq!(
            ConfigDiff::between(&a, &unbounded).reset,
            vec![addr("192.0.2.3")]
        );
        // Spelling out the default is no change.
        let explicit = cfg(&BASE.replace("remote-as 65002;", "remote-as 65002; restart-limit 10;"));
        assert!(ConfigDiff::between(&a, &explicit).is_empty());
    }

    /// The TTL and the local address a session runs from are session
    /// parameters: a live connection cannot change its local address, and
    /// one rule serves both.
    /// RFC 8326 §4.2 is for a running session, so the statement is no session
    /// parameter; a change of it is a change all the same.
    #[test]
    fn a_monitoring_station_changes_without_a_reset() {
        let with = |b: &str| {
            cfg(&format!(
                "{BASE} bmp-station a {{ address 192.0.2.9; port 1790; {b} }}"
            ))
        };
        let d = ConfigDiff::between(&cfg(BASE), &with(""));
        assert_eq!(d.global, vec![GlobalChange::Bmp]);
        assert_eq!(d.reset, Vec::<IpAddr>::new());
        // The defaults, written out and in another order.
        let same = with("monitor loc-rib post-policy; statistics-interval 300;");
        assert_eq!(ConfigDiff::between(&with(""), &same).global, vec![]);
    }

    #[test]
    fn mrt_changes_without_a_reset() {
        let a = cfg(BASE);
        let with = |b: &str| cfg(&format!("{BASE} mrt {{ {b} }}"));
        let d = ConfigDiff::between(&a, &with("updates /x;"));
        assert_eq!(d.global, vec![GlobalChange::Mrt]);
        assert_eq!(d.reset, Vec::<IpAddr>::new());
        let d = ConfigDiff::between(&with("updates /x;"), &with("updates /x rotate 900;"));
        assert_eq!(d.global, vec![]);
    }

    #[test]
    fn the_hooks_change_without_a_reset() {
        let with = |b: &str| cfg(&format!("{BASE} convergence {{ {b} }}"));
        let d = ConfigDiff::between(&cfg(BASE), &with("on-stopping /x;"));
        assert_eq!(d.global, vec![GlobalChange::Convergence]);
        assert_eq!(d.reset, Vec::<IpAddr>::new());
        let same = with("startup-wait 180; drain 0; ready started;");
        assert_eq!(ConfigDiff::between(&cfg(BASE), &same).global, vec![]);
    }

    #[test]
    fn our_own_routes_change_without_a_reset() {
        let with = |own: &str| cfg(&format!("{BASE} {own}"));
        let old = with("originate { policy IN; 192.0.2.0/24; 198.51.100.0/24; }");
        for (own, changed) in [
            (
                "originate { policy IN;\n 198.51.100.0/24; 192.0.2.0/24 { discard no; } }",
                false,
            ),
            ("originate { policy IN; 192.0.2.0/24; }", true),
            ("originate { 192.0.2.0/24; 198.51.100.0/24; }", true),
            (
                "originate { policy OUT; 192.0.2.0/24; 198.51.100.0/24; }",
                true,
            ),
        ] {
            let diff = ConfigDiff::between(&old, &with(own));
            let want: &[GlobalChange] = if changed { &[GlobalChange::Own] } else { &[] };
            assert_eq!(diff.global, want, "{own}");
            assert_eq!(diff.reset, Vec::<IpAddr>::new());
        }
        let text = format!("{BASE} aggregate 10.0.0.0/8 {{ contributors P; }}");
        let diff = ConfigDiff::between(&cfg(&text), &cfg(&text.replace("le 24", "le 25")));
        assert_eq!(diff.global, [GlobalChange::Own]);
        // A policy that a neighbor uses as well.
        let text = format!("{BASE} redistribute kernel {{ protocol ospf; policy IN; }}");
        let diff = ConfigDiff::between(&cfg(&text), &cfg(&text.replace("le 24", "le 25")));
        assert_eq!(diff.global, [GlobalChange::Own]);
        assert_eq!(diff.import_changed.len(), 2);
    }

    #[test]
    fn a_change_of_the_threads_resets_no_session() {
        let diff = ConfigDiff::between(&cfg(BASE), &cfg(&format!("threads 4; {BASE}")));
        assert_eq!(diff.global, [GlobalChange::Threads]);
        assert_eq!(diff.reset, Vec::<IpAddr>::new());
        let diff = ConfigDiff::between(&cfg(BASE), &cfg(&format!("route-times yes; {BASE}")));
        assert_eq!(diff.global, [GlobalChange::RouteTimes]);
        assert_eq!(diff.reset, Vec::<IpAddr>::new());
    }

    #[test]
    fn igp_cost_changes_without_a_reset() {
        let old = cfg(BASE);
        let on = cfg(&format!("igp-cost kernel-metric; {BASE}"));
        let diff = ConfigDiff::between(&old, &on);
        assert_eq!(diff.global, [GlobalChange::NextHops]);
        assert_eq!(diff.reset, Vec::<IpAddr>::new());
        let same = cfg(&format!(
            "igp-cost connected; resolve-via-default yes; {BASE}"
        ));
        assert!(ConfigDiff::between(&old, &same).is_empty());
        let no = cfg(&format!("resolve-via-default no; {BASE}"));
        let diff = ConfigDiff::between(&old, &no);
        assert_eq!(diff.global, [GlobalChange::NextHops]);
        assert_eq!(diff.reset, Vec::<IpAddr>::new());
    }

    #[test]
    fn multipath_changes_without_a_reset() {
        for (statement, changes) in [
            ("maximum-paths external 4;", true),
            ("maximum-paths internal 2;", true),
            ("multipath-relax yes;", true),
            ("maximum-paths external 1 internal 1;", false),
            ("multipath-relax no;", false),
        ] {
            let d = ConfigDiff::between(&cfg(BASE), &cfg(&format!("{BASE}{statement}")));
            assert!(d.reset.is_empty(), "{statement}");
            let global: &[_] = if changes {
                &[GlobalChange::Multipath]
            } else {
                &[]
            };
            assert_eq!(d.global, global, "{statement}");
        }
    }

    #[test]
    fn graceful_shutdown_changes_without_a_reset() {
        let with = |statement: &str| {
            crate::parse_str(
                "t",
                &format!(
                    "router-id 192.0.2.254; local-as 65000;
                     policy A {{ term t {{ action accept; }} }}
                     neighbor 192.0.2.1 {{ remote-as 65001; import A; export A; {statement} }}"
                ),
            )
            .unwrap()
        };
        let d = ConfigDiff::between(&with(""), &with("graceful-shutdown yes;"));
        assert_eq!(d.graceful_shutdown_changed.len(), 1);
        assert!(d.reset.is_empty() && d.unchanged.is_empty() && !d.is_empty());
        assert!(ConfigDiff::between(&with(""), &with("graceful-shutdown no;")).is_empty());
    }

    #[test]
    fn multihop_and_local_address_reset_the_session() {
        let a = cfg(BASE);
        let n3 = addr("192.0.2.3");
        let with = |extra: &str| {
            cfg(&BASE.replace("remote-as 65002;", &format!("remote-as 65002; {extra}")))
        };
        for (from, to) in [
            ("", "multihop;"),
            ("", "ttl-security;"),
            ("ttl-security;", "ttl-security 2;"),
            ("multihop;", "multihop 2;"),
            ("multihop 2;", ""),
            ("", "local-address 192.0.2.1;"),
            ("local-address 192.0.2.1;", "local-address 192.0.2.4;"),
            ("multihop 2; local-address 192.0.2.1;", "multihop 2;"),
        ] {
            let d = ConfigDiff::between(&with(from), &with(to));
            assert_eq!(d.reset, vec![n3], "{from:?} -> {to:?}");
            assert!(d.policy_changed.is_empty(), "{d:?}");
        }
        // `multihop` alone is `multihop 255`.
        assert!(ConfigDiff::between(&with("multihop;"), &with("multihop 255;")).is_empty());
        assert!(ConfigDiff::between(&a, &with("")).is_empty());
    }

    #[test]
    fn local_as_is_a_session_parameter() {
        // RFC 7705 §3.3: it is in the OPEN, and in the paths both ways.
        let with = |text: &str| cfg(&BASE.replace("remote-as 65002;", text));
        let mut old = cfg(BASE);
        for options in ["", "no-prepend", "replace-as", "no-prepend replace-as"] {
            let new = with(&format!("remote-as 65002; local-as 64510 {options};"));
            let diff = ConfigDiff::between(&old, &new);
            assert_eq!(diff.reset, vec![addr("192.0.2.3")], "{options}");
            old = new;
        }
        let turned = with("remote-as 65002; local-as 64510 replace-as no-prepend;");
        assert!(ConfigDiff::between(&old, &turned).is_empty());
    }

    #[test]
    fn checks_of_the_routes_are_session_parameters() {
        let old = cfg(BASE);
        let with = |text: &str| cfg(&BASE.replace("remote-as 65002;", text));
        let off = with("remote-as 65002; next-hop-check no;");
        let diff = ConfigDiff::between(&old, &off);
        assert_eq!(diff.reset, vec![addr("192.0.2.3")]);
        let enforced = with("remote-as 65002; enforce-first-as yes;");
        let diff = ConfigDiff::between(&old, &enforced);
        assert_eq!(diff.reset, vec![addr("192.0.2.3")]);
        let client = with("remote-as 65002; route-server-client yes;");
        let diff = ConfigDiff::between(&old, &client);
        assert_eq!(diff.reset, vec![addr("192.0.2.3")]);
        let on = with("remote-as 65002; next-hop-check yes; enforce-first-as no;");
        assert!(ConfigDiff::between(&old, &on).is_empty());
    }

    #[test]
    fn a_filter_is_sent_again_on_the_running_session() {
        // RFC 5291 §5: what the capability says is a session parameter; §6: what
        // a filter says is not.
        let with = |list: &str, orf: &str| {
            let text = BASE.replace("remote-as 65002;", &format!("remote-as 65002; {orf}"));
            cfg(&format!("prefix-list L {{ {list} }} {text}"))
        };
        let send = "orf-prefix send L;";
        let old = with("10.0.0.0/8;", send);
        let diff = ConfigDiff::between(&old, &with("10.0.0.0/8 le 24;", send));
        assert_eq!(diff.reset, Vec::<IpAddr>::new());
        assert_eq!(diff.filters_changed, vec![addr("192.0.2.3")]);
        assert!(!diff.is_empty());
        for (list, orf) in [
            ("10.0.0.0/8;", ""),
            ("2001:db8::/32;", send),
            ("10.0.0.0/8;", "orf-prefix send L; orf-prefix receive 7;"),
        ] {
            let diff = ConfigDiff::between(&old, &with(list, orf));
            assert_eq!(diff.reset, vec![addr("192.0.2.3")], "{list} {orf}");
        }
    }

    #[test]
    fn a_filter_has_the_lengths_of_the_prefix_list() {
        use bgpfc_wire::prefix::Prefix;

        let text = "10.0.0.0/8; 10.0.0.0/8 le 8; 10.0.0.0/8 ge 8; 10.0.0.0/8 ge 9;
                    10.0.0.0/8 le 24; 10.0.0.0/8 ge 16 le 24; 0.0.0.0/0 le 32; 192.0.2.1/32 ge 32;";
        let orf = "remote-as 65002; orf-prefix send L;";
        let text = format!(
            "prefix-list L {{ {text} }} {}",
            BASE.replace("remote-as 65002;", orf)
        );
        let c = cfg(&text);
        let filters = c.filters(c.neighbor(addr("192.0.2.3")).unwrap());
        let entries = &c.prefix_list("L").unwrap().entries;
        assert_eq!(filters[0].1.len(), entries.len());
        for (entry, theirs) in entries.iter().zip(&filters[0].1) {
            // RFC 5292 §2: "0 <= Length < Minlen <= Maxlen".
            let len = entry.prefix.prefix_len();
            assert!(theirs.min == 0 || theirs.min > len, "{theirs:?}");
            assert!(theirs.max == 0 || theirs.max > len.max(theirs.min.saturating_sub(1)));
            for len in 0..=32 {
                let p = Prefix::new(addr("192.0.2.1"), len).unwrap();
                let q = Prefix::new(addr("10.0.0.0"), len).unwrap();
                for p in [p, q] {
                    let most = entry.le.unwrap_or(if entry.ge.is_some() {
                        32
                    } else {
                        entry.prefix.prefix_len()
                    });
                    let ours = entry.prefix.contains(&p)
                        && (entry.ge.unwrap_or(0)..=most).contains(&p.prefix_len());
                    assert_eq!(theirs.matches(&p), ours, "{entry:?} {p}");
                }
            }
        }
    }

    #[test]
    fn a_role_or_strict_mode_is_a_session_parameter() {
        // RFC 9234 §4.1, §4.2: the Role is in the OPEN and strict mode
        // decides whether the OPEN is acceptable, and the Only to Customer
        // procedures of §5 follow the Role, so a change resets the session.
        let a = cfg(BASE);
        let with = |text: &str| cfg(&BASE.replace("remote-as 65002;", text));
        let customer = with("remote-as 65002; role customer;");
        assert_eq!(
            ConfigDiff::between(&a, &customer).reset,
            vec![addr("192.0.2.3")]
        );
        let provider = with("remote-as 65002; role provider;");
        assert_eq!(
            ConfigDiff::between(&customer, &provider).reset,
            vec![addr("192.0.2.3")]
        );
        let strict = with("remote-as 65002; role customer; role-strict yes;");
        assert_eq!(
            ConfigDiff::between(&customer, &strict).reset,
            vec![addr("192.0.2.3")]
        );
        assert_eq!(
            ConfigDiff::between(&strict, &a).reset,
            vec![addr("192.0.2.3")]
        );
        // Spelling out the defaults is no change.
        let explicit = with("remote-as 65002; role customer; role-strict no;");
        assert!(ConfigDiff::between(&customer, &explicit).is_empty());
        // Strict mode with no Role is no setting at all, and an error.
        assert!(
            crate::parse_str(
                "t",
                &BASE.replace("remote-as 65002;", "remote-as 65002; role-strict yes;")
            )
            .is_err()
        );
        let off = with("remote-as 65002; role-strict no;");
        assert!(ConfigDiff::between(&a, &off).is_empty());
    }

    #[test]
    fn route_reflection_resets_the_internal_neighbors_it_changes() {
        let text = |global: &str, client: &str| {
            cfg(&format!(
                "router-id 192.0.2.1; local-as 65000; {global}
                 policy A {{ term t {{ action accept; }} }}
                 neighbor 192.0.2.2 {{ remote-as 65000; import A; export A; {client} }}
                 neighbor 192.0.2.3 {{ remote-as 65000; import A; export A; }}
                 neighbor 192.0.2.4 {{ remote-as 65001; import A; export A; }}"
            ))
        };
        let yes = "route-reflector-client yes;";
        let internal = vec![addr("192.0.2.2"), addr("192.0.2.3")];
        let reset = |a: &Config, b: &Config| ConfigDiff::between(a, b).reset;
        // The first client makes us a reflector to them all, and the last
        // one gone, none.
        assert_eq!(reset(&text("", ""), &text("", yes)), internal);
        assert_eq!(reset(&text("", yes), &text("", "")), internal);
        // The cluster, and whether clients hear of each other's routes.
        for global in ["cluster-id 192.0.2.9;", "client-to-client-reflection no;"] {
            assert_eq!(reset(&text("", yes), &text(global, yes)), internal);
            // Without a client they say nothing.
            assert!(ConfigDiff::between(&text("", ""), &text(global, "")).is_empty());
        }
        // The default written out.
        let explicit = "cluster-id 192.0.2.1; client-to-client-reflection yes;";
        assert!(ConfigDiff::between(&text("", yes), &text(explicit, yes)).is_empty());
    }

    #[test]
    fn a_template_changes_the_neighbors_that_take_what_changed() {
        let own = cfg(&BASE.replace(
            "remote-as 65002;",
            "remote-as 65002; hold-time 30; add-path receive ipv6-unicast yes; \
             add-path receive ipv4-unicast yes; maximum-prefix ipv6-unicast 10; \
             maximum-prefix ipv4-unicast 20;",
        ));
        let template = BASE.replace(
            "neighbor 192.0.2.3 { remote-as 65002; import IN;",
            "template T { hold-time 30; add-path receive ipv6-unicast yes; import IN;
                          maximum-prefix ipv6-unicast 10; }
             neighbor 192.0.2.3 { template T; remote-as 65002;
                 add-path receive ipv4-unicast yes; maximum-prefix ipv4-unicast 20;",
        );
        let shared = cfg(&template);
        // Where a statement stands is no change.
        assert!(ConfigDiff::between(&own, &shared).is_empty());

        let d = ConfigDiff::between(&shared, &cfg(&template.replace("time 30", "time 60")));
        assert_eq!(d.reset, vec![addr("192.0.2.3")]);
        assert_eq!(d.unchanged, vec![addr("192.0.2.2")]);
        let d = ConfigDiff::between(&shared, &cfg(&template.replace("unicast 10", "unicast 11")));
        assert_eq!(d.prefix_limit_changed, vec![addr("192.0.2.3")]);
        assert_eq!(d.reset, Vec::<IpAddr>::new());
    }

    #[test]
    fn dynamic_neighbors_follow_their_block() {
        let with = |block: &str| cfg(&format!("{BASE} {block}"));
        let block = "dynamic-neighbors 192.0.2.0/24 { remote-as 65000; import IN; export OUT; }";
        let mut old = with(block);
        // One with a `neighbor` of its own is none of them.
        assert_eq!(old.dynamic_for(addr("192.0.2.2")), None);
        assert_eq!(old.dynamic_for(addr("198.51.100.1")), None);
        assert_eq!(old.dynamic_for(addr("192.0.2.77")), Some(&old.dynamic[0]));
        for a in ["192.0.2.77", "192.0.2.78"] {
            let n = old.dynamic_for(addr(a)).unwrap().at(addr(a));
            old.neighbors.push(n);
        }
        let reload = |text: &str| {
            let mut new = with(text);
            new.adopt_dynamic(&old);
            let diff = ConfigDiff::between(&old, &new);
            (new, diff)
        };

        let (_, d) = reload(block);
        assert!(d.is_empty(), "{d:?}");
        // Changed, for all of them.
        let (_, d) = reload(&block.replace("import IN", "hold-time 30; import IN"));
        assert_eq!(d.reset, vec![addr("192.0.2.77"), addr("192.0.2.78")]);
        assert_eq!(d.global, vec![GlobalChange::Dynamic]);
        // Another block, no other session.
        let (new, d) = reload(&format!(
            "{block} {}",
            block.replace("192.0.2.0/24", "192.0.2.77/31")
        ));
        assert_eq!((d.reset, d.global), (vec![], vec![GlobalChange::Dynamic]));
        let range = new.neighbor(addr("192.0.2.77")).unwrap().range;
        assert_eq!(range, Some("192.0.2.76/31".parse().unwrap()));
        // Gone with the block.
        let (_, d) = reload("");
        assert_eq!(d.removed, vec![addr("192.0.2.77"), addr("192.0.2.78")]);
        // A neighbor in its own right, which is not only passive.
        let (_, d) = reload(&format!(
            "{block} neighbor 192.0.2.77 {{ remote-as 65000; import IN; export OUT; }}"
        ));
        assert_eq!(d.reset, vec![addr("192.0.2.77")]);
        assert_eq!(d.removed, Vec::<IpAddr>::new());
    }

    #[test]
    fn policy_and_prefix_list_edits_are_policy_changes() {
        let base = cfg(BASE);
        let a = &base;
        // A different policy name for one neighbor.
        let b = cfg(&BASE.replace(
            "remote-as 65002; import IN;",
            "remote-as 65002; import OUT;",
        ));
        let d = ConfigDiff::between(a, &b);
        assert_eq!(d.policy_changed, vec![addr("192.0.2.3")]);
        assert_eq!(d.import_changed, vec![addr("192.0.2.3")]);
        assert_eq!(d.export_changed, Vec::<IpAddr>::new());
        assert_eq!(d.unchanged, vec![addr("192.0.2.2")]);
        assert_eq!(d.reset, Vec::<IpAddr>::new());
        // A prefix list edit reaches every neighbor whose policy uses it.
        let edited_list = cfg(&BASE.replace("le 24", "le 32"));
        let d = ConfigDiff::between(a, &edited_list);
        assert_eq!(d.policy_changed, vec![addr("192.0.2.2"), addr("192.0.2.3")]);
        // A term edit likewise.
        let e = cfg(&BASE.replace(
            "term r { action accept; }",
            "term r { set med 1; action accept; }",
        ));
        assert_eq!(
            ConfigDiff::between(a, &e).policy_changed,
            vec![addr("192.0.2.2"), addr("192.0.2.3")]
        );
        // So is a term on the validation state (RFC 6811 §3), and a change
        // of the state it matches or sets.
        let rpki = |m: &str, s: &str| {
            cfg(&BASE.replace(
                "term r { action accept; }",
                &format!("term r {{ match rpki {m}; set rpki {s}; action accept; }}"),
            ))
        };
        let valid = rpki("invalid", "valid");
        assert_eq!(
            ConfigDiff::between(a, &valid).policy_changed,
            vec![addr("192.0.2.2"), addr("192.0.2.3")]
        );
        for other in [rpki("not-found", "valid"), rpki("invalid", "not-found")] {
            assert_eq!(
                ConfigDiff::between(&valid, &other).policy_changed,
                vec![addr("192.0.2.2"), addr("192.0.2.3")]
            );
        }
        assert!(ConfigDiff::between(&valid, &rpki("invalid", "valid")).is_empty());
    }

    #[test]
    fn import_and_export_changes_are_told_apart() {
        // A reload imports again only for the neighbors whose import
        // policy changed, and exports again only to those whose export
        // policy changed (RFC 4271 §3, RFC 2918): a change of one is not
        // a change of the other.
        let a = cfg(BASE);
        let both = |d: &ConfigDiff| {
            (
                d.policy_changed.clone(),
                d.import_changed.clone(),
                d.export_changed.clone(),
            )
        };
        let none = Vec::<IpAddr>::new();
        let n2 = addr("192.0.2.2");
        let n3 = addr("192.0.2.3");
        // The export policy's terms: every neighbor exports with it.
        let export = cfg(&BASE.replace(
            "policy OUT { term all { action accept; } }",
            "policy OUT { term all { set med 5; action accept; } }",
        ));
        assert_eq!(
            both(&ConfigDiff::between(&a, &export)),
            (vec![n2, n3], none.clone(), vec![n2, n3])
        );
        // The prefix list only the import policy uses.
        let list = cfg(&BASE.replace("le 24", "le 32"));
        assert_eq!(
            both(&ConfigDiff::between(&a, &list)),
            (vec![n2, n3], vec![n2, n3], none.clone())
        );
        // One neighbor's export policy named anew.
        let renamed = cfg(&BASE.replace(
            "remote-as 65002; import IN; export OUT;",
            "remote-as 65002; import IN; export IN;",
        ));
        assert_eq!(
            both(&ConfigDiff::between(&a, &renamed)),
            (vec![n3], none.clone(), vec![n3])
        );
        // A policy both use, for one neighbor: both change.
        let shared = cfg(&BASE
            .replace(
                "remote-as 65002; import IN; export OUT;",
                "remote-as 65002; import OUT; export OUT;",
            )
            .replace(
                "policy OUT { term all { action accept; } }",
                "policy OUT { term all { set med 5; action accept; } }",
            ));
        assert_eq!(
            both(&ConfigDiff::between(&a, &shared)),
            (vec![n2, n3], vec![n3], vec![n2, n3])
        );
        // A reset neighbor is in neither: its session starts again.
        let reset = cfg(&BASE
            .replace("le 24", "le 32")
            .replace("remote-as 65002;", "remote-as 65002; hold-time 30;"));
        let d = ConfigDiff::between(&a, &reset);
        assert_eq!(d.reset, vec![n3]);
        assert_eq!(both(&d), (vec![n2], vec![n2], none));
    }

    #[test]
    fn advertisement_interval_changes_need_no_reset() {
        let a = cfg(BASE);
        // Set where it was the default, and alongside a policy change.
        let b = cfg(&BASE
            .replace(
                "description \"a\";",
                "description \"a\"; advertisement-interval 0;",
            )
            .replace(
                "remote-as 65002; import IN;",
                "remote-as 65002; advertisement-interval 5; import OUT;",
            ));
        let d = ConfigDiff::between(&a, &b);
        assert_eq!(
            d.interval_changed,
            vec![addr("192.0.2.2"), addr("192.0.2.3")]
        );
        assert_eq!(d.policy_changed, vec![addr("192.0.2.3")]);
        assert_eq!(d.reset, Vec::<IpAddr>::new());
        assert_eq!(d.unchanged, Vec::<IpAddr>::new());
        assert!(!d.is_empty());
        // The explicit default is still a change from "the default": the
        // daemon resolves both to the same value and does nothing.
        let c = cfg(&BASE.replace(
            "description \"a\";",
            "description \"a\"; advertisement-interval 30;",
        ));
        assert_eq!(
            ConfigDiff::between(&a, &c).interval_changed,
            vec![addr("192.0.2.2")]
        );
        assert!(ConfigDiff::between(&b, &b).is_empty());
    }

    #[test]
    fn prefix_limit_changes_need_no_reset() {
        let a = cfg(BASE);
        // RFC 4271 §6.7: a limit is the RIB's, not the session's.
        let b = cfg(&BASE.replace(
            "remote-as 65002;",
            "remote-as 65002; maximum-prefix ipv4-unicast 100;",
        ));
        let d = ConfigDiff::between(&a, &b);
        assert_eq!(d.prefix_limit_changed, vec![addr("192.0.2.3")]);
        assert_eq!(d.reset, Vec::<IpAddr>::new());
        assert_eq!(d.unchanged, vec![addr("192.0.2.2")]);
        assert!(!d.is_empty());
        // Raised, lowered or removed alike.
        let c = cfg(&BASE.replace(
            "remote-as 65002;",
            "remote-as 65002; maximum-prefix ipv4-unicast 50;",
        ));
        assert_eq!(
            ConfigDiff::between(&b, &c).prefix_limit_changed,
            vec![addr("192.0.2.3")]
        );
        assert_eq!(
            ConfigDiff::between(&c, &a).prefix_limit_changed,
            vec![addr("192.0.2.3")]
        );
        assert!(ConfigDiff::between(&c, &c).is_empty());
    }

    #[test]
    fn graceful_restart_is_a_session_parameter() {
        let a = cfg(BASE);
        let with = |extra: &str| {
            cfg(&BASE.replace("remote-as 65002;", &format!("remote-as 65002; {extra}")))
        };
        // RFC 4724 §3: the capability and its Restart Time are in the OPEN,
        // and the stale time is read when a session comes up, so turning
        // it on, or changing either time, resets the session.
        let on = with("graceful-restart yes;");
        let d = ConfigDiff::between(&a, &on);
        assert_eq!(d.reset, vec![addr("192.0.2.3")]);
        assert_eq!(d.unchanged, vec![addr("192.0.2.2")]);
        for other in [
            "graceful-restart yes; restart-time 60;",
            "graceful-restart yes; stale-time 90;",
        ] {
            let d = ConfigDiff::between(&on, &with(other));
            assert_eq!(d.reset, vec![addr("192.0.2.3")], "{other}");
        }
        // Back off, a reset again; `aware` is the same as nothing, `no` is not, and the
        // defaults written out are the defaults.
        assert_eq!(ConfigDiff::between(&on, &a).reset, vec![addr("192.0.2.3")]);
        assert!(ConfigDiff::between(&a, &with("graceful-restart aware;")).is_empty());
        let off = ConfigDiff::between(&a, &with("graceful-restart no;"));
        assert_eq!(off.reset, vec![addr("192.0.2.3")]);
        assert!(
            ConfigDiff::between(
                &on,
                &with("graceful-restart yes; restart-time 120; stale-time 360;")
            )
            .is_empty()
        );
    }

    #[test]
    fn enhanced_refresh_is_a_session_parameter() {
        let a = cfg(BASE);
        let with = |extra: &str| {
            cfg(&BASE.replace("remote-as 65002;", &format!("remote-as 65002; {extra}")))
        };
        // RFC 7313 §3.1: the capability is in the OPEN and the stale time is
        // read when a session comes up, so turning it off, or changing the
        // time, resets the session.
        let off = with("enhanced-refresh no;");
        let d = ConfigDiff::between(&a, &off);
        assert_eq!(d.reset, vec![addr("192.0.2.3")]);
        assert_eq!(d.unchanged, vec![addr("192.0.2.2")]);
        assert_eq!(ConfigDiff::between(&off, &a).reset, vec![addr("192.0.2.3")]);
        let d = ConfigDiff::between(&a, &with("refresh-stale-time 90;"));
        assert_eq!(d.reset, vec![addr("192.0.2.3")]);
        // On is the default, and so is 360 seconds.
        assert!(ConfigDiff::between(&a, &with("enhanced-refresh yes;")).is_empty());
        assert!(
            ConfigDiff::between(&a, &with("enhanced-refresh yes; refresh-stale-time 360;"))
                .is_empty()
        );
    }

    #[test]
    fn add_path_resets_for_a_family_but_not_for_how_many_paths() {
        let a = cfg(BASE);
        let with = |extra: &str| {
            cfg(&BASE.replace("remote-as 65002;", &format!("remote-as 65002; {extra}")))
        };
        // RFC 7911 §4: the capability is in the OPEN, so turning ADD-PATH
        // on or off for a family changes the session.
        for extra in [
            "add-path receive ipv4-unicast yes;",
            "add-path send ipv4-unicast 2;",
            "add-path send ipv4-unicast all;",
        ] {
            let d = ConfigDiff::between(&a, &with(extra));
            assert_eq!(d.reset, vec![addr("192.0.2.3")], "{extra}");
            assert_eq!(d.add_path_send_changed, Vec::<IpAddr>::new(), "{extra}");
            assert!(!d.is_empty());
        }
        // `no`, `off` and nothing are the same.
        for same in [
            "add-path receive ipv4-unicast no;",
            "add-path send ipv4-unicast off;",
        ] {
            assert!(ConfigDiff::between(&a, &with(same)).is_empty(), "{same}");
        }
        // Another family is another session.
        assert_eq!(
            ConfigDiff::between(
                &with("add-path send ipv4-unicast 2;"),
                &with("add-path send ipv6-unicast 2;")
            )
            .reset,
            vec![addr("192.0.2.3")]
        );
        // How many paths is the RIB's: no reset, a re-evaluation.
        let two = with("add-path send ipv4-unicast 2;");
        for (other, listed) in [
            ("add-path send ipv4-unicast 3;", true),
            ("add-path send ipv4-unicast all;", true),
            ("add-path send ipv4-unicast 2;", false),
        ] {
            let d = ConfigDiff::between(&two, &with(other));
            assert_eq!(d.reset, Vec::<IpAddr>::new(), "{other}");
            assert_eq!(
                d.add_path_send_changed,
                if listed {
                    vec![addr("192.0.2.3")]
                } else {
                    vec![]
                },
                "{other}"
            );
            assert_eq!(d.is_empty(), !listed, "{other}");
            if listed {
                assert_eq!(d.unchanged, vec![addr("192.0.2.2")]);
            }
        }
    }

    #[test]
    fn global_changes() {
        let a = cfg(BASE);
        let b = cfg(&BASE
            .replace("local-as 65000", "local-as 65009")
            .replace("address ::;", "address ::; port 1179;"));
        let d = ConfigDiff::between(&a, &b);
        assert_eq!(d.global, vec![GlobalChange::Identity, GlobalChange::Listen]);
        // A new local AS resets every session.
        assert_eq!(d.reset.len(), 2);
        let c = cfg(&format!(
            "{BASE} log {{ level debug; }} fib {{ mode install; }} control {{ socket /x; }}"
        ));
        assert_eq!(
            ConfigDiff::between(&a, &c).global,
            vec![GlobalChange::Fib, GlobalChange::Log, GlobalChange::Control]
        );
    }

    /// A name and the path it stands for are the same namespace; adding,
    /// changing or removing the statement is a change.
    #[test]
    fn netns_changes_are_a_global_change() {
        let a = cfg(BASE);
        let blue = cfg(&format!("{BASE} netns blue;"));
        let path = cfg(&format!("{BASE} netns /run/netns/blue;"));
        let red = cfg(&format!("{BASE} netns red;"));
        assert!(ConfigDiff::between(&blue, &path).is_empty());
        for (old, new) in [(&a, &blue), (&blue, &red), (&path, &a)] {
            let d = ConfigDiff::between(old, new);
            assert_eq!(d.global, vec![GlobalChange::Netns]);
            // No session resets for it.
            assert!(d.reset.is_empty(), "{d:?}");
        }
        let vrf = cfg(&format!("{BASE} vrf blue;"));
        assert_eq!(ConfigDiff::between(&a, &vrf).global, [GlobalChange::Vrf]);
    }

    #[test]
    fn rpki_changes_are_one_global_change() {
        let a = cfg(BASE);
        let with = |block: &str| cfg(&format!("{BASE} {block}"));
        let external = with("rpki { mode external; cache 192.0.2.10; }");
        let d = ConfigDiff::between(&a, &external);
        assert_eq!(d.global, vec![GlobalChange::Rpki]);
        // No neighbor is touched.
        assert_eq!(d.unchanged, vec![addr("192.0.2.2"), addr("192.0.2.3")]);
        assert!(d.reset.is_empty() && d.policy_changed.is_empty());
        assert!(!d.is_empty());
        // Spelling out a default, or moving the block, is no change: the
        // running client is left alone.
        for same in [
            "rpki { mode external; cache 192.0.2.10 port 323 preference 0; }",
            "rpki { mode external; version 1; max-expire 172800; cache 192.0.2.10; }",
            "rpki { mode external; backoff 1 600; connect-timeout 10; cache 192.0.2.10; }",
        ] {
            assert!(
                ConfigDiff::between(&external, &with(same)).is_empty(),
                "{same}"
            );
        }
        // Nor is respelling a cache as the parser reads it: the same
        // address, or the same name in another case or with its final dot.
        let named = with("rpki { mode external; cache rtr.example.net; cache 2001:db8::1; }");
        for same in [
            "rpki { mode external; cache RTR.Example.NET; cache 2001:db8::1; }",
            "rpki { mode external; cache rtr.example.net.; cache 2001:0db8:0::1; }",
            "rpki { mode external; cache rtr.example.net port 323; cache 2001:db8::1; }",
        ] {
            assert!(
                ConfigDiff::between(&named, &with(same)).is_empty(),
                "{same}"
            );
        }
        for other in [
            "rpki { mode external; cache rtr.example.org; cache 2001:db8::1; }",
            "rpki { mode external; cache rtr.example.net; cache 2001:db8::2; }",
            "rpki { mode external; cache rtr.example.net port 3323; cache 2001:db8::1; }",
            "rpki { mode external; cache 2001:db8::1; cache rtr.example.net; }",
        ] {
            assert_eq!(
                ConfigDiff::between(&named, &with(other)).global,
                vec![GlobalChange::Rpki],
                "{other}"
            );
        }
        let moved = cfg(&format!(
            "rpki {{ mode external; cache 192.0.2.10; }}\n# moved\n{BASE}"
        ));
        assert!(ConfigDiff::between(&external, &moved).is_empty());
        // No block is `mode disabled`.
        assert!(ConfigDiff::between(&a, &with("rpki { mode disabled; }")).is_empty());
        // Anything else is a change: the mode, a cache, the order of the
        // caches (it breaks ties of preference), a setting.
        for other in [
            "rpki { mode disabled; cache 192.0.2.10; }",
            "rpki { mode external; cache 192.0.2.10 port 3323; }",
            "rpki { mode external; cache 192.0.2.10 preference 1; }",
            "rpki { mode external; cache 192.0.2.10; cache 192.0.2.11; }",
            "rpki { mode external; cache 192.0.2.10; max-vrps 10; }",
        ] {
            assert_eq!(
                ConfigDiff::between(&external, &with(other)).global,
                vec![GlobalChange::Rpki],
                "{other}"
            );
        }
        let two = with("rpki { mode external; cache 192.0.2.10; cache 192.0.2.11; }");
        let swapped = with("rpki { mode external; cache 192.0.2.11; cache 192.0.2.10; }");
        assert_eq!(
            ConfigDiff::between(&two, &swapped).global,
            vec![GlobalChange::Rpki]
        );
    }

    #[test]
    fn an_enforcement_change_is_not_an_rpki_client_change() {
        let with = |block: &str| cfg(&format!("{BASE} {block}"));
        let modes = ["drop-invalid", "prefer-valid", "off"];
        for from in modes {
            for to in modes {
                let a = with(&format!(
                    "rpki {{ mode external; enforcement {from}; cache 192.0.2.10; }}"
                ));
                let b = with(&format!(
                    "rpki {{ mode external; enforcement {to}; cache 192.0.2.10; }}"
                ));
                // The client keeps its sessions and its VRPs; the routes
                // are judged again under the new mode, and that is all.
                assert!(a.rpki.same_as(&b.rpki), "{from} -> {to}");
                let d = ConfigDiff::between(&a, &b);
                let expected = if from == to {
                    vec![]
                } else {
                    vec![GlobalChange::RpkiEnforcement]
                };
                assert_eq!(d.global, expected, "{from} -> {to}");
                assert_eq!(d.is_empty(), from == to);
                assert_eq!(a.rpki == b.rpki, from == to);
                // No neighbor is touched either.
                assert_eq!(d.unchanged, vec![addr("192.0.2.2"), addr("192.0.2.3")]);
            }
        }
        // With another change to the block, it is one client change, and
        // the enforcement change beside it.
        let a = with("rpki { mode external; enforcement off; cache 192.0.2.10; }");
        let b = with("rpki { mode external; cache 192.0.2.11; }");
        assert_eq!(
            ConfigDiff::between(&a, &b).global,
            vec![GlobalChange::Rpki, GlobalChange::RpkiEnforcement]
        );
        let c = with("rpki { mode external; enforcement off; cache 192.0.2.11; }");
        assert_eq!(ConfigDiff::between(&a, &c).global, vec![GlobalChange::Rpki]);
    }

    #[test]
    fn an_aspa_change_restarts_the_client_only_for_another_version() {
        let with = |block: &str| cfg(&format!("{BASE} {block}"));
        let mode = |statements: &str| {
            with(&format!(
                "rpki {{ mode external; {statements} cache 192.0.2.10; }}"
            ))
        };
        let global = |a: &Config, b: &Config| ConfigDiff::between(a, b).global;
        // On or off: the records come over RTR version 2.
        let (off, monitor) = (mode(""), mode("aspa monitor;"));
        assert_eq!((off.rpki.version, monitor.rpki.version), (1, 2));
        let both = vec![GlobalChange::Rpki, GlobalChange::RpkiAspa];
        assert_eq!(global(&off, &monitor), both);
        assert_eq!(global(&monitor, &off), both);
        // What the verdict does is the RIB's business alone.
        let drop = mode("aspa drop-invalid;");
        assert_eq!(global(&monitor, &drop), vec![GlobalChange::RpkiAspa]);
        assert_eq!(
            global(&mode("version 2;"), &monitor),
            vec![GlobalChange::RpkiAspa]
        );
        assert_eq!(global(&off, &mode("aspa off;")), vec![]);
    }

    #[test]
    fn sidecar_settings_are_an_rpki_change() {
        let with = |block: &str| cfg(&format!("{BASE} {block}"));
        let sidecar = with("rpki { mode sidecar; }");
        for other in [
            "rpki { mode sidecar; sidecar { refresh 300; } }",
            "rpki { mode sidecar; sidecar { binary /opt/routinator/bin/routinator; } }",
            "rpki { mode sidecar; sidecar { rtr-listen 127.0.0.1 port 3323; } }",
            "rpki { mode sidecar; sidecar { global-args --strict; } }",
            "rpki { mode sidecar; sidecar { server-args --rtr-tcp-keepalive=30; } }",
            "rpki { mode sidecar; sidecar { restart-backoff 1 60; } }",
            "rpki { mode sidecar; sidecar { failure-threshold 3; } }",
            // A client setting: the client restarts, the sidecar does not
            // (the reload tells them apart by `RpkiSidecar::same_as`).
            "rpki { mode sidecar; max-vrps 10; }",
            // The modes on either side.
            "rpki { mode external; cache 127.0.0.1; }",
            "rpki { mode disabled; }",
        ] {
            let d = ConfigDiff::between(&sidecar, &with(other));
            assert_eq!(d.global, vec![GlobalChange::Rpki], "{other}");
            // No neighbor is touched.
            assert_eq!(d.unchanged, vec![addr("192.0.2.2"), addr("192.0.2.3")]);
        }
        // The enforcement alone neither restarts the sidecar nor the
        // client.
        let off = with("rpki { mode sidecar; enforcement off; }");
        assert!(sidecar.rpki.same_as(&off.rpki));
        assert_eq!(
            ConfigDiff::between(&sidecar, &off).global,
            vec![GlobalChange::RpkiEnforcement]
        );
        // Two words in another order are other arguments.
        assert_eq!(
            ConfigDiff::between(
                &with("rpki { mode sidecar; sidecar { global-args --strict -v; } }"),
                &with("rpki { mode sidecar; sidecar { global-args -v --strict; } }"),
            )
            .global,
            vec![GlobalChange::Rpki]
        );
    }

    #[test]
    fn a_respelled_or_moved_sidecar_block_is_no_change() {
        let with = |block: &str| cfg(&format!("{BASE} {block}"));
        let sidecar = with("rpki { mode sidecar; }");
        for same in [
            "rpki { mode sidecar; sidecar { } }",
            "rpki { mode sidecar; sidecar { rtr-listen 127.0.0.1 port 0; } }",
            "rpki { mode sidecar; sidecar { rtr-listen 127.0.0.1; } }",
            "rpki { mode sidecar; backoff 1 30; }",
            "rpki {
                mode sidecar;
                sidecar {
                    binary /usr/bin/routinator;
                    repository-dir /var/lib/bgpfc/rpki;
                    rir-tals yes;
                    accept-arin-rpa no;
                    refresh 600;
                    restart-backoff 1 300;
                    stable-after 300;
                    stop-timeout 10;
                    failure-threshold 5;
                }
            }",
        ] {
            let other = with(same);
            assert!(sidecar.rpki.same_as(&other.rpki), "{same}");
            assert!(ConfigDiff::between(&sidecar, &other).is_empty(), "{same}");
        }
        // The block before or after the mode, or the whole `rpki` block
        // elsewhere in the file: only the positions differ.
        let a = with("rpki { mode sidecar; sidecar { refresh 300; } }");
        let b = with("rpki { sidecar { refresh 300; } mode sidecar; }");
        let moved = cfg(&format!(
            "rpki {{\n  mode sidecar;\n  sidecar {{ refresh 300; }}\n}}\n{BASE}"
        ));
        for other in [&b, &moved] {
            assert_ne!(a.rpki.sidecar.pos, other.rpki.sidecar.pos);
            assert!(ConfigDiff::between(&a, other).is_empty());
        }
    }

    #[test]
    fn the_sidecar_backoff_default_follows_the_mode() {
        let with = |block: &str| cfg(&format!("{BASE} {block}"));
        let external = with("rpki { mode external; cache 127.0.0.1; }");
        let sidecar = with("rpki { mode sidecar; }");
        assert_eq!(external.rpki.backoff_max, Duration::from_secs(600));
        assert_eq!(sidecar.rpki.backoff_max, Duration::from_secs(30));
        assert_eq!(external.rpki.backoff_min, sidecar.rpki.backoff_min);
        assert_eq!(
            ConfigDiff::between(&external, &sidecar).global,
            vec![GlobalChange::Rpki]
        );
        // A `backoff` written out applies in every mode.
        let written = with("rpki { mode sidecar; backoff 1 600; }");
        assert_eq!(written.rpki.backoff_max, Duration::from_secs(600));
        assert!(!sidecar.rpki.same_as(&written.rpki));
    }

    #[test]
    fn a_startup_change_is_not_an_rpki_client_change() {
        let with = |block: &str| cfg(&format!("{BASE} {block}"));
        for mode in [
            "mode external; cache 192.0.2.10;",
            "mode sidecar;",
            "mode disabled;",
        ] {
            let implied = with(&format!("rpki {{ {mode} }}"));
            let accept = with(&format!("rpki {{ {mode} startup accept; }}"));
            let hold = with(&format!("rpki {{ {mode} startup hold; }}"));
            // The default written out is no change at all.
            assert_eq!(implied.rpki, accept.rpki, "{mode}");
            assert!(ConfigDiff::between(&implied, &accept).is_empty(), "{mode}");
            // The client keeps its sessions and its VRPs; the routes not
            // validated yet are held or used, and no neighbor is touched.
            for (a, b) in [(&accept, &hold), (&hold, &accept)] {
                assert!(a.rpki.same_as(&b.rpki), "{mode}");
                let d = ConfigDiff::between(a, b);
                assert_eq!(d.global, vec![GlobalChange::RpkiStartup], "{mode}");
                assert_eq!(d.unchanged, vec![addr("192.0.2.2"), addr("192.0.2.3")]);
            }
        }
        // With the other changes of the block, each is named.
        let a = with("rpki { mode external; cache 192.0.2.10; }");
        let b = with("rpki { mode external; enforcement off; startup hold; cache 192.0.2.11; }");
        assert_eq!(
            ConfigDiff::between(&a, &b).global,
            vec![
                GlobalChange::Rpki,
                GlobalChange::RpkiEnforcement,
                GlobalChange::RpkiStartup
            ]
        );
    }

    #[test]
    fn a_keepalive_change_is_not_an_rpki_client_change() {
        let with = |block: &str| cfg(&format!("{BASE} {block}"));
        for mode in [
            "mode external; cache 192.0.2.10;",
            "mode sidecar;",
            "mode disabled;",
        ] {
            let implied = with(&format!("rpki {{ {mode} }}"));
            let written = with(&format!(
                "rpki {{ {mode} tcp-keepalive count 6 interval 10 idle 60; }}"
            ));
            let partly = with(&format!("rpki {{ {mode} tcp-keepalive idle 60; }}"));
            // The defaults written out, whole or in part, are no change.
            assert_eq!(implied.rpki, written.rpki, "{mode}");
            assert!(ConfigDiff::between(&implied, &written).is_empty(), "{mode}");
            assert!(ConfigDiff::between(&implied, &partly).is_empty(), "{mode}");
            // Any one value is one, which keeps the client and touches no
            // neighbor.
            for other in ["idle 61", "interval 5", "count 3"] {
                let changed = with(&format!("rpki {{ {mode} tcp-keepalive {other}; }}"));
                for (a, b) in [(&implied, &changed), (&changed, &implied)] {
                    assert!(a.rpki.same_as(&b.rpki), "{mode} {other}");
                    let d = ConfigDiff::between(a, b);
                    assert_eq!(d.global, vec![GlobalChange::RpkiKeepalive], "{mode}");
                    assert_eq!(d.unchanged, vec![addr("192.0.2.2"), addr("192.0.2.3")]);
                }
            }
        }
        // With the other changes of the block, each is named.
        let a = with("rpki { mode external; cache 192.0.2.10; }");
        let b = with(
            "rpki { mode external; enforcement off; startup hold; cache 192.0.2.11;
             tcp-keepalive count 3; }",
        );
        assert_eq!(
            ConfigDiff::between(&a, &b).global,
            vec![
                GlobalChange::Rpki,
                GlobalChange::RpkiEnforcement,
                GlobalChange::RpkiStartup,
                GlobalChange::RpkiKeepalive
            ]
        );
    }

    #[test]
    fn writing_the_default_enforcement_is_no_change() {
        let with = |block: &str| cfg(&format!("{BASE} {block}"));
        let implied = with("rpki { mode external; cache 192.0.2.10; }");
        let written = with("rpki { mode external; enforcement drop-invalid; cache 192.0.2.10; }");
        assert_eq!(
            implied.rpki.enforcement,
            crate::ast::Rpki::DEFAULT_ENFORCEMENT
        );
        assert_eq!(implied.rpki, written.rpki);
        assert!(ConfigDiff::between(&implied, &written).is_empty());
        // No block at all has the default too, and `mode disabled` with it
        // written out is the same.
        let none = cfg(BASE);
        let disabled = with("rpki { mode disabled; enforcement drop-invalid; }");
        assert_eq!(none.rpki, disabled.rpki);
        assert!(ConfigDiff::between(&none, &disabled).is_empty());
        // Another mode written there is an enforcement change, which a
        // state import policy sets can feel, and still no client change.
        let off = with("rpki { mode disabled; enforcement off; }");
        assert_eq!(
            ConfigDiff::between(&none, &off).global,
            vec![GlobalChange::RpkiEnforcement]
        );
        assert_eq!(
            ConfigDiff::between(&off, &implied).global,
            vec![GlobalChange::Rpki, GlobalChange::RpkiEnforcement]
        );
    }
}
