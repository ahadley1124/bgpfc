//! Give the generic statements meaning: keywords, argument counts, value
//! syntax, required and duplicate statements. Everything that needs only
//! one statement is checked here; cross-references between items are
//! [`validate`](crate::validate)'s job.
//!
//! Implements: RFC 4271 §4.2 (Hold Time 0 or ≥ 3; non-zero BGP
//! Identifier), §9.2.1.1 and §10 (`advertisement-interval`, the
//! `MinRouteAdvertisementIntervalTimer`), §10 (defaults); RFC 7607 §2 (AS 0
//! is never configurable); RFC 9687 §4.4 (`send-hold-time`); RFC 8950 §4
//! (`extended-next-hop`); RFC 4486 §4 (`restart-limit`); RFC 4271 §6.7
//! (`maximum-prefix`); RFC 7911 §4, §5 (`add-path`); RFC 8210 §6 (`max-expire`
//! within the Expire
//! Interval's range; `backoff` within the Retry Interval's), §7
//! (`version`), §9 (port 323; the sidecar's RTR on loopback only), §10
//! (`cache` and its `preference`); RFC 1123 §2.1 (cache host names); RFC
//! 6811 §2 and §5 (`enforcement`: what the validation state does,
//! configured; `startup`: routes held until the first data only when
//! configured), §3 (`match rpki`, `set rpki`). Issues #70-#72: the
//! `sidecar` block of `rpki`, within the bounds of `bgpfc-sidecar`. The
//! `netns` statement, a name as iproute2 takes one or an absolute path
//! ([`netns_path`](crate::netns_path)). RFC 9234 §4 (`role`,
//! `role-strict`).

mod auth;
mod bfd;
mod bgpsec;
mod bmp;
mod convergence;
mod dynamic;
mod flowspec;
mod igp;
mod isis;
mod limits;
mod local;
mod mpls;
mod mrt;
mod policy;
mod template;
mod vrf;

use std::net::{IpAddr, SocketAddr};
use std::num::{NonZeroU8, NonZeroU16};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use bgpfc_rpki::{AspaMode, Enforcement, Startup};
use bgpfc_wire::capability::LongLivedFamily;
use bgpfc_wire::nlri::Codec;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::role::{LocalRole, Role};
use bgpfc_wire::scope;
use bgpfc_wire::types::{AddressFamily, Afi, Asn, ClusterId, HoldTime, RestartTime, RouterId};

use crate::ast::{
    AddPathSend, Authentication, Bfd, CommunitySet, Confederation, Config, Control,
    DEFAULT_REFRESH_STALE_TIME, DEFAULT_RESTART_LIMIT, DEFAULT_RESTART_TIME, DEFAULT_STALE_TIME,
    Damping, DynamicNeighbors, EnhancedRefresh, Fib, FibMode, GracefulRestart, Http, Multipath,
    Neighbor, NextHopSelf, OrfPrefix, Policy, PrefixList, Rpki, RpkiCache, RpkiKeepalive, RpkiMode,
    RpkiSidecar, SendHoldTime, label,
};
use crate::ast::{Also, IgpCost, LimitOn, LocalAs, MOST_THREADS, MaximumPrefix, Mpls, Srv6};
use crate::community::CommunityKind;
use crate::error::{ConfigError, Pos};
use crate::parser::{Arg, Statement};
pub(crate) use igp::lower_igp;
use template::Template;

/// Build a [`Config`] from top-level statements. On any error, `None` and
/// at least one error.
pub(crate) fn lower(statements: &[Statement]) -> Result<Config, Vec<ConfigError>> {
    let mut l = Lowerer::new();
    let mut cfg = l.file(statements);
    if let Some(cfg) = &mut cfg {
        l.within_vrf(statements, cfg);
        l.with_labels(cfg);
        l.with_signed_paths(cfg);
    }
    if l.errors.is_empty() {
        // invariant: `file` only returns `None` after pushing an error.
        cfg.ok_or_else(Vec::new)
    } else {
        Err(l.errors)
    }
}

/// The families of `all` whose routes may have an IPv6 next hop though they are IPv4's: RFC
/// 8950 §4 has unicast, labeled unicast and those of VPNs. IPv4 unicast, which validation
/// then misses, if there is none.
fn over_ipv6(all: Option<&[AddressFamily]>) -> Vec<AddressFamily> {
    let has = |f: &&AddressFamily| {
        let one_prefix = matches!(Codec::of(**f), Some(Codec::Labeled { .. }));
        f.afi == Afi::Ipv4 && (f.is_unicast() || one_prefix)
    };
    let of: Vec<_> = all
        .unwrap_or_default()
        .iter()
        .filter(has)
        .copied()
        .collect();
    if of.is_empty() {
        vec![AddressFamily::IPV4_UNICAST]
    } else {
        of
    }
}

struct Lowerer {
    errors: Vec<ConfigError>,
    warnings: Vec<ConfigError>,
    /// Where the first `aspa` statement is.
    aspa_pos: Option<Pos>,
}

/// One optional statement that may appear at most once.
struct Once<T> {
    value: Option<T>,
    /// Whether the statement appeared at all, valid or not, so that a
    /// bad value is not also reported as a missing statement.
    seen: bool,
    keyword: &'static str,
}

impl<T> Once<T> {
    fn new(keyword: &'static str) -> Self {
        Once {
            value: None,
            seen: false,
            keyword,
        }
    }

    fn set(&mut self, l: &mut Lowerer, pos: Pos, value: Option<T>) {
        if self.seen {
            l.err(pos, format!("`{}` is given more than once", self.keyword));
            return;
        }
        self.seen = true;
        self.value = value;
    }

    /// [`Once::set`] with what `read` makes of the statement.
    fn read(
        &mut self,
        l: &mut Lowerer,
        s: &Statement,
        read: impl FnOnce(&mut Lowerer, &Statement) -> Option<T>,
    ) {
        let value = read(l, s);
        self.set(l, s.pos, value);
    }
}

/// Where errors about the file as a whole point.
const FILE_START: Pos = Pos { line: 1, col: 1 };

/// The global statements that say how this router reflects and shares
/// routes, as they are read.
struct RoutingBuilder {
    cluster_id: Once<ClusterId>,
    client_to_client: Once<bool>,
    maximum_paths: Once<Multipath>,
    multipath_relax: Once<bool>,
    igp_cost: Once<IgpCost>,
    via_default: Once<bool>,
    threads: Once<NonZeroU16>,
    route_times: Once<bool>,
    confederation: Once<Confederation>,
    mpls: Once<Mpls>,
    srv6: Once<Srv6>,
    bgpsec: Once<PathBuf>,
}

impl RoutingBuilder {
    /// The statements that are its.
    const HAS: [&str; 12] = [
        "bgpsec",
        "cluster-id",
        "client-to-client-reflection",
        "maximum-paths",
        "igp-cost",
        "resolve-via-default",
        "confederation",
        "mpls",
        "multipath-relax",
        "route-times",
        "srv6",
        "threads",
    ];

    fn new() -> RoutingBuilder {
        RoutingBuilder {
            cluster_id: Once::new("cluster-id"),
            client_to_client: Once::new("client-to-client-reflection"),
            maximum_paths: Once::new("maximum-paths"),
            multipath_relax: Once::new("multipath-relax"),
            igp_cost: Once::new("igp-cost"),
            via_default: Once::new("resolve-via-default"),
            threads: Once::new("threads"),
            route_times: Once::new("route-times"),
            confederation: Once::new("confederation"),
            mpls: Once::new("mpls"),
            srv6: Once::new("srv6"),
            bgpsec: Once::new("bgpsec"),
        }
    }

    fn statement(&mut self, l: &mut Lowerer, s: &Statement) {
        match s.keyword.as_str() {
            "cluster-id" => {
                let v = l.cluster_id(s);
                self.cluster_id.set(l, s.pos, v);
            }
            "client-to-client-reflection" => {
                let v = l.yes_no(s);
                self.client_to_client.set(l, s.pos, v);
            }
            "maximum-paths" => {
                let v = l.maximum_paths(s);
                self.maximum_paths.set(l, s.pos, v);
            }
            "igp-cost" => self.igp_cost.read(l, s, Lowerer::igp_cost),
            "resolve-via-default" => self.via_default.read(l, s, Lowerer::yes_no),
            "threads" => self.threads.read(l, s, Lowerer::threads),
            "route-times" => self.route_times.read(l, s, Lowerer::yes_no),
            "confederation" => self.confederation.read(l, s, Lowerer::confederation),
            "mpls" => self.mpls.read(l, s, Lowerer::mpls),
            "srv6" => self.srv6.read(l, s, Lowerer::srv6),
            "bgpsec" => self.bgpsec.read(l, s, Lowerer::bgpsec),
            _ => {
                let v = l.yes_no(s);
                self.multipath_relax.set(l, s.pos, v);
            }
        }
    }

    fn multipath(&self) -> Multipath {
        Multipath {
            relax: self.multipath_relax.value.unwrap_or(false),
            ..self.maximum_paths.value.unwrap_or_default()
        }
    }
}

/// `graceful-restart`: whether the neighbor takes part in Graceful Restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Restarts {
    /// In both roles.
    Yes,
    /// Its routes are kept while it restarts, and it is not asked to keep ours.
    Aware,
    No,
}

/// The blocks that policies are made of.
#[derive(Default)]
struct Named {
    prefix_lists: Vec<PrefixList>,
    community_sets: Vec<CommunitySet>,
    policies: Vec<Policy>,
}

impl Lowerer {
    fn new() -> Lowerer {
        Lowerer {
            errors: Vec::new(),
            warnings: Vec::new(),
            aspa_pos: None,
        }
    }

    fn err(&mut self, pos: Pos, message: impl Into<String>) {
        self.errors.push(ConfigError::new(pos, message));
    }

    /// Exactly `n` arguments and no block; the arguments on success.
    fn args<'s>(&mut self, s: &'s Statement, n: usize) -> Option<&'s [Arg]> {
        if s.block.is_some() {
            self.err(s.pos, format!("`{}` does not take a block", s.keyword));
            return None;
        }
        if s.args.len() != n {
            let what = match n {
                0 => "no arguments".to_owned(),
                1 => "one argument".to_owned(),
                n => format!("{n} arguments"),
            };
            self.err(
                s.pos,
                format!("`{}` takes {what}, found {}", s.keyword, s.args.len()),
            );
            return None;
        }
        Some(&s.args)
    }

    /// Exactly one argument, as text.
    fn arg<'s>(&mut self, s: &'s Statement) -> Option<&'s Arg> {
        self.args(s, 1).map(|a| &a[0])
    }

    /// A block, with `n` arguments before it.
    fn block<'s>(&mut self, s: &'s Statement, n: usize) -> Option<&'s [Statement]> {
        let Some(block) = &s.block else {
            self.err(s.pos, format!("`{}` needs a `{{ ... }}` block", s.keyword));
            return None;
        };
        if s.args.len() != n {
            self.err(
                s.pos,
                format!(
                    "`{}` takes {n} argument{} before its block, found {}",
                    s.keyword,
                    if n == 1 { "" } else { "s" },
                    s.args.len()
                ),
            );
            return None;
        }
        Some(block)
    }

    fn parse<T: FromStr>(&mut self, a: &Arg, what: &str) -> Option<T> {
        let v = a.value.parse().ok();
        if v.is_none() {
            self.err(a.pos, format!("`{}` is not {what}", a.value));
        }
        v
    }

    fn parse_arg<T: FromStr>(&mut self, s: &Statement, what: &str) -> Option<T> {
        let a = self.arg(s)?;
        self.parse(a, what)
    }

    /// RFC 7607 §2: AS 0 is never valid in configuration.
    fn asn(&mut self, a: &Arg) -> Option<Asn> {
        let n: u32 = self.parse(a, "an AS number")?;
        if n == 0 {
            self.err(a.pos, "AS 0 is reserved (RFC 7607)");
            return None;
        }
        Some(Asn(n))
    }

    /// `local-as ASN [no-prepend] [replace-as]` of a neighbor (RFC 7705
    /// §3.3).
    fn local_as(&mut self, t: &Statement) -> Option<LocalAs> {
        let ([asn, options @ ..], None) = (&t.args[..], &t.block) else {
            self.err(
                t.pos,
                "`local-as` takes an AS number, `no-prepend` and `replace-as`",
            );
            return None;
        };
        let asn = self.speaker_asn(asn);
        let mut found = LocalAs {
            asn: asn?,
            no_prepend: false,
            replace: false,
        };
        for o in options {
            let option = match o.value.as_str() {
                "no-prepend" => &mut found.no_prepend,
                "replace-as" => &mut found.replace,
                other => {
                    let message = format!("`{other}` is not `no-prepend` or `replace-as`");
                    self.err(o.pos, message);
                    return None;
                }
            };
            *option = true;
        }
        Some(found)
    }

    /// The AS of a speaker, ours or a neighbor's. RFC 6793 §9 reserves
    /// `AS_TRANS`: it stands for an AS that does not fit two octets, and is
    /// nobody's own.
    /// `confederation { identifier ASN; members ASN...; }` (RFC 5065).
    fn confederation(&mut self, s: &Statement) -> Option<Confederation> {
        let mut identifier = Once::new("identifier");
        let mut members = Vec::new();
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "identifier" => {
                    let v = self.arg(t).and_then(|a| self.speaker_asn(a));
                    identifier.set(self, t.pos, v);
                }
                "members" if t.args.is_empty() || t.block.is_some() => {
                    self.err(t.pos, "`members` takes one AS number or more");
                }
                "members" => members.extend(t.args.iter().filter_map(|a| self.speaker_asn(a))),
                _ => self.unknown(t, "a `confederation`"),
            }
        }
        if !identifier.seen {
            self.err(s.pos, "`confederation` needs an `identifier`");
        }
        members.sort_unstable();
        members.dedup();
        Some(Confederation {
            identifier: identifier.value?,
            members,
        })
    }

    /// What BIRD's commands can call a neighbor.
    fn protocol_name(&mut self, a: &Arg) -> Option<String> {
        let first = |c: char| c.is_ascii_alphabetic() || c == '_';
        let good = a.value.starts_with(first)
            && (a.value.chars()).all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        // It stands for all of them.
        if !good || a.value == "all" {
            self.err(
                a.pos,
                format!(
                    "`{}` cannot be the name of a neighbor: letters, digits, `_`, `-` and `.`, \
                     with a letter first, and not `all`",
                    a.value
                ),
            );
            return None;
        }
        Some(a.value.clone())
    }

    fn speaker_asn(&mut self, a: &Arg) -> Option<Asn> {
        let asn = self.asn(a)?;
        if asn == Asn::TRANS {
            self.err(
                a.pos,
                "AS 23456 is AS_TRANS, which no speaker has (RFC 6793 §9)",
            );
            return None;
        }
        // RFC 7300 §4 reserves the last AS number of the two-octet and of
        // the four-octet range; §5 lets an implementation warn of them.
        if matches!(asn, Asn(65_535 | 4_294_967_295)) {
            self.warnings.push(ConfigError::new(
                a.pos,
                format!(
                    "AS {} is reserved and must not be advertised to the Internet (RFC 7300 §4)",
                    asn.0
                ),
            ));
        }
        Some(asn)
    }

    fn secs(&mut self, s: &Statement) -> Option<Duration> {
        let a = self.arg(s)?;
        let n: u32 = self.parse(a, "a number of seconds")?;
        Some(Duration::from_secs(u64::from(n)))
    }

    fn yes_no(&mut self, s: &Statement) -> Option<bool> {
        let a = self.arg(s)?;
        match a.value.as_str() {
            "yes" | "on" | "true" => Some(true),
            "no" | "off" | "false" => Some(false),
            _ => {
                self.err(a.pos, format!("`{}` is not `yes` or `no`", a.value));
                None
            }
        }
    }

    /// `next-hop-self yes | no | ebgp | ibgp`.
    fn next_hop_self(&mut self, s: &Statement) -> Option<NextHopSelf> {
        let a = self.arg(s)?;
        Some(match a.value.as_str() {
            "yes" | "on" | "true" => NextHopSelf::Yes,
            "no" | "off" | "false" => NextHopSelf::No,
            "ebgp" => NextHopSelf::External,
            "ibgp" => NextHopSelf::Internal,
            other => {
                let text = format!("`{other}` is not `yes`, `no`, `ebgp` or `ibgp`");
                self.err(a.pos, text);
                return None;
            }
        })
    }

    fn unknown(&mut self, s: &Statement, context: &str) {
        self.err(
            s.pos,
            format!("unknown statement `{}` in {context}", s.keyword),
        );
    }

    /// A `prefix-list`, `policy` or `community-set` block, added to those of
    /// its kind. It is an error for it to have the name of an earlier one.
    fn named(&mut self, s: &Statement, all: &mut Named) {
        let (name, twice) = if s.keyword == "policy" {
            let Some(p) = self.policy(s) else { return };
            let twice = all.policies.iter().any(|q| q.name == p.name);
            all.policies.push(p.clone());
            (p.name, twice)
        } else if let Some(kind) = CommunityKind::of(&s.keyword) {
            let Some(p) = self.community_set(s, kind) else {
                return;
            };
            let same = |q: &CommunitySet| q.kind == kind && q.name == p.name;
            let twice = all.community_sets.iter().any(same);
            all.community_sets.push(p.clone());
            (p.name, twice)
        } else {
            let Some(p) = self.prefix_list(s) else { return };
            let twice = all.prefix_lists.iter().any(|q| q.name == p.name);
            all.prefix_lists.push(p.clone());
            (p.name, twice)
        };
        if twice {
            self.err(s.pos, format!("{} `{name}` is defined twice", s.keyword));
        }
    }

    /// Statements that no file can be without, and whether each was there.
    fn required(&mut self, statements: [(bool, &str); 2]) {
        for (_, name) in statements.iter().filter(|(seen, _)| !seen) {
            self.err(FILE_START, format!("`{name}` is required"));
        }
    }

    fn file(&mut self, statements: &[Statement]) -> Option<Config> {
        let mut router_id = Once::new("router-id");
        let mut local_as = Once::new("local-as");
        let mut routing = RoutingBuilder::new();
        let mut log_level = Once::new("log");
        let mut fib = Once::new("fib");
        let mut control = Once::new("control");
        let mut rpki = Once::new("rpki");
        let mut convergence = Once::new("convergence");
        let mut flowspec = Once::new("flowspec");
        let mut mrt = Once::new("mrt");
        let mut bmp_stations = Vec::new();
        let mut netns = Once::new("netns");
        let mut vrf = Once::new("vrf");
        let mut originate = Once::new("originate");
        let mut redistribute = Once::new("redistribute");
        let mut aggregates = Vec::new();
        let mut listen = Vec::new();
        let mut named = Named::default();
        let mut ao_chains = Vec::new();
        let mut neighbors = Vec::new();
        let mut dynamic: Vec<DynamicNeighbors> = Vec::new();
        let templates = self.templates(statements);
        for s in statements {
            match s.keyword.as_str() {
                "router-id" => router_id.read(self, s, Self::router_id),
                "local-as" => local_as.read(self, s, Self::own_as),
                k if RoutingBuilder::HAS.contains(&k) => routing.statement(self, s),
                "log" => log_level.read(self, s, Self::log),
                "listen" => listen.extend(self.listen(s)),
                "fib" => fib.read(self, s, Self::fib),
                "control" => control.read(self, s, Self::control),
                "rpki" => rpki.read(self, s, Self::rpki),
                "convergence" => convergence.read(self, s, Self::convergence),
                "flowspec" => flowspec.read(self, s, Self::flowspec),
                "mrt" => mrt.read(self, s, Self::mrt),
                "bmp-station" => self.bmp_station(s, &mut bmp_stations),
                "netns" => netns.read(self, s, Self::netns),
                "vrf" => vrf.read(self, s, Self::vrf),
                "originate" => originate.read(self, s, Self::originate),
                "redistribute" => redistribute.read(self, s, Self::redistribute),
                "aggregate" => self.aggregate(s, &mut aggregates),
                "prefix-list"
                | "policy"
                | "community-set"
                | "ext-community-set"
                | "large-community-set" => self.named(s, &mut named),
                "tcp-ao" => ao_chains.extend(self.ao_chain(s)),
                "template" => {} // read above
                "neighbor" => neighbors.extend(self.neighbor(s, &templates)),
                "dynamic-neighbors" => dynamic.extend(self.dynamic(s, &templates)),
                _ => self.unknown(s, "the file"),
            }
        }
        self.required([(router_id.seen, "router-id"), (local_as.seen, "local-as")]);
        if listen.is_empty() {
            listen.push(SocketAddr::from(([0u16; 8], 179)));
        }
        if let Some(rpki) = &rpki.value {
            let roles = (neighbors.iter().chain(dynamic.iter().map(|d| &d.neighbor)))
                .any(|n: &Neighbor| n.role.is_some());
            self.warn_aspa_without_roles(rpki, roles);
        }
        Some(Config {
            bird: None,
            router_id: router_id.value?,
            local_as: local_as.value?,
            confederation: routing.confederation.value.take(),
            cluster_id: routing.cluster_id.value,
            client_to_client: routing.client_to_client.value.unwrap_or(true),
            multipath: routing.multipath(),
            mpls: routing.mpls.value,
            srv6: routing.srv6.value.take(),
            signing_key: routing.bgpsec.value.take(),
            igp_cost: routing.igp_cost.value.unwrap_or_default(),
            resolve_via_default: routing.via_default.value.unwrap_or(true),
            threads: routing.threads.value,
            route_times: routing.route_times.value.unwrap_or(false),
            originate: originate.value,
            redistribute: redistribute.value,
            aggregates,
            log_level: log_level.value.unwrap_or(bgpfc_log::Level::Info),
            logs: Vec::new(),
            listen,
            fib: fib.value.unwrap_or_default(),
            control: control.value.unwrap_or_default(),
            rpki: rpki.value.unwrap_or_else(Rpki::implicit),
            convergence: convergence.value.unwrap_or_default(),
            flowspec: flowspec.value.unwrap_or_default(),
            mrt: mrt.value.unwrap_or_default(),
            bmp_stations,
            netns: netns.value,
            vrf: vrf.value,
            prefix_lists: named.prefix_lists,
            community_sets: named.community_sets,
            policies: named.policies,
            ao_chains,
            neighbors,
            dynamic,
            warnings: std::mem::take(&mut self.warnings),
        })
    }

    /// `igp-cost connected|kernel-metric|off`.
    fn igp_cost(&mut self, s: &Statement) -> Option<IgpCost> {
        let a = self.arg(s)?;
        match a.value.as_str() {
            "off" => Some(IgpCost::Off),
            "connected" => Some(IgpCost::Learned),
            "kernel-metric" => Some(IgpCost::KernelMetric),
            other => {
                let text = format!("`{other}` is not `connected`, `kernel-metric` or `off`");
                self.err(a.pos, text);
                None
            }
        }
    }

    /// `local-as ASN`.
    fn own_as(&mut self, s: &Statement) -> Option<Asn> {
        let a = self.arg(s)?;
        self.speaker_asn(a)
    }

    /// `graceful-restart yes|aware|no`.
    fn restarts(&mut self, s: &Statement) -> Option<Restarts> {
        let a = self.arg(s)?;
        match a.value.as_str() {
            "yes" => Some(Restarts::Yes),
            "aware" => Some(Restarts::Aware),
            "no" => Some(Restarts::No),
            other => {
                self.err(a.pos, format!("`{other}` is not `yes`, `aware` or `no`"));
                None
            }
        }
    }

    /// `threads N`.
    fn threads(&mut self, s: &Statement) -> Option<NonZeroU16> {
        let a = self.arg(s)?;
        self.number(a, NonZeroU16::MIN..=MOST_THREADS)
    }

    /// `maximum-paths [external N] [internal N]`, at least one of them.
    fn maximum_paths(&mut self, s: &Statement) -> Option<Multipath> {
        if s.block.is_some() {
            self.err(s.pos, "`maximum-paths` does not take a block");
            return None;
        }
        if s.args.is_empty() {
            self.err(
                s.pos,
                "`maximum-paths` needs at least one of `external N` and `internal N`",
            );
            return None;
        }
        let (mut external, mut internal) = (None, None);
        let mut rest = s.args.iter();
        while let Some(kw) = rest.next() {
            let limit = match kw.value.as_str() {
                "external" => &mut external,
                "internal" => &mut internal,
                other => {
                    let text = format!("expected `external` or `internal`, found `{other}`");
                    self.err(kw.pos, text);
                    return None;
                }
            };
            let Some(value) = rest.next() else {
                self.err(kw.pos, format!("`{}` needs a number of paths", kw.value));
                return None;
            };
            if limit.is_some() {
                self.err(kw.pos, format!("`{}` is given more than once", kw.value));
                return None;
            }
            let n: u8 = self.parse(value, "a number of paths")?;
            if !(1..=Multipath::MAX).contains(&n) {
                let text = format!("the number of paths must be from 1 to {}", Multipath::MAX);
                self.err(value.pos, text);
                return None;
            }
            *limit = Some(n);
        }
        let d = Multipath::default();
        Some(Multipath {
            external: external.unwrap_or(d.external),
            internal: internal.unwrap_or(d.internal),
            ..d
        })
    }

    fn netns(&mut self, s: &Statement) -> Option<std::path::PathBuf> {
        let a = self.arg(s)?;
        crate::netns_path(&a.value)
            .map_err(|e| self.err(a.pos, format!("`netns` {e}")))
            .ok()
    }

    /// `router-id` and `cluster-id`: four octets written as an IPv4
    /// address, not all zero (RFC 4271 §4.2, §6.2).
    fn router_id(&mut self, s: &Statement) -> Option<RouterId> {
        let a = self.arg(s)?;
        let ip: std::net::Ipv4Addr = self.parse(a, "an IPv4 address")?;
        let id = RouterId::new(u32::from(ip));
        if id.is_none() {
            self.err(a.pos, format!("{} must not be 0.0.0.0", s.keyword));
        }
        id
    }

    /// `cluster-id`: "a 4-byte `CLUSTER_ID`" (RFC 4456 §7), by default a BGP
    /// Identifier and held to the same form.
    fn cluster_id(&mut self, s: &Statement) -> Option<ClusterId> {
        self.router_id(s).map(ClusterId::from)
    }

    fn log(&mut self, s: &Statement) -> Option<bgpfc_log::Level> {
        let mut level = Once::new("level");
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "level" => {
                    let v = self.arg(t).and_then(|a| {
                        let l = bgpfc_log::Level::parse(&a.value);
                        if l.is_none() {
                            self.err(
                                a.pos,
                                format!(
                                    "`{}` is not a log level (error, warn, info, debug, trace)",
                                    a.value
                                ),
                            );
                        }
                        l
                    });
                    level.set(self, t.pos, v);
                }
                _ => self.unknown(t, "`log`"),
            }
        }
        Some(level.value.unwrap_or(bgpfc_log::Level::Info))
    }

    fn listen(&mut self, s: &Statement) -> Option<SocketAddr> {
        let mut address = Once::new("address");
        let mut port = Once::new("port");
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "address" => {
                    let v = self.parse_arg::<IpAddr>(t, "an IP address");
                    address.set(self, t.pos, v);
                }
                "port" => {
                    let v = self.parse_arg::<u16>(t, "a port number");
                    port.set(self, t.pos, v);
                }
                _ => self.unknown(t, "`listen`"),
            }
        }
        if !address.seen {
            self.err(s.pos, "`listen` needs an `address`");
        }
        let address = address.value?;
        Some(SocketAddr::new(address, port.value.unwrap_or(179)))
    }

    fn fib(&mut self, s: &Statement) -> Option<Fib> {
        let mut fib = Fib::default();
        let mut mode = Once::new("mode");
        let mut table = Once::new("table");
        let mut protocol = Once::new("protocol");
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "mode" => {
                    let v = self.arg(t).and_then(|a| match a.value.as_str() {
                        "dry-run" => Some(FibMode::DryRun),
                        "install" => Some(FibMode::Install),
                        _ => {
                            self.err(
                                a.pos,
                                format!("`{}` is not `dry-run` or `install`", a.value),
                            );
                            None
                        }
                    });
                    mode.set(self, t.pos, v);
                }
                "table" => table.read(self, t, Lowerer::fib_table),
                "protocol" => {
                    let v = self.parse_arg::<u8>(t, "a protocol number (0-255)");
                    protocol.set(self, t.pos, v);
                }
                _ => self.unknown(t, "`fib`"),
            }
        }
        if let Some(m) = mode.value {
            fib.mode = m;
        }
        if let Some(t) = table.value {
            fib.table = t;
        }
        if let Some(p) = protocol.value {
            fib.protocol = p;
        }
        Some(fib)
    }

    fn fib_table(&mut self, t: &Statement) -> Option<u32> {
        self.arg(t).and_then(|a| match a.value.as_str() {
            // <linux/rtnetlink.h> rt_class_t
            "main" => Some(254),
            "local" => Some(255),
            "default" => Some(253),
            _ => self.parse::<u32>(a, "a table name or number"),
        })
    }

    fn control(&mut self, s: &Statement) -> Option<Control> {
        let mut socket = Once::new("socket");
        let mut bird_socket = Once::new("bird-socket");
        let mut http = Once::new("http");
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "socket" => {
                    let v = self.arg(t).map(|a| PathBuf::from(&a.value));
                    socket.set(self, t.pos, v);
                }
                "bird-socket" => {
                    let v = self.arg(t).map(|a| PathBuf::from(&a.value));
                    bird_socket.set(self, t.pos, v);
                }
                "http" => {
                    let v = self.http(t);
                    http.set(self, t.pos, v);
                }
                _ => self.unknown(t, "`control`"),
            }
        }
        Some(Control {
            socket: socket.value,
            bird_socket: bird_socket.value,
            http: http.value,
        })
    }

    fn http(&mut self, s: &Statement) -> Option<Http> {
        let mut listen = Once::new("listen");
        let mut writes = Once::new("writes");
        let mut token_file = Once::new("token-file");
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "listen" => {
                    let v = self
                        .parse_arg::<SocketAddr>(t, "an `address:port`")
                        .filter(|a| {
                            // README, "Operate": the HTTP API has no TLS and
                            // no access control beyond the token, so it is
                            // loopback-only.
                            let ok = a.ip().is_loopback();
                            if !ok {
                                self.err(
                                    t.pos,
                                    format!("http listen address {a} is not a loopback address"),
                                );
                            }
                            ok
                        });
                    listen.set(self, t.pos, v);
                }
                "writes" => {
                    let v = self.yes_no(t);
                    writes.set(self, t.pos, v);
                }
                "token-file" => {
                    let v = self.arg(t).map(|a| PathBuf::from(&a.value));
                    token_file.set(self, t.pos, v);
                }
                _ => self.unknown(t, "`http`"),
            }
        }
        if !listen.seen {
            self.err(s.pos, "`http` needs a `listen` address");
        }
        let listen = listen.value?;
        Some(Http {
            listen,
            writes: writes.value.unwrap_or(false),
            token_file: token_file.value,
        })
    }

    /// RFC 8210 §7: version 1, or version 0 (RFC 6810);
    /// draft-ietf-sidrops-8210bis-32: version 2.
    fn rtr_version(&mut self, t: &Statement) -> Option<u8> {
        let a = self.arg(t)?;
        match a.value.as_str() {
            "0" => Some(0),
            "1" => Some(1),
            "2" => Some(2),
            _ => {
                self.err(
                    a.pos,
                    format!("`{}` is not an RTR protocol version (0, 1 or 2)", a.value),
                );
                None
            }
        }
    }

    /// Which way a path must run follows from what the neighbor is to us
    /// (draft-ietf-sidrops-aspa-verification-29 §5.4), which only its
    /// `role` says.
    fn warn_aspa_without_roles(&mut self, rpki: &Rpki, roles: bool) {
        if let Some(pos) = self.aspa_pos
            && rpki.mode != RpkiMode::Disabled
            && rpki.aspa.verifies()
            && !roles
        {
            self.warnings.push(ConfigError::new(
                pos,
                format!(
                    "`aspa {}` verifies the paths of neighbors with a `role`, and none has one",
                    rpki.aspa
                ),
            ));
        }
    }

    fn rpki(&mut self, s: &Statement) -> Option<Rpki> {
        let mut b = RpkiBuilder::new();
        for t in self.block(s, 0)? {
            b.statement(self, t);
        }
        b.finish(self, s.pos)
    }

    /// `sidecar { ... }` in `rpki`.
    fn sidecar(&mut self, s: &Statement) -> Option<RpkiSidecar> {
        let mut b = SidecarBuilder::new();
        for t in self.block(s, 0)? {
            b.statement(self, t);
        }
        Some(b.finish(s.pos))
    }

    /// One argument, an absolute path; `why` follows the error otherwise.
    fn absolute_path(&mut self, s: &Statement, why: &str) -> Option<PathBuf> {
        let a = self.arg(s)?;
        if !Path::new(&a.value).is_absolute() {
            self.err(
                a.pos,
                format!(
                    "`{}` needs an absolute path, found `{}`{why}",
                    s.keyword, a.value
                ),
            );
            return None;
        }
        Some(PathBuf::from(&a.value))
    }

    /// At least one argument, and no block: the arguments as written.
    fn words(&mut self, s: &Statement, what: &str) -> Option<Vec<String>> {
        if s.block.is_some() {
            self.err(s.pos, format!("`{}` does not take a block", s.keyword));
            return None;
        }
        if s.args.is_empty() {
            self.err(s.pos, format!("`{}` needs at least one {what}", s.keyword));
            return None;
        }
        Some(s.args.iter().map(|a| a.value.clone()).collect())
    }

    /// A number of seconds from 1 to `max`; `why` follows the error
    /// otherwise.
    fn secs_up_to(&mut self, s: &Statement, max: Duration, why: &str) -> Option<Duration> {
        let d = self.secs(s)?;
        if d.is_zero() || d > max {
            self.err(
                s.args[0].pos,
                format!(
                    "{} must be between 1 and {} seconds{why}",
                    s.keyword,
                    max.as_secs()
                ),
            );
            return None;
        }
        Some(d)
    }

    /// `rtr-listen ADDR [port N]`: where the sidecar serves RTR.
    fn rtr_listen(&mut self, s: &Statement) -> Option<SocketAddr> {
        if s.block.is_some() {
            self.err(s.pos, "`rtr-listen` does not take a block");
            return None;
        }
        let (addr, port) = match &s.args[..] {
            [addr] => (addr, None),
            [addr, kw, port] if kw.value == "port" => (addr, Some(port)),
            [_, kw, _] => {
                self.err(kw.pos, format!("expected `port`, found `{}`", kw.value));
                return None;
            }
            args => {
                self.err(
                    s.pos,
                    format!(
                        "`rtr-listen` takes an address and optionally `port N`, found {} \
                         arguments",
                        args.len()
                    ),
                );
                return None;
            }
        };
        let ip = self.parse::<IpAddr>(addr, "an IP address").filter(|ip| {
            // Issue #71, RFC 8210 §9: the sidecar's unprotected RTR never
            // leaves the host. `Ipv6Addr::is_loopback` holds for `::1`
            // alone, so `::ffff:127.0.0.1` is refused, as `bgpfc-sidecar`
            // refuses it.
            let ok = ip.is_loopback();
            if !ok {
                let mapped = matches!(ip, IpAddr::V6(v6)
                    if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()));
                self.err(
                    addr.pos,
                    format!(
                        "rtr-listen address {ip} is not a loopback address: the sidecar serves \
                         RTR on loopback only (issue #71){}",
                        if mapped {
                            "; write it as 127.0.0.1"
                        } else {
                            ""
                        }
                    ),
                );
            }
            ok
        });
        let port = match port {
            None => Some(RpkiSidecar::DEFAULT_RTR_LISTEN.port()),
            Some(p) => self
                .parse::<u16>(p, "a port number (0-65535)")
                .filter(|&n| {
                    // Routinator runs without capabilities (bgpfc-sidecar),
                    // so a privileged port fails at every start.
                    let ok = n == 0 || n >= RpkiSidecar::MIN_RTR_PORT;
                    if !ok {
                        self.err(
                            p.pos,
                            format!(
                                "rtr-listen port {n} is below {}: Routinator runs without \
                                 capabilities and cannot bind it; use 0, picked at start, or \
                                 {}-65535",
                                RpkiSidecar::MIN_RTR_PORT,
                                RpkiSidecar::MIN_RTR_PORT
                            ),
                        );
                    }
                    ok
                }),
        };
        Some(SocketAddr::new(ip?, port?))
    }

    /// `restart-backoff INITIAL CAP`, each within 1 s and
    /// [`RpkiSidecar::MAX_RESTART_BACKOFF`].
    fn restart_backoff(&mut self, s: &Statement) -> Option<(Duration, Duration)> {
        let [initial, cap] = self.args(s, 2)? else {
            return None;
        };
        let initial = self.restart_bound(initial);
        let cap = self.restart_bound(cap);
        let (initial, cap) = (initial?, cap?);
        if cap < initial {
            self.err(
                s.pos,
                format!(
                    "restart-backoff cap {}s is below its initial delay {}s",
                    cap.as_secs(),
                    initial.as_secs()
                ),
            );
            return None;
        }
        Some((initial, cap))
    }

    fn restart_bound(&mut self, a: &Arg) -> Option<Duration> {
        let n: u32 = self.parse(a, "a number of seconds")?;
        let d = Duration::from_secs(u64::from(n));
        if d.is_zero() || d > RpkiSidecar::MAX_RESTART_BACKOFF {
            self.err(
                a.pos,
                format!(
                    "a restart-backoff must be between 1 and {} seconds",
                    RpkiSidecar::MAX_RESTART_BACKOFF.as_secs()
                ),
            );
            return None;
        }
        Some(d)
    }

    /// `cache HOST [port N] [preference N]`.
    fn rpki_cache(&mut self, s: &Statement) -> Option<RpkiCache> {
        if s.block.is_some() {
            self.err(s.pos, "`cache` does not take a block");
            return None;
        }
        let Some(host) = s.args.first() else {
            self.err(s.pos, "`cache` needs an IP address or a host name");
            return None;
        };
        if !is_host(&host.value) {
            self.err(
                host.pos,
                format!("`{}` is not an IP address or a host name", host.value),
            );
            return None;
        }
        let mut port = None;
        let mut preference = None;
        let mut rest = s.args[1..].iter();
        while let Some(kw) = rest.next() {
            if !matches!(kw.value.as_str(), "port" | "preference") {
                self.err(
                    kw.pos,
                    format!("expected `port` or `preference`, found `{}`", kw.value),
                );
                return None;
            }
            let Some(value) = rest.next() else {
                self.err(kw.pos, format!("`{}` needs a value", kw.value));
                return None;
            };
            let slot_taken = if kw.value == "port" {
                port.is_some()
            } else {
                preference.is_some()
            };
            if slot_taken {
                self.err(kw.pos, format!("`{}` is given more than once", kw.value));
                return None;
            }
            if kw.value == "port" {
                let p = self
                    .parse::<u16>(value, "a port number (1-65535)")
                    .filter(|&p| {
                        if p == 0 {
                            self.err(value.pos, "`0` is not a port number (1-65535)");
                        }
                        p != 0
                    })?;
                port = Some(p);
            } else {
                preference = Some(self.parse::<u32>(value, "a preference (0-4294967295)")?);
            }
        }
        Some(RpkiCache {
            host: host.value.clone(),
            port: port.unwrap_or(Rpki::DEFAULT_PORT),
            preference: preference.unwrap_or(0),
            local: None,
            password: None,
        })
    }

    /// `tcp-keepalive [idle N] [interval N] [count N]`: each option at
    /// most once, in any order, and at least one; one not given keeps its
    /// default, as with the options of `cache`. Keywords rather than three
    /// numbers in a row, as `backoff` has two, so that the two times cannot
    /// be swapped unseen; named after the socket options they set
    /// (`TCP_KEEPIDLE`, `TCP_KEEPINTVL`, `TCP_KEEPCNT`, `tcp(7)`). The
    /// bounds are the kernel's, which would refuse anything else with
    /// `EINVAL` when bgpfcd sets them.
    fn tcp_keepalive(&mut self, s: &Statement) -> Option<RpkiKeepalive> {
        if s.block.is_some() {
            self.err(s.pos, "`tcp-keepalive` does not take a block");
            return None;
        }
        if s.args.is_empty() {
            self.err(
                s.pos,
                "`tcp-keepalive` needs at least one of `idle N`, `interval N` and `count N`",
            );
            return None;
        }
        let mut idle = None;
        let mut interval = None;
        let mut count = None;
        let mut rest = s.args.iter();
        while let Some(kw) = rest.next() {
            let given = match kw.value.as_str() {
                "idle" => idle.is_some(),
                "interval" => interval.is_some(),
                "count" => count.is_some(),
                other => {
                    self.err(
                        kw.pos,
                        format!("expected `idle`, `interval` or `count`, found `{other}`"),
                    );
                    return None;
                }
            };
            let Some(value) = rest.next() else {
                self.err(kw.pos, format!("`{}` needs a value", kw.value));
                return None;
            };
            if given {
                self.err(kw.pos, format!("`{}` is given more than once", kw.value));
                return None;
            }
            match kw.value.as_str() {
                "idle" => {
                    idle = Some(self.keepalive_secs(value, "idle", RpkiKeepalive::MAX_IDLE)?);
                }
                "interval" => {
                    interval = Some(self.keepalive_secs(
                        value,
                        "interval",
                        RpkiKeepalive::MAX_INTERVAL,
                    )?);
                }
                _ => {
                    let n: u32 = self.parse(value, "a number of probes")?;
                    if !(1..=RpkiKeepalive::MAX_COUNT).contains(&n) {
                        self.err(
                            value.pos,
                            format!(
                                "tcp-keepalive count must be between 1 and {} (the kernel's \
                                 MAX_TCP_KEEPCNT)",
                                RpkiKeepalive::MAX_COUNT
                            ),
                        );
                        return None;
                    }
                    count = Some(n);
                }
            }
        }
        let d = RpkiKeepalive::DEFAULT;
        Some(RpkiKeepalive {
            idle: idle.unwrap_or(d.idle),
            interval: interval.unwrap_or(d.interval),
            count: count.unwrap_or(d.count),
        })
    }

    /// The seconds of a `tcp-keepalive` time `what`, from 1 to `max`.
    fn keepalive_secs(&mut self, a: &Arg, what: &str, max: Duration) -> Option<Duration> {
        let n: u32 = self.parse(a, "a number of seconds")?;
        let d = Duration::from_secs(u64::from(n));
        if d.is_zero() || d > max {
            let constant = if what == "idle" {
                "MAX_TCP_KEEPIDLE"
            } else {
                "MAX_TCP_KEEPINTVL"
            };
            self.err(
                a.pos,
                format!(
                    "tcp-keepalive {what} must be between 1 and {} seconds (the kernel's \
                     {constant})",
                    max.as_secs()
                ),
            );
            return None;
        }
        Some(d)
    }

    /// `max-expire N` within the range RFC 8210 §6 gives the Expire
    /// Interval it caps.
    fn max_expire(&mut self, s: &Statement) -> Option<Duration> {
        let d = self.secs(s)?;
        if !(Rpki::MIN_EXPIRE..=Rpki::MAX_EXPIRE).contains(&d) {
            self.err(
                s.args[0].pos,
                format!(
                    "max-expire must be between {} and {} seconds (RFC 8210 §6)",
                    Rpki::MIN_EXPIRE.as_secs(),
                    Rpki::MAX_EXPIRE.as_secs()
                ),
            );
            return None;
        }
        Some(d)
    }

    /// A number of seconds, at least one.
    fn positive_secs(&mut self, s: &Statement) -> Option<Duration> {
        let d = self.secs(s)?;
        if d.is_zero() {
            self.err(
                s.args[0].pos,
                format!("{} must be at least 1 second", s.keyword),
            );
            return None;
        }
        Some(d)
    }

    /// `backoff MIN MAX`, each within 1 s and [`Rpki::MAX_BACKOFF`].
    fn backoff(&mut self, s: &Statement) -> Option<(Duration, Duration)> {
        let [min, max] = self.args(s, 2)? else {
            return None;
        };
        let min = self.backoff_bound(min);
        let max = self.backoff_bound(max);
        let (min, max) = (min?, max?);
        if max < min {
            self.err(
                s.pos,
                format!(
                    "backoff maximum {}s is below its minimum {}s",
                    max.as_secs(),
                    min.as_secs()
                ),
            );
            return None;
        }
        Some((min, max))
    }

    fn backoff_bound(&mut self, a: &Arg) -> Option<Duration> {
        let n: u32 = self.parse(a, "a number of seconds")?;
        let d = Duration::from_secs(u64::from(n));
        // RFC 8210 §6: the back-off stands in for the Retry Interval, which
        // a cache may set between 1 and 7200 seconds.
        if d.is_zero() || d > Rpki::MAX_BACKOFF {
            self.err(
                a.pos,
                format!(
                    "a backoff must be between 1 and {} seconds (RFC 8210 §6)",
                    Rpki::MAX_BACKOFF.as_secs()
                ),
            );
            return None;
        }
        Some(d)
    }

    /// The address of a neighbor, a link-local one with its interface.
    fn address(&mut self, a: &Arg) -> Option<IpAddr> {
        let addr = scope::parse(&a.value);
        if addr.is_none() {
            let hint = if a.value.contains('%') {
                " with an interface, such as `fe80::1%eth0`"
            } else {
                ""
            };
            let text = format!("`{}` is not an IP address{hint}", a.value);
            self.err(a.pos, text);
        }
        addr
    }

    fn neighbor(&mut self, s: &Statement, templates: &[Template<'_>]) -> Option<Neighbor> {
        let block = self.block(s, 1)?;
        let addr = self.address(&s.args[0])?;
        self.neighbor_block(s.pos, block, templates, "`neighbor`", (addr, None))
    }

    /// The neighbor the statements of `block`, at `pos`, make with those of
    /// the template it names: the one at `addr`, or, in a
    /// `dynamic-neighbors` block, what those of `range` are alike in.
    fn neighbor_block(
        &mut self,
        pos: Pos,
        block: &[Statement],
        templates: &[Template<'_>],
        context: &'static str,
        (addr, range): (IpAddr, Option<Prefix>),
    ) -> Option<Neighbor> {
        let template = self.builder_with_template(block, templates, context);
        let found = template.is_some();
        let mut b = template.unwrap_or_else(|| NeighborBuilder::new(context));
        for t in block.iter().filter(|t| t.keyword != "template") {
            b.statement(self, t);
        }
        // Without its template a neighbor would seem to lack what that has.
        found.then(|| b.finish(self, pos, addr, range)).flatten()
    }

    fn families(&mut self, s: &Statement) -> Option<Vec<AddressFamily>> {
        if s.block.is_some() {
            self.err(s.pos, "`families` does not take a block");
            return None;
        }
        if s.args.is_empty() {
            self.err(s.pos, "`families` needs at least one family");
            return None;
        }
        let mut out: Vec<AddressFamily> = Vec::new();
        for a in &s.args {
            let fam = self.family(a)?;
            if out.contains(&fam) {
                self.err(a.pos, format!("family `{}` is listed twice", a.value));
                return None;
            }
            out.push(fam);
        }
        Some(out)
    }

    /// One family name.
    fn family(&mut self, a: &Arg) -> Option<AddressFamily> {
        let family = a.value.parse().ok();
        if family.is_none() {
            let names = AddressFamily::KNOWN.map(|(_, name)| format!("`{name}`"));
            let error = format!("`{}` is not one of {}", a.value, names.join(", "));
            self.err(a.pos, error);
        }
        family
    }
}

/// Whether `host` can name an RTR cache: an IP address, or a host name
/// as RFC 1123 §2.1 has it: labels of letters, digits and hyphens, none
/// starting or ending with a hyphen, of at most 63 characters, at most
/// 253 in all, with an optional final dot. The last label must not be
/// all digits, since "a valid host name can never have the dotted-decimal
/// form #.#.#.#": the resolver would read `10.1` as the address 10.0.0.1.
fn is_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(label_ok)
        && name
            .rsplit('.')
            .next()
            .is_some_and(|last| !last.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether two `cache` statements name the same cache: see
/// [`RpkiCache::is_at`].
fn same_cache(a: &RpkiCache, b: &RpkiCache) -> bool {
    a.is_at(&b.host, b.port)
}

/// The statements of the `rpki` block, each at most once but `cache`.
struct RpkiBuilder {
    mode: Once<RpkiMode>,
    /// Where the first `mode` statement is.
    mode_pos: Option<Pos>,
    enforcement: Once<Enforcement>,
    startup: Once<Startup>,
    aspa: Once<AspaMode>,
    caches: Vec<RpkiCache>,
    /// Where every `cache` statement is, valid or not.
    cache_pos: Vec<Pos>,
    sidecar: Once<RpkiSidecar>,
    /// Where the first `sidecar` statement is, valid or not.
    sidecar_pos: Option<Pos>,
    version: Once<u8>,
    /// Where the first `version` statement is.
    version_pos: Option<Pos>,
    connect_timeout: Once<Duration>,
    response_timeout: Once<Duration>,
    reply_timeout: Once<Duration>,
    max_expire: Once<Duration>,
    max_vrps: Once<u32>,
    backoff: Once<(Duration, Duration)>,
    tcp_keepalive: Once<RpkiKeepalive>,
}

impl RpkiBuilder {
    fn new() -> Self {
        RpkiBuilder {
            mode: Once::new("mode"),
            mode_pos: None,
            enforcement: Once::new("enforcement"),
            startup: Once::new("startup"),
            aspa: Once::new("aspa"),
            caches: Vec::new(),
            cache_pos: Vec::new(),
            sidecar: Once::new("sidecar"),
            sidecar_pos: None,
            version: Once::new("version"),
            version_pos: None,
            connect_timeout: Once::new("connect-timeout"),
            response_timeout: Once::new("response-timeout"),
            reply_timeout: Once::new("reply-timeout"),
            max_expire: Once::new("max-expire"),
            max_vrps: Once::new("max-vrps"),
            backoff: Once::new("backoff"),
            tcp_keepalive: Once::new("tcp-keepalive"),
        }
    }

    fn statement(&mut self, l: &mut Lowerer, t: &Statement) {
        match t.keyword.as_str() {
            "mode" => {
                let v = l.arg(t).and_then(|a| match a.value.as_str() {
                    "disabled" => Some(RpkiMode::Disabled),
                    "external" => Some(RpkiMode::External),
                    "sidecar" => Some(RpkiMode::Sidecar),
                    _ => {
                        l.err(
                            a.pos,
                            format!("`{}` is not `disabled`, `external` or `sidecar`", a.value),
                        );
                        None
                    }
                });
                self.mode_pos.get_or_insert(t.pos);
                self.mode.set(l, t.pos, v);
            }
            "enforcement" => {
                // RFC 6811 §5: filter on the state, or adjust the degree of
                // preference by it; or neither (RFC 8481 §5).
                let v = l.parse_arg::<Enforcement>(t, "`drop-invalid`, `prefer-valid` or `off`");
                self.enforcement.set(l, t.pos, v);
            }
            "startup" => {
                // RFC 6811 §2: routes leave the decision process for want
                // of a state only when "explicitly configured to do so".
                let v = l.parse_arg::<Startup>(t, "`accept` or `hold`");
                self.startup.set(l, t.pos, v);
            }
            "aspa" => {
                // draft-ietf-sidrops-aspa-verification-29 §5.7 leaves what
                // an Invalid path does to the operator.
                let v = l.parse_arg::<AspaMode>(
                    t,
                    "`off`, `monitor`, `deprefer-invalid` or `drop-invalid`",
                );
                l.aspa_pos.get_or_insert(t.pos);
                self.aspa.set(l, t.pos, v);
            }
            "cache" => {
                self.cache_pos.push(t.pos);
                let Some(cache) = l.rpki_cache(t) else {
                    return;
                };
                if self.caches.iter().any(|c| same_cache(c, &cache)) {
                    l.err(t.pos, format!("cache {cache} is listed twice"));
                } else {
                    self.caches.push(cache);
                }
            }
            "sidecar" => {
                self.sidecar_pos.get_or_insert(t.pos);
                let v = l.sidecar(t);
                self.sidecar.set(l, t.pos, v);
            }
            "version" => {
                let v = l.rtr_version(t);
                self.version_pos.get_or_insert(t.pos);
                self.version.set(l, t.pos, v);
            }
            "connect-timeout" => {
                let v = l.positive_secs(t);
                self.connect_timeout.set(l, t.pos, v);
            }
            "response-timeout" => {
                let v = l.positive_secs(t);
                self.response_timeout.set(l, t.pos, v);
            }
            "reply-timeout" => {
                let v = l.positive_secs(t);
                self.reply_timeout.set(l, t.pos, v);
            }
            "max-expire" => {
                let v = l.max_expire(t);
                self.max_expire.set(l, t.pos, v);
            }
            "max-vrps" => {
                let v = l.arg(t).and_then(|a| {
                    let n: u32 = l.parse(a, "a number of VRPs (1-4294967295)")?;
                    if n == 0 {
                        l.err(a.pos, "max-vrps must be at least 1");
                        return None;
                    }
                    Some(n)
                });
                self.max_vrps.set(l, t.pos, v);
            }
            "backoff" => {
                let v = l.backoff(t);
                self.backoff.set(l, t.pos, v);
            }
            "tcp-keepalive" => {
                // RFC 8210 §9: routers "SHOULD enable keep-alives".
                let v = l.tcp_keepalive(t);
                self.tcp_keepalive.set(l, t.pos, v);
            }
            _ => l.unknown(t, "`rpki`"),
        }
    }

    fn finish(self, l: &mut Lowerer, pos: Pos) -> Option<Rpki> {
        // Issue #60: where validation data comes from is one setting the
        // operator states, never something implied by what else is there.
        if !self.mode.seen {
            l.err(
                pos,
                "`rpki` needs a `mode` (`disabled`, `external` or `sidecar`)",
            );
        }
        let mode = self.mode.value?;
        // The back-off default follows the mode.
        let d = Rpki::defaults(mode);
        let (backoff_min, backoff_max) =
            self.backoff.value.unwrap_or((d.backoff_min, d.backoff_max));
        // Without a block, `mode sidecar` runs the defaults, and what
        // bgpfcd finds wrong with them points at it.
        let sidecar = self.sidecar.value.unwrap_or_else(|| RpkiSidecar {
            pos: if mode == RpkiMode::Sidecar {
                self.mode_pos
            } else {
                None
            },
            ..d.sidecar
        });
        match mode {
            RpkiMode::External => {
                if self.cache_pos.is_empty() {
                    l.err(pos, "`mode external` needs at least one `cache`");
                }
                // Otherwise the file would list a sidecar that never runs
                // beside the caches that are used.
                if let Some(at) = self.sidecar_pos {
                    l.err(at, "`sidecar` is used with `mode sidecar` only");
                }
            }
            RpkiMode::Sidecar => {
                // The client takes the VRPs from the sidecar alone; a
                // listed cache would never be asked.
                for &at in &self.cache_pos {
                    l.err(
                        at,
                        "`cache` is not used with `mode sidecar`: the RTR client uses the \
                         sidecar's own listener; list caches with `mode external`",
                    );
                }
            }
            // Issue #60: turning validation off is a one-word change, so
            // the block may keep what the other modes use.
            RpkiMode::Disabled => {}
        }
        let aspa = self.aspa.value.unwrap_or(d.aspa);
        let version = self
            .version
            .value
            .unwrap_or(if aspa.verifies() { 2 } else { d.version });
        if let Some(at) = self.version_pos
            && aspa.verifies()
            && version < 2
        {
            l.err(
                at,
                format!(
                    "`aspa {aspa}` needs `version 2`: RTR version {version} carries no ASPA records"
                ),
            );
        }
        let rpki = Rpki {
            mode,
            enforcement: self.enforcement.value.unwrap_or(d.enforcement),
            startup: self.startup.value.unwrap_or(d.startup),
            aspa,
            own: Vec::new(),
            own_aspas: Vec::new(),
            polls: [None; 2],
            any_length: false,
            caches: self.caches,
            sidecar,
            version,
            connect_timeout: self.connect_timeout.value.unwrap_or(d.connect_timeout),
            response_timeout: self.response_timeout.value.unwrap_or(d.response_timeout),
            reply_timeout: self.reply_timeout.value.unwrap_or(d.reply_timeout),
            max_expire: self.max_expire.value.unwrap_or(d.max_expire),
            max_vrps: self.max_vrps.value.unwrap_or(d.max_vrps),
            backoff_min,
            backoff_max,
            tcp_keepalive: self.tcp_keepalive.value.unwrap_or(d.tcp_keepalive),
        };
        // The client would quietly cut the one to the other; say so instead.
        if rpki.connect_timeout > rpki.response_timeout {
            l.err(
                pos,
                format!(
                    "connect-timeout {}s exceeds response-timeout {}s",
                    rpki.connect_timeout.as_secs(),
                    rpki.response_timeout.as_secs()
                ),
            );
        }
        if rpki.reply_timeout < rpki.response_timeout {
            l.err(
                pos,
                format!(
                    "reply-timeout {}s is below response-timeout {}s",
                    rpki.reply_timeout.as_secs(),
                    rpki.response_timeout.as_secs()
                ),
            );
        }
        Some(rpki)
    }
}

/// The statements of the `sidecar` block of `rpki`, each at most once.
/// The bounds are those of `bgpfc-sidecar`, in whole seconds.
struct SidecarBuilder {
    binary: Once<PathBuf>,
    repository_dir: Once<PathBuf>,
    rtr_listen: Once<SocketAddr>,
    rir_tals: Once<bool>,
    tals: Once<Vec<String>>,
    extra_tals_dir: Once<PathBuf>,
    accept_arin_rpa: Once<bool>,
    refresh: Once<Duration>,
    config_file: Once<PathBuf>,
    global_args: Once<Vec<String>>,
    server_args: Once<Vec<String>>,
    restart_backoff: Once<(Duration, Duration)>,
    stable_after: Once<Duration>,
    stop_timeout: Once<Duration>,
    failure_threshold: Once<u32>,
}

impl SidecarBuilder {
    fn new() -> Self {
        SidecarBuilder {
            binary: Once::new("binary"),
            repository_dir: Once::new("repository-dir"),
            rtr_listen: Once::new("rtr-listen"),
            rir_tals: Once::new("rir-tals"),
            tals: Once::new("tals"),
            extra_tals_dir: Once::new("extra-tals-dir"),
            accept_arin_rpa: Once::new("accept-arin-rpa"),
            refresh: Once::new("refresh"),
            config_file: Once::new("config-file"),
            global_args: Once::new("global-args"),
            server_args: Once::new("server-args"),
            restart_backoff: Once::new("restart-backoff"),
            stable_after: Once::new("stable-after"),
            stop_timeout: Once::new("stop-timeout"),
            failure_threshold: Once::new("failure-threshold"),
        }
    }

    fn statement(&mut self, l: &mut Lowerer, t: &Statement) {
        match t.keyword.as_str() {
            "binary" => {
                // Issue #70: a BGP daemon must not run whatever happens to
                // be called `routinator`.
                let v = l.absolute_path(t, ": bgpfcd never searches PATH (issue #70)");
                self.binary.set(l, t.pos, v);
            }
            "repository-dir" => {
                let v = l.absolute_path(t, "");
                self.repository_dir.set(l, t.pos, v);
            }
            "rtr-listen" => {
                let v = l.rtr_listen(t);
                self.rtr_listen.set(l, t.pos, v);
            }
            "rir-tals" => {
                let v = l.yes_no(t);
                self.rir_tals.set(l, t.pos, v);
            }
            "tals" => {
                let v = l.words(t, "TAL name");
                self.tals.set(l, t.pos, v);
            }
            "extra-tals-dir" => {
                let v = l.absolute_path(t, "");
                self.extra_tals_dir.set(l, t.pos, v);
            }
            "accept-arin-rpa" => {
                let v = l.yes_no(t);
                self.accept_arin_rpa.set(l, t.pos, v);
            }
            "refresh" => {
                // RFC 8210 §6: the cache MUST set the Expire Interval above
                // the Refresh Interval Routinator announces from this, and
                // Routinator's Expire Interval is 7200 s.
                let v = l.secs_up_to(
                    t,
                    RpkiSidecar::MAX_REFRESH,
                    " (RFC 8210 §6: below Routinator's Expire Interval, 7200 seconds)",
                );
                self.refresh.set(l, t.pos, v);
            }
            "config-file" => {
                let v = l.absolute_path(t, "");
                self.config_file.set(l, t.pos, v);
            }
            "global-args" => {
                let v = l.words(t, "argument");
                self.global_args.set(l, t.pos, v);
            }
            "server-args" => {
                let v = l.words(t, "argument");
                self.server_args.set(l, t.pos, v);
            }
            "restart-backoff" => {
                let v = l.restart_backoff(t);
                self.restart_backoff.set(l, t.pos, v);
            }
            "stable-after" => {
                let v = l.secs_up_to(t, RpkiSidecar::MAX_STABLE_AFTER, "");
                self.stable_after.set(l, t.pos, v);
            }
            "stop-timeout" => {
                let v = l.secs_up_to(t, RpkiSidecar::MAX_STOP_TIMEOUT, "");
                self.stop_timeout.set(l, t.pos, v);
            }
            "failure-threshold" => {
                let v = l.arg(t).and_then(|a| {
                    let n: u32 = l.parse(a, "a number of failures (1-4294967295)")?;
                    if n == 0 {
                        l.err(a.pos, "failure-threshold must be at least 1");
                        return None;
                    }
                    Some(n)
                });
                self.failure_threshold.set(l, t.pos, v);
            }
            _ => l.unknown(t, "`sidecar`"),
        }
    }

    /// The block at `pos`, with the defaults for what it leaves out.
    fn finish(self, pos: Pos) -> RpkiSidecar {
        let d = RpkiSidecar::default();
        let (restart_initial, restart_cap) = self
            .restart_backoff
            .value
            .unwrap_or((d.restart_initial, d.restart_cap));
        RpkiSidecar {
            pos: Some(pos),
            binary: self.binary.value.unwrap_or(d.binary),
            repository_dir: self.repository_dir.value.unwrap_or(d.repository_dir),
            rtr_listen: self.rtr_listen.value.unwrap_or(d.rtr_listen),
            rir_tals: self.rir_tals.value.unwrap_or(d.rir_tals),
            tals: self.tals.value.unwrap_or(d.tals),
            extra_tals_dir: self.extra_tals_dir.value.or(d.extra_tals_dir),
            accept_arin_rpa: self.accept_arin_rpa.value.unwrap_or(d.accept_arin_rpa),
            refresh: self.refresh.value.unwrap_or(d.refresh),
            config_file: self.config_file.value.or(d.config_file),
            global_args: self.global_args.value.unwrap_or(d.global_args),
            server_args: self.server_args.value.unwrap_or(d.server_args),
            restart_initial,
            restart_cap,
            stable_after: self.stable_after.value.unwrap_or(d.stable_after),
            stop_timeout: self.stop_timeout.value.unwrap_or(d.stop_timeout),
            failure_threshold: self.failure_threshold.value.unwrap_or(d.failure_threshold),
        }
    }
}

/// The statements of one `neighbor` block, each at most once.
struct NeighborBuilder {
    /// What the statements are in, for the error about an unknown one.
    context: &'static str,
    remote_as: Once<Asn>,
    name: Once<String>,
    description: Once<String>,
    port: Once<u16>,
    hold_time: Once<HoldTime>,
    keepalive_time: Once<Duration>,
    connect_retry_time: Once<Duration>,
    send_hold_time: Once<SendHoldTime>,
    families: Once<Vec<AddressFamily>>,
    import: Once<String>,
    export: Once<String>,
    passive: Once<bool>,
    allow_as_set: Once<bool>,
    collision: Once<bool>,
    advertisement_interval: Once<Duration>,
    extended_next_hop: Once<bool>,
    restart_limit: Once<Option<u32>>,
    maximum_prefix: Vec<MaximumPrefix>,
    multihop: Once<NonZeroU8>,
    ttl_security: Once<NonZeroU8>,
    graceful_shutdown: Once<bool>,
    client: Once<bool>,
    local_as: Once<LocalAs>,
    next_hop_self: Once<NextHopSelf>,
    next_hop_check: Once<bool>,
    first_as: Once<bool>,
    prefer_older: Once<bool>,
    flow_validation: Once<bool>,
    segment_routing: Once<bool>,
    route_server_client: Once<bool>,
    damping: Once<Damping>,
    orf_send: Once<String>,
    orf_receive: Once<u32>,
    aigp: Once<bool>,
    bgpsec: bgpsec::Builder,
    local_address: Once<IpAddr>,
    /// `add-path receive FAMILY yes|no`, each family once, whichever way.
    add_path_receive: Vec<(AddressFamily, bool)>,
    /// `add-path send FAMILY ...`, each family once; `off` is kept out.
    add_path_send: Vec<(AddressFamily, Option<AddPathSend>)>,
    role: Once<Role>,
    role_strict: Once<bool>,
    /// Where `role-strict yes` stands, for the error when there is no
    /// `role` to be strict about.
    role_strict_at: Option<Pos>,
    graceful_restart: Once<Restarts>,
    long_lived: Vec<(AddressFamily, u32)>,
    long_lived_at: Option<Pos>,
    restart_time: Once<RestartTime>,
    stale_time: Once<Duration>,
    /// Where `restart-time` and `stale-time` stand, for the error when
    /// Graceful Restart is not on for them to tune.
    restart_options_at: Option<Pos>,
    enhanced_refresh: Once<bool>,
    refresh_stale_time: Once<Duration>,
    /// Where `refresh-stale-time` stands, for the error when Enhanced Route
    /// Refresh is off.
    refresh_options_at: Option<Pos>,
    bfd: Option<Bfd>,
    /// For the error of a second `bfd`.
    bfd_on: Once<bool>,
    authentication: Option<Authentication>,
    password_at: Option<Pos>,
    tcp_ao_at: Option<Pos>,
}

impl NeighborBuilder {
    fn new(context: &'static str) -> Self {
        NeighborBuilder {
            context,
            remote_as: Once::new("remote-as"),
            name: Once::new("name"),
            description: Once::new("description"),
            port: Once::new("port"),
            hold_time: Once::new("hold-time"),
            keepalive_time: Once::new("keepalive-time"),
            connect_retry_time: Once::new("connect-retry-time"),
            send_hold_time: Once::new("send-hold-time"),
            families: Once::new("families"),
            import: Once::new("import"),
            export: Once::new("export"),
            passive: Once::new("passive"),
            allow_as_set: Once::new("allow-as-set"),
            collision: Once::new("collision-detect-established"),
            advertisement_interval: Once::new("advertisement-interval"),
            extended_next_hop: Once::new("extended-next-hop"),
            restart_limit: Once::new("restart-limit"),
            maximum_prefix: Vec::new(),
            multihop: Once::new("multihop"),
            ttl_security: Once::new("ttl-security"),
            graceful_shutdown: Once::new("graceful-shutdown"),
            client: Once::new("route-reflector-client"),
            local_as: Once::new("local-as"),
            next_hop_self: Once::new("next-hop-self"),
            next_hop_check: Once::new("next-hop-check"),
            first_as: Once::new("enforce-first-as"),
            prefer_older: Once::new("prefer-older"),
            flow_validation: Once::new("flowspec-validation"),
            segment_routing: Once::new("segment-routing"),
            route_server_client: Once::new("route-server-client"),
            damping: Once::new("damping"),
            orf_send: Once::new("orf-prefix send"),
            orf_receive: Once::new("orf-prefix receive"),
            aigp: Once::new("aigp"),
            bgpsec: bgpsec::Builder::new(),
            local_address: Once::new("local-address"),
            add_path_receive: Vec::new(),
            add_path_send: Vec::new(),
            role: Once::new("role"),
            role_strict: Once::new("role-strict"),
            role_strict_at: None,
            graceful_restart: Once::new("graceful-restart"),
            long_lived: Vec::new(),
            long_lived_at: None,
            restart_time: Once::new("restart-time"),
            stale_time: Once::new("stale-time"),
            restart_options_at: None,
            enhanced_refresh: Once::new("enhanced-refresh"),
            refresh_stale_time: Once::new("refresh-stale-time"),
            refresh_options_at: None,
            bfd: None,
            bfd_on: Once::new("bfd"),
            authentication: None,
            password_at: None,
            tcp_ao_at: None,
        }
    }

    fn statement(&mut self, l: &mut Lowerer, t: &Statement) {
        match t.keyword.as_str() {
            "remote-as" => {
                let v = l.arg(t).and_then(|a| l.speaker_asn(a));
                self.remote_as.set(l, t.pos, v);
            }
            "name" => {
                // Each has its own.
                if self.context != "`neighbor`" {
                    l.unknown(t, self.context);
                    return;
                }
                let v = l.arg(t).and_then(|a| l.protocol_name(a));
                self.name.set(l, t.pos, v);
            }
            "description" => {
                let v = l.arg(t).map(|a| a.value.clone());
                self.description.set(l, t.pos, v);
            }
            "port" => {
                let v = l.parse_arg::<u16>(t, "a port number");
                self.port.set(l, t.pos, v);
            }
            "hold-time" => {
                let v = hold_time(l, t);
                self.hold_time.set(l, t.pos, v);
            }
            "keepalive-time" => self.keepalive_time.read(l, t, Lowerer::secs),
            "connect-retry-time" => self.connect_retry_time.read(l, t, Lowerer::secs),
            "send-hold-time" => {
                let v = send_hold_time(l, t);
                self.send_hold_time.set(l, t.pos, v);
            }
            "families" => self.families.read(l, t, Lowerer::families),
            "import" => {
                let v = l.arg(t).map(|a| a.value.clone());
                self.import.set(l, t.pos, v);
            }
            "export" => {
                let v = l.arg(t).map(|a| a.value.clone());
                self.export.set(l, t.pos, v);
            }
            "passive" => self.passive.read(l, t, Lowerer::yes_no),
            "allow-as-set" => self.allow_as_set.read(l, t, Lowerer::yes_no),
            "collision-detect-established" => self.collision.read(l, t, Lowerer::yes_no),
            "advertisement-interval" => {
                // RFC 4271 §10: "MAY allow the other timers to be
                // configurable"; zero turns the RFC 4271 §9.2.1.1 pacing
                // off.
                let v = l
                    .parse_arg::<u16>(t, "a number of seconds (0-65535)")
                    .map(|s| Duration::from_secs(u64::from(s)));
                self.advertisement_interval.set(l, t.pos, v);
            }
            "extended-next-hop" => self.extended_next_hop.read(l, t, Lowerer::yes_no),
            "restart-limit" => self.restart_limit(l, t),
            "maximum-prefix" => self.maximum_prefix(l, t, LimitOn::Accepted),
            "maximum-prefix-received" => self.maximum_prefix(l, t, LimitOn::Received),
            "maximum-prefix-out" => self.maximum_prefix(l, t, LimitOn::Sent),
            "multihop" => {
                // The bare keyword is the most a TTL can be; 0 would never
                // leave the host.
                let v = hops(l, t, NonZeroU8::MAX, NonZeroU8::MAX);
                self.multihop.set(l, t.pos, v);
            }
            "graceful-shutdown" => self.graceful_shutdown.read(l, t, Lowerer::yes_no),
            "route-reflector-client" => self.client.read(l, t, Lowerer::yes_no),
            "local-as" => self.local_as.read(l, t, Lowerer::local_as),
            "aigp" => self.aigp.read(l, t, Lowerer::yes_no),
            "bgpsec" | "bgpsec-not-valid" => self.bgpsec.statement(l, t),
            "enforce-first-as" => self.first_as.read(l, t, Lowerer::yes_no),
            "prefer-older" => self.prefer_older.read(l, t, Lowerer::yes_no),
            "flowspec-validation" => self.flow_validation.read(l, t, Lowerer::yes_no),
            "segment-routing" => self.segment_routing.read(l, t, Lowerer::yes_no),
            "damping" => self.damping(l, t),
            "orf-prefix" => self.orf_prefix(l, t),
            "route-server-client" => self.route_server_client.read(l, t, Lowerer::yes_no),
            "next-hop-self" => self.next_hop_self.read(l, t, Lowerer::next_hop_self),
            "next-hop-check" => self.next_hop_check.read(l, t, Lowerer::yes_no),
            "ttl-security" => {
                // RFC 5082 §3: directly connected unless said otherwise.
                // 255 hops would take any TTL, so no security.
                let v = hops(l, t, NonZeroU8::MIN, MAX_SECURED_HOPS);
                self.ttl_security.set(l, t.pos, v);
            }
            "local-address" => {
                let v = l.parse_arg::<IpAddr>(t, "an IP address");
                self.local_address.set(l, t.pos, v);
            }
            "password-file" | "tcp-ao" => self.authentication(l, t),
            "bfd" => self.bfd(l, t),
            "add-path" => self.add_path(l, t),
            "graceful-restart" | "restart-time" | "stale-time" => self.graceful_restart(l, t),
            "long-lived-graceful-restart" => self.long_lived(l, t),
            "enhanced-refresh" | "refresh-stale-time" => self.enhanced_refresh(l, t),
            "role" => self.role(l, t),
            "role-strict" => {
                let v = l.yes_no(t);
                if v == Some(true) {
                    self.role_strict_at.get_or_insert(t.pos);
                }
                self.role_strict.set(l, t.pos, v);
            }
            _ => l.unknown(t, self.context),
        }
    }

    /// `restart-limit N|off`: RFC 4486 §4's upper bound on consecutive
    /// automatic retries; `off` for none.
    fn restart_limit(&mut self, l: &mut Lowerer, t: &Statement) {
        let v = l.arg(t).and_then(|a| {
            if a.value == "off" {
                Some(None)
            } else {
                l.parse::<u32>(a, "a number of restarts or `off`").map(Some)
            }
        });
        self.restart_limit.set(l, t.pos, v);
    }

    /// `damping yes|no` or `damping { ... }` of a neighbor (RFC 2439 §4.2).
    fn damping(&mut self, l: &mut Lowerer, t: &Statement) {
        if t.block.is_none() {
            let on = l.yes_no(t).unwrap_or(false);
            self.damping.set(l, t.pos, on.then(Damping::default));
            return;
        }
        let mut d = Damping::default();
        let mut seen = Vec::new();
        for s in l.block(t, 0).unwrap_or_default() {
            let field = match s.keyword.as_str() {
                "suppress" => &mut d.suppress,
                "reuse" => &mut d.reuse,
                "half-life" => &mut d.half_life,
                "max-suppress" => &mut d.max_suppress,
                _ => {
                    l.unknown(s, "`damping`");
                    continue;
                }
            };
            if seen.contains(&s.keyword) {
                l.err(s.pos, format!("`{}` given twice", s.keyword));
            }
            seen.push(s.keyword.clone());
            if let Some(v) = l.parse_arg::<u32>(s, "a number") {
                *field = v;
            }
        }
        self.damping.set(l, t.pos, Some(d));
    }

    /// `orf-prefix send NAME` or `orf-prefix receive [N]` (RFC 5292).
    fn orf_prefix(&mut self, l: &mut Lowerer, t: &Statement) {
        let args: Vec<&str> = t.args.iter().map(|a| a.value.as_str()).collect();
        match args[..] {
            ["send", name] => self.orf_send.set(l, t.pos, Some(name.to_owned())),
            ["receive"] => {
                (self.orf_receive).set(l, t.pos, Some(OrfPrefix::DEFAULT_ENTRIES));
            }
            ["receive", _] => {
                let v = l.parse::<u32>(&t.args[1], "a number of entries");
                if v == Some(0) {
                    l.err(
                        t.args[1].pos,
                        "`orf-prefix receive` takes at least one entry",
                    );
                }
                self.orf_receive.set(l, t.pos, v);
            }
            _ => l.err(
                t.pos,
                "expected `orf-prefix send NAME` or `orf-prefix receive [N]`",
            ),
        }
    }

    /// `add-path receive FAMILY yes|no` or `add-path send FAMILY N|all|off`,
    /// each at most once per family (RFC 7911 §4, §5).
    fn add_path(&mut self, l: &mut Lowerer, t: &Statement) {
        let Some([direction, family, value]) = l.args(t, 3) else {
            return;
        };
        let family = l.family(family);
        match direction.value.as_str() {
            "receive" => {
                let on = match value.value.as_str() {
                    "yes" | "on" | "true" => Some(true),
                    "no" | "off" | "false" => Some(false),
                    _ => {
                        l.err(value.pos, format!("`{}` is not `yes` or `no`", value.value));
                        None
                    }
                };
                let (Some(family), Some(on)) = (family, on) else {
                    return;
                };
                if self.add_path_receive.iter().any(|(f, _)| *f == family) {
                    l.err(
                        t.pos,
                        format!("`add-path receive` is given more than once for {family}"),
                    );
                } else {
                    self.add_path_receive.push((family, on));
                }
            }
            "send" => {
                let send = match value.value.as_str() {
                    "all" => Some(Some(AddPathSend::All)),
                    "off" => Some(None),
                    _ => match value.value.parse::<u32>() {
                        Ok(0) => {
                            l.err(
                                value.pos,
                                "`add-path send` must send at least one path; \
                                 use `off` to send one per prefix",
                            );
                            None
                        }
                        Ok(n) => Some(Some(AddPathSend::Best(n))),
                        Err(_) => {
                            l.err(
                                value.pos,
                                format!(
                                    "`{}` is not a number of paths (1-4294967295), `all` or `off`",
                                    value.value
                                ),
                            );
                            None
                        }
                    },
                };
                let (Some(family), Some(send)) = (family, send) else {
                    return;
                };
                if self.add_path_send.iter().any(|(f, _)| *f == family) {
                    l.err(
                        t.pos,
                        format!("`add-path send` is given more than once for {family}"),
                    );
                } else {
                    self.add_path_send.push((family, send));
                }
            }
            other => l.err(
                direction.pos,
                format!("`{other}` is not `receive` or `send`"),
            ),
        }
    }

    /// `graceful-restart yes|aware|no`, and the `restart-time` and `stale-time`
    /// that tune it (RFC 4724, RFC 8538).
    fn graceful_restart(&mut self, l: &mut Lowerer, t: &Statement) {
        match t.keyword.as_str() {
            "restart-time" => self.restart_time(l, t),
            "stale-time" => self.stale_time(l, t),
            _ => {
                let v = l.restarts(t);
                self.graceful_restart.set(l, t.pos, v);
            }
        }
    }

    /// `long-lived-graceful-restart FAMILY N`: the Long-Lived Stale Time to
    /// advertise, 24 bits, and the most to keep the family's routes for (RFC
    /// 9494 §3.1, §4.2). §5: "affirmative configuration per AFI/SAFI".
    fn long_lived(&mut self, l: &mut Lowerer, t: &Statement) {
        let Some([family, time]) = l.args(t, 2) else {
            return;
        };
        let time = l.parse::<u32>(time, "a number of seconds (0-16777215)");
        let (Some(family), Some(time)) = (l.family(family), time) else {
            return;
        };
        if time > LongLivedFamily::MAX_STALE_TIME {
            l.err(
                t.pos,
                "a long-lived stale time is at most 16777215, what 24 bits hold (RFC 9494 §3.1)",
            );
        } else if self.long_lived.iter().any(|(f, _)| *f == family) {
            l.err(
                t.pos,
                format!("`long-lived-graceful-restart` is given more than once for {family}"),
            );
        } else {
            self.long_lived_at.get_or_insert(t.pos);
            self.long_lived.push((family, time));
        }
    }

    /// `restart-time N`: the Restart Time to advertise, "in seconds (12
    /// bits)" (RFC 4724 §3).
    fn restart_time(&mut self, l: &mut Lowerer, t: &Statement) {
        let v = l.arg(t).and_then(|a| {
            let secs: u16 = l.parse(a, "a number of seconds (0-4095)")?;
            let time = RestartTime::new(secs);
            if time.is_none() {
                l.err(
                    a.pos,
                    "restart-time is at most 4095, what twelve bits hold (RFC 4724 §3)",
                );
            }
            time
        });
        self.restart_options_at.get_or_insert(t.pos);
        self.restart_time.set(l, t.pos, v);
    }

    /// `stale-time N`: how long a restarted neighbor's stale routes are
    /// kept once its session is back. RFC 8538 §4.1 makes the timer
    /// mandatory and keeping the routes for ever not the default; zero would
    /// delete the routes of a neighbor the moment its session is back.
    fn stale_time(&mut self, l: &mut Lowerer, t: &Statement) {
        let v = l.arg(t).and_then(|a| {
            let secs: u16 = l.parse(a, "a number of seconds (1-65535)")?;
            if secs == 0 {
                l.err(a.pos, "stale-time must be at least 1 (RFC 8538 §4.1)");
                return None;
            }
            Some(Duration::from_secs(u64::from(secs)))
        });
        self.restart_options_at.get_or_insert(t.pos);
        self.stale_time.set(l, t.pos, v);
    }

    /// `enhanced-refresh yes|no`, and the `refresh-stale-time` that tunes it
    /// (RFC 7313).
    fn enhanced_refresh(&mut self, l: &mut Lowerer, t: &Statement) {
        if t.keyword == "refresh-stale-time" {
            // RFC 7313 §4 lets an implementation bound the wait for an
            // EoRR; zero would purge the routes the moment the refresh
            // began.
            let v = l.arg(t).and_then(|a| {
                let secs: u16 = l.parse(a, "a number of seconds (1-65535)")?;
                if secs == 0 {
                    l.err(a.pos, "refresh-stale-time must be at least 1 (RFC 7313 §4)");
                    return None;
                }
                Some(Duration::from_secs(u64::from(secs)))
            });
            self.refresh_options_at.get_or_insert(t.pos);
            self.refresh_stale_time.set(l, t.pos, v);
        } else {
            let v = l.yes_no(t);
            self.enhanced_refresh.set(l, t.pos, v);
        }
    }

    /// `role NAME`: one of the five Roles of RFC 9234 §4.1, Table 1, by the
    /// names the RFC uses. It is ours, not the neighbor's.
    fn role(&mut self, l: &mut Lowerer, t: &Statement) {
        let v = l.arg(t).and_then(|a| match a.value.as_str() {
            "provider" => Some(Role::Provider),
            "rs" => Some(Role::RouteServer),
            "rs-client" => Some(Role::RouteServerClient),
            "customer" => Some(Role::Customer),
            "peer" => Some(Role::Peer),
            other => {
                l.err(
                    a.pos,
                    format!(
                        "`{other}` is not a BGP role: expected provider, rs, rs-client, customer or peer"
                    ),
                );
                None
            }
        });
        self.role.set(l, t.pos, v);
    }

    /// The options that tune a statement which is off: `role-strict yes`
    /// without a `role`, `restart-time` and `stale-time` without
    /// `graceful-restart yes`, `refresh-stale-time` with `enhanced-refresh
    /// no`. Alone they would silently do nothing.
    fn check_options(
        &self,
        l: &mut Lowerer,
        label: &str,
        (graceful_restart, enhanced_refresh): (bool, bool),
    ) {
        // RFC 9234 §4.2: strict mode is about the Role capability we sent,
        // and one is sent only for a configured Role.
        if let Some(at) = self.role_strict_at
            && !self.role.seen
        {
            l.err(
                at,
                format!("{label}: `role-strict yes` needs a `role` (RFC 9234 §4.2)"),
            );
        }
        // `restart-time` and `stale-time` tune what `graceful-restart yes`
        // turns on: alone they would silently do nothing.
        // A `graceful-restart` that was given but is bad has been reported.
        if let Some(at) = self.restart_options_at
            && !graceful_restart
            && (self.graceful_restart.value.is_some() || !self.graceful_restart.seen)
        {
            l.err(
                at,
                format!("{label}: `restart-time` and `stale-time` need `graceful-restart yes`"),
            );
        }
        if let Some(at) = self.bgpsec.idle() {
            l.err(
                at,
                format!("{label}: `bgpsec-not-valid` needs `bgpsec yes`"),
            );
        }
        // RFC 9494 §3.1: "If the LLGR capability is advertised, the Graceful
        // Restart capability MUST also be advertised".
        if let Some(at) = self.long_lived_at
            && !graceful_restart
        {
            l.err(
                at,
                format!("{label}: `long-lived-graceful-restart` needs `graceful-restart yes`"),
            );
        }
        // `refresh-stale-time` tunes what `enhanced-refresh yes`, the
        // default, has on: with `no` stated it would silently do nothing.
        if let Some(at) = self.refresh_options_at
            && !enhanced_refresh
        {
            l.err(
                at,
                format!("{label}: `refresh-stale-time` needs `enhanced-refresh yes`, the default"),
            );
        }
    }

    /// What `graceful-restart` says, with the times that go with `yes`, which `aware` has as well.
    fn restart_times(&self, restarts: Restarts) -> (Option<GracefulRestart>, Vec<Also>) {
        if restarts == Restarts::No {
            return (None, Vec::new());
        }
        let stale = Duration::from_secs(u64::from(DEFAULT_STALE_TIME));
        let restart = GracefulRestart {
            aware: restarts == Restarts::Aware,
            restart_time: self.restart_time.value.unwrap_or(
                // invariant: the default is below the 12-bit maximum.
                RestartTime::new(DEFAULT_RESTART_TIME).unwrap_or(RestartTime::MAX),
            ),
            stale_time: self.stale_time.value.unwrap_or(stale),
        };
        // RFC 9494 §3.1: with the capability of Graceful Restart alone, and once.
        let knows_stale = self.long_lived.is_empty().then_some(Also::LongLivedAware);
        (Some(restart), knows_stale.into_iter().collect())
    }

    /// The same for `enhanced-refresh yes`.
    fn refresh_times(&self) -> EnhancedRefresh {
        let stale = Duration::from_secs(u64::from(DEFAULT_REFRESH_STALE_TIME));
        EnhancedRefresh {
            stale_time: self.refresh_stale_time.value.unwrap_or(stale),
        }
    }

    fn finish(
        mut self,
        l: &mut Lowerer,
        pos: Pos,
        addr: IpAddr,
        range: Option<Prefix>,
    ) -> Option<Neighbor> {
        let label = label(addr, range);
        // By family, so that a statement moved within the block, or to a
        // template, is no change to a reload.
        self.maximum_prefix
            .sort_unstable_by_key(|m| (m.on, m.family));
        self.add_path_receive.sort_unstable_by_key(|(f, _)| *f);
        self.add_path_send.sort_unstable_by_key(|(f, _)| *f);
        self.long_lived.sort_unstable_by_key(|(f, _)| *f);
        for (present, kw) in [
            (self.remote_as.seen, "remote-as"),
            (self.import.seen, "import"),
            (self.export.seen, "export"),
        ] {
            if !present {
                l.err(pos, format!("{label} has no `{kw}`"));
            }
        }
        let restarts = self.graceful_restart.value.unwrap_or(Restarts::Aware);
        let graceful_restart = restarts == Restarts::Yes;
        let enhanced_refresh = self.enhanced_refresh.value.unwrap_or(true);
        self.check_options(l, &label, (graceful_restart, enhanced_refresh));
        let (restart, mut also) = self.restart_times(restarts);
        also.extend((self.prefer_older.value == Some(true)).then_some(Also::PreferOlder));
        let refresh = enhanced_refresh.then(|| self.refresh_times());
        let extended_next_hop = match self.extended_next_hop.value {
            Some(true) => over_ipv6(self.families.value.as_deref()),
            _ => Vec::new(),
        };
        Some(Neighbor {
            pos,
            addr,
            range,
            remote_as: self.remote_as.value?,
            name: self.name.value,
            description: self.description.value,
            port: self.port.value.unwrap_or(179),
            // RFC 4271 §10: 90 s suggested.
            hold_time: self
                .hold_time
                .value
                .unwrap_or(HoldTime::new(90).unwrap_or(HoldTime::ZERO)),
            keepalive_time: self.keepalive_time.value,
            connect_retry_time: self
                .connect_retry_time
                .value
                .unwrap_or(Duration::from_secs(120)),
            send_hold_time: self.send_hold_time.value.unwrap_or(SendHoldTime::Default),
            families: self
                .families
                .value
                .unwrap_or_else(|| vec![AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST]),
            import: self.import.value?,
            export: self.export.value?,
            passive: self.passive.value.unwrap_or(false),
            allow_as_set: self.allow_as_set.value.unwrap_or(false),
            collision_detect_established: self.collision.value.unwrap_or(false),
            advertisement_interval: self.advertisement_interval.value,
            extended_next_hop,
            restart_limit: self
                .restart_limit
                .value
                .unwrap_or(Some(DEFAULT_RESTART_LIMIT)),
            maximum_prefix: self.maximum_prefix,
            multihop: self.multihop.value,
            ttl_security: self.ttl_security.value,
            local_address: self.local_address.value,
            bfd: self.bfd,
            authentication: self.authentication,
            add_path_receive: self
                .add_path_receive
                .into_iter()
                .filter_map(|(family, on)| on.then_some(family))
                .collect(),
            add_path_send: self
                .add_path_send
                .into_iter()
                .filter_map(|(family, send)| send.map(|send| (family, send)))
                .collect(),
            long_lived: self.long_lived,
            also,
            graceful_restart: restart,
            enhanced_refresh: refresh,
            role: self.role.value.map(|role| LocalRole {
                role,
                strict: self.role_strict.value.unwrap_or(false),
            }),
            graceful_shutdown: self.graceful_shutdown.value.unwrap_or(false).into(),
            client: self.client.value.unwrap_or(false).into(),
            local_as: self.local_as.value,
            next_hop_self: self.next_hop_self.value.unwrap_or_default(),
            next_hop_check: self.next_hop_check.value.unwrap_or(true).into(),
            first_as: self.first_as.value.unwrap_or(false).into(),
            flow_validation: self.flow_validation.value.unwrap_or(true).into(),
            segment_routing: self.segment_routing.value,
            route_server_client: self.route_server_client.value.unwrap_or(false).into(),
            aigp: self.aigp.value,
            bgpsec: self.bgpsec.value(),
            damping: self.damping.value,
            orf_prefix: OrfPrefix {
                send: self.orf_send.value,
                receive: self.orf_receive.value,
            },
        })
    }
}

/// `hold-time SECONDS` of a neighbor.
fn hold_time(l: &mut Lowerer, t: &Statement) -> Option<HoldTime> {
    l.arg(t).and_then(|a| {
        let secs: u16 = l.parse(a, "a number of seconds (0-65535)")?;
        // RFC 4271 §4.2: 1 and 2 are not acceptable.
        let h = HoldTime::new(secs);
        if h.is_none() {
            l.err(a.pos, "hold-time must be 0 or at least 3 (RFC 4271 §4.2)");
        }
        h
    })
}

/// `send-hold-time SECONDS` or `off`.
fn send_hold_time(l: &mut Lowerer, t: &Statement) -> Option<SendHoldTime> {
    l.arg(t).and_then(|a| {
        if a.value == "off" {
            Some(SendHoldTime::Off)
        } else {
            l.parse::<u16>(a, "a number of seconds or `off`")
                .map(SendHoldTime::Seconds)
        }
    })
}

/// The most hops `ttl-security` can allow and still refuse some TTL.
// invariant: 254 is not zero.
const MAX_SECURED_HOPS: NonZeroU8 = NonZeroU8::new(254).unwrap();

/// `KEYWORD [N]`, `multihop` or `ttl-security`: N as written, from 1 to
/// `max`, or `bare` without one.
fn hops(l: &mut Lowerer, t: &Statement, bare: NonZeroU8, max: NonZeroU8) -> Option<NonZeroU8> {
    let kw = &t.keyword;
    if t.block.is_some() {
        l.err(t.pos, format!("`{kw}` does not take a block"));
        return None;
    }
    match t.args.as_slice() {
        [] => Some(bare),
        [a] => {
            let n = a
                .value
                .parse::<u8>()
                .ok()
                .and_then(NonZeroU8::new)
                .filter(|n| *n <= max);
            if n.is_none() {
                l.err(a.pos, format!("`{kw}` takes 1-{max}, not `{}`", a.value));
            }
            n
        }
        args => {
            l.err(
                t.pos,
                format!("`{kw}` takes no argument or one, found {}", args.len()),
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_hosts_are_addresses_or_host_names() {
        for good in [
            "192.0.2.1",
            "2001:db8::1",
            "::1",
            "localhost",
            "rtr.example.net",
            "rtr.example.net.",
            "rtr-1.example.net",
            "1rtr.example.net",
            "a.b-c.d0",
            &format!("{}.net", "a".repeat(63)),
        ] {
            assert!(is_host(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "rtr..example",
            "-rtr.example",
            "rtr-.example",
            "rtr_1.example",
            "[2001:db8::1]",
            "192.0.2.1:323",
            "fe80::1%eth0",
            // RFC 1123 §2.1: never the dotted-decimal form, which the
            // resolver would read as an address.
            "10.1",
            "192.0.2",
            "300.1.1.1",
            "rtr.example.123",
            &format!("{}.net", "a".repeat(64)),
            &format!("{}a", "a.".repeat(127)),
        ] {
            assert!(!is_host(bad), "{bad}");
        }
    }

    #[test]
    fn a_cache_is_its_address_or_name_and_port() {
        let cache = |host: &str, port, preference| RpkiCache {
            host: host.to_owned(),
            port,
            preference,
            local: None,
            password: None,
        };
        assert!(same_cache(
            &cache("2001:db8::1", 323, 0),
            &cache("2001:0db8:0::1", 323, 7)
        ));
        assert!(same_cache(
            &cache("RTR.Example.net.", 323, 0),
            &cache("rtr.example.net", 323, 0)
        ));
        assert!(!same_cache(
            &cache("rtr.example.net", 323, 0),
            &cache("rtr.example.net", 3323, 0)
        ));
        assert!(!same_cache(
            &cache("192.0.2.1", 323, 0),
            &cache("192.0.2.2", 323, 0)
        ));
    }
}
