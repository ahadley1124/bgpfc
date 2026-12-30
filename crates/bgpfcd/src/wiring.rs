//! From the validated configuration to what the threads need.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::num::NonZeroU8;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bgpfc_config::ast::{self, Also, LimitAction, LimitOn, MaximumPrefix, Neighbor};
use bgpfc_config::bird::CrossesInto;
use bgpfc_filter::Known;
use bgpfc_fsm::SignedPaths;
use bgpfc_fsm::{Config, Damping, SendHoldTime};
use bgpfc_rib::crossing::{Crossing, Into, Targets};
use bgpfc_rib::edge::{Edge, Service, Vrf};
use bgpfc_rib::fec::Labeler;
use bgpfc_rib::local::Way;
use bgpfc_rib::nexthop::{Hop, IgpCost};
use bgpfc_rib::peer::{
    AmongEquals, Communities, Compares, Link, LinkLocalFormat, Passes, Rejected,
};
use bgpfc_rib::services::Services;
use bgpfc_rib::{
    Aggregation, Ases, LocalAs, LongLived, Network, NextHopSelf, Origination, OwnMarks,
    SessionOptions,
};
use bgpfc_rib::{
    Counted, Output, Over, PathLimit, Policies, PrefixLimit, Reflector, Rib, RouteServer,
    ServiceNextHop,
};
use bgpfc_wire::bgpsec::Support;
use bgpfc_wire::capability::{AddPathMode, AddPathTuple, Capability, FilterTuple, NextHopEncoding};
use bgpfc_wire::encap::Stack;
use bgpfc_wire::orf::ADDRESS_PREFIX;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::tunnel;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::{Confederation, PeerKind};
use bgpfc_wire::vpn::Label;

use crate::auth::PeerAuth;
use crate::crossroads::Crossroads;
use crate::link::Watch;
use crate::messages::{
    AddPathLimits, Intervals, NeighborSettings, NewNeighbor, PrefixLimits, RibSettings,
};
use crate::peer::{Filters, PeerConfig};
use crate::rpki;

/// How many destinations a neighbor is sent at once when it is sent a table:
/// some milliseconds of the RIB thread's time.
const TABLE_PAGE: usize = 8192;

/// The ASes we are in.
pub(crate) fn ases(config: &bgpfc_config::Config) -> Ases {
    Ases {
        member: config.local_as,
        outside: config.outside_as(),
    }
}

/// Whether there is a session with `n` without signed paths.
fn signed_paths_needed(n: &Neighbor) -> SignedPaths {
    match n.bgpsec {
        Some(b) if b.required => SignedPaths::Required,
        _ => SignedPaths::Wanted,
    }
}

/// What becomes of the routes of `n` for their signatures. The session tells where there are any.
fn path_signing(n: &Neighbor) -> bgpfc_rib::bgpsec::PathSigning {
    bgpfc_rib::bgpsec::PathSigning {
        drops: n.bgpsec.is_some_and(|b| b.not_valid == ast::NotValid::Drop),
        ..Default::default()
    }
}

/// What we say of signed paths to `n` (RFC 8205 §2.2): that we take them, and that we send them,
/// which takes a key towards an external neighbor. Only of a family that there is on the session:
/// "a BGP speaker MUST NOT advertise the capability of `BGPsec` support for a particular AFI unless
/// it has also advertised the multiprotocol extension capability for the same AFI".
fn signed_paths<'a>(
    config: &bgpfc_config::Config,
    n: &'a Neighbor,
) -> impl Iterator<Item = Support> + 'a {
    let signs = config.signing_key.is_some() || config.kind(n) == PeerKind::Internal;
    let families = n
        .families
        .iter()
        .filter(|f| n.bgpsec.is_some() && f.is_unicast());
    families.flat_map(move |f| {
        let one = |sends| Support {
            version: 0,
            sends,
            rest: 0,
            afi: f.afi,
        };
        std::iter::once(one(false)).chain(signs.then(|| one(true)))
    })
}

/// The capabilities for `n` that do not change while it is configured so; the
/// FSM adds those of the session. `filters` are ours for it.
fn capabilities(config: &bgpfc_config::Config, n: &Neighbor, filters: &Filters) -> Vec<Capability> {
    // RFC 2918 §4: always offered.
    let mut all: Vec<Capability> = n
        .families
        .iter()
        .map(|f| Capability::Multiprotocol(*f))
        .chain((!n.also.contains(&Also::NoRefresh)).then_some(Capability::RouteRefresh))
        .collect();
    // RFC 8654 §4.
    if !n.also.contains(&Also::NoExtendedMessages) {
        all.push(Capability::ExtendedMessage);
    }
    all.extend(n.also.iter().filter_map(|a| match a {
        Also::Advertise(c) => Some(c.clone()),
        _ => None,
    }));
    // RFC 9494 §3.1: the value "consists of zero or more tuples".
    if n.also.contains(&Also::LongLivedAware) {
        all.push(Capability::LongLived(Vec::new()));
    }
    // RFC 7313 §3.1, §4: a speaker that supports the message subtypes
    // SHOULD advertise the capability; `enhanced-refresh no` does not.
    if n.enhanced_refresh.is_some() {
        all.push(Capability::EnhancedRouteRefresh);
    }
    all.extend(signed_paths(config, n).map(Capability::Bgpsec));
    // RFC 8950 §4: one triple per `extended-next-hop` family, each with an
    // IPv6 next hop, in one capability.
    if !n.extended_next_hop.is_empty() {
        all.push(Capability::ExtendedNextHop(
            n.extended_next_hop
                .iter()
                .map(|f| NextHopEncoding::via_ipv6(*f))
                .collect(),
        ));
    }
    // RFC 7911 §4: one capability with a tuple per `add-path` family. The
    // ability to receive and the ability to send are separate statements,
    // and a family can have either or both.
    let paths = add_path_tuples(n);
    if !paths.is_empty() {
        all.push(Capability::AddPath(paths));
    }
    // RFC 5291 §5: which filters we take, and which we have.
    let tuples: Vec<FilterTuple> = (n.families.iter())
        .filter_map(|family| {
            let send = filters.iter().any(|(f, _)| f == family);
            let mode = AddPathMode::of(n.orf_prefix.receive.is_some(), send)?;
            Some(FilterTuple {
                family: *family,
                kind: ADDRESS_PREFIX,
                mode,
            })
        })
        .collect();
    if !tuples.is_empty() {
        all.push(Capability::RouteFilters(tuples));
    }
    all
}

/// How the routes to IP prefixes go to and come from `n`.
fn edge(config: &bgpfc_config::Config, n: &Neighbor) -> Edge {
    let v4 = n.families.contains(&AddressFamily::IPV4_LABELED);
    let v6 = n.families.contains(&AddressFamily::IPV6_LABELED);
    if config.vrf.is_some() && n.is_in_vpn() {
        Edge::Vpn
    } else if (config.mpls.is_some() || config.bird.is_some()) && (v4 || v6) {
        Edge::Labeled { v4, v6 }
    } else {
        Edge::None
    }
}

/// Whether we are a route server for `n`.
fn route_server(n: &Neighbor) -> RouteServer {
    match n.route_server_client {
        ast::RouteServerClient::Yes => RouteServer::ForClient,
        ast::RouteServerClient::BestOnly => RouteServer::BestOnly,
        ast::RouteServerClient::No => RouteServer::No,
    }
}

/// The per-peer configuration for `n`.
pub(crate) fn peer_config(
    config: &bgpfc_config::Config,
    n: &Neighbor,
    auth: Option<&PeerAuth>,
) -> PeerConfig {
    let (kind, router_id) = (config.kind(n), config.router_id);
    let edge = edge(config, n);
    // RFC 5065 §4: the Confederation Identifier outside, the Member-AS Number
    // inside.
    let local_as = match kind {
        PeerKind::External => config.outside_as(),
        PeerKind::Internal | PeerKind::Confederation => config.local_as,
    };
    // RFC 7705: an external neighbor knows us by `local-as`, and an internal
    // one may (§3.3, §4.2).
    let external = kind == PeerKind::External;
    let mut fsm = match n.local_as {
        Some(l) if external => Config::new(l.asn, router_id, n.remote_as),
        _ => Config::new(local_as, router_id, n.remote_as),
    };
    fsm.alias = n.local_as.filter(|_| !external).map(|l| l.asn);
    if config.confederation.is_some() && !external {
        fsm.confederation = Confederation::Member;
    }
    fsm.hold_time = n.hold_time;
    fsm.keepalive_time = n.keepalive_time;
    fsm.connect_retry_time = n.connect_retry_time;
    fsm.passive = n.passive;
    fsm.collision_detect_established = n.collision_detect_established;
    // RFC 4486 §4: the bound on consecutive automatic restarts, with the
    // RFC 4271 §8.1.1 damping it applies to.
    fsm.damping = Some(Damping {
        restart_limit: n.restart_limit,
        ..Damping::default()
    });
    let waits = n.also.iter().find_map(|a| match a {
        Also::Waits(w) => Some(w),
        _ => None,
    });
    if let Some(w) = waits {
        let seconds = |n: u32| Duration::from_secs(n.into());
        let (least, most) = w.after_errors;
        fsm.damping = Some(Damping {
            restart_limit: n.restart_limit,
            initial: seconds(least),
            max: seconds(most.max(least)),
            forget_after: seconds(w.forget),
        });
        fsm.connect_delay = Some(seconds(w.connect_delay));
        // Of zero, none is waited for.
        if w.open > 0 {
            fsm.open_hold_time = seconds(w.open);
        }
    }
    fsm.send_hold_time = match n.send_hold_time {
        ast::SendHoldTime::Default => SendHoldTime::Default,
        ast::SendHoldTime::Twice => SendHoldTime::Twice,
        ast::SendHoldTime::Off => SendHoldTime::Disabled,
        ast::SendHoldTime::Seconds(s) => SendHoldTime::Fixed(Duration::from_secs(u64::from(s))),
    };
    // RFC 4760 §8: one Multiprotocol capability per configured family;
    // RFC 5291 §5: which filters we take, and which we have.
    let filters = config.filters(n);
    fsm.capabilities = capabilities(config, n, &filters);
    fsm.signed_paths = signed_paths_needed(n);
    // RFC 9234 §4.1, §4.2: our BGP Role, advertised and checked by the FSM
    // on an external session.
    fsm.role = n.role;
    // RFC 4724 §3, RFC 8538 §2: the Graceful Restart capability, with the
    // Restart Time; the Restart State and Forwarding State bits are the
    // peer thread's to fill in for each OPEN.
    fsm.graceful_restart = n.graceful_restart.map(|gr| bgpfc_fsm::GracefulRestart {
        restart_time: gr.restart_time,
        aware: gr.aware,
    });
    demands(n, &mut fsm);
    // RFC 9494 §3.1.
    fsm.long_lived.clone_from(&n.long_lived);
    // RFC 4271 §10: jitter from something that differs per process.
    fsm.jitter_seed = jitter_seed(&n.addr);
    let ttls = ttls(kind, n);
    PeerConfig {
        addr: n.addr,
        port: n.port,
        fsm,
        allow_as_set: n.allow_as_set,
        disable_after: (n.also.iter()).find_map(|a| match a {
            Also::DisableAfterCease(subcodes) => Some(subcodes.clone()),
            _ => None,
        }),
        settings: NeighborSettings {
            stale_time: n.graceful_restart.map(|gr| gr.stale_time),
            filter_entries: n.orf_prefix.receive,
            damping: n.damping.map(|d| bgpfc_rib::Damping {
                suppress: d.suppress,
                reuse: d.reuse,
                half_life: d.half_life,
                max_suppress: d.max_suppress,
            }),
            refresh_stale_time: n.enhanced_refresh.map(|e| e.stale_time),
            reflector: config.reflector(n).map(|r| Reflector {
                router_id: config.router_id,
                cluster_id: r.cluster_id,
                client: r.client,
                client_to_client: r.client_to_client,
            }),
            options: session_options(config, n, edge, &ttls),
        },
        ttl: ttls.sent,
        min_ttl: ttls.least,
        watch: watch(n),
        local: n.local_address,
        device: config.device_of(n).map(ToOwned::to_owned),
        free_bind: n.also.contains(&Also::FreeBind),
        filters,
        auth: auth.cloned(),
        single_hop: ttls.single_hop,
    }
}

/// What the operator demands of the neighbor's OPEN.
fn demands(n: &Neighbor, fsm: &mut Config) {
    for also in &n.also {
        match also {
            Also::MinHoldTime(n) => fsm.min_hold_time = *n,
            Also::MinKeepaliveTime(n) => fsm.min_keepalive_time = *n,
            Also::Require(c) => fsm.required.push(c.clone()),
            _ => {}
        }
    }
}

/// What of its link ends the session of `n`.
fn watch(n: &Neighbor) -> Watch {
    if !n.also.contains(&Also::Direct) {
        Watch::Nothing
    } else if n.also.contains(&Also::NoLinkCheck) {
        Watch::Address
    } else {
        Watch::Carrier
    }
}

/// What only the RIB acts on.
fn session_options(
    config: &bgpfc_config::Config,
    n: &Neighbor,
    edge: Edge,
    ttls: &Ttls,
) -> SessionOptions {
    let external = config.kind(n) == PeerKind::External;
    let own_as = n.also.iter().find_map(|a| match a {
        Also::OwnAs(times) => Some(*times),
        _ => None,
    });
    // BIRD takes any neighbor to be on a link of ours that the file says is.
    let near = n.also.contains(&Also::Direct) || config.bird.is_none() && ttls.is_near(n);
    let link = if near {
        Link::Shared(None)
    } else if !external {
        Link::Near(None)
    } else {
        Link::Apart
    };
    SessionOptions {
        local_as: n.local_as.filter(|_| external).map(|l| LocalAs {
            asn: l.asn,
            prepend_inbound: !l.no_prepend,
            replace: l.replace,
        }),
        // One IP hop away, whether TTL 1 or `ttl-security 1` holds it
        // to that.
        any_first_as: n.first_as == ast::FirstAs::Any,
        flow_validation: match n.flow_validation {
            ast::FlowValidation::On => bgpfc_rib::FlowValidation::On,
            ast::FlowValidation::Off => bgpfc_rib::FlowValidation::Off,
        },
        route_server: route_server(n),
        aigp: n.aigp.unwrap_or(!external),
        sr_domain: if n.segment_routing.unwrap_or(!external) {
            bgpfc_rib::SrDomain::Inside
        } else {
            bgpfc_rib::SrDomain::Outside
        },
        // The session tells.
        long_lived: LongLived::default(),
        // With BIRD's filters a next hop is ours unless they say another.
        services: if config.bird.is_some() {
            ServiceNextHop::Ours
        } else {
            ServiceNextHop::Kept
        },
        edge,
        signing: path_signing(n),
        own_as: own_as.unwrap_or(0),
        passes: Passes {
            local_pref: n.also.contains(&Also::LocalPref),
            med: n.also.contains(&Also::Med),
            communities: if n.also.contains(&Also::AnyCommunities) {
                Communities::Passed
            } else if n.also.contains(&Also::HeedCommunities) {
                Communities::Heeded
            } else {
                Communities::Usual
            },
        },
        compares: Compares {
            any_length: n.also.contains(&Also::AnyLength),
            // NOTE(interop): with `gateway direct` of BIRD the next hop is on a link of ours,
            // and nobody is asked what it costs to get there, an IGP over that link either.
            any_cost: n.also.contains(&Also::AnyCost)
                || (config.bird.is_some() && n.next_hop_check == ast::NextHopCheck::On)
                    && n.fixed_cost().is_none(),
            cost: n.fixed_cost(),
            all_meds: n.also.contains(&Also::AllMeds),
            among_equals: if n.also.contains(&Also::PreferOlder) {
                AmongEquals::Older
            } else {
                AmongEquals::Lowest
            },
        },
        rejected: if n.also.contains(&Also::KeepFiltered) {
            Rejected::Held
        } else {
            Rejected::Dropped
        },
        // The RIB finds it out.
        link_local: None,
        other_addr: None,
        link,
        scope: None,
        link_local_format: (n.also.iter())
            .find_map(|a| match a {
                Also::LinkLocalFormat(f) => Some(match f {
                    ast::LinkLocalFormat::Native => LinkLocalFormat::Native,
                    ast::LinkLocalFormat::Single => LinkLocalFormat::Single,
                    ast::LinkLocalFormat::Double => LinkLocalFormat::Double,
                }),
                _ => None,
            })
            .unwrap_or(if config.bird.is_some() {
                LinkLocalFormat::Native
            } else {
                LinkLocalFormat::Double
            }),
        next_hop_self: match n.next_hop_self {
            ast::NextHopSelf::No => NextHopSelf::No,
            ast::NextHopSelf::Yes => NextHopSelf::All,
            ast::NextHopSelf::External => NextHopSelf::External,
            ast::NextHopSelf::Internal => NextHopSelf::Internal,
        },
        // BIRD has its `gateway direct` hold for internal neighbors as well.
        on_link_next_hops: n.next_hop_check == ast::NextHopCheck::On
            && (config.bird.is_some() || external && ttls.is_near(n)),
    }
}

/// The TTLs of a neighbor's connections.
struct Ttls {
    /// What everything to it is sent with; `None` for the system's.
    sent: Option<NonZeroU8>,
    /// The least taken from it; `None` for any.
    least: Option<NonZeroU8>,
    /// Whether it is an external neighbor held to one hop.
    single_hop: bool,
}

impl Ttls {
    /// Whether they hold `n` to one hop, as TTL 1 or `ttl-security 1` does.
    fn is_near(&self, n: &Neighbor) -> bool {
        self.single_hop || n.ttl_security == Some(NonZeroU8::MIN)
    }
}

/// The TTLs for `n`. As FRR and BIRD do: an external neighbor is taken to
/// be directly connected, TTL 1, unless `multihop` says otherwise, and so is
/// one in another Member-AS of our confederation; an
/// internal one keeps the system's TTL (`None`) unless `multihop` sets one
/// (`docs/config.md`, "Neighbors"). With `ttl-security HOPS`, RFC 5082 §3:
/// 255 is sent, and a packet from HOPS away arrives with at least 256 -
/// HOPS, as each router on the way takes one off.
fn ttls(kind: PeerKind, n: &Neighbor) -> Ttls {
    if let Some(hops) = n.ttl_security {
        return Ttls {
            sent: Some(NonZeroU8::MAX),
            least: NonZeroU8::new(255 - (hops.get() - 1)),
            single_hop: false,
        };
    }
    let external = kind != PeerKind::Internal;
    let (sent, single_hop) = match n.multihop {
        Some(ttl) => (Some(ttl), false),
        None if external => (Some(NonZeroU8::MIN), true),
        None => (None, false),
    };
    Ttls {
        sent,
        least: None,
        single_hop,
    }
}

/// The tuples of the ADD-PATH capability for `n` (RFC 7911 §4), in the
/// order of its `families`: Receive for a family with `add-path receive`,
/// Send for one with `add-path send`, Both for one with both. Validation
/// leaves no `add-path` family outside `families`.
fn add_path_tuples(n: &Neighbor) -> Vec<AddPathTuple> {
    n.families
        .iter()
        .filter_map(|family| {
            let receive = n.add_path_receive.contains(family);
            let send = n.add_path_send.iter().any(|(f, _)| f == family);
            AddPathMode::of(receive, send).map(|mode| AddPathTuple {
                family: *family,
                mode,
            })
        })
        .collect()
}

/// Every neighbor's `add-path send` limits (RFC 7911 §5), for the RIB
/// thread; an empty list for a neighbor that sends one path per prefix.
pub(crate) fn add_path_limits(config: &bgpfc_config::Config) -> AddPathLimits {
    let all = config.neighbors.iter();
    all.map(|n| (n.addr, paths_sent(n))).collect()
}

fn paths_sent(n: &ast::Neighbor) -> Vec<(AddressFamily, PathLimit)> {
    let limit = |send: &ast::AddPathSend| match send {
        ast::AddPathSend::Best(count) => PathLimit::Best(*count),
        ast::AddPathSend::All => PathLimit::All,
    };
    let all = n.add_path_send.iter();
    all.map(|(family, send)| (*family, limit(send))).collect()
}

/// Every neighbor's `advertisement-interval`, for the RIB thread.
pub(crate) fn advertisement_intervals(config: &bgpfc_config::Config) -> Intervals {
    config
        .neighbors
        .iter()
        .map(|n| (n.addr, n.advertisement_interval))
        .collect()
}

/// Every neighbor's `maximum-prefix` limits (RFC 4271 §6.7), for the RIB
/// thread.
pub(crate) fn prefix_limits(config: &bgpfc_config::Config) -> PrefixLimits {
    config
        .neighbors
        .iter()
        .map(|n| (n.addr, n.maximum_prefix.iter().map(prefix_limit).collect()))
        .collect()
}

/// All of these for one neighbor.
pub(crate) fn new_neighbor(n: &ast::Neighbor) -> NewNeighbor {
    NewNeighbor {
        addr: n.addr,
        interval: n.advertisement_interval,
        prefix_limits: n.maximum_prefix.iter().map(prefix_limit).collect(),
        add_path_send: paths_sent(n),
    }
}

/// How long a session waits that is not to come back by itself: ten years, which a clock can
/// count.
pub(crate) const NEVER: Duration = Duration::from_hours(24 * 3650);

/// A `maximum-prefix` as the RIB takes it.
fn prefix_limit(m: &MaximumPrefix) -> PrefixLimit {
    PrefixLimit {
        family: m.family,
        counted: match m.on {
            LimitOn::Accepted => Counted::Accepted,
            LimitOn::Received => Counted::Received,
            LimitOn::Kept => Counted::Kept,
            LimitOn::Sent => Counted::Sent,
        },
        max: m.max,
        // The number of routes that is that share or more.
        warn_at: m.warn.map(|percent| {
            let at = (u64::from(m.max) * u64::from(percent)).div_ceil(100);
            // invariant: at most `max`.
            u32::try_from(at).unwrap_or(m.max)
        }),
        over: match m.action {
            LimitAction::Shutdown => Over::End { restart: None },
            LimitAction::Restart(after) => Over::End {
                restart: Some(after),
            },
            // Until a command starts it.
            LimitAction::Disable => Over::End {
                restart: Some(NEVER),
            },
            LimitAction::Discard => Over::Discard,
            LimitAction::Log => Over::Keep,
        },
    }
}

/// What the RIB thread needs to know about every neighbor.
pub(crate) fn rib_settings(config: &bgpfc_config::Config) -> RibSettings {
    RibSettings {
        intervals: advertisement_intervals(config),
        prefix_limits: prefix_limits(config),
        add_path_send: add_path_limits(config),
        here: crate::planes::reach(config),
        plane: 0,
        roads: Crossroads::default(),
        part: None,
    }
}

/// What a reload that changed `maximum-paths` or `multipath-relax` answers.
pub(crate) fn multipath_note(config: &bgpfc_config::Config) -> String {
    let m = config.multipath;
    format!(
        "maximum-paths external {} internal {}{}",
        m.external,
        m.internal,
        if m.relax { ", multipath-relax" } else { "" }
    )
}

/// An `aggregate` as the RIB takes it.
fn aggregation(config: &bgpfc_config::Config, a: &ast::Aggregate) -> Aggregation {
    // Those of an entry as the policies have them (`docs/config.md`).
    let range = |e: &ast::PrefixEntry| {
        let own = e.prefix.prefix_len();
        let longest = if e.prefix.addr().is_ipv4() { 32 } else { 128 };
        match (e.ge, e.le) {
            (None, None) => (e.prefix, own, own),
            (ge, le) => (e.prefix, ge.unwrap_or(own), le.unwrap_or(longest)),
        }
    };
    let list = a.contributors.as_ref().and_then(|l| config.prefix_list(l));
    Aggregation {
        contributors: list.map(|l| l.entries.iter().map(range).collect()),
        // Ours is the default.
        origin_as: a.origin_as.filter(|asn| *asn != config.outside_as()),
        summary_only: a.summary_only,
        communities: a.communities.clone(),
        large_communities: a.large_communities.clone(),
    }
}

fn way(way: &ast::Way) -> Way {
    match way {
        ast::Way::Gateway(a) => Way::Gateway(*a),
        ast::Way::Recursive(a) => Way::Recursive(*a),
        ast::Way::At {
            router,
            interface,
            onlink,
        } => Way::At {
            router: *router,
            interface: interface.clone(),
            onlink: *onlink,
        },
        ast::Way::Link(name) => Way::Link(name.clone()),
        ast::Way::Unreachable => Way::Drop(Hop::UNREACHABLE),
        ast::Way::Prohibit => Way::Drop(Hop::PROHIBIT),
        ast::Way::Labeled(way, labels) => {
            let labels: Vec<Label> = labels.iter().copied().filter_map(Label::new).collect();
            // invariant: the reader takes no more than there may be.
            let labels = Stack::new(&labels).unwrap_or_default();
            Way::Labeled(Box::new(self::way(way)), labels)
        }
        ast::Way::Lit(way) => Way::Lit(Box::new(self::way(way))),
        ast::Way::Alive(way) => Way::Alive(Box::new(self::way(way))),
        ast::Way::Several(all) => {
            Way::Several(all.iter().map(|(w, n)| (self::way(w), *n)).collect())
        }
    }
}

/// `originate`, `redistribute` and `aggregate` as the RIB takes them.
pub(crate) fn origination(config: &bgpfc_config::Config) -> Origination {
    let block = config.mpls.and_then(|m| m.srgb);
    let block = block.map(|(a, b)| (a.to_u32(), b.to_u32() - a.to_u32() + 1));
    let network = |n: &ast::Network| Network {
        prefix_sid: (n.label_index.zip(block)).map(|(i, b)| tunnel::prefix_sid(i, b)),
        if_route: n.if_route,
        discard: n.discard,
        way: n.way.as_ref().map(way),
        communities: n.communities.clone(),
        large_communities: n.large_communities.clone(),
        source: n.source,
    };
    // What filters know a route of the kernel's by.
    let mark = |of| {
        config
            .bird
            .as_ref()
            .and_then(|_| bgpfc_policy::number_of(of))
    };
    let sources = (config.redistribute.iter()).flat_map(|r| r.sources.iter().copied());
    let (mut networks, mut further) = (BTreeMap::new(), BTreeMap::new());
    for n in config.originate.iter().flat_map(|o| &o.networks) {
        if let Entry::Vacant(first) = networks.entry(n.prefix) {
            first.insert(network(n));
            continue;
        }
        let mut its = further.range((n.prefix, 0)..=(n.prefix, u32::MAX));
        let last = its.next_back().map_or(0, |(k, _): (&(Prefix, u32), _)| k.1);
        further.insert((n.prefix, last + 1), network(n));
    }
    Origination {
        marks: OwnMarks {
            protocol: mark(Known::KrtSource),
            metric: mark(Known::KrtMetric),
            sources: sources.collect(),
        },
        networks,
        objects: (config.bird.iter().flat_map(|b| &b.objects))
            .map(|(family, key, n)| (*family, key.clone(), network(n)))
            .collect(),
        further,
        protocols: (config.redistribute.iter())
            .flat_map(|r| r.protocols.iter().copied())
            .collect(),
        aggregates: (config.aggregates.iter())
            .map(|a| (a.prefix, aggregation(config, a)))
            .collect(),
    }
}

/// The protocols of a file in BIRD's language that give labels, as the RIB takes them.
pub(crate) fn labelers(config: &bgpfc_config::Config) -> Vec<Labeler> {
    let all = config.bird.iter().flat_map(|b| &b.labelers);
    let protocols = config.bird.as_ref().map_or(&[][..], |b| &b.protocols);
    let name = |n: u16| protocols.get(usize::from(n)).map(|p| p.name.to_string());
    let one = |l: &bgpfc_config::bird::Labeler| Labeler {
        name: name(l.source).unwrap_or_default(),
        source: l.source,
        neighbor: l.neighbor,
        range: l.range,
        fixed: l.fixed,
        vrf: l.vrf.as_ref().map(ToString::to_string),
        announces: l.announces,
    };
    all.map(one).collect()
}

/// What its `l3vpn` protocols take to other tables from those that `config` is of.
pub(crate) fn crossings(config: &bgpfc_config::Config) -> Vec<Crossing> {
    let all = config.bird.iter().flat_map(|b| &b.crossings);
    let protocols = config.bird.as_ref().map_or(&[][..], |b| &b.protocols);
    let one = |c: &bgpfc_config::bird::Crossing| Crossing {
        name: (protocols.get(usize::from(c.source)))
            .map_or_else(Arc::default, |p| Arc::clone(&p.name)),
        source: c.source,
        family: c.export.family,
        into: match &c.into {
            CrossesInto::Vpn { rd, export, vrf } => Into::Vpn {
                rd: *rd,
                export: export.clone(),
                vrf: vrf.as_ref().map(ToString::to_string),
            },
            CrossesInto::Vrf { import } => Into::Vrf {
                import: import.clone().map_or(Targets::All, Targets::Within),
            },
        },
    };
    all.map(one).collect()
}

/// `igp-cost` as the RIB takes it.
pub(crate) const fn igp_cost(config: &bgpfc_config::Config) -> IgpCost {
    match config.igp_cost {
        ast::IgpCost::Off => IgpCost::Off,
        ast::IgpCost::KernelMetric => IgpCost::KernelMetric,
        ast::IgpCost::Learned => IgpCost::Learned,
    }
}

/// `maximum-paths` and `multipath-relax` as the RIB takes them.
pub(crate) fn multipath(config: &bgpfc_config::Config) -> bgpfc_rib::Multipath {
    let bgpfc_config::Multipath {
        external,
        internal,
        relax,
    } = config.multipath;
    bgpfc_rib::Multipath {
        external,
        internal,
        relax,
    }
}

/// The RIB the RIB thread starts with: `policies`, a jitter seed for the
/// advertisement intervals (RFC 4271 §10: they are jittered too), and the
/// `rpki` block's `enforcement`, `aspa` and `startup`. RFC 6811 §2: a route leaves
/// the decision process for its validation state only when "explicitly
/// configured to do so", and §5 names "rejecting all "invalid" routes"
/// among the policies; both are set before any route arrives, so that
/// every route is judged under them from the first. The startup setting
/// is the one in effect ([`rpki::startup`]): the block's with a mode that
/// validates, whose client starts before any neighbor, `accept` with
/// `mode disabled`. `Rib` itself starts with `off` and `accept`, and acts
/// on nothing until told.
pub(crate) fn rib(config: &bgpfc_config::Config, policies: Box<dyn Policies>) -> Rib {
    let mut rib = Rib::with_policies(ases(config), policies);
    rib.set_page(TABLE_PAGE);
    rib.set_times(config.route_times, Instant::now());
    rib.set_jitter_seed(jitter_seed(&"rib"));
    // RFC 4456 §8: the ORIGINATOR_ID our own routes come back with.
    rib.set_router_id(config.router_id);
    if let Some(mpls) = config.mpls {
        rib.set_labels(mpls.first..=mpls.last);
        if let Some((first, last)) = mpls.srgb {
            rib.set_label_block(&(first..=last));
        }
    }
    rib.set_labelers(labelers(config), Instant::now(), &mut Vec::new());
    rib.set_crossings(crossings(config), &mut Vec::new());
    if let Some(srv6) = &config.srv6 {
        rib.set_services(Services {
            sid: srv6.sid.as_ref().map(|(sid, _)| *sid),
        });
    }
    if let Some(vpn) = config.vrf.as_ref().and_then(|v| v.vpn.as_ref()) {
        rib.set_vrf(Vrf {
            rd: vpn.rd,
            import: vpn.import.clone(),
            export: vpn.export.clone(),
            service: match vpn.service {
                ast::VpnService::Label(label) => Service::Label(label),
                ast::VpnService::Sid(sid) => Service::Sid(sid),
            },
            next_hop: vpn.next_hop,
        });
    }
    // With no route held, nothing is judged again: the report that says
    // so is dropped, as the start line already names the mode.
    let mut report = Vec::new();
    rib.set_multipath(multipath(config), &mut report);
    let on = config.resolve_via_default;
    rib.set_resolving(igp_cost(config), on, Instant::now(), &mut report);
    rib.set_enforcement(config.rpki.enforcement, Instant::now(), &mut report);
    rib.set_aspa(config.rpki.aspa, Instant::now(), &mut report);
    rib.set_startup(rpki::startup(&config.rpki), Instant::now(), &mut report);
    rib.set_draining(
        crate::drain::configured(config),
        Instant::now(),
        &mut report,
    );
    debug_assert!(
        report.iter().all(|o| match o {
            Output::Enforcement(r) => r.routes == 0,
            Output::Startup(r) => r.routes == 0,
            Output::Aspa(r) => r.routes == 0,
            _ => false,
        }),
        "{report:?}"
    );
    rib
}

/// A jitter seed that differs per process and per `salt` (a peer's
/// address, or the RIB), from the clock and the hasher's random keys; std
/// has no RNG.
pub(crate) fn jitter_seed(salt: &impl std::hash::Hash) -> u64 {
    use std::hash::{BuildHasher, Hash, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    salt.hash(&mut h);
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos()
        .hash(&mut h);
    h.finish() | 1
}

#[cfg(test)]
mod tests {
    use bgpfc_wire::types::{Afi, Asn};

    use super::*;
    use bgpfc_wire::types::AddressFamily;
    use std::net::IpAddr;

    #[test]
    fn a_client_makes_us_a_reflector_to_the_internal_neighbors() {
        // RFC 4456 §6: every internal peer is a client or a non-client; §7:
        // the cluster is our BGP Identifier unless configured.
        let reflectors = |global: &str, client: &str| -> Vec<Option<Reflector>> {
            let cfg = bgpfc_config::parse_str(
                "t",
                &format!(
                    "router-id 192.0.2.1; local-as 65000; {global}
                     policy A {{ term t {{ action accept; }} }}
                     neighbor 192.0.2.2 {{ remote-as 65000; import A; export A; {client} }}
                     neighbor 192.0.2.3 {{ remote-as 65000; import A; export A; }}
                     neighbor 192.0.2.4 {{ remote-as 65001; import A; export A; }}"
                ),
            )
            .unwrap();
            cfg.neighbors
                .iter()
                .map(|n| peer_config(&cfg, n, None).settings.reflector)
                .collect()
        };
        let us = |cluster_id: u32, client: bool, client_to_client: bool| {
            Some(Reflector {
                router_id: bgpfc_wire::types::RouterId::new(0xc000_0201).unwrap(),
                cluster_id: bgpfc_wire::types::ClusterId(cluster_id),
                client,
                client_to_client,
            })
        };
        let client = "route-reflector-client yes;";
        assert_eq!(reflectors("cluster-id 192.0.2.9;", ""), [None, None, None]);
        assert_eq!(
            reflectors("", client),
            [
                us(0xc000_0201, true, true),
                us(0xc000_0201, false, true),
                None
            ]
        );
        assert_eq!(
            reflectors(
                "cluster-id 192.0.2.9; client-to-client-reflection no;",
                client
            ),
            [
                us(0xc000_0209, true, false),
                us(0xc000_0209, false, false),
                None
            ]
        );
    }

    #[test]
    fn neighbor_becomes_peer_config() {
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.1; local-as 65000;
             policy A { term t { action accept; } }
             neighbor 192.0.2.2 {
                 remote-as 65001; port 1179; hold-time 30; keepalive-time 5;
                 connect-retry-time 7; send-hold-time 120; families ipv6-unicast;
                 import A; export A; passive yes; allow-as-set yes;
                 collision-detect-established yes; restart-limit 3;
             }
             neighbor 192.0.2.3 { remote-as 65001; import A; export A; send-hold-time off; }",
        )
        .unwrap();
        let p = peer_config(&cfg, &cfg.neighbors[0], None);
        assert_eq!(p.addr, "192.0.2.2".parse::<IpAddr>().unwrap());
        assert_eq!(p.port, 1179);
        assert!(p.allow_as_set);
        assert_eq!(p.fsm.local_as, Asn(65_000));
        assert_eq!(p.fsm.remote_as, Asn(65_001));
        assert_eq!(p.fsm.hold_time.secs(), 30);
        assert_eq!(p.fsm.keepalive_time, Some(Duration::from_secs(5)));
        assert_eq!(p.fsm.connect_retry_time, Duration::from_secs(7));
        assert_eq!(
            p.fsm.send_hold_time,
            SendHoldTime::Fixed(Duration::from_secs(120))
        );
        assert!(p.fsm.passive);
        assert!(p.fsm.collision_detect_established);
        assert_eq!(p.fsm.damping.and_then(|d| d.restart_limit), Some(3));
        assert_eq!(
            p.fsm.capabilities,
            vec![
                Capability::Multiprotocol(AddressFamily::IPV6_UNICAST),
                Capability::RouteRefresh,
                Capability::ExtendedMessage,
                // RFC 9494 §3.1: that we know what stale routes are.
                Capability::LongLived(Vec::new()),
                Capability::EnhancedRouteRefresh,
            ]
        );
        assert_ne!(p.fsm.jitter_seed, 0);
        let q = peer_config(&cfg, &cfg.neighbors[1], None);
        assert_eq!(q.fsm.send_hold_time, SendHoldTime::Disabled);
        // The config crate's default is the FSM's.
        assert_eq!(
            bgpfc_config::ast::DEFAULT_RESTART_LIMIT,
            bgpfc_fsm::DEFAULT_RESTART_LIMIT
        );
        assert_eq!(q.fsm.damping, Some(Damping::default()));
        assert_eq!(q.fsm.hold_time.secs(), 90);
        assert_eq!(q.fsm.capabilities.len(), 6);
    }

    /// docs/config.md, "Neighbors": TTL 1 to an external neighbor unless
    /// `multihop`, the system's to an internal one unless `multihop`.
    #[test]
    fn external_neighbors_send_with_ttl_one_unless_multihop() {
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.1; local-as 65000;
             policy A { term t { action accept; } }
             neighbor 192.0.2.2 { remote-as 65001; import A; export A; }
             neighbor 192.0.2.3 { remote-as 65001; import A; export A; multihop; }
             neighbor 192.0.2.4 { remote-as 65001; import A; export A; multihop 2; }
             neighbor 192.0.2.5 { remote-as 65000; import A; export A; }
             neighbor 192.0.2.6 { remote-as 65000; import A; export A; multihop; }
             neighbor 192.0.2.7 { remote-as 65000; import A; export A; multihop 3; }
             neighbor 192.0.2.8 {
                 remote-as 65001; import A; export A; local-address 192.0.2.1;
             }
             neighbor 192.0.2.9 { remote-as 65001; import A; export A; ttl-security; }
             neighbor 192.0.2.10 { remote-as 65000; import A; export A; ttl-security 3; }",
        )
        .unwrap();
        let least: Vec<Option<u8>> = cfg
            .neighbors
            .iter()
            .map(|n| peer_config(&cfg, n, None).min_ttl)
            .map(|t| t.map(NonZeroU8::get))
            .collect();
        // RFC 5082 §3: 255 from a neighbor one hop away, and one less for
        // each router between.
        assert_eq!(least[..7], [None; 7]);
        assert_eq!(least[7..], [Some(255), Some(253)]);
        let sent: Vec<(Option<u8>, bool, Option<IpAddr>)> = cfg
            .neighbors
            .iter()
            .map(|n| {
                let p = peer_config(&cfg, n, None);
                (p.ttl.map(NonZeroU8::get), p.single_hop, p.local)
            })
            .collect();
        let local: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(
            sent,
            [
                (Some(1), true, None),
                (Some(255), false, None),
                (Some(2), false, None),
                (None, false, None),
                (Some(255), false, None),
                (Some(3), false, None),
                (Some(1), true, Some(local)),
                (Some(255), false, None),
                (Some(255), false, None),
            ]
        );
    }

    #[test]
    fn graceful_restart_reaches_the_fsm_and_the_stale_timer_the_peer() {
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.1; local-as 65000;
             policy A { term t { action accept; } }
             neighbor 192.0.2.2 { remote-as 65001; import A; export A;
                 graceful-restart yes; restart-time 90; stale-time 200; }
             neighbor 192.0.2.3 { remote-as 65001; import A; export A; }
             neighbor 192.0.2.4 { remote-as 65001; import A; export A; graceful-restart no; }",
        )
        .unwrap();
        let p = peer_config(&cfg, &cfg.neighbors[0], None);
        // RFC 4724 §3: advertised with the Restart Time configured.
        assert_eq!(
            p.fsm.graceful_restart.map(|g| g.restart_time.secs()),
            Some(90)
        );
        assert_eq!(p.settings.stale_time, Some(Duration::from_secs(200)));
        // By default only the neighbor's routes are kept, as BIRD does.
        let default = peer_config(&cfg, &cfg.neighbors[1], None);
        assert_eq!(default.fsm.graceful_restart.map(|g| g.aware), Some(true));
        assert!(default.settings.stale_time.is_some());
        // Off: no capability, nothing kept.
        let off = peer_config(&cfg, &cfg.neighbors[2], None);
        assert_eq!(off.fsm.graceful_restart, None);
        assert_eq!(off.settings.stale_time, None);
        let long_lived = |c: &Capability| matches!(c, Capability::LongLived(_));
        assert!(!off.fsm.capabilities.iter().any(long_lived));
    }

    #[test]
    fn enhanced_route_refresh_is_advertised_unless_turned_off() {
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.1; local-as 65000;
             policy A { term t { action accept; } }
             neighbor 192.0.2.2 { remote-as 65001; import A; export A; refresh-stale-time 90; }
             neighbor 192.0.2.3 { remote-as 65001; import A; export A; enhanced-refresh no; }",
        )
        .unwrap();
        let on = peer_config(&cfg, &cfg.neighbors[0], None);
        // RFC 7313 §3.1: capability 70, with the stale time for the RIB.
        assert!(
            on.fsm
                .capabilities
                .contains(&Capability::EnhancedRouteRefresh)
        );
        assert_eq!(
            on.settings.refresh_stale_time,
            Some(Duration::from_secs(90))
        );
        let off = peer_config(&cfg, &cfg.neighbors[1], None);
        assert!(
            !off.fsm
                .capabilities
                .contains(&Capability::EnhancedRouteRefresh)
        );
        assert_eq!(off.settings.refresh_stale_time, None);
    }

    /// RFC 8205 §2.2: to receive always, to send with a key, or within our own AS.
    #[test]
    fn signed_paths_are_offered_as_far_as_there_is_a_key() {
        let offers = |block: &str| {
            let text = format!(
                "router-id 192.0.2.1; local-as 65000; {block}
                 policy A {{ term a {{ action accept; }} }}
                 neighbor 192.0.2.2 {{ remote-as 65001; bgpsec required; bgpsec-not-valid drop;
                                       families ipv4-unicast; import A; export A; }}
                 neighbor 192.0.2.3 {{ remote-as 65000; bgpsec yes; import A; export A; }}
                 neighbor 192.0.2.4 {{ remote-as 65001; import A; export A; }}"
            );
            let cfg = bgpfc_config::parse_str("t", &text).unwrap();
            let of = |n: &Neighbor| {
                let p = peer_config(&cfg, n, None);
                let all = p.fsm.capabilities.iter().filter_map(|c| match c {
                    Capability::Bgpsec(s) => Some((s.afi, s.sends)),
                    _ => None,
                });
                (
                    all.collect::<Vec<_>>(),
                    p.fsm.signed_paths,
                    p.settings.options.signing.drops,
                )
            };
            cfg.neighbors.iter().map(of).collect::<Vec<_>>()
        };
        let (v4, v6) = (Afi::Ipv4, Afi::Ipv6);
        let inside = vec![(v4, false), (v4, true), (v6, false), (v6, true)];
        let [outside, internal, none] = &offers("")[..] else {
            panic!("three neighbors")
        };
        assert_eq!(*outside, (vec![(v4, false)], SignedPaths::Required, true));
        assert_eq!(*internal, (inside, SignedPaths::Wanted, false));
        assert_eq!(*none, (vec![], SignedPaths::Wanted, false));
        let with_key = &offers("bgpsec { key-file \"/k\"; }")[0];
        assert_eq!(with_key.0, [(v4, false), (v4, true)]);
    }

    #[test]
    fn a_role_reaches_the_fsm_with_its_strict_mode() {
        use bgpfc_wire::role::{LocalRole, Role};
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.1; local-as 65000;
             policy A { term t { action accept; } }
             neighbor 192.0.2.2 { remote-as 65001; import A; export A; role customer; }
             neighbor 192.0.2.3 { remote-as 65001; import A; export A; role rs; role-strict yes; }
             neighbor 192.0.2.4 { remote-as 65001; import A; export A; }",
        )
        .unwrap();
        let roles: Vec<_> = cfg
            .neighbors
            .iter()
            .map(|n| peer_config(&cfg, n, None).fsm.role)
            .collect();
        assert_eq!(
            roles,
            [
                Some(LocalRole {
                    role: Role::Customer,
                    strict: false
                }),
                Some(LocalRole {
                    role: Role::RouteServer,
                    strict: true
                }),
                None
            ]
        );
    }

    #[test]
    fn extended_next_hop_is_advertised_only_when_configured() {
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.1; local-as 65000;
             policy A { term t { action accept; } }
             neighbor 2001:db8::2 { remote-as 65001; import A; export A; extended-next-hop yes; }
             neighbor 2001:db8::3 { remote-as 65001; import A; export A; }",
        )
        .unwrap();
        // RFC 8950 §4 / §6.1: <1, 1, 2> after the other capabilities.
        let p = peer_config(&cfg, &cfg.neighbors[0], None);
        assert_eq!(
            p.fsm.capabilities.last(),
            Some(&Capability::ExtendedNextHop(vec![
                NextHopEncoding::IPV4_UNICAST_VIA_IPV6
            ]))
        );
        let q = peer_config(&cfg, &cfg.neighbors[1], None);
        assert!(
            !q.fsm
                .capabilities
                .iter()
                .any(|c| matches!(c, Capability::ExtendedNextHop(_)))
        );
    }

    #[test]
    fn add_path_is_advertised_per_family_and_direction_only_when_configured() {
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.1; local-as 65000;
             policy A { term t { action accept; } }
             neighbor 192.0.2.2 {
                 remote-as 65001; import A; export A;
                 add-path receive ipv4-unicast yes;
                 add-path send ipv4-unicast all;
                 add-path send ipv6-unicast 2;
             }
             neighbor 192.0.2.3 { remote-as 65001; import A; export A; add-path receive ipv6-unicast yes; }
             neighbor 192.0.2.4 { remote-as 65001; import A; export A; }",
        )
        .unwrap();
        // RFC 7911 §4: <1, 1, 3> for the family we do both for, <2, 1, 2>
        // for the one we only send, in one capability after the others.
        let p = peer_config(&cfg, &cfg.neighbors[0], None);
        assert_eq!(
            p.fsm.capabilities.last(),
            Some(&Capability::AddPath(vec![
                AddPathTuple {
                    family: AddressFamily::IPV4_UNICAST,
                    mode: AddPathMode::Both
                },
                AddPathTuple {
                    family: AddressFamily::IPV6_UNICAST,
                    mode: AddPathMode::Send
                },
            ]))
        );
        let q = peer_config(&cfg, &cfg.neighbors[1], None);
        assert_eq!(
            q.fsm.capabilities.last(),
            Some(&Capability::AddPath(vec![AddPathTuple {
                family: AddressFamily::IPV6_UNICAST,
                mode: AddPathMode::Receive
            }]))
        );
        // Neither: the capability is not sent at all.
        let r = peer_config(&cfg, &cfg.neighbors[2], None);
        assert!(
            !r.fsm
                .capabilities
                .iter()
                .any(|c| matches!(c, Capability::AddPath(_)))
        );
        let limits = add_path_limits(&cfg);
        assert_eq!(
            limits.get(&"192.0.2.2".parse::<IpAddr>().unwrap()),
            Some(&vec![
                (AddressFamily::IPV4_UNICAST, PathLimit::All),
                (AddressFamily::IPV6_UNICAST, PathLimit::Best(2)),
            ])
        );
        assert_eq!(
            limits.get(&"192.0.2.3".parse::<IpAddr>().unwrap()),
            Some(&Vec::new())
        );
        assert_eq!(rib_settings(&cfg).add_path_send, limits);
    }

    #[test]
    fn advertisement_intervals_reach_the_rib_per_neighbor() {
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.1; local-as 65000;
             policy A { term t { action accept; } }
             neighbor 192.0.2.2 { remote-as 65001; import A; export A; advertisement-interval 0; }
             neighbor 192.0.2.3 { remote-as 65000; import A; export A; }",
        )
        .unwrap();
        let i = advertisement_intervals(&cfg);
        assert_eq!(i.len(), 2);
        assert_eq!(
            i.get(&"192.0.2.2".parse::<IpAddr>().unwrap()),
            Some(&Some(Duration::ZERO))
        );
        // Not configured: the RIB thread picks the RFC 4271 §10 default.
        assert_eq!(i.get(&"192.0.2.3".parse::<IpAddr>().unwrap()), Some(&None));
        assert_ne!(jitter_seed(&"rib"), 0);
    }

    #[test]
    fn the_rib_starts_with_the_rpki_blocks_enforcement() {
        use bgpfc_rib::{AcceptAll, AspaMode, Enforcement};
        let with = |block: &str| {
            bgpfc_config::parse_str(
                "t",
                &format!("router-id 192.0.2.1; local-as 65000; {block}"),
            )
            .unwrap()
        };
        // Written or not, with validation on or off: the configured mode,
        // drop-invalid unless another is written (issue #61).
        for (block, mode) in [
            ("", Enforcement::DropInvalid),
            ("rpki { mode disabled; }", Enforcement::DropInvalid),
            (
                "rpki { mode external; cache 192.0.2.10; }",
                Enforcement::DropInvalid,
            ),
            (
                "rpki { mode external; enforcement prefer-valid; cache 192.0.2.10; }",
                Enforcement::PreferValid,
            ),
            (
                "rpki { mode external; enforcement off; cache 192.0.2.10; }",
                Enforcement::Off,
            ),
        ] {
            let cfg = with(block);
            let rib = rib(&cfg, Box::new(AcceptAll));
            assert_eq!(rib.enforcement(), mode, "{block}");
            assert_eq!(rib.aspa(), AspaMode::Off, "{block}");
            assert_eq!(rib.local_as(), Asn(65_000));
            assert_eq!(rib.peers().count(), 0);
        }
    }

    #[test]
    fn the_rib_starts_with_the_rpki_blocks_aspa() {
        use bgpfc_rib::{AcceptAll, AspaMode};
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.1; local-as 65000;
             rpki { mode external; aspa deprefer-invalid; cache 192.0.2.10; }",
        )
        .unwrap();
        let rib = rib(&cfg, Box::new(AcceptAll));
        assert_eq!(rib.aspa(), AspaMode::DepreferInvalid);
    }

    #[test]
    fn the_rib_starts_with_the_rpki_blocks_startup_while_it_validates() {
        use bgpfc_rib::{AcceptAll, Startup};
        let with = |block: &str| {
            bgpfc_config::parse_str(
                "t",
                &format!("router-id 192.0.2.1; local-as 65000; {block}"),
            )
            .unwrap()
        };
        // RFC 6811 §2: held only where the file says so, and only in a
        // mode that will bring the data that releases the routes.
        for (block, startup) in [
            ("", Startup::Accept),
            ("rpki { mode disabled; startup hold; }", Startup::Accept),
            ("rpki { mode external; cache 192.0.2.10; }", Startup::Accept),
            (
                "rpki { mode external; startup hold; cache 192.0.2.10; }",
                Startup::Hold,
            ),
            ("rpki { mode sidecar; startup hold; }", Startup::Hold),
            ("rpki { mode sidecar; startup accept; }", Startup::Accept),
        ] {
            let cfg = with(block);
            let rib = rib(&cfg, Box::new(AcceptAll));
            assert_eq!(rib.startup(), startup, "{block}");
        }
    }

    #[test]
    fn our_own_routes_reach_the_rib_through_their_policies() {
        use bgpfc_rib::LocalSource;
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.1; local-as 65000;
             policy SOME { term s { match prefix 192.0.2.0/24; action accept; } }
             originate { 192.0.2.0/24 { discard yes; } 198.51.100.0/24; }
             redistribute kernel { protocol ospf; policy SOME; }",
        )
        .unwrap();
        let own = origination(&cfg);
        assert_eq!(own.networks.len(), 2);
        assert!(own.networks[&"192.0.2.0/24".parse().unwrap()].discard);
        assert_eq!(own.protocols, [188]);
        let engine = bgpfc_policy::Engine::new(&cfg).unwrap();
        let mut rib = rib(&cfg, Box::new(engine));
        let route = |prefix: &str| {
            bgpfc_rib::nexthop::KernelChange::Route(bgpfc_rib::nexthop::KernelRoute {
                is_shared: false,
                prefix: prefix.parse().unwrap(),
                metric: 20,
                via: bgpfc_rib::nexthop::Via::Unreachable,
                protocol: 188,
            })
        };
        let kernel = vec![route("192.0.2.0/24"), route("203.0.113.0/24")];
        let update = bgpfc_rib::nexthop::KernelUpdate::Changes(kernel);
        rib.kernel(update, Instant::now(), &mut Vec::new());
        rib.set_origination(own, Instant::now(), &mut Vec::new());
        let of = |source: LocalSource| {
            (rib.loc_rib(AddressFamily::IPV4_UNICAST))
                .flat_map(|(prefix, _)| rib.routes(AddressFamily::IPV4_UNICAST, prefix))
                .filter(|r| r.peer == source.addr())
                .count()
        };
        // No policy takes them all; one takes what it says.
        assert_eq!(of(LocalSource::Originated), 2);
        assert_eq!(of(LocalSource::Redistributed), 1);
    }

    /// RFC 4271 §6.3 b) is for "an EBGP, where the sender and receiver are
    /// one IP hop away from each other".
    #[test]
    fn next_hops_are_checked_for_external_neighbors_a_hop_away() {
        for (statements, checked) in [
            ("remote-as 65001;", true),
            ("remote-as 65001; next-hop-check no;", false),
            ("remote-as 65001; multihop 2;", false),
            ("remote-as 65001; ttl-security 1;", true),
            ("remote-as 65001; ttl-security 2;", false),
            ("remote-as 65000;", false),
        ] {
            let cfg = bgpfc_config::parse_str(
                "t",
                &format!(
                    "router-id 192.0.2.1; local-as 65000;
                     policy A {{ term t {{ action accept; }} }}
                     neighbor 192.0.2.2 {{ {statements} import A; export A; }}"
                ),
            )
            .unwrap();
            let p = peer_config(&cfg, &cfg.neighbors[0], None);
            assert_eq!(
                p.settings.options.on_link_next_hops, checked,
                "{statements}"
            );
            // §5.1.3 2): so are those that may be told of each other.
            let near = checked || statements.contains("next-hop-check no");
            let link = p.settings.options.link;
            assert_eq!(link == Link::Shared(None), near, "{statements}");
        }
    }

    #[test]
    fn local_as_reaches_the_open_and_the_rib() {
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.1; local-as 65000;
             policy A { term t { action accept; } }
             template T { import A; export A; local-as 64510 no-prepend; }
             neighbor 192.0.2.2 { template T; remote-as 65001; }
             neighbor 192.0.2.3 { template T; remote-as 65001; local-as 64510 replace-as; }
             neighbor 192.0.2.4 { import A; export A; remote-as 65000; local-as 64510; }",
        )
        .unwrap();
        let of = |i: usize| peer_config(&cfg, &cfg.neighbors[i], None);
        let known = |prepend_inbound, replace| {
            Some(LocalAs {
                asn: Asn(64_510),
                prepend_inbound,
                replace,
            })
        };
        for (i, options) in [(0, known(false, false)), (1, known(true, true))] {
            let p = of(i);
            assert_eq!((p.fsm.local_as, p.fsm.alias), (Asn(64_510), None));
            assert_eq!(p.settings.options.local_as, options);
        }
        // RFC 7705 §4.2: an internal one has our AS, and the other to fall
        // back to; its routes are like any.
        let p = of(2);
        assert_eq!(p.fsm.local_as, Asn(65_000));
        assert_eq!(p.fsm.alias, Some(Asn(64_510)));
        assert_eq!(p.settings.options.local_as, None);
    }

    /// RFC 5065 §4: the Member-AS Number inside, the Confederation Identifier
    /// outside.
    #[test]
    fn a_confederation_reaches_the_open_and_the_rib() {
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.1; local-as 65001;
             confederation { identifier 64500; members 65002 65003; }
             policy A { term t { action accept; } }
             template T { import A; export A; }
             neighbor 192.0.2.2 { template T; remote-as 65001; }
             neighbor 192.0.2.3 { template T; remote-as 65002; }
             neighbor 192.0.2.4 { template T; remote-as 65004; }",
        )
        .unwrap();
        let (member, outside) = (Asn(65_001), Asn(64_500));
        assert_eq!(ases(&cfg), Ases { member, outside });
        for (i, local_as, confederation, ttl, aigp) in [
            (0, member, Confederation::Member, None, true),
            (1, member, Confederation::Member, Some(NonZeroU8::MIN), true),
            (
                2,
                outside,
                Confederation::Outside,
                Some(NonZeroU8::MIN),
                false,
            ),
        ] {
            let p = peer_config(&cfg, &cfg.neighbors[i], None);
            assert_eq!(
                (p.fsm.local_as, p.fsm.confederation),
                (local_as, confederation)
            );
            assert_eq!(p.ttl, ttl);
            assert_eq!(p.settings.options.aigp, aigp);
            assert_eq!(p.settings.options.on_link_next_hops, i == 2);
            // RFC 9012 §11: the administrative domain, where nothing else says so.
            let inside = p.settings.options.sr_domain == bgpfc_rib::SrDomain::Inside;
            assert_eq!(inside, i != 2);
        }
        let mut neighbor = cfg.neighbors[2].clone();
        neighbor.segment_routing = Some(true);
        let options = peer_config(&cfg, &neighbor, None).settings.options;
        assert_eq!(options.sr_domain, bgpfc_rib::SrDomain::Inside);
    }

    #[test]
    fn prefix_limits_reach_the_rib_per_neighbor() {
        let cfg = bgpfc_config::parse_str(
            "t",
            "router-id 192.0.2.1; local-as 65000;
             policy A { term t { action accept; } }
             neighbor 192.0.2.2 {
                 remote-as 65001; import A; export A;
                 maximum-prefix-out ipv4-unicast 40; maximum-prefix-received ipv6-unicast 30;
                 maximum-prefix ipv6-unicast 20 action log warn off;
                 maximum-prefix ipv4-unicast 9 action restart 600;
             }
             neighbor 192.0.2.3 { remote-as 65000; import A; export A; }",
        )
        .unwrap();
        let s = rib_settings(&cfg);
        assert_eq!(s.intervals.len(), 2);
        let limit = |counted, family, max, warn_at, over| PrefixLimit {
            family,
            counted,
            max,
            warn_at,
            over,
        };
        let restart = Some(Duration::from_secs(600));
        let (v4, v6) = (AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST);
        assert_eq!(
            s.prefix_limits.get(&"192.0.2.2".parse::<IpAddr>().unwrap()),
            Some(&vec![
                limit(Counted::Accepted, v4, 9, Some(8), Over::End { restart }),
                limit(Counted::Accepted, v6, 20, None, Over::Keep),
                limit(Counted::Received, v6, 30, None, Over::End { restart: None }),
                limit(Counted::Sent, v4, 40, None, Over::Discard),
            ])
        );
        assert_eq!(
            s.prefix_limits.get(&"192.0.2.3".parse::<IpAddr>().unwrap()),
            Some(&Vec::new())
        );
    }

    /// Where a neighbor's next hops have to be on a link of ours, as BIRD has it for one next
    /// to us, no metric of an IGP decides among them.
    #[test]
    fn next_hops_on_our_links_cost_nothing_in_a_file_of_birds() {
        let any = |of: &str| {
            let text = format!(
                "router id 192.0.2.1; protocol bgp a {{ local as 65000; {of}
                 ipv4 {{ import all; export none; }}; }}"
            );
            let cfg = bgpfc_config::parse_str("t", &text).unwrap();
            peer_config(&cfg, &cfg.neighbors[0], None)
                .settings
                .options
                .compares
                .any_cost
        };
        assert!(any("neighbor 192.0.2.2 as 65001;"));
        assert!(any("direct; neighbor 192.0.2.2 as 65000;"));
        assert!(!any("neighbor 192.0.2.2 as 65000;"));
        assert!(any("igp metric off; neighbor 192.0.2.2 as 65000;"));
    }
}
