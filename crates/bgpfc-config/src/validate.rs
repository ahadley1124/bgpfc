//! Cross-item checks on a lowered configuration (AGENTS.md §3, "Config"):
//! references resolve, neighbors are unique, timers are consistent. (The
//! loopback-only HTTP listener is checked where the statement is lowered,
//! so the error can point at it.)
//!
//! Implements: RFC 9687 §4.4 (a fixed `SendHoldTime` exceeds the Hold
//! Time); RFC 4271 §10 (`KeepaliveTime` below the Hold Time); RFC 8950 §4
//! (`extended-next-hop` qualifies a configured family); RFC 4271 §6.7
//! (`maximum-prefix` bounds a configured family); RFC 6811 §3 (`set rpki`
//! only where the state is used: import). A neighbor's `local-address`
//! is an address of its family a session can run from, and the neighbor's
//! own one a session can run to (RFC 4271 §8.2.1). RFC 7300 §4, §5: a
//! warning for the reserved last AS numbers. RFC 7911 §4
//! (`add-path` qualifies a configured family). RFC 9234 §4 (a BGP Role is
//! for an external session).

use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::scope;
use bgpfc_wire::update::PeerKind;

use crate::ast::{
    Action, Authentication, Config, FibMode, MAX_NEIGHBORS, Match, MaximumPrefix, Neighbor,
    SendHoldTime, SetAction, SetAigp,
};
use crate::error::{ConfigError, Pos};

/// `set` actions in a policy of the direction they do nothing for.
///
/// The state a route is used with is set on import (RFC 6811 §3) and
/// travels no further: without RFC 8097, which is not implemented, no
/// attribute carries it to the neighbor. And private ASNs are taken off
/// what is sent (RFC 6996 §4): off a route received, they would no longer
/// show a loop, nor to whom the route may go.
fn misplaced_actions(cfg: &Config, err: &mut impl FnMut(Pos, String)) {
    for policy in &cfg.policies {
        let of = |name: fn(&Neighbor) -> &String| {
            let mut all = cfg.neighbor_blocks();
            all.find(|n| *name(n) == policy.name).map(Neighbor::label)
        };
        let ours =
            (cfg.own_policies()).find_map(|(what, _, name)| (name == policy.name).then_some(what));
        let import = of(|n| &n.import).or_else(|| ours.map(|what| format!("`{what}`")));
        let export = of(|n| &n.export);
        let of_neighbor = of(|n| &n.import).or_else(|| export.clone());
        for term in &policy.terms {
            let sets = |wanted: fn(&SetAction) -> bool| term.sets.iter().any(wanted);
            for (wanted, does, only, is, user) in [
                (
                    sets(|s| matches!(s, SetAction::Blackhole)),
                    "drops traffic",
                    "import",
                    "export",
                    &export,
                ),
                (
                    sets(|s| matches!(s, SetAction::Rpki(_))),
                    "sets the validation state",
                    "import",
                    "export",
                    &export,
                ),
                (
                    sets(|s| matches!(s, SetAction::Undamped)),
                    "exempts routes from damping",
                    "import",
                    "export",
                    &export,
                ),
                (
                    sets(|s| matches!(s, SetAction::RemovePrivate { .. })),
                    "removes private AS numbers",
                    "export",
                    "import",
                    &import,
                ),
                (
                    sets(|s| matches!(s, SetAction::Aigp(SetAigp::KernelMetric))),
                    "takes the metric of a kernel route",
                    "`redistribute`",
                    "import or export",
                    &of_neighbor,
                ),
            ] {
                let Some(user) = user.as_ref().filter(|_| wanted) else {
                    continue;
                };
                err(
                    term.pos,
                    format!(
                        "term `{}` of policy `{}` {does}, which only an {only} policy can do; \
                         `{}` is the {is} policy of {user}",
                        term.name, policy.name, policy.name,
                    ),
                );
            }
        }
    }
}

/// Every problem found, or nothing.
pub(crate) fn validate(cfg: &Config) -> Vec<ConfigError> {
    let mut errors = Vec::new();
    let mut err = |pos, m: String| errors.push(ConfigError::new(pos, m));

    for policy in &cfg.policies {
        for term in &policy.terms {
            for (kind, name) in term.community_sets() {
                if cfg.community_set(kind, name).is_none() {
                    err(
                        term.pos,
                        format!(
                            "term `{}` in policy `{}` uses undefined {kind}-set `{name}`",
                            term.name, policy.name
                        ),
                    );
                }
            }
            for m in &term.matches {
                if let Match::PrefixList(name) = m
                    && cfg.prefix_list(name).is_none()
                {
                    err(
                        term.pos,
                        format!(
                            "term `{}` in policy `{}` uses undefined prefix-list `{name}`",
                            term.name, policy.name
                        ),
                    );
                }
            }
        }
    }

    misplaced_actions(cfg, &mut err);
    for (what, pos, name) in cfg.own_policies() {
        if !cfg.has_policy(name) {
            err(pos, format!("`{what}` uses undefined policy `{name}`"));
        }
    }
    for a in &cfg.aggregates {
        if let Some(list) = &a.contributors
            && cfg.prefix_list(list).is_none()
        {
            let what = format!("aggregate {} uses undefined prefix-list `{list}`", a.prefix);
            err(a.pos, what);
        }
    }
    if let Some(r) = &cfg.redistribute
        && r.protocols.contains(&cfg.fib.protocol)
    {
        err(
            r.pos,
            format!(
                "`redistribute kernel` takes protocol {}, that of the routes bgpfcd installs",
                cfg.fib.protocol
            ),
        );
    }

    let mut chains = HashSet::new();
    for chain in &cfg.ao_chains {
        if !chains.insert(&chain.name) {
            err(
                chain.pos,
                format!("tcp-ao `{}` is defined twice", chain.name),
            );
        }
    }

    let mut seen = HashSet::new();
    let mut names = HashSet::new();
    confederation(cfg, &mut err);
    for n in cfg.neighbor_blocks() {
        if let Some(Authentication::Ao { chain }) = &n.authentication
            && !chains.contains(chain)
        {
            err(
                n.pos,
                format!("{} uses undefined tcp-ao `{chain}`", n.label()),
            );
        }
        if n.range.is_none() && !seen.insert(n.addr) {
            err(n.pos, format!("neighbor {} is defined twice", n.addr));
        }
        if let Some(name) = n.name.as_ref().filter(|n| !names.insert(*n)) {
            err(n.pos, format!("two neighbors have the name `{name}`"));
        }
        signed_twin(cfg, n, &mut err);
        for (what, name) in [("import", &n.import), ("export", &n.export)] {
            if !cfg.has_policy(name) {
                err(
                    n.pos,
                    format!("{} {what}s undefined policy `{name}`", n.label()),
                );
            }
        }
        neighbor(n, cfg, &mut err);
    }
    if let Some(n) = cfg.neighbors.get(MAX_NEIGHBORS) {
        let text = format!("too many neighbors: {MAX_NEIGHBORS} are the most");
        err(n.pos, text);
    }
    dynamic(cfg, &mut err);

    errors
}

/// What is allowed and probably not meant about the neighbors' addresses.
pub(crate) fn warnings(cfg: &Config) -> Vec<ConfigError> {
    let ours: HashSet<IpAddr> = cfg
        .neighbors
        .iter()
        .filter_map(|n| n.local_address)
        .collect();
    let mut warnings = Vec::new();
    for n in &cfg.neighbors {
        let same = if n.addr == IpAddr::V4(cfg.router_id.to_u32().into()) {
            "the router-id"
        } else if ours.contains(&n.addr) {
            "the local-address of a session"
        } else {
            continue;
        };
        warnings.push(ConfigError::new(
            n.pos,
            format!(
                "neighbor {} has {same} as its address, so it may be this router itself",
                n.addr
            ),
        ));
    }
    // RFC 7999 §3.3: a route is to be honored only when "covered by an equal
    // or shorter prefix that the neighboring network is authorized to
    // advertise".
    for policy in &cfg.policies {
        for term in &policy.terms {
            let which = |m: &Match| matches!(m, Match::Prefix(_) | Match::PrefixList(_));
            if term.sets.contains(&SetAction::Blackhole) && !term.matches.iter().any(which) {
                warnings.push(ConfigError::new(
                    term.pos,
                    format!(
                        "term `{}` of policy `{}` drops the traffic to whatever prefix a \
                         neighbor names; add a `match prefix-list` of its own (RFC 7999 §3.3)",
                        term.name, policy.name
                    ),
                ));
            }
        }
    }
    for d in &cfg.dynamic {
        if d.prefix.prefix_len() == 0 && d.neighbor.authentication.is_none() {
            warnings.push(ConfigError::new(
                d.neighbor.pos,
                format!(
                    "dynamic-neighbors {} takes a session from any address, unsigned",
                    d.prefix
                ),
            ));
        }
    }
    unverified(cfg, &mut warnings);
    unfiltered(cfg, &mut warnings);
    warnings
}

/// RFC 8205 §5.1: the keys to check paths with come from a cache.
fn unverified(cfg: &Config, warnings: &mut Vec<ConfigError>) {
    let checked = |n: &&Neighbor| n.bgpsec.is_some() && cfg.kind(n) == PeerKind::External;
    if cfg.rpki.mode != crate::ast::RpkiMode::Disabled {
        return;
    }
    for n in cfg.neighbor_blocks().filter(checked) {
        let text = format!(
            "{}: `bgpsec` without `rpki`: there are no keys to check signatures with",
            n.label()
        );
        warnings.push(ConfigError::new(n.pos, text));
    }
}

/// RFC 7454 §6 and RFC 8212: a policy that the file names satisfies the rule
/// that there is one, and may still let everything through. The usual leaks
/// are made of these two.
fn unfiltered(cfg: &Config, warnings: &mut Vec<ConfigError>) {
    // Whether everything passes: a term for every route accepts, and none
    // before it turns any away.
    let open = |name: &str| {
        cfg.policy(name).is_some_and(|p| {
            (p.terms.iter())
                .find(|t| {
                    t.action == Action::Reject
                        || (t.action == Action::Accept && t.matches.is_empty())
                })
                .is_some_and(|t| t.action == Action::Accept)
        })
    };
    for n in cfg
        .neighbor_blocks()
        .filter(|n| cfg.kind(n) == PeerKind::External)
    {
        if open(&n.import) && n.maximum_prefix.is_empty() {
            warnings.push(ConfigError::new(
                n.pos,
                format!(
                    "{}: import policy `{}` accepts every route, and there is no \
                     `maximum-prefix` (docs/hardening.md)",
                    n.label(),
                    n.import
                ),
            ));
        }
        // RFC 7196 §6: "SHOULD configure the Suppress Threshold to no less than
        // 6,000".
        if let Some(d) = n.damping.filter(|d| d.suppress < 6000) {
            warnings.push(ConfigError::new(
                n.pos,
                format!(
                    "{}: `suppress {}` of `damping` takes routes that are only busy for ones \
                     that flap; use 6000 or more (RFC 7196 §6)",
                    n.label(),
                    d.suppress
                ),
            ));
        }
        // Which is what a route server is for.
        let client = n.route_server_client != crate::ast::RouteServerClient::No;
        if client && cfg.fib.mode == FibMode::Install {
            warnings.push(ConfigError::new(
                n.pos,
                format!(
                    "{}: a route server forwards no traffic (RFC 7947 §2.2.1), but `fib` \
                     has `mode install`",
                    n.label()
                ),
            ));
        }
        if open(&n.export) && !client {
            warnings.push(ConfigError::new(
                n.pos,
                format!(
                    "{}: export policy `{}` announces every route there is \
                     (docs/hardening.md)",
                    n.label(),
                    n.export
                ),
            ));
        }
    }
}

/// RFC 5065 §1.2: the identifier is "an externally visible autonomous system
/// number", and the Member-AS Numbers "visible internal to a BGP confederation".
fn confederation(cfg: &Config, err: &mut impl FnMut(Pos, String)) {
    let Some(c) = &cfg.confederation else { return };
    let start = Pos { line: 1, col: 1 };
    if c.identifier == cfg.local_as || c.members.contains(&c.identifier) {
        let text = format!(
            "`identifier {}` of the confederation is one of its Member-ASes",
            c.identifier.0
        );
        err(start, text);
    }
    for n in cfg.neighbor_blocks() {
        if n.remote_as == c.identifier {
            let text = format!(
                "{}: remote-as {} is our confederation, whose members know each other by \
                 their Member-AS Numbers (RFC 5065 §4)",
                n.label(),
                n.remote_as.0
            );
            err(n.pos, text);
        }
    }
}

/// The statements that only make sense on a session with another AS.
fn external_only(n: &Neighbor, kind: PeerKind, err: &mut impl FnMut(Pos, String)) {
    if kind == PeerKind::External {
        return;
    }
    let what = match kind {
        PeerKind::Internal => "our own AS",
        _ => "in our confederation",
    };
    // RFC 9234 §4: "The BGP Role characterizes the relationship between the
    // eBGP speakers forming a session"; §5 asks that the OTC procedures not
    // be used inside an AS. A session to our own AS is internal, so a Role
    // there is a mistake worth naming.
    if let Some(local) = n.role {
        err(
            n.pos,
            format!(
                "{}: role {} needs an external session, but remote-as {} is {what} (RFC 9234 §4)",
                n.label(),
                local.role,
                n.remote_as.0
            ),
        );
    }
    // RFC 4271 §6.3 has the check for external peers alone.
    if kind == PeerKind::Internal && n.first_as == crate::ast::FirstAs::Enforced {
        err(
            n.pos,
            format!(
                "{}: `enforce-first-as` is for external sessions, but remote-as {} is {what}",
                n.label(),
                n.remote_as.0
            ),
        );
    }
    // RFC 2439 §4.2, RFC 7196: for the routes other networks send.
    if n.damping.is_some() {
        err(
            n.pos,
            format!(
                "{}: `damping` is for external sessions, but remote-as {} is {what}",
                n.label(),
                n.remote_as.0
            ),
        );
    }
    if n.route_server_client != crate::ast::RouteServerClient::No {
        err(
            n.pos,
            format!(
                "{}: a `route-server-client` is an external neighbor, but remote-as {} is {what} \
                 (RFC 7947 §1)",
                n.label(),
                n.remote_as.0
            ),
        );
    }
    // RFC 8326 §4 is a "Procedure for EBGP Graceful Shutdown".
    if n.graceful_shutdown == crate::ast::GracefulShutdown::On {
        err(
            n.pos,
            format!(
                "{}: `graceful-shutdown yes` needs an external session, but remote-as {} \
                 is {what} (RFC 8326 §4)",
                n.label(),
                n.remote_as.0
            ),
        );
    }
}

/// RFC 4456 §6: "The internal peers of an RR are divided into two groups:
/// 1) Client peers 2) Non-Client peers".
fn internal_only(n: &Neighbor, kind: PeerKind, err: &mut impl FnMut(Pos, String)) {
    if n.client == crate::ast::Client::Yes && kind != PeerKind::Internal {
        err(
            n.pos,
            format!(
                "{}: `route-reflector-client yes` needs an internal session, but remote-as {} is not our own AS (RFC 4456 §6)",
                n.label(),
                n.remote_as.0
            ),
        );
    }
}

/// RFC 7705 §3.3: "a local ASN will be provided in the configuration that is
/// different from the globally configured ASN of the BGP router."
fn local_as(n: &Neighbor, cfg: &Config, err: &mut impl FnMut(Pos, String)) {
    let Some(l) = n.local_as else { return };
    let kind = cfg.kind(n);
    let global = match kind {
        PeerKind::External => cfg.outside_as(),
        _ => cfg.local_as,
    };
    let mut err = |what: String| err(n.pos, format!("{}: {what}", n.label()));
    if kind == PeerKind::Confederation {
        // RFC 5065 §4: "MUST use its Member-AS Number in all transactions with
        // peers that are members of the same confederation".
        err(format!(
            "`local-as` is not for a neighbor in our confederation, AS {}",
            n.remote_as.0
        ));
    } else if l.asn == global {
        err(format!("`local-as {}` is our own AS already", l.asn.0));
    } else if l.asn == n.remote_as {
        err(format!(
            "`local-as {}` is the neighbor's own AS; for an internal session \
             across two ASes give both sides our AS as `remote-as` (RFC 7705 §4)",
            l.asn.0
        ));
    } else if kind == PeerKind::Internal && (l.no_prepend || l.replace) {
        err(
            "`no-prepend` and `replace-as` need an external session: internal \
             ones leave the AS_PATH alone (RFC 7705 §4.2)"
                .to_owned(),
        );
    }
}

/// Statements about a family that the neighbor does not have.
fn family_statements(n: &Neighbor, err: &mut impl FnMut(Pos, String)) {
    for (family, _) in &n.long_lived {
        if !n.families.contains(family) {
            err(
                n.pos,
                format!(
                    "{}: long-lived-graceful-restart for {family}, which is not in its families",
                    n.label()
                ),
            );
        }
    }
    // RFC 4760 §8: a family not configured is never negotiated, so a
    // limit on it could never apply; say so rather than ignore it.
    for MaximumPrefix { on, family, .. } in &n.maximum_prefix {
        if !n.families.contains(family) {
            err(
                n.pos,
                format!(
                    "{}: {} for {family}, which is not in its families",
                    n.label(),
                    on.keyword()
                ),
            );
        }
    }
}

/// The checks of one neighbor's own statements against each other.
/// RFC 2439 §4.2 on what the parameters have to be to each other.
fn damping(n: &Neighbor, err: &mut impl FnMut(Pos, String)) {
    let Some(d) = &n.damping else { return };
    let mut wrong = |text: &str| err(n.pos, format!("{}: {text}", n.label()));
    if d.reuse == 0 || d.reuse >= d.suppress {
        wrong("`reuse` of `damping` must be above 0 and below `suppress`");
    }
    if d.half_life == 0 || d.half_life > 86_400 {
        wrong("`half-life` of `damping` must be from 1 to 86400 seconds");
    } else if d.max_suppress < d.half_life || d.max_suppress > 86_400 {
        wrong("`max-suppress` of `damping` must be from `half-life` to 86400 seconds");
    } else if d.reuse > 0 && d.suppress > d.highest() {
        // No route would ever get there.
        let text = format!(
            "`suppress {}` of `damping` is never reached: with `max-suppress {}` no penalty \
             goes past {}",
            d.suppress,
            d.max_suppress,
            d.highest()
        );
        wrong(&text);
    }
}

fn neighbor(n: &Neighbor, cfg: &Config, err: &mut impl FnMut(Pos, String)) {
    damping(n, err);
    if let Some(name) = &n.orf_prefix.send
        && cfg.prefix_list(name).is_none()
    {
        let what = format!(
            "{}: `orf-prefix send` uses undefined prefix-list `{name}`",
            n.label()
        );
        err(n.pos, what);
    }
    if n.range.is_none()
        && let Some(problem) = neighbor_address_problem(n.addr)
    {
        err(n.pos, format!("{} {problem}", n.label()));
    }
    if scope::is_scoped(n.addr) {
        link_local_neighbor(n, err);
    }
    let hold = Duration::from_secs(u64::from(n.hold_time.secs()));
    // RFC 4271 §10: a KeepaliveTime of at least the Hold Time would
    // let the peer's HoldTimer expire.
    if let Some(k) = n.keepalive_time
        && !n.hold_time.is_zero()
        && k >= hold
    {
        err(
            n.pos,
            format!(
                "{}: keepalive-time {}s must be below hold-time {}s",
                n.label(),
                k.as_secs(),
                hold.as_secs()
            ),
        );
    }
    // RFC 9687 §4.4: SendHoldTime must be greater than the Hold Time.
    if let SendHoldTime::Seconds(s) = n.send_hold_time
        && u64::from(s) <= hold.as_secs()
    {
        err(
            n.pos,
            format!(
                "{}: send-hold-time {s}s must exceed hold-time {}s (RFC 9687 §4.4)",
                n.label(),
                hold.as_secs()
            ),
        );
    }
    // RFC 8950 §4: the capability only says how a family's next hop
    // may be encoded; it cannot make the family usable, which is the
    // Multiprotocol capability's job (RFC 4760 §8).
    for family in &n.extended_next_hop {
        if !n.families.contains(family) {
            err(
                n.pos,
                format!(
                    "{}: extended-next-hop needs the {family} family (RFC 8950 §4)",
                    n.label()
                ),
            );
        }
    }
    // RFC 7911 §4: the ADD-PATH tuple is for a family the session
    // exchanges (RFC 4760 §8), so one for a family that is not
    // configured could never be negotiated.
    let send = n.add_path_send.iter().map(|(f, _)| f);
    for (what, family) in n
        .add_path_receive
        .iter()
        .map(|f| ("receive", f))
        .chain(send.map(|f| ("send", f)))
    {
        if !n.families.contains(family) {
            err(
                n.pos,
                format!(
                    "{}: add-path {what} for {family}, which is not in its families",
                    n.label()
                ),
            );
        }
    }
    family_statements(n, err);
    external_only(n, cfg.kind(n), err);
    internal_only(n, cfg.kind(n), err);
    self::local_as(n, cfg, err);
    // RFC 5082 §3 has everything sent with TTL 255, and `ttl-security` says
    // how far away the neighbor is, so `multihop` has nothing left to say.
    if n.ttl_security.is_some() && n.multihop.is_some() {
        err(
            n.pos,
            format!(
                "{}: `ttl-security` and `multihop` exclude each other; for a neighbor N \
                 hops away write `ttl-security N`",
                n.label()
            ),
        );
    }
    if let Some(local) = n.local_address
        // The address of a range is that of no neighbor.
        && (n.range.is_none() || local != n.addr)
        && let Some(problem) = local_address_problem(n.addr, local)
    {
        err(n.pos, format!("{}: {problem}", n.label()));
    }
}

/// The checks of the `dynamic-neighbors` blocks against each other and the
/// neighbors.
fn dynamic(cfg: &Config, err: &mut impl FnMut(Pos, String)) {
    let mut most = cfg.neighbors.len();
    for (i, d) in cfg.dynamic.iter().enumerate() {
        let before = most;
        most = most.saturating_add(usize::try_from(d.limit).unwrap_or(usize::MAX));
        if before <= MAX_NEIGHBORS && most > MAX_NEIGHBORS {
            let text = format!("up to {most} neighbors with these; {MAX_NEIGHBORS} are the most");
            err(d.neighbor.pos, text);
        }
        let (pos, range) = (d.neighbor.pos, d.prefix);
        let mut problem = |what: &str| err(pos, format!("dynamic-neighbors {range} {what}"));
        if cfg.dynamic[..i].iter().any(|e| e.prefix == range) {
            problem("is defined twice");
        }
        if range == Prefix::host(range.addr()) {
            problem("is one address: write a `neighbor`");
        } else if range.addr().is_multicast() {
            problem("has multicast addresses; a session needs unicast ones");
        } else if matches!(range.addr(), IpAddr::V6(a) if a.is_unicast_link_local()) {
            problem("is link-local, which needs an interface bgpfcd cannot be given");
        }
        match &d.neighbor.authentication {
            None => {}
            Some(Authentication::Ao { .. }) => {
                problem("cannot have `tcp-ao`; a range is signed with `password-file`");
            }
            // The kernel holds every address in the range to its key, but
            // for those that have an MD5 key of their own.
            Some(Authentication::Md5 { .. } | Authentication::Md5Key(_)) => {
                for n in cfg.neighbor_blocks() {
                    let inside = match n.range {
                        None => range.covers(n.addr),
                        Some(r) => range.covers(r.addr()) && r.prefix_len() > range.prefix_len(),
                    };
                    if inside
                        && !matches!(
                            n.authentication,
                            Some(Authentication::Md5 { .. } | Authentication::Md5Key(_))
                        )
                    {
                        err(
                            n.pos,
                            format!(
                                "{} needs a `password-file`, as it is in the range of \
                                 dynamic-neighbors {range}, which has one",
                                n.label()
                            ),
                        );
                    }
                }
            }
        }
    }
}

/// The kernel has the keys of sessions by address, whatever the link: two
/// neighbors with one link-local address cannot be told apart by them.
fn signed_twin(cfg: &Config, n: &Neighbor, err: &mut impl FnMut(Pos, String)) {
    let twin = |o: &&Neighbor| o.addr != n.addr && scope::raw(o.addr) == scope::raw(n.addr);
    if n.authentication.is_some()
        && scope::is_scoped(n.addr)
        && let Some(other) = cfg.neighbors.iter().find(twin)
    {
        let text = format!(
            "{}: a signed session needs an address of its own, and {} is one on another link",
            n.label(),
            other.label()
        );
        err(n.pos, text);
    }
}

/// What a neighbor at a link-local address cannot have. RFC 4291 §2.5.6: no
/// router forwards to or from one.
fn link_local_neighbor(n: &Neighbor, err: &mut impl FnMut(Pos, String)) {
    for (given, word, why) in [
        (n.multihop.is_some(), "multihop", "is on the link"),
        (
            n.local_address.is_some(),
            "local-address",
            "is reached from our own address on the link",
        ),
        (n.bfd.is_some(), "bfd", "cannot have a BFD session yet"),
    ] {
        if given {
            let text = format!("{}: `{word}`: a link-local neighbor {why}", n.label());
            err(n.pos, text);
        }
    }
}

/// Why no session can come up with a neighbor at `addr`, if none can: a
/// session is a TCP connection (RFC 4271 §8.2.1) to one host.
pub(crate) fn neighbor_address_problem(addr: IpAddr) -> Option<&'static str> {
    match addr {
        _ if addr.is_unspecified() => Some("is the unspecified address, which is no host's"),
        _ if addr.is_multicast() => Some("is a multicast address; a session needs a unicast one"),
        IpAddr::V4(v4) if v4.is_broadcast() => {
            Some("is the broadcast address; a session needs a unicast one")
        }
        // Connecting to one needs the interface it is on (ipv6(7),
        // `sin6_scope_id`).
        IpAddr::V6(v6) if v6.is_unicast_link_local() && !scope::is_scoped(addr) => {
            Some("is link-local, which needs its interface: such as `neighbor fe80::1%eth0`")
        }
        _ => None,
    }
}

/// Why `local` cannot be the address a session with `neighbor` runs
/// from, if it cannot. A connection is bound to it before connecting, so
/// it must be a unicast address of the neighbor's family that a socket
/// can be bound to without an interface.
fn local_address_problem(neighbor: IpAddr, local: IpAddr) -> Option<String> {
    let family = |a: IpAddr| if a.is_ipv4() { "IPv4" } else { "IPv6" };
    if local.is_ipv4() != neighbor.is_ipv4() {
        return Some(format!(
            "local-address {local} is {}, the neighbor {}",
            family(local),
            family(neighbor)
        ));
    }
    if local.is_unspecified() {
        return Some(format!(
            "local-address {local} is unspecified; leave the statement out to let the kernel \
             choose"
        ));
    }
    if local.is_multicast() {
        return Some(format!("local-address {local} is a multicast address"));
    }
    // A loopback address is this host: nothing but it has one.
    if neighbor.is_loopback() && !local.is_loopback() {
        return Some(format!(
            "local-address {local} is not a loopback address, and the neighbor's is"
        ));
    }
    if local == neighbor {
        return Some(format!(
            "local-address {local} is the neighbor's own address"
        ));
    }
    // Binding an IPv6 link-local address needs the interface it is on
    // (ipv6(7), `sin6_scope_id`), which an address in this file cannot
    // name.
    if let IpAddr::V6(v6) = local
        && v6.is_unicast_link_local()
    {
        return Some(format!(
            "local-address {local} is link-local, which needs an interface bgpfcd cannot be \
             given"
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_local_address_is_a_unicast_address_of_the_neighbors_family() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for (neighbor, local) in [
            ("192.0.2.2", "192.0.2.1"),
            ("192.0.2.2", "127.0.0.1"),
            ("192.0.2.2", "169.254.0.1"),
            ("2001:db8::2", "2001:db8::1"),
            ("2001:db8::2", "fd00::1"),
            ("127.0.0.2", "127.0.0.1"),
        ] {
            assert_eq!(
                local_address_problem(ip(neighbor), ip(local)),
                None,
                "{neighbor} {local}"
            );
        }
        for (neighbor, local, problem) in [
            ("2001:db8::2", "192.0.2.1", "is IPv4, the neighbor IPv6"),
            ("192.0.2.2", "2001:db8::1", "is IPv6, the neighbor IPv4"),
            ("192.0.2.2", "0.0.0.0", "is unspecified"),
            ("2001:db8::2", "::", "is unspecified"),
            ("192.0.2.2", "224.0.0.5", "is a multicast address"),
            ("2001:db8::2", "ff02::2", "is a multicast address"),
            ("192.0.2.2", "192.0.2.2", "is the neighbor's own address"),
            ("2001:db8::2", "fe80::1", "is link-local"),
            ("127.0.0.2", "192.0.2.1", "is not a loopback address"),
            ("::1", "2001:db8::1", "is not a loopback address"),
        ] {
            let got = local_address_problem(ip(neighbor), ip(local));
            assert!(
                got.as_deref().is_some_and(|g| g.contains(problem)),
                "{neighbor} {local}: {got:?}"
            );
        }
    }
}
