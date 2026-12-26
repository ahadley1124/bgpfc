//! From the policies of the configuration to those that run: names looked
//! up, patterns compiled.

use bgpfc_config::ast::{Config, Match, SetAction, Term as Source};
use bgpfc_config::community::CommunityKind;

use crate::bird::{Channels, Kernel, Names};
use crate::{
    AsPathRegex, Clause, CommunitySet, Policy, PolicyError, PolicySet, PrefixList, PrefixRule, Set,
    Term,
};
use bgpfc_rib::Checks;

impl PolicySet {
    /// Compile every policy in `cfg`. The configuration has already been
    /// validated, so references resolve; only AS-path regexes can fail.
    ///
    /// # Errors
    /// One [`PolicyError`] per term whose regex does not compile.
    pub fn compile(cfg: &Config) -> Result<PolicySet, Vec<PolicyError>> {
        let mut errors = Vec::new();
        let mut set = PolicySet {
            prefix_lists: (cfg.prefix_lists.iter())
                .map(|l| PrefixList::new(&l.entries))
                .collect(),
            community_sets: (cfg.community_sets.iter())
                .map(|s| CommunitySet::new(&s.entries))
                .collect(),
            protocols: Names::new(cfg),
            kernel: Kernel::new(cfg.bird.as_deref(), cfg.fib.metric),
            ..PolicySet::default()
        };
        for f in cfg.bird.iter().flat_map(|b| &b.filterings) {
            let channels = Channels::new(&f.channels);
            set.names.insert(f.name.clone(), set.policies.len());
            set.policies.push(Policy {
                terms: Vec::new(),
                reads_rov: channels.reads_rov(),
                states: channels.states(),
                checks: channels.checks(),
                // What a filter sees of neighbors is whom a route is from.
                reads_peer: false,
                channels: Some(channels),
            });
        }
        for p in &cfg.policies {
            let terms: Vec<Term> = (p.terms.iter())
                .map(|t| term(cfg, t, &mut errors))
                .collect();
            let reads_rov = terms
                .iter()
                .any(|t| t.clauses.iter().any(|c| matches!(c, Clause::Rpki(_))));
            set.names.insert(p.name.clone(), set.policies.len());
            let reads_peer = terms.iter().any(Term::reads_peer);
            let clauses = terms.iter().flat_map(|t| &t.clauses);
            let states = clauses.filter_map(|c| match c {
                Clause::Rpki(state) => Some(vec![*state]),
                _ => None,
            });
            let states = states.collect();
            set.policies.push(Policy {
                terms,
                reads_rov,
                states,
                checks: Checks::default(),
                reads_peer,
                channels: None,
            });
        }
        if errors.is_empty() {
            Ok(set)
        } else {
            Err(errors)
        }
    }
}

/// One term, without the clauses and actions that are in `errors`.
fn term(cfg: &Config, t: &Source, errors: &mut Vec<PolicyError>) -> Term {
    let mut note = |message| {
        errors.push(PolicyError {
            pos: t.pos,
            message,
        });
    };
    let mut clauses = Vec::new();
    for m in &t.matches {
        match clause(cfg, m) {
            Ok(c) => clauses.push(c),
            Err(e) => note(format!("term `{}`: {e}", t.name)),
        }
    }
    let mut sets = Vec::new();
    // The term's clauses are tested before any of its actions, so where `set
    // rpki` stands among them does not matter, and a later one replaces an
    // earlier one.
    let mut rov = None;
    let mut undamped = false;
    for s in &t.sets {
        match s {
            SetAction::Rpki(state) => rov = Some(*state),
            SetAction::Undamped => undamped = true,
            SetAction::FilterCommunities { kind, keep, set } => {
                match community_set(cfg, *kind, set) {
                    Ok(set) => sets.push(Set::Filter {
                        kind: *kind,
                        keep: *keep,
                        set,
                    }),
                    Err(e) => note(format!("term `{}`: {e}", t.name)),
                }
            }
            other => sets.push(Set::Action(other.clone())),
        }
    }
    Term {
        clauses,
        sets,
        rov,
        undamped,
        action: t.action,
    }
}

/// One clause, or what is wrong with it.
fn clause(cfg: &Config, m: &Match) -> Result<Clause, String> {
    Ok(match m {
        Match::Prefix(e) => Clause::Prefix(PrefixRule::new(e)),
        Match::PrefixList(name) => (cfg.prefix_lists.iter())
            .position(|l| l.name == *name)
            .map(Clause::PrefixList)
            .ok_or_else(|| format!("undefined prefix-list `{name}`"))?,
        Match::AsPath(pattern) => AsPathRegex::new(pattern)
            .map(Clause::AsPath)
            .map_err(|e| format!("as-path regex \"{pattern}\" {e}"))?,
        Match::Community(c) => Clause::Community(*c),
        Match::ExtCommunity(c) => Clause::ExtCommunity(*c),
        Match::LargeCommunity(c) => Clause::LargeCommunity(*c),
        Match::PeerCommunity(a) => Clause::PeerCommunity(*a),
        Match::PeerLargeCommunity(a, b) => Clause::PeerLargeCommunity(*a, *b),
        Match::CommunitySet(kind, name) => {
            Clause::CommunitySet(*kind, community_set(cfg, *kind, name)?)
        }
        Match::Origin(o) => Clause::Origin(*o),
        Match::Neighbor(a) => Clause::Neighbor(*a),
        Match::Attribute(code) => Clause::Attribute(*code),
        Match::AsPathLength(least, most) => Clause::AsPathLength(*least, *most),
        Match::Rpki(state) => Clause::Rpki(*state),
        Match::Bgpsec(verdict) => Clause::Bgpsec(*verdict),
        Match::Family(family) => Clause::Family(*family),
    })
}

/// Where the set `name` of `kind` is among those of the configuration.
fn community_set(cfg: &Config, kind: CommunityKind, name: &str) -> Result<usize, String> {
    (cfg.community_sets.iter())
        .position(|s| s.kind == kind && s.name == name)
        .ok_or_else(|| format!("undefined {kind}-set `{name}`"))
}
