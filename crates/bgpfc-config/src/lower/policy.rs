//! `prefix-list` and `policy` blocks (`docs/config.md`, "Prefix lists",
//! "Policies").

use std::str::FromStr;

use bgpfc_rpki::RovState;
use bgpfc_wire::attribute::{Origin, expected_flags};
use bgpfc_wire::bgpsec::Verdict;
use bgpfc_wire::prefix::Prefix;

use super::{Lowerer, Once};
use crate::ast::{
    Action, CommunityOp, CommunitySet, Match, Policy, PrefixEntry, PrefixList, SetAction, SetAigp,
    Term,
};
use crate::community::{CommunityKind, CommunityPattern};
use crate::error::Pos;
use crate::parser::{Arg, Statement};

/// How a community of `kind` is written.
fn example(kind: CommunityKind) -> &'static str {
    match kind {
        CommunityKind::Standard => "`65000:100`",
        CommunityKind::Extended => "`as2:2:65000:100`",
        CommunityKind::Large => "`65000:1:2`",
    }
}

/// Ends a community to match whose last part is the AS of the neighbor that the
/// route comes from or goes to: what the members of an exchange tell its route
/// server with, one policy for all of them (RFC 7948 §4.6.1).
const PEER_AS: &str = ":peer-as";

impl Lowerer {
    /// `PREFIX [ge N] [le N]` from `args`.
    fn prefix_entry(&mut self, pos: Pos, args: &[Arg]) -> Option<PrefixEntry> {
        let Some(first) = args.first() else {
            self.err(pos, "expected a prefix");
            return None;
        };
        let prefix: Prefix = self.parse(first, "a prefix (`address/length`)")?;
        let max = match prefix {
            Prefix::V4 { .. } => 32,
            Prefix::V6 { .. } | Prefix::Object(_) => 128,
        };
        let mut ge = None;
        let mut le = None;
        let mut rest = args[1..].iter();
        while let Some(kw) = rest.next() {
            let Some(n) = rest.next() else {
                self.err(kw.pos, format!("`{}` needs a length", kw.value));
                return None;
            };
            let len: u8 = self.parse(n, "a prefix length")?;
            if len > max || len < prefix.prefix_len() {
                self.err(
                    n.pos,
                    format!(
                        "length {len} is not between {} and {max}",
                        prefix.prefix_len()
                    ),
                );
                return None;
            }
            match kw.value.as_str() {
                "ge" => ge = Some(len),
                "le" => le = Some(len),
                _ => {
                    self.err(
                        kw.pos,
                        format!("expected `ge` or `le`, found `{}`", kw.value),
                    );
                    return None;
                }
            }
        }
        if let (Some(g), Some(l)) = (ge, le)
            && g > l
        {
            self.err(pos, format!("`ge {g}` is greater than `le {l}`"));
            return None;
        }
        Some(PrefixEntry { prefix, ge, le })
    }

    pub(super) fn prefix_list(&mut self, s: &Statement) -> Option<PrefixList> {
        let block = self.block(s, 1)?;
        let name = s.args[0].value.clone();
        let mut entries = Vec::new();
        for t in block {
            if t.block.is_some() {
                self.err(t.pos, "a prefix-list entry does not take a block");
                continue;
            }
            // The prefix is the statement's keyword; `ge`/`le` follow.
            let mut args = vec![Arg {
                pos: t.pos,
                value: t.keyword.clone(),
                quoted: false,
            }];
            args.extend(t.args.iter().cloned());
            entries.extend(self.prefix_entry(t.pos, &args));
        }
        Some(PrefixList {
            pos: s.pos,
            name,
            entries,
        })
    }

    /// The entries of a set of communities, each a statement of its own.
    pub(super) fn community_set(
        &mut self,
        s: &Statement,
        kind: CommunityKind,
    ) -> Option<CommunitySet> {
        let block = self.block(s, 1)?;
        let mut entries = Vec::new();
        for t in block {
            let pattern = (t.block.is_none() && t.args.is_empty())
                .then(|| CommunityPattern::parse(kind, &t.keyword))
                .flatten();
            if pattern.is_none() {
                self.err(
                    t.pos,
                    format!(
                        "expected one entry of the kind of {}, with `*` or `A-B` for any of its \
                         numbers",
                        example(kind)
                    ),
                );
            }
            entries.extend(pattern);
        }
        Some(CommunitySet {
            pos: s.pos,
            kind,
            name: s.args[0].value.clone(),
            entries,
        })
    }

    pub(super) fn policy(&mut self, s: &Statement) -> Option<Policy> {
        let block = self.block(s, 1)?;
        let name = s.args[0].value.clone();
        let mut terms: Vec<Term> = Vec::new();
        for t in block {
            match t.keyword.as_str() {
                "term" => {
                    if let Some(term) = self.term(t) {
                        if terms.iter().any(|u| u.name == term.name) {
                            self.err(
                                t.pos,
                                format!("term `{}` is defined twice in policy `{name}`", term.name),
                            );
                        }
                        terms.push(term);
                    }
                }
                _ => self.unknown(t, "`policy`"),
            }
        }
        Some(Policy {
            pos: s.pos,
            name,
            terms,
        })
    }

    fn term(&mut self, s: &Statement) -> Option<Term> {
        let block = self.block(s, 1)?;
        let name = s.args[0].value.clone();
        let mut matches = Vec::new();
        let mut sets = Vec::new();
        let mut action = Once::new("action");
        for t in block {
            match t.keyword.as_str() {
                "match" => matches.extend(self.match_clause(t)),
                "set" => sets.extend(self.set_action(t)),
                "action" => {
                    let v = self.arg(t).and_then(|a| match a.value.as_str() {
                        "accept" => Some(Action::Accept),
                        "reject" => Some(Action::Reject),
                        "next" => Some(Action::Next),
                        _ => {
                            self.err(
                                a.pos,
                                format!("`{}` is not `accept`, `reject` or `next`", a.value),
                            );
                            None
                        }
                    });
                    action.set(self, t.pos, v);
                }
                _ => self.unknown(t, "`term`"),
            }
        }
        if !action.seen {
            self.err(s.pos, format!("term `{name}` has no `action`"));
        }
        let action = action.value?;
        Some(Term {
            pos: s.pos,
            name,
            matches,
            sets,
            action,
        })
    }

    /// `match community C`, or `N:peer-as`.
    fn match_community(&mut self, a: &Arg) -> Option<Match> {
        let Some(first) = a.value.strip_suffix(PEER_AS) else {
            return (self.parse(a, "a community (`asn:value`)")).map(Match::Community);
        };
        let first = first.parse().ok();
        if first.is_none() {
            self.err(a.pos, format!("`{}` is not `asn:peer-as`", a.value));
        }
        first.map(Match::PeerCommunity)
    }

    /// `match large-community C`, or `A:B:peer-as`.
    fn match_large_community(&mut self, a: &Arg) -> Option<Match> {
        let Some(rest) = a.value.strip_suffix(PEER_AS) else {
            return (self.parse(a, "a large community (`a:b:c`)")).map(Match::LargeCommunity);
        };
        let parts =
            (rest.split_once(':')).and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)));
        if parts.is_none() {
            self.err(a.pos, format!("`{}` is not `a:b:peer-as`", a.value));
        }
        parts.map(|(a, b)| Match::PeerLargeCommunity(a, b))
    }

    fn match_clause(&mut self, s: &Statement) -> Option<Match> {
        if s.block.is_some() {
            self.err(s.pos, "`match` does not take a block");
            return None;
        }
        let Some(kind) = s.args.first() else {
            self.err(s.pos, "`match` needs a clause");
            return None;
        };
        let rest = &s.args[1..];
        let one = |l: &mut Lowerer| -> Option<&Arg> {
            if rest.len() == 1 {
                Some(&rest[0])
            } else {
                l.err(
                    kind.pos,
                    format!(
                        "`match {}` takes one value, found {}",
                        kind.value,
                        rest.len()
                    ),
                );
                None
            }
        };
        match kind.value.as_str() {
            "prefix" => self.prefix_entry(kind.pos, rest).map(Match::Prefix),
            "prefix-list" => one(self).map(|a| Match::PrefixList(a.value.clone())),
            "as-path" => {
                let a = one(self)?;
                if !a.quoted {
                    self.err(a.pos, "an as-path regex must be a quoted string");
                    return None;
                }
                Some(Match::AsPath(a.value.clone()))
            }
            "as-path-length" => self.path_length(kind.pos, rest),
            "community" => one(self).and_then(|a| self.match_community(a)),
            "ext-community" => {
                let a = one(self)?;
                self.parse(a, "an extended community")
                    .map(Match::ExtCommunity)
            }
            "large-community" => one(self).and_then(|a| self.match_large_community(a)),
            "community-set" | "ext-community-set" | "large-community-set" => {
                let kind = CommunityKind::of(&kind.value)?;
                one(self).map(|a| Match::CommunitySet(kind, a.value.clone()))
            }
            "origin" => {
                let a = one(self)?;
                match a.value.as_str() {
                    "igp" => Some(Match::Origin(Origin::Igp)),
                    "egp" => Some(Match::Origin(Origin::Egp)),
                    "incomplete" => Some(Match::Origin(Origin::Incomplete)),
                    _ => {
                        self.err(
                            a.pos,
                            format!("`{}` is not `igp`, `egp` or `incomplete`", a.value),
                        );
                        None
                    }
                }
            }
            "neighbor" => {
                let a = one(self)?;
                self.address(a).map(Match::Neighbor)
            }
            "attribute" => {
                let a = one(self)?;
                self.attribute(a).map(Match::Attribute)
            }
            "rpki" => {
                // RFC 6811 §3: policy matches the validation state.
                let a = one(self)?;
                self.parse(a, "`valid`, `invalid`, `not-found` or `disabled`")
                    .map(Match::Rpki)
            }
            "bgpsec" => {
                let a = one(self)?;
                self.path_verdict(a)
            }
            "family" => {
                let a = one(self)?;
                self.family(a).map(Match::Family)
            }
            _ => {
                self.err(kind.pos, format!("unknown match clause `{}`", kind.value));
                None
            }
        }
    }

    /// `N`, `ge N`, `le N` or `ge N le N`.
    fn path_length(&mut self, pos: Pos, args: &[Arg]) -> Option<Match> {
        let words: Vec<_> = args.iter().map(|a| a.value.as_str()).collect();
        let (least, most) = match words[..] {
            ["ge" | "le"] => (None, None),
            [_] => (args.first(), args.first()),
            ["ge", _] => (args.get(1), None),
            ["le", _] => (None, args.get(1)),
            ["ge", _, "le", _] => (args.get(1), args.get(3)),
            _ => (None, None),
        };
        if least.or(most).is_none() {
            let what = "expected `match as-path-length N`, or `ge N`, `le N` or both";
            self.err(pos, what.to_owned());
            return None;
        }
        let mut number = |a: Option<&Arg>, without| {
            a.map_or(Some(without), |a| self.parse(a, "a number of ASes"))
        };
        let (least, most) = (number(least, 0)?, number(most, u16::MAX)?);
        if least > most {
            self.err(pos, format!("`ge {least}` is greater than `le {most}`"));
            return None;
        }
        Some(Match::AsPathLength(least, most))
    }

    /// What `match bgpsec` asks for.
    fn path_verdict(&mut self, a: &Arg) -> Option<Match> {
        let verdict = match a.value.as_str() {
            "valid" => Some(Verdict::Valid),
            "not-valid" => Some(Verdict::NotValid),
            "unverified" => Some(Verdict::Unverified),
            "unsigned" => None,
            _ => {
                let all = "`valid`, `not-valid`, `unverified` or `unsigned`";
                self.err(a.pos, format!("expected {all}, found `{}`", a.value));
                return None;
            }
        };
        Some(Match::Bgpsec(verdict))
    }

    fn community_op(&mut self, a: &Arg) -> Option<CommunityOp> {
        match a.value.as_str() {
            "add" => Some(CommunityOp::Add),
            "remove" => Some(CommunityOp::Remove),
            "replace" => Some(CommunityOp::Replace),
            _ => {
                self.err(
                    a.pos,
                    format!("`{}` is not `add`, `remove`, `replace` or `keep`", a.value),
                );
                None
            }
        }
    }

    /// `set community remove set NAME` or `set community keep set NAME`.
    fn filter_communities(&mut self, kind: &Arg, rest: &[Arg]) -> Option<SetAction> {
        let words: Vec<_> = rest.iter().map(|a| a.value.as_str()).collect();
        let ([op @ ("remove" | "keep"), "set", name], Some(of)) =
            (&words[..], CommunityKind::of(&kind.value))
        else {
            self.err(
                kind.pos,
                format!(
                    "expected `set {} remove set NAME` or `keep set NAME`",
                    kind.value
                ),
            );
            return None;
        };
        Some(SetAction::FilterCommunities {
            kind: of,
            keep: *op == "keep",
            set: (*name).to_owned(),
        })
    }

    /// `set as-path prepend ASN...` or `set as-path remove-private
    /// leading|all [replace]`.
    fn set_as_path(&mut self, kind: &Arg, rest: &[Arg]) -> Option<SetAction> {
        let words: Vec<_> = rest.iter().map(|a| a.value.as_str()).collect();
        match words[..] {
            ["prepend"] => {
                self.err(kind.pos, "`set as-path prepend` needs at least one AS");
                None
            }
            ["prepend", ..] => (rest[1..].iter())
                .map(|a| self.asn(a))
                .collect::<Option<Vec<_>>>()
                .map(SetAction::AsPathPrepend),
            ["remove-private", scope @ ("leading" | "all"), ref more @ ..]
                if matches!(more, [] | ["replace"]) =>
            {
                Some(SetAction::RemovePrivate {
                    leading_only: scope == "leading",
                    replace: !more.is_empty(),
                })
            }
            _ => {
                self.err(
                    kind.pos,
                    "expected `set as-path prepend ASN...` or `set as-path remove-private \
                     leading|all [replace]`",
                );
                None
            }
        }
    }

    /// The type code of a path attribute bgpfcd passes on without using it.
    /// Policy that removed one it does use would break the route, or has a
    /// statement of its own for it.
    fn attribute(&mut self, a: &Arg) -> Option<u8> {
        let code: u8 = self.parse(a, "an attribute type code (0 to 255)")?;
        if expected_flags(code).is_some() {
            self.err(
                a.pos,
                format!(
                    "bgpfcd uses attribute {code} itself; only those it just passes on can be \
                     named here"
                ),
            );
            return None;
        }
        Some(code)
    }

    /// A MED to set, or `none` to remove it: RFC 4271 §5.1.4, "a mechanism
    /// (based on local configuration) that allows the `MULTI_EXIT_DISC`
    /// attribute to be removed from a route".
    fn med(&mut self, a: &Arg) -> Option<SetAction> {
        if a.value == "none" {
            return Some(SetAction::Med(None));
        }
        self.parse(a, "a number or `none`")
            .map(|v| SetAction::Med(Some(v)))
    }

    /// `none`, `kernel-metric`, or a number below the highest, which RFC 7311
    /// §3.2 has a receiver take for malformed.
    fn aigp(&mut self, a: &Arg) -> Option<SetAction> {
        let set = match a.value.as_str() {
            "none" => SetAigp::None,
            "kernel-metric" => SetAigp::KernelMetric,
            n => match n.parse::<u64>() {
                Ok(n) if n != u64::MAX => SetAigp::Value(n),
                _ => {
                    let text = format!("`{n}` is not a metric, `kernel-metric` or `none`");
                    self.err(a.pos, text);
                    return None;
                }
            },
        };
        Some(SetAction::Aigp(set))
    }

    fn values<T: FromStr>(&mut self, kind: &Arg, args: &[Arg], what: &str) -> Option<Vec<T>> {
        if args.is_empty() {
            self.err(
                kind.pos,
                format!("`set {}` needs at least one value", kind.value),
            );
            return None;
        }
        args.iter().map(|a| self.parse(a, what)).collect()
    }

    /// `set next-hop self [all]` or `set next-hop blackhole`.
    fn next_hop(&mut self, kind: &Arg, rest: &[Arg]) -> Option<SetAction> {
        let words: Vec<_> = rest.iter().map(|a| a.value.as_str()).collect();
        match words[..] {
            ["self"] => Some(SetAction::NextHopSelf { all: false }),
            ["self", "all"] => Some(SetAction::NextHopSelf { all: true }),
            ["blackhole"] => Some(SetAction::Blackhole),
            _ => {
                let pos = rest.first().map_or(kind.pos, |a| a.pos);
                self.err(
                    pos,
                    "only `set next-hop self [all]` and `set next-hop blackhole` are supported",
                );
                None
            }
        }
    }

    /// `set rpki STATE`.
    fn set_rpki(&mut self, a: &Arg) -> Option<SetAction> {
        // RFC 6811 §3: policy sets the validation state. `disabled`
        // says that no lookup was made, which is not policy's to
        // say.
        match a.value.parse::<RovState>() {
            Ok(RovState::Disabled) => {
                self.err(
                    a.pos,
                    "`set rpki` takes `valid`, `invalid` or `not-found`: `disabled` means \
                     validation is off, which policy cannot set",
                );
                None
            }
            Ok(state) => Some(SetAction::Rpki(state)),
            Err(_) => {
                self.err(
                    a.pos,
                    format!("`{}` is not `valid`, `invalid` or `not-found`", a.value),
                );
                None
            }
        }
    }

    fn set_action(&mut self, s: &Statement) -> Option<SetAction> {
        if s.block.is_some() {
            self.err(s.pos, "`set` does not take a block");
            return None;
        }
        let Some(kind) = s.args.first() else {
            self.err(s.pos, "`set` needs an action");
            return None;
        };
        let rest = &s.args[1..];
        let one = |l: &mut Lowerer| -> Option<&Arg> {
            if rest.len() == 1 {
                Some(&rest[0])
            } else {
                l.err(
                    kind.pos,
                    format!("`set {}` takes one value, found {}", kind.value, rest.len()),
                );
                None
            }
        };
        match kind.value.as_str() {
            "local-pref" => {
                let a = one(self)?;
                self.parse(a, "a number").map(SetAction::LocalPref)
            }
            "med" => {
                let a = one(self)?;
                self.med(a)
            }
            "aigp" => {
                let a = one(self)?;
                self.aigp(a)
            }
            "community" | "ext-community" | "large-community" => {
                let Some(op) = rest.first() else {
                    self.err(kind.pos, "expected `add`, `remove`, `replace` or `keep`");
                    return None;
                };
                if op.value == "keep" || rest.get(1).is_some_and(|a| a.value == "set") {
                    return self.filter_communities(kind, rest);
                }
                let op = self.community_op(op)?;
                let vals = &rest[1..];
                match kind.value.as_str() {
                    "community" => self
                        .values(kind, vals, "a community (`asn:value`)")
                        .map(|v| SetAction::Community(op, v)),
                    "ext-community" => self
                        .values(kind, vals, "an extended community")
                        .map(|v| SetAction::ExtCommunity(op, v)),
                    _ => self
                        .values(kind, vals, "a large community (`a:b:c`)")
                        .map(|v| SetAction::LargeCommunity(op, v)),
                }
            }
            "attribute" => {
                if rest.first().map(|a| a.value.as_str()) != Some("remove") || rest.len() < 2 {
                    self.err(kind.pos, "expected `set attribute remove CODE...`");
                    return None;
                }
                (rest[1..].iter())
                    .map(|a| self.attribute(a))
                    .collect::<Option<Vec<_>>>()
                    .map(SetAction::RemoveAttributes)
            }
            "as-path" => self.set_as_path(kind, rest),
            "next-hop" => self.next_hop(kind, rest),
            "rpki" => one(self).and_then(|a| self.set_rpki(a)),
            "damping" => {
                let a = one(self)?;
                if a.value != "off" {
                    self.err(a.pos, "expected `set damping off`");
                    return None;
                }
                Some(SetAction::Undamped)
            }
            _ => {
                self.err(kind.pos, format!("unknown set action `{}`", kind.value));
                None
            }
        }
    }
}
