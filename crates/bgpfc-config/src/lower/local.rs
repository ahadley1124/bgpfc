//! `originate` and `redistribute`: the routes of our own (RFC 4271 §9.4;
//! `docs/config.md`, "Our own routes").

use bgpfc_wire::prefix::Prefix;

use super::{Lowerer, Once};
use crate::ast::{Aggregate, Network, Originate, Redistribute};
use crate::parser::{Arg, Statement};

/// The names of the kernel's route protocols (`rtm_protocol`,
/// `<linux/rtnetlink.h>` and, from 186 on, those that FRR writes): who
/// installed a route. `static` and `ospf` are what several write.
const PROTOCOLS: [(&str, &[u8]); 12] = [
    // RTPROT_KERNEL: the networks of the interfaces' addresses.
    ("connected", &[2]),
    // RTPROT_BOOT: `ip route add` without `proto`.
    ("boot", &[3]),
    // RTPROT_STATIC, and zebra's own number for static routes.
    ("static", &[4, 196]),
    ("ra", &[9]),
    ("bird", &[12]),
    ("dhcp", &[16]),
    ("babel", &[42]),
    ("bgp", &[186]),
    ("isis", &[187]),
    ("ospf", &[188]),
    ("rip", &[189]),
    ("eigrp", &[192]),
];

/// `RTPROT_BGP`: the routes of BGP daemons, bgpfcd's own among them.
const RTPROT_BGP: u8 = 186;
/// `RTPROT_OSPF`.
const RTPROT_OSPF: u8 = 188;
/// `RTPROT_ISIS`.
const RTPROT_ISIS: u8 = 187;

impl Lowerer {
    /// `originate { [policy NAME;] PREFIX [{ ... }] ... }`.
    pub(super) fn originate(&mut self, s: &Statement) -> Option<Originate> {
        let block = self.block(s, 0)?;
        let mut policy = Once::new("policy");
        let mut networks: Vec<Network> = Vec::new();
        for t in block {
            if t.keyword == "policy" {
                let v = self.arg(t).map(|a| a.value.clone());
                policy.set(self, t.pos, v);
                continue;
            }
            let Some(n) = self.network(t) else { continue };
            if networks.iter().any(|other| other.prefix == n.prefix) {
                self.err(t.pos, format!("{} is originated twice", n.prefix));
            } else {
                networks.push(n);
            }
        }
        networks.sort_unstable_by_key(|n| n.prefix);
        Some(Originate {
            pos: s.pos,
            policy: policy.value,
            networks,
        })
    }

    /// One prefix of `originate`, the keyword of its statement.
    fn network(&mut self, t: &Statement) -> Option<Network> {
        let name = Arg {
            pos: t.pos,
            value: t.keyword.clone(),
            quoted: false,
        };
        let prefix = self.parse::<Prefix>(&name, "a prefix or `policy`")?;
        if let Some(extra) = t.args.first() {
            self.err(extra.pos, "options of a prefix go in a block after it");
            return None;
        }
        let mut if_route = Once::new("if-route");
        let mut discard = Once::new("discard");
        let mut label_index = Once::new("label-index");
        let mut communities = Once::new("community");
        let mut large_communities = Once::new("large-community");
        for o in t.block.iter().flatten() {
            match o.keyword.as_str() {
                "if-route" => if_route.read(self, o, Self::yes_no),
                "discard" => discard.read(self, o, Self::yes_no),
                "label-index" => label_index.read(self, o, |l, o| l.parse_arg(o, "a number")),
                "community" => {
                    let v = self.each(o, "a community (`asn:value`)");
                    communities.set(self, o.pos, v);
                }
                "large-community" => {
                    let v = self.each(o, "a large community (`a:b:c`)");
                    large_communities.set(self, o.pos, v);
                }
                _ => self.unknown(o, "an originated prefix"),
            }
        }
        Some(Network {
            source: None,
            prefix,
            if_route: if_route.value.unwrap_or(false),
            discard: discard.value.unwrap_or(false),
            way: None,
            label_index: label_index.value,
            communities: communities.value.unwrap_or_default(),
            large_communities: large_communities.value.unwrap_or_default(),
        })
    }

    /// `aggregate PREFIX [{ ... }]`.
    pub(super) fn aggregate(&mut self, s: &Statement, all: &mut Vec<Aggregate>) {
        let [prefix] = &s.args[..] else {
            self.err(
                s.pos,
                "`aggregate` takes a prefix, and options in a block after it",
            );
            return;
        };
        let Some(prefix) = self.parse::<Prefix>(prefix, "a prefix") else {
            return;
        };
        let mut contributors = Once::new("contributors");
        let mut origin_as = Once::new("origin-as");
        let mut summary_only = Once::new("summary-only");
        let mut communities = Once::new("community");
        let mut large_communities = Once::new("large-community");
        for o in s.block.iter().flatten() {
            match o.keyword.as_str() {
                "contributors" => {
                    let v = self.arg(o).map(|a| a.value.clone());
                    contributors.set(self, o.pos, v);
                }
                "origin-as" => {
                    let v = self.arg(o).and_then(|a| self.speaker_asn(a));
                    origin_as.set(self, o.pos, v);
                }
                "summary-only" => summary_only.read(self, o, Self::yes_no),
                "community" => {
                    let v = self.each(o, "a community (`asn:value`)");
                    communities.set(self, o.pos, v);
                }
                "large-community" => {
                    let v = self.each(o, "a large community (`a:b:c`)");
                    large_communities.set(self, o.pos, v);
                }
                _ => self.unknown(o, "`aggregate`"),
            }
        }
        let longest = if prefix.addr().is_ipv4() { 32 } else { 128 };
        if prefix.prefix_len() == longest {
            self.err(s.pos, format!("nothing is more specific than {prefix}"));
        } else if all.iter().any(|a| a.prefix == prefix) {
            self.err(s.pos, format!("aggregate {prefix} is defined twice"));
        } else {
            all.push(Aggregate {
                pos: s.pos,
                prefix,
                contributors: contributors.value,
                origin_as: origin_as.value,
                summary_only: summary_only.value.unwrap_or(false),
                communities: communities.value.unwrap_or_default(),
                large_communities: large_communities.value.unwrap_or_default(),
            });
        }
    }

    /// Every argument of `s`, one at least.
    fn each<T: std::str::FromStr>(&mut self, s: &Statement, what: &str) -> Option<Vec<T>> {
        if s.args.is_empty() || s.block.is_some() {
            self.err(s.pos, format!("`{}` takes one value or more", s.keyword));
            return None;
        }
        s.args.iter().map(|a| self.parse(a, what)).collect()
    }

    /// `redistribute kernel { protocol NAME...; policy NAME; }`.
    pub(super) fn redistribute(&mut self, s: &Statement) -> Option<Redistribute> {
        let block = self.block(s, 1)?;
        if s.args[0].value != "kernel" {
            let what = &s.args[0].value;
            self.err(
                s.args[0].pos,
                format!("`{what}` is not `kernel`, the only thing there is to redistribute"),
            );
            return None;
        }
        let mut policy = Once::new("policy");
        let mut protocols = Once::new("protocol");
        for t in block {
            match t.keyword.as_str() {
                "policy" => {
                    let v = self.arg(t).map(|a| a.value.clone());
                    policy.set(self, t.pos, v);
                }
                "protocol" => {
                    let v = self.protocols(t);
                    protocols.set(self, t.pos, v);
                }
                _ => self.unknown(t, "`redistribute`"),
            }
        }
        for (seen, name) in [(policy.seen, "policy"), (protocols.seen, "protocol")] {
            if !seen {
                self.err(s.pos, format!("`redistribute kernel` has no `{name}`"));
            }
        }
        Some(Redistribute {
            sources: Vec::new(),
            pos: s.pos,
            protocols: protocols.value?,
            policy: policy.value?,
        })
    }

    /// The numbers of the protocols `t` names, sorted, each once.
    fn protocols(&mut self, t: &Statement) -> Option<Vec<u8>> {
        self.protocols_but(t, RTPROT_BGP, "BGP")
    }

    /// The protocols that an IGP can take routes of: all but its own.
    pub(super) fn igp_protocols(&mut self, t: &Statement, ospf: bool) -> Option<Vec<u8>> {
        let (own, whose) = if ospf {
            (RTPROT_OSPF, "OSPF")
        } else {
            (RTPROT_ISIS, "IS-IS")
        };
        self.protocols_but(t, own, whose)
    }

    fn protocols_but(&mut self, t: &Statement, own: u8, whose: &str) -> Option<Vec<u8>> {
        if t.args.is_empty() || t.block.is_some() {
            self.err(t.pos, format!("`{}` takes one protocol or more", t.keyword));
            return None;
        }
        let mut numbers = Vec::new();
        for a in &t.args {
            if let Some((_, known)) = PROTOCOLS.iter().find(|(name, _)| *name == a.value) {
                if known.contains(&own) {
                    let message = format!("routes of {whose} would come back as our own");
                    self.err(a.pos, message);
                    return None;
                }
                numbers.extend_from_slice(known);
                continue;
            }
            let names: Vec<_> = PROTOCOLS
                .iter()
                .filter(|(_, n)| !n.contains(&own))
                .map(|(name, _)| *name)
                .collect();
            let what = format!("a protocol number or one of: {}", names.join(", "));
            let number = self.parse::<u8>(a, &what)?;
            if number == own {
                let message = format!("{own} is that of the routes of {whose} daemons");
                self.err(a.pos, message + ", which would come back as our own");
                return None;
            }
            numbers.push(number);
        }
        numbers.sort_unstable();
        numbers.dedup();
        Some(numbers)
    }
}
