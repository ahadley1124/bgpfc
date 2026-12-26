//! Destinations that are no prefixes: flow specifications and the routes of an Ethernet VPN, read
//! and written as BIRD does.

use std::fmt::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use bgpfc_wire::evpn::{Route, Segment};
use bgpfc_wire::flow::{self, Component, Field, Pattern, Term, Test};
use bgpfc_wire::prefix::Prefix;

use crate::lexer::Token;
use crate::parse::{Parser, Read};
use crate::value::{Net, Value};

/// What each component is called.
const FIELDS: [(Field, &str, &str); 11] = [
    (Field::Protocol, "proto", "next header"),
    (Field::Port, "port", "port"),
    (Field::DestinationPort, "dport", "dport"),
    (Field::SourcePort, "sport", "sport"),
    (Field::IcmpType, "icmp type", "icmp type"),
    (Field::IcmpCode, "icmp code", "icmp code"),
    (Field::TcpFlags, "tcp flags", "tcp flags"),
    (Field::Length, "length", "length"),
    (Field::Dscp, "dscp", "dscp"),
    (Field::Fragment, "fragment", "fragment"),
    (Field::FlowLabel, "label", "label"),
];

/// The bits of a fragment.
const FRAGMENTS: [(u64, &str); 4] = [
    (flow::DF, "dont_fragment"),
    (flow::IS_FRAGMENT, "is_fragment"),
    (flow::FIRST_FRAGMENT, "first_fragment"),
    (flow::LAST_FRAGMENT, "last_fragment"),
];

/// The comparisons, by whether they hold for less, more and the same.
const COMPARISONS: [([bool; 3], &str); 6] = [
    ([false, false, true], "="),
    ([true, true, false], "!="),
    ([true, false, false], "<"),
    ([true, false, true], "<="),
    ([false, true, false], ">"),
    ([false, true, true], ">="),
];

const AT_LEAST: [bool; 3] = [false, true, true];
const AT_MOST: [bool; 3] = [true, false, true];
const SAME: [bool; 3] = [false, false, true];

/// The largest value of `field`.
fn most(field: Field) -> u32 {
    match field {
        Field::Protocol | Field::IcmpType | Field::IcmpCode => 0xff,
        Field::Dscp => 0x3f,
        Field::FlowLabel => 0xf_ffff,
        _ => 0xffff,
    }
}

fn compare([lt, gt, eq]: [bool; 3], and: bool, value: u32) -> Term {
    Term {
        and,
        test: Test::Compare { lt, gt, eq },
        value: value.into(),
    }
}

/// The octets of the rule of `flow4 { ... }`, or `flow6` if `v6`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Flow {
    /// Whether it is about IPv6.
    pub v6: bool,
    /// Its octets ([`flow::components`]).
    pub rule: Arc<[u8]>,
}

impl Flow {
    /// The prefix that packets come from, or go to: that of all addresses if it says none.
    #[must_use]
    pub fn prefix(&self, source: bool) -> Option<Prefix> {
        let all = flow::components(&self.rule, self.v6).unwrap_or_default();
        let found = all.iter().find_map(|c| match c {
            Component::Destination(p) if !source => Prefix::new(p.addr, p.len),
            Component::Source(p) if source => Prefix::new(p.addr, p.len),
            _ => None,
        });
        let any: IpAddr = if self.v6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        found.or_else(|| Prefix::new(any, 0))
    }
}

/// `= 5`, `5..7`, `> 3 && < 8`: the terms of a field of numbers.
fn numbers(f: &mut fmt::Formatter<'_>, terms: &[Term]) -> fmt::Result {
    let kind = |t: &Term| match t.test {
        Test::Compare { lt, gt, eq } => [lt, gt, eq],
        Test::Bits { .. } => SAME,
    };
    let mut before: Option<[bool; 3]> = None;
    let mut rest = terms;
    while let Some((t, more)) = rest.split_first() {
        rest = more;
        let how = kind(t);
        if let Some(last) = before {
            // Alternatives that are values or ranges are a list.
            let is_list =
                !t.and && matches!(how, SAME | AT_LEAST) && matches!(last, SAME | AT_MOST);
            f.write_str(match (is_list, t.and) {
                (true, _) => ",",
                (false, true) => " && ",
                (false, false) => " || ",
            })?;
        }
        before = Some(how);
        let end = rest.first().filter(|n| n.and && kind(n) == AT_MOST);
        if let Some(end) = end.filter(|_| how == AT_LEAST && !t.and) {
            write!(f, "{}..{}", t.value, end.value)?;
            before = Some(AT_MOST);
            rest = &rest[1..];
        } else if how == SAME {
            write!(f, "{}", t.value)?;
        } else {
            let sign = COMPARISONS.iter().find(|c| c.0 == how);
            // Those two compare nothing.
            let always = if how == [true; 3] { "true" } else { "false" };
            write!(f, "{} {}", sign.map_or(always, |c| c.1), t.value)?;
        }
    }
    Ok(())
}

/// `0x2/0x3`, `!is_fragment`: the terms of a field of bits.
fn bits(f: &mut fmt::Formatter<'_>, field: Field, terms: &[Term]) -> fmt::Result {
    for (i, t) in terms.iter().enumerate() {
        if i > 0 {
            f.write_str(if t.and { " && " } else { " || " })?;
        }
        let Test::Bits { all, not } = t.test else {
            continue;
        };
        if all == not {
            f.write_char('!')?;
        }
        let name = FRAGMENTS.iter().find(|n| n.0 == t.value);
        match name.filter(|_| field == Field::Fragment) {
            Some((_, name)) => write!(f, "{}{name}", if all { "" } else { "!" })?,
            None => write!(f, "{:#x}/{:#x}", if all { t.value } else { 0 }, t.value)?,
        }
    }
    Ok(())
}

impl fmt::Display for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.v6 { "flow6 { " } else { "flow4 { " })?;
        for c in flow::components(&self.rule, self.v6).unwrap_or_default() {
            match c {
                Component::Destination(p) | Component::Source(p) => {
                    let is_source = matches!(c, Component::Source(_));
                    let word = if is_source { "src" } else { "dst" };
                    write!(f, "{word} {}/{}", p.addr, p.len)?;
                    if p.offset > 0 {
                        write!(f, " offset {}", p.offset)?;
                    }
                }
                Component::Field(field, terms) => {
                    let names = FIELDS.iter().find(|n| n.0 == field);
                    let name = names.map_or("", |n| if self.v6 { n.2 } else { n.1 });
                    write!(f, "{name} ")?;
                    if field.is_bits() {
                        bits(f, field, &terms)?;
                    } else {
                        numbers(f, &terms)?;
                    }
                }
            }
            f.write_str("; ")?;
        }
        f.write_char('}')
    }
}

/// Write the route of an Ethernet VPN after its distinguisher, which `rd` writes.
pub(crate) fn show_evpn(
    f: &mut fmt::Formatter<'_>,
    rd: impl FnOnce(&mut fmt::Formatter<'_>) -> fmt::Result,
    route: &Route,
) -> fmt::Result {
    f.write_str(match route {
        Route::EthernetAd { .. } => "evpn ead ",
        Route::Mac { .. } => "evpn mac ",
        Route::Multicast { .. } => "evpn imet ",
        Route::Segment { .. } => "evpn es ",
        Route::Prefix { .. } => "evpn prefix ",
    })?;
    rd(f)?;
    match route {
        Route::EthernetAd { segment, tag } => write!(f, " {tag} {segment}"),
        Route::Mac { tag, mac, ip } => {
            write!(f, " {tag} {} ", Value::Mac(*mac))?;
            match ip {
                Some(ip) => write!(f, "{ip}"),
                None => f.write_char('*'),
            }
        }
        Route::Multicast { tag, router } => write!(f, " {tag} {router}"),
        Route::Segment { segment, router } => write!(f, " {segment} {router}"),
        // NOTE(interop): BIRD passes over those (RFC 9136 §3.1), and has no words for them.
        Route::Prefix { tag, prefix } => write!(f, " {tag} {prefix}"),
    }
}

impl Parser<'_> {
    /// After `evpn`.
    pub(crate) fn evpn(&mut self) -> Read<Net> {
        let kind = self.name()?;
        if !matches!(kind.as_str(), "ead" | "mac" | "imet" | "es") {
            return Err(self.wrong(format!("syntax error, unexpected {kind}")));
        }
        let Token::Rd(rd) = self.words.take()? else {
            return Err(self.wrong("Route distinguisher expected"));
        };
        let tag = if kind == "es" { 0 } else { self.number()? };
        let route = match kind.as_str() {
            "ead" => Route::EthernetAd {
                tag,
                segment: self.segment()?,
            },
            "mac" => {
                let Token::Mac(mac) = self.words.take()? else {
                    return Err(self.wrong("MAC address expected"));
                };
                let ip = if self.words.sign("*")? {
                    None
                } else {
                    Some(self.address()?)
                };
                Route::Mac { tag, mac, ip }
            }
            "imet" => Route::Multicast {
                tag,
                router: self.address()?,
            },
            _ => Route::Segment {
                segment: self.segment()?,
                router: self.address()?,
            },
        };
        Ok(Net::Evpn(rd, route))
    }

    fn address(&mut self) -> Read<IpAddr> {
        match self.value()? {
            Value::Ip(a) => Ok(a),
            _ => Err(self.wrong("IP address expected")),
        }
    }

    fn segment(&mut self) -> Read<Segment> {
        let Value::Bytes(octets) = self.value()? else {
            return Err(self.wrong("Bytestring expected"));
        };
        let segment = <[u8; 10]>::try_from(&*octets);
        segment.map(Segment).map_err(|_| {
            let text = format!("Invalid ESI length {}", octets.len());
            self.wrong(text)
        })
    }

    /// After `flow4`, or `flow6` if `v6`.
    pub(crate) fn flow(&mut self, v6: bool) -> Read<Net> {
        self.words.expect("{")?;
        let mut all: Vec<Component> = Vec::new();
        while !self.words.sign("}")? {
            let component = self.component(v6)?;
            self.words.expect(";")?;
            let is_same = |c: &Component| match (c, &component) {
                (Component::Destination(_), Component::Destination(_))
                | (Component::Source(_), Component::Source(_)) => true,
                (Component::Field(a, _), Component::Field(b, _)) => a == b,
                _ => false,
            };
            if all.iter().any(is_same) {
                return Err(self.wrong("A flow has each component once with bgpfc"));
            }
            all.push(component);
        }
        if all.is_empty() {
            return Err(self.wrong("Invalid flow route: Empty NLRI"));
        }
        let rule = flow::rule(&all, v6).into();
        Ok(Net::Flow(Flow { v6, rule }))
    }

    fn component(&mut self, v6: bool) -> Read<Component> {
        for (word, is_source) in [("dst", false), ("src", true)] {
            if self.words.word(word)? {
                let pattern = self.pattern(v6)?;
                return Ok(if is_source {
                    Component::Source(pattern)
                } else {
                    Component::Destination(pattern)
                });
            }
        }
        for (field, name, other) in FIELDS {
            // Either family takes both words for a protocol.
            for words in [name, other] {
                let (first, second) = words.split_once(' ').unwrap_or((words, ""));
                let is_it = matches!(self.words.peek()?, Token::Word(w) if w == first)
                    && (second.is_empty()
                        || matches!(self.words.peek_at(1)?, Token::Word(w) if w == second));
                if !is_it {
                    continue;
                }
                self.words.take()?;
                if !second.is_empty() {
                    self.words.take()?;
                }
                if field == Field::FlowLabel && !v6 {
                    return Err(self.wrong("Flow label not valid in flow4"));
                }
                let terms = match field {
                    Field::Fragment => self.fragments(v6)?,
                    Field::TcpFlags => self.masks()?,
                    _ => self.terms(field, if v6 { other } else { name })?,
                };
                return Ok(Component::Field(field, terms));
            }
        }
        Err(self.words.unexpected("a component of a flow")?)
    }

    fn pattern(&mut self, v6: bool) -> Read<Pattern> {
        let wanted = if v6 { "IPv6" } else { "IPv4" };
        let prefix = match self.value()? {
            Value::Net(Net::Ip(p)) if p.addr().is_ipv6() == v6 => p,
            _ => return Err(self.wrong(format!("{wanted} network expected"))),
        };
        let (addr, len) = (prefix.addr(), prefix.prefix_len());
        let mut offset = 0;
        if v6 && self.words.word("offset")? {
            let n = self.number()?;
            let fits = |n: &u8| *n < len || (*n, len) == (0, 0);
            offset = u8::try_from(n).ok().filter(fits).ok_or_else(|| {
                // RFC 8956 §3.1: there has to be a bit that is compared.
                self.wrong("Prefix offset is higher than prefix length")
            })?;
        }
        // What comes before is not looked at.
        let addr = match addr {
            IpAddr::V6(a) => {
                let kept = u128::MAX.checked_shr(offset.into()).unwrap_or(0);
                IpAddr::V6((a.to_bits() & kept).into())
            }
            v4 @ IpAddr::V4(_) => v4,
        };
        Ok(Pattern { addr, offset, len })
    }

    /// `&&` or `||` before another term: whether it is the first.
    fn joined(&mut self) -> Read<Option<bool>> {
        Ok(if self.words.sign("&&")? {
            Some(true)
        } else if self.words.sign("||")? {
            Some(false)
        } else {
            None
        })
    }

    fn number_of(&mut self, field: Field, name: &str) -> Read<u32> {
        let n = self.number()?;
        let most = most(field);
        if n > most {
            return Err(self.wrong(format!("{name} value {n} out of range (0-{most})")));
        }
        Ok(n)
    }

    /// The sign of a comparison, if one comes next.
    fn how_compared(&mut self) -> Read<Option<[bool; 3]>> {
        for (how, sign) in COMPARISONS {
            if self.words.sign(sign)? {
                return Ok(Some(how));
            }
        }
        for (word, how) in [("true", [true; 3]), ("false", [false; 3])] {
            if self.words.word(word)? {
                return Ok(Some(how));
            }
        }
        Ok(None)
    }

    /// Comparisons of numbers, values and ranges, with `&&`, `||` and `,`, which is `||`.
    ///
    /// NOTE(interop): BIRD has `,` between values and ranges alone, and a sign after `&&`, but does
    /// not show all as it reads it. What it shows is read here as well.
    fn terms(&mut self, field: Field, name: &str) -> Read<Vec<Term>> {
        let mut all: Vec<Term> = Vec::new();
        let mut and = false;
        loop {
            let how = self.how_compared()?;
            let n = self.number_of(field, name)?;
            if how.is_none() && !and && self.words.sign("..")? {
                let end = self.number_of(field, name)?;
                all.extend([compare(AT_LEAST, false, n), compare(AT_MOST, true, end)]);
            } else {
                all.push(compare(how.unwrap_or(SAME), and, n));
            }
            and = match self.joined()? {
                Some(is_and) => is_and,
                None if self.words.sign(",")? => false,
                None => return Ok(all),
            };
        }
    }

    /// `0x2/0x3`, with `!`, `&&`, `||` and `,`, which is `&&`.
    fn masks(&mut self) -> Read<Vec<Term>> {
        let mut all = Vec::new();
        let mut and = false;
        loop {
            let not = self.words.sign("!")?;
            let value = self.number()?;
            self.words.expect("/")?;
            let mask = self.number()?;
            if not && value != 0 && value != mask {
                return Err(self.wrong("For negation, value must be zero or bitmask"));
            }
            // RFC 8955 §4.2.2.9: the data offset is not among them.
            if mask & !0xfff != 0 {
                let text = format!("Invalid mask {mask:#x}, must not exceed 0xfff");
                return Err(self.wrong(text));
            }
            if value & !mask != 0 {
                let text = format!("Value {value:#x} outside bitmask {mask:#x}");
                return Err(self.wrong(text));
            }
            // Those that are to be set, and those that are not.
            for (bits, all_of) in [(value, true), (mask & !value, false)] {
                if bits != 0 {
                    all.push(Term {
                        and,
                        test: Test::Bits {
                            all: all_of,
                            not: not == all_of,
                        },
                        value: bits.into(),
                    });
                    and = true;
                }
            }
            and = match self.joined()? {
                Some(is_and) => is_and,
                None if self.words.sign(",")? => true,
                None if all.is_empty() => {
                    return Err(self.wrong("Invalid flow route: Empty NLRI"));
                }
                None => return Ok(all),
            };
        }
    }

    fn fragments(&mut self, v6: bool) -> Read<Vec<Term>> {
        let mut all = Vec::new();
        let mut and = false;
        loop {
            let not = self.words.sign("!")?;
            let name = self.name()?;
            let Some((value, _)) = FRAGMENTS.iter().find(|f| f.1 == name) else {
                return Err(self.wrong(format!("syntax error, unexpected {name}")));
            };
            if v6 && *value == flow::DF {
                return Err(self.wrong("Flag dont_fragment not valid in flow6"));
            }
            all.push(Term {
                and,
                test: Test::Bits { all: !not, not },
                value: *value,
            });
            and = match self.joined()? {
                Some(is_and) => is_and,
                None if self.words.sign(",")? => true,
                None => return Ok(all),
            };
        }
    }
}
