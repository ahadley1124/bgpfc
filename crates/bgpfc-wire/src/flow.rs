//! Flow specifications: rules that say which packets to filter, and how.
//!
//! Implements: RFC 8955 §4 (the NLRI for IPv4), §5.1 (which of two rules comes
//! first), §7 (the actions, which are extended communities), RFC 8956 §3, §4
//! (the same for IPv6), RFC 10085 §2 (redirection to an address). A rule is
//! kept as the octets it came in, with the bits that are to be ignored cleared.
//! Rules for VPNs (SAFI 134) are not known here.

use std::cmp::Ordering;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::community::ExtendedCommunity;
use crate::nlri::Nlri;
use crate::prefix::{NlriError, Prefix};
use crate::reader::{Reader, WriteBytes as _};

/// The SAFI of the families, one with each AFI (RFC 8955 §4).
pub const SAFI: u8 = 133;

/// Component types (RFC 8955 §4.2.2, RFC 8956 §3).
const DESTINATION: u8 = 1;
const SOURCE: u8 = 2;
const PROTOCOL: u8 = 3;
const PORT: u8 = 4;
const DESTINATION_PORT: u8 = 5;
const SOURCE_PORT: u8 = 6;
const ICMP_TYPE: u8 = 7;
const ICMP_CODE: u8 = 8;
const TCP_FLAGS: u8 = 9;
const LENGTH: u8 = 10;
const DSCP: u8 = 11;
const FRAGMENT: u8 = 12;
const FLOW_LABEL: u8 = 13;

/// Bits of an operator (RFC 8955 §4.2.1).
const END: u8 = 0x80;
const AND: u8 = 0x40;
const LT: u8 = 0x04;
const GT: u8 = 0x02;
const EQ: u8 = 0x01;
const NOT: u8 = 0x02;
const MATCH: u8 = 0x01;

/// What a component is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    /// The upper-layer protocol.
    Protocol,
    /// Either port of TCP or UDP.
    Port,
    /// The destination port.
    DestinationPort,
    /// The source port.
    SourcePort,
    /// The type of an ICMP or `ICMPv6` message.
    IcmpType,
    /// Its code.
    IcmpCode,
    /// The control bits of TCP, two octets with the data offset zero.
    TcpFlags,
    /// The length of the packet with its IP header.
    Length,
    /// The Diffserv code point.
    Dscp,
    /// Which fragment of a packet: [`DF`], [`IS_FRAGMENT`], [`FIRST_FRAGMENT`]
    /// and [`LAST_FRAGMENT`].
    Fragment,
    /// The flow label of an IPv6 packet.
    FlowLabel,
}

/// A bit of [`Field::Fragment`]: "Don't Fragment" (IPv4 only).
pub const DF: u64 = 0x1;
/// A bit of [`Field::Fragment`]: a fragment other than the first.
pub const IS_FRAGMENT: u64 = 0x2;
/// A bit of [`Field::Fragment`]: the first of several.
pub const FIRST_FRAGMENT: u64 = 0x4;
/// A bit of [`Field::Fragment`]: the last one.
pub const LAST_FRAGMENT: u64 = 0x8;

impl Field {
    const fn of(kind: u8, v6: bool) -> Option<Field> {
        Some(match kind {
            PROTOCOL => Field::Protocol,
            PORT => Field::Port,
            DESTINATION_PORT => Field::DestinationPort,
            SOURCE_PORT => Field::SourcePort,
            ICMP_TYPE => Field::IcmpType,
            ICMP_CODE => Field::IcmpCode,
            TCP_FLAGS => Field::TcpFlags,
            LENGTH => Field::Length,
            DSCP => Field::Dscp,
            FRAGMENT => Field::Fragment,
            FLOW_LABEL if v6 => Field::FlowLabel,
            _ => return None,
        })
    }

    /// Whether its operators are bitmask operators (RFC 8955 §4.2.1.2).
    #[must_use]
    pub const fn is_bits(self) -> bool {
        matches!(self, Field::TcpFlags | Field::Fragment)
    }

    /// The most octets a value may have: what §4.2.2 says it MUST NOT exceed.
    /// Where it says SHOULD, longer values are taken.
    const fn most(self) -> usize {
        match self {
            Field::Dscp | Field::Fragment => 1,
            Field::TcpFlags => 2,
            _ => 8,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Field::Protocol => "proto",
            Field::Port => "port",
            Field::DestinationPort => "dport",
            Field::SourcePort => "sport",
            Field::IcmpType => "icmp-type",
            Field::IcmpCode => "icmp-code",
            Field::TcpFlags => "tcp-flags",
            Field::Length => "length",
            Field::Dscp => "dscp",
            Field::Fragment => "fragment",
            Field::FlowLabel => "flow-label",
        }
    }
}

/// How the data of a packet is compared with a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Test {
    /// Holds if the data is less than, greater than or equal to the value,
    /// whichever of the three are set (RFC 8955 Table 1).
    Compare {
        /// Less than.
        lt: bool,
        /// Greater than.
        gt: bool,
        /// Equal to.
        eq: bool,
    },
    /// Holds if any of the bits of the value, or `all` of them, are set, or
    /// does not if `not` (§4.2.1.2).
    Bits {
        /// All of them, not any.
        all: bool,
        /// The other way round.
        not: bool,
    },
}

/// One `{op, value}` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Term {
    /// Both this one and the one before must hold; else either is enough. "The
    /// AND operator has higher priority than OR" (§4.2.1.1).
    pub and: bool,
    /// The comparison.
    pub test: Test,
    /// What the data is compared with.
    pub value: u64,
}

impl Term {
    /// Whether `data` passes the test.
    #[must_use]
    pub fn holds(&self, data: u64) -> bool {
        match self.test {
            Test::Compare { lt, gt, eq } => match data.cmp(&self.value) {
                Ordering::Less => lt,
                Ordering::Greater => gt,
                Ordering::Equal => eq,
            },
            Test::Bits { all, not } => {
                let common = data & self.value;
                not != if all {
                    common == self.value
                } else {
                    common != 0
                }
            }
        }
    }
}

/// Whether `data` matches a list of terms.
#[must_use]
pub fn matches(terms: &[Term], data: u64) -> bool {
    // The terms between two ORs all have to hold.
    let mut group = false;
    for t in terms {
        if !t.and {
            if group {
                return true;
            }
            group = true;
        }
        group &= t.holds(data);
    }
    group
}

/// Which addresses match: those that have the same bits as `addr` from
/// `offset` to `len`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Pattern {
    /// The bits, in their place, and zeros.
    pub addr: IpAddr,
    /// How many bits come before them, which may be any (RFC 8956 §3.1).
    pub offset: u8,
    /// Where they end.
    pub len: u8,
}

impl Pattern {
    /// The prefix it stands for, if it is one.
    #[must_use]
    pub fn prefix(&self) -> Option<Prefix> {
        Prefix::new(self.addr, self.len).filter(|_| self.offset == 0)
    }

    /// RFC 8955 §5.1, RFC 8956 §4: the lowest offset first, then the more
    /// specific of two that overlap, then the lowest address.
    fn precedence(&self, other: &Pattern) -> Ordering {
        let common = self.len.min(other.len);
        let bits = |p: &Pattern| Prefix::new(p.addr, common).map(|p| p.addr());
        (self.offset.cmp(&other.offset))
            .then_with(|| bits(self).cmp(&bits(other)))
            .then_with(|| other.len.cmp(&self.len))
    }
}

/// One component of a rule. A packet must match all of them.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Component {
    /// The destination address.
    Destination(Pattern),
    /// The source address.
    Source(Pattern),
    /// Anything else, which must match the terms.
    Field(Field, Vec<Term>),
}

/// A pattern; `None` if it is not one.
fn pattern(r: &mut Reader<'_>, v6: bool) -> Option<Pattern> {
    let len = r.u8().ok()?;
    if !v6 {
        if len > 32 {
            return None;
        }
        let mut addr = [0; 4];
        let octets = r.take(usize::from(len.div_ceil(8))).ok()?;
        addr[..octets.len()].copy_from_slice(octets);
        // Leaves out what comes after the prefix (RFC 4271 §4.3).
        let addr = Prefix::new(Ipv4Addr::from(addr).into(), len)?.addr();
        return Some(Pattern {
            addr,
            offset: 0,
            len,
        });
    }
    let offset = r.u8().ok()?;
    // RFC 8956 §3.1: "length MUST be in the range offset < length < 129 or the
    // component is malformed", but for a pattern of no bits.
    let some = (1..=128).contains(&len) && offset < len;
    if !some && (len, offset) != (0, 0) {
        return None;
    }
    let mut bits = [0; 16];
    let octets = r.take(usize::from((len - offset).div_ceil(8))).ok()?;
    bits[..octets.len()].copy_from_slice(octets);
    let addr = u128::from_be_bytes(bits)
        .checked_shr(offset.into())
        .unwrap_or(0);
    let addr = Prefix::new(Ipv6Addr::from(addr).into(), len)?.addr();
    Some(Pattern { addr, offset, len })
}

fn terms(r: &mut Reader<'_>, field: Field) -> Option<Vec<Term>> {
    let mut all = Vec::new();
    loop {
        let op = r.u8().ok()?;
        let len = 1usize << (op >> 4 & 3);
        if len > field.most() {
            return None;
        }
        let value = r.take(len).ok()?;
        let mut value = value.iter().fold(0, |n, b| n << 8 | u64::from(*b));
        // Bits that "MUST be ignored during decoding", or "SHOULD be treated
        // as 0" (RFC 8955 §4.2.2.9, §4.2.2.11, §4.2.2.12).
        value &= match field {
            Field::Fragment => 0xf,
            Field::Dscp => 0x3f,
            Field::TcpFlags => 0xfff,
            _ => u64::MAX,
        };
        all.push(Term {
            // "in the first operator octet of a sequence ... MUST be treated
            // as always unset".
            and: op & AND != 0 && !all.is_empty(),
            test: if field.is_bits() {
                Test::Bits {
                    all: op & MATCH != 0,
                    not: op & NOT != 0,
                }
            } else {
                Test::Compare {
                    lt: op & LT != 0,
                    gt: op & GT != 0,
                    eq: op & EQ != 0,
                }
            },
            value,
        });
        if op & END != 0 {
            return Some(all);
        }
    }
}

/// The components of a rule from its octets, without the length; `None` if it
/// is malformed (RFC 8955 §4.2): out of order, one twice, of an unknown type,
/// cut short, or none at all.
#[must_use]
pub fn components(rule: &[u8], v6: bool) -> Option<Vec<Component>> {
    let mut r = Reader::new(rule);
    let mut all = Vec::new();
    let mut last = 0;
    while !r.is_empty() {
        let kind = r.u8().ok()?;
        if kind <= last {
            return None;
        }
        last = kind;
        all.push(match kind {
            DESTINATION => Component::Destination(pattern(&mut r, v6)?),
            SOURCE => Component::Source(pattern(&mut r, v6)?),
            _ => {
                let field = Field::of(kind, v6)?;
                Component::Field(field, terms(&mut r, field)?)
            }
        });
    }
    (!all.is_empty()).then_some(all)
}

/// The octets of the rule that has these components, each once: what [`components`] read them from,
/// with each value in as few octets as it takes.
#[must_use]
pub fn rule(all: &[Component], v6: bool) -> Box<[u8]> {
    let mut parts: Vec<Vec<u8>> = all.iter().map(|c| part(c, v6)).collect();
    // RFC 8955 §4.2: "strict type ordering by increasing numerical order".
    parts.sort_by_key(|p| p[0]);
    parts.concat().into()
}

fn part(c: &Component, v6: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let (field, terms) = match c {
        Component::Destination(p) | Component::Source(p) => {
            let is_source = matches!(c, Component::Source(_));
            out.put_u8(if is_source { SOURCE } else { DESTINATION });
            out.put_u8(p.len);
            let octets = usize::from(p.len.saturating_sub(p.offset).div_ceil(8));
            match p.addr {
                IpAddr::V4(a) => out.put_bytes(&a.octets()[..octets.min(4)]),
                IpAddr::V6(a) => {
                    out.put_u8(p.offset);
                    let bits = u128::from(a).checked_shl(p.offset.into()).unwrap_or(0);
                    out.put_bytes(&bits.to_be_bytes()[..octets.min(16)]);
                }
            }
            return out;
        }
        Component::Field(field, terms) => (*field, terms),
    };
    let kind = (PROTOCOL..=FLOW_LABEL).find(|k| Field::of(*k, v6) == Some(field));
    out.put_u8(kind.unwrap_or(FLOW_LABEL));
    for (i, t) in terms.iter().enumerate() {
        let set = |is: bool, bit: u8| if is { bit } else { 0 };
        let how = match t.test {
            Test::Compare { lt, gt, eq } => set(lt, LT) | set(gt, GT) | set(eq, EQ),
            Test::Bits { all, not } => set(all, MATCH) | set(not, NOT),
        };
        // RFC 8956 §3.7: a flow label "SHOULD be encoded as 4-octet quantities".
        let len: u8 = match t.value {
            _ if field == Field::FlowLabel => 2,
            0..=0xff => 0,
            0x100..=0xffff => 1,
            0x1_0000..=0xffff_ffff => 2,
            _ => 3,
        };
        let is_last = i + 1 == terms.len();
        out.put_u8(set(is_last, END) | set(t.and && i > 0, AND) | len << 4 | how);
        out.put_bytes(&t.value.to_be_bytes()[8 - (1 << len)..]);
    }
    out
}

/// `rule`, which is well formed, with the bits that mean nothing cleared, so
/// that two that say the same in the same octets are one.
fn canonical(rule: &[u8], v6: bool) -> Option<Box<[u8]>> {
    let all = components(rule, v6)?;
    let mut r = Reader::new(rule);
    let mut out = Vec::with_capacity(rule.len());
    for c in all {
        let kind = r.u8().ok()?;
        out.put_u8(kind);
        match c {
            Component::Destination(p) | Component::Source(p) => {
                out.put_u8(r.u8().ok()?);
                if v6 {
                    out.put_u8(r.u8().ok()?);
                }
                let octets = usize::from((p.len - p.offset).div_ceil(8));
                r.take(octets).ok()?;
                match p.addr {
                    IpAddr::V4(a) => out.put_bytes(&a.octets()[..octets]),
                    IpAddr::V6(a) => {
                        let bits = u128::from(a).checked_shl(p.offset.into()).unwrap_or(0);
                        out.put_bytes(&bits.to_be_bytes()[..octets]);
                    }
                }
            }
            Component::Field(field, terms) => {
                for t in terms {
                    let op = r.u8().ok()?;
                    let len = 1usize << (op >> 4 & 3);
                    let kept = if field.is_bits() {
                        NOT | MATCH
                    } else {
                        LT | GT | EQ
                    };
                    let and = if t.and { AND } else { 0 };
                    out.put_u8(op & (END | 0x30 | kept) | and);
                    r.take(len).ok()?;
                    out.put_bytes(&t.value.to_be_bytes()[8 - len..]);
                }
            }
        }
    }
    Some(out.into())
}

/// Read one NLRI: its length, in one octet or two (RFC 8955 §4.1), and the
/// rule. §4.2: a rule that is not encoded as said there "is considered
/// malformed and error handling according to Section 10 is performed", which is
/// that of RFC 7606 for the whole attribute (§3 j).
pub(crate) fn read(r: &mut Reader<'_>, v6: bool) -> Result<Nlri, NlriError> {
    let cut = |_| NlriError::Truncated;
    let first = r.u8().map_err(cut)?;
    let len = if first < 0xf0 {
        usize::from(first)
    } else {
        usize::from(first & 0xf) << 8 | usize::from(r.u8().map_err(cut)?)
    };
    let rule = r.take(len).map_err(cut)?;
    Ok(Nlri {
        key: canonical(rule, v6).ok_or(NlriError::Malformed)?,
        rest: Box::default(),
    })
}

/// Append the NLRI of `rule`.
pub(crate) fn write(rule: &[u8], out: &mut Vec<u8>) {
    // invariant: read with a length of twelve bits.
    let len = u16::try_from(rule.len()).unwrap_or(0xfff);
    match u8::try_from(len) {
        Ok(short) if short < 0xf0 => out.put_u8(short),
        _ => out.put_u16(0xf000 | len),
    }
    out.put_bytes(rule);
}

/// Octets of the NLRI of `rule`.
pub(crate) fn wire_len(rule: &[u8]) -> usize {
    rule.len() + if rule.len() < 0xf0 { 1 } else { 2 }
}

/// Which of two rules is asked first of a packet (RFC 8955 §5.1, RFC 8956 §4):
/// `Less` for the first.
#[must_use]
pub fn precedence(a: &[u8], b: &[u8], v6: bool) -> Ordering {
    let (Some(first), Some(second)) = (components(a, v6), components(b, v6)) else {
        return a.cmp(b);
    };
    let (mut at_a, mut at_b) = (0, 0);
    for (x, y) in first.iter().zip(&second) {
        let (from_a, from_b) = (at_a, at_b);
        at_a += octets(x, &a[at_a..], v6);
        at_b += octets(y, &b[at_b..], v6);
        let by = match (x, y) {
            (Component::Destination(p), Component::Destination(q))
            | (Component::Source(p), Component::Source(q)) => p.precedence(q),
            // The type octet is the first of each.
            _ if a[from_a] != b[from_b] => a[from_a].cmp(&b[from_b]),
            _ => {
                let (x, y) = (&a[from_a..at_a], &b[from_b..at_b]);
                let common = x.len().min(y.len());
                (x[..common].cmp(&y[..common])).then(y.len().cmp(&x.len()))
            }
        };
        if by.is_ne() {
            return by;
        }
    }
    // The one with a component more comes before the one without it.
    second.len().cmp(&first.len())
}

/// How many octets `c` takes, the first of `rule`.
fn octets(c: &Component, rule: &[u8], v6: bool) -> usize {
    match c {
        Component::Destination(p) | Component::Source(p) => {
            2 + usize::from(v6) + usize::from((p.len - p.offset).div_ceil(8))
        }
        Component::Field(_, terms) => {
            let mut at = 1;
            for _ in terms {
                at += 1 + (1 << (rule[at] >> 4 & 3));
            }
            at
        }
    }
}

/// The destination prefix of a rule, if it has one: the component that rules
/// are validated by (RFC 8955 §6, RFC 8956 §5).
#[must_use]
pub fn destination(rule: &[u8], v6: bool) -> Option<Prefix> {
    let mut r = Reader::new(rule);
    (r.u8().ok()? == DESTINATION)
        .then(|| pattern(&mut r, v6))
        .flatten()?
        .prefix()
}

/// Whether some packet can match `all`: a message of ICMP has no ports and no
/// TCP flags, and neither has a protocol that the rule excludes (RFC 8955
/// §4.2: such rules "SHOULD NOT be propagated").
#[must_use]
pub fn can_match(all: &[Component], v6: bool) -> bool {
    let has = |fields: &[Field]| {
        (all.iter()).any(|c| matches!(c, Component::Field(f, _) if fields.contains(f)))
    };
    let ports = has(&[Field::Port, Field::DestinationPort, Field::SourcePort]);
    let flags = has(&[Field::TcpFlags]);
    let icmp = has(&[Field::IcmpType, Field::IcmpCode]);
    let protocols: &[u64] = match (ports, flags, icmp) {
        (_, true, true) | (true, _, true) => return false,
        (_, true, false) => &[6],
        (true, false, false) => &[6, 17],
        (false, false, true) if v6 => &[58],
        (false, false, true) => &[1],
        (false, false, false) => return true,
    };
    all.iter().all(|c| match c {
        Component::Field(Field::Protocol, terms) => protocols.iter().any(|p| matches(terms, *p)),
        _ => true,
    })
}

/// What is done with a packet that matches (RFC 8955 §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// At most so many octets a second; zero drops them all.
    RateBytes(u64),
    /// At most so many packets a second.
    RatePackets(u64),
    /// The traffic-action bits: go on with the rules after this one (`T`), and
    /// take samples (`S`).
    Flags {
        /// Later rules are asked too.
        go_on: bool,
        /// The packets are logged.
        sample: bool,
    },
    /// Into the VRF that imports this route target, which is written as an
    /// extended community.
    ToVrf(ExtendedCommunity),
    /// The packet gets this Diffserv code point.
    Mark(u8),
    /// To this address instead (RFC 10085 §2).
    ToAddress {
        /// The address.
        to: Ipv4Addr,
        /// A copy goes there, and the packet its own way.
        copy: bool,
    },
}

impl Action {
    /// The action that `c` is, if it is one.
    #[must_use]
    pub fn of(c: ExtendedCommunity) -> Option<Action> {
        let [kind, sub, v @ ..] = c.0;
        let rate = || rate([v[2], v[3], v[4], v[5]]);
        Some(match (kind, sub) {
            (0x80, 0x06) => Action::RateBytes(rate()),
            (0x80, 0x0c) => Action::RatePackets(rate()),
            (0x80, 0x07) => Action::Flags {
                go_on: v[5] & 1 != 0,
                sample: v[5] & 2 != 0,
            },
            // The same value as a route target of type 0, 1 or 2.
            (0x80..=0x82, 0x08) => {
                let mut target = c.0;
                target[0] &= 0x0f;
                target[1] = 0x02;
                Action::ToVrf(ExtendedCommunity(target))
            }
            (0x80, 0x09) => Action::Mark(v[5] & 0x3f),
            (0x01, 0x0c) => Action::ToAddress {
                to: [v[0], v[1], v[2], v[3]].into(),
                copy: v[5] & 1 != 0,
            },
            _ => return None,
        })
    }
}

/// A rate (RFC 8955 §7.1) in whole units: an IEEE 754 number of 32 bits.
/// "negative values MUST be treated as zero". Any that is not zero is one at
/// least, so that it does not drop everything, and one past every number, or
/// no number, is the greatest there is.
fn rate(v: [u8; 4]) -> u64 {
    let bits = u32::from_be_bytes(v);
    if bits >> 31 == 1 || bits == 0 {
        return 0;
    }
    let (exponent, mantissa) = (bits >> 23, u64::from(bits & 0x7f_ffff) | 1 << 23);
    match exponent {
        0..=126 => 1,
        127..=149 => mantissa >> (150 - exponent),
        150..=190 => mantissa << (exponent - 150),
        _ => u64::MAX,
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Action::RateBytes(0) | Action::RatePackets(0) => f.write_str("discard"),
            Action::RateBytes(n) => write!(f, "rate {n}"),
            Action::RatePackets(n) => write!(f, "rate-packets {n}"),
            Action::Flags { go_on, sample } => f.write_str(match (go_on, sample) {
                (true, true) => "sample continue",
                (true, false) => "continue",
                (false, true) => "sample",
                (false, false) => "stop",
            }),
            Action::ToVrf(target) => write!(f, "redirect {target}"),
            Action::Mark(dscp) => write!(f, "mark {dscp}"),
            Action::ToAddress { to, copy } => {
                write!(f, "{} {to}", if *copy { "copy" } else { "redirect" })
            }
        }
    }
}

/// The names of the bits in `value`, and what is left of it in hexadecimal.
fn bits(field: Field, value: u64) -> String {
    let names: &[(u64, &str)] = match field {
        Field::Fragment => &[
            (DF, "df"),
            (IS_FRAGMENT, "is-fragment"),
            (FIRST_FRAGMENT, "first"),
            (LAST_FRAGMENT, "last"),
        ],
        _ => &[
            (0x01, "fin"),
            (0x02, "syn"),
            (0x04, "rst"),
            (0x08, "psh"),
            (0x10, "ack"),
            (0x20, "urg"),
            (0x40, "ece"),
            (0x80, "cwr"),
        ],
    };
    let mut all: Vec<String> = (names.iter())
        .filter(|(bit, _)| value & bit != 0)
        .map(|(_, name)| (*name).to_owned())
        .collect();
    let rest = names.iter().fold(value, |v, (bit, _)| v & !bit);
    if rest != 0 || all.is_empty() {
        all.push(format!("{rest:#x}"));
    }
    all.join("+")
}

impl fmt::Display for Component {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (field, terms) = match self {
            Component::Destination(p) => return write!(f, "dst {p}"),
            Component::Source(p) => return write!(f, "src {p}"),
            Component::Field(field, terms) => (*field, terms),
        };
        write!(f, "{} ", field.name())?;
        for (i, t) in terms.iter().enumerate() {
            if i > 0 {
                f.write_str(if t.and { "&" } else { "," })?;
            }
            match t.test {
                Test::Compare { lt, gt, eq } => match (lt, gt, eq) {
                    (false, false, false) => f.write_str("none")?,
                    (true, true, true) => f.write_str("any")?,
                    (lt, gt, eq) => {
                        let op = match (lt, gt, eq) {
                            (false, false, _) => "",
                            (true, true, _) => "!=",
                            (true, _, true) => "<=",
                            (true, _, false) => "<",
                            (_, _, true) => ">=",
                            (_, _, false) => ">",
                        };
                        write!(f, "{op}{}", t.value)?;
                    }
                },
                Test::Bits { all, not } => {
                    let not = if not { "!" } else { "" };
                    let all = if all { "=" } else { "" };
                    write!(f, "{not}{all}{}", bits(field, t.value))?;
                }
            }
        }
        Ok(())
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // RFC 8956 §3.1: "ipv6address/offset-length".
        if self.offset == 0 {
            write!(f, "{}/{}", self.addr, self.len)
        } else {
            write!(f, "{}/{}-{}", self.addr, self.offset, self.len)
        }
    }
}

/// The rule in a line: `dst 192.0.2.0/24 proto 17 dport >=137&<=139,8080`.
pub(crate) fn show(rule: &[u8], v6: bool, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for (i, c) in components(rule, v6).iter().flatten().enumerate() {
        write!(f, "{}{c}", if i == 0 { "" } else { " " })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
