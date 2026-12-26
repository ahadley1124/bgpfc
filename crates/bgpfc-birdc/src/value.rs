//! The values of filter expressions, how BIRD prints them, and `~`.

use std::fmt;
use std::net::IpAddr;

use bgpfc_wire::prefix::Prefix;

/// The names that stand for one value of a few, each with the number of its kind and its
/// own.
pub const CONSTANTS: [(&str, u8, u8); 36] = [
    ("RTS_STATIC", 30, 1),
    ("RTS_INHERIT", 30, 2),
    ("RTS_DEVICE", 30, 3),
    ("RTS_STATIC_DEVICE", 30, 4),
    ("RTS_REDIRECT", 30, 5),
    ("RTS_RIP", 30, 6),
    ("RTS_OSPF", 30, 7),
    ("RTS_OSPF_IA", 30, 8),
    ("RTS_OSPF_EXT1", 30, 9),
    ("RTS_OSPF_EXT2", 30, 10),
    ("RTS_BGP", 30, 11),
    ("RTS_PIPE", 30, 12),
    ("RTS_BABEL", 30, 13),
    ("RTS_RPKI", 30, 14),
    ("RTS_AGGREGATED", 30, 17),
    ("ORIGIN_IGP", 31, 0),
    ("ORIGIN_EGP", 31, 1),
    ("ORIGIN_INCOMPLETE", 31, 2),
    ("SCOPE_HOST", 32, 0),
    ("SCOPE_LINK", 32, 1),
    ("SCOPE_SITE", 32, 2),
    ("SCOPE_ORGANIZATION", 32, 3),
    ("SCOPE_UNIVERSE", 32, 4),
    ("SCOPE_UNDEFINED", 32, 5),
    ("RTD_UNICAST", 33, 1),
    ("RTD_BLACKHOLE", 33, 2),
    ("RTD_UNREACHABLE", 33, 3),
    ("RTD_PROHIBIT", 33, 4),
    ("ROA_UNKNOWN", 34, 0),
    ("ROA_VALID", 34, 1),
    ("ROA_INVALID", 34, 2),
    ("ASPA_UNKNOWN", 35, 0),
    ("ASPA_VALID", 35, 1),
    ("ASPA_INVALID", 35, 2),
    ("NET_IP4", 36, 1),
    ("NET_IP6", 36, 2),
];

/// What the name of a constant stands for.
#[must_use]
pub fn constant(name: &str) -> Option<Value> {
    let found = CONSTANTS.into_iter().find(|(n, ..)| *n == name);
    found.map(|(_, kind, number)| Value::Enum(kind, number))
}

/// A value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// An attribute that the route does not have.
    Void,
    /// `true` or `false`.
    Bool(bool),
    /// A number.
    Int(u32),
    /// What one of [`CONSTANTS`] stands for: the number of its kind, and its own.
    Enum(u8, u8),
    /// `(65000, 1)`: a community.
    Pair(u16, u16),
    /// A router ID or a cluster ID.
    Quad(u32),
    /// `(rt, 65000, 1)`: an extended community, by the name of its kind.
    Ec(String, u32, u32),
    /// `(65000, 1, 2)`: a large community.
    Lc(u32, u32, u32),
    /// An address.
    Ip(IpAddr),
    /// A prefix.
    Net(Prefix),
    /// Text.
    Text(String),
    /// An `AS_PATH`.
    Path(Vec<Segment>),
    /// A list of communities of any of the three kinds.
    List(Vec<Value>),
    /// A set: `[ 1, 5..7 ]`.
    Set(Vec<Element>),
    /// A path mask: `[= * 65000 ? =]`.
    Mask(Vec<Step>),
}

/// A segment of a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    /// Whether it is a set, which counts for one AS.
    pub is_set: bool,
    /// Whether it is of a confederation, which counts for none.
    pub is_confederation: bool,
    /// Its ASes.
    pub asns: Vec<u32>,
}

/// An element of a set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Element {
    /// Those from the first to the last, in each of the numbers it consists of.
    Range(Value, Value),
    /// Prefixes within this one of these lengths.
    Net(Prefix, u8, u8),
}

/// What one or several ASes of a path are to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// One from the first to the last.
    Asn(u32, u32),
    /// One of a set.
    Set(Vec<Element>),
    /// `?`: any one.
    Any,
    /// `*`: any number of them.
    Many,
    /// `+` after another step: one of those at least.
    Again,
}

impl Value {
    /// The numbers it consists of, to compare it by.
    fn numbers(&self) -> Option<[u128; 3]> {
        Some(match self {
            Value::Int(n) | Value::Quad(n) => [(*n).into(), 0, 0],
            Value::Bool(b) => [u128::from(*b), 0, 0],
            Value::Pair(a, b) => [(*a).into(), (*b).into(), 0],
            Value::Ec(_, a, b) => [(*a).into(), (*b).into(), 0],
            Value::Lc(a, b, c) => [(*a).into(), (*b).into(), (*c).into()],
            Value::Ip(IpAddr::V4(a)) => [0, a.to_bits().into(), 0],
            Value::Ip(IpAddr::V6(a)) => [1, a.to_bits(), 0],
            _ => return None,
        })
    }

    /// Which of the two is less, if they are of a kind that has an order.
    #[must_use]
    pub fn order(&self, other: &Value) -> Option<std::cmp::Ordering> {
        if let (Value::Text(a), Value::Text(b)) = (self, other) {
            return Some(a.cmp(b));
        }
        if let (Value::Net(a), Value::Net(b)) = (self, other) {
            return Some(a.cmp(b));
        }
        let alike = std::mem::discriminant(self) == std::mem::discriminant(other)
            || matches!(
                (self, other),
                (Value::Int(_), Value::Quad(_)) | (Value::Quad(_), Value::Int(_))
            );
        alike.then(|| Some(self.numbers()?.cmp(&other.numbers()?)))?
    }

    /// Whether the two are equal.
    #[must_use]
    pub fn is(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Path(p), Value::Mask(m)) | (Value::Mask(m), Value::Path(p)) => matches(p, m),
            (Value::Quad(a), Value::Int(b)) | (Value::Int(b), Value::Quad(a)) => a == b,
            (Value::Quad(q), Value::Ip(IpAddr::V4(a)))
            | (Value::Ip(IpAddr::V4(a)), Value::Quad(q)) => a.to_bits() == *q,
            // Two of different kinds are not equal.
            _ => self == other,
        }
    }

    /// `self ~ other`; `None` if that has no meaning.
    #[must_use]
    pub fn matches(&self, other: &Value) -> Option<bool> {
        Some(match (self, other) {
            (Value::Path(p), Value::Mask(m)) => matches(p, m),
            (Value::Int(n), Value::Path(p)) => p.iter().any(|s| s.asns.contains(n)),
            (Value::Path(p), Value::Set(s)) => {
                (p.iter().flat_map(|s| &s.asns)).any(|n| holds(s, &Value::Int(*n)))
            }
            (Value::Ip(a), Value::Net(p)) => p.covers(*a),
            (Value::Net(a), Value::Net(b)) => within(*a, *b),
            (Value::List(l), Value::Set(s)) => l.iter().any(|v| holds(s, v)),
            (Value::Text(t), Value::Text(pattern)) => glob(pattern, t),
            (v, Value::List(l)) => l.contains(v),
            (Value::Void, Value::Set(_)) => false,
            (v, Value::Set(s)) => holds(s, v),
            _ => return None,
        })
    }
}

/// Whether `a` is `b` or in it.
fn within(a: Prefix, b: Prefix) -> bool {
    let same_kind = a.addr().is_ipv4() == b.addr().is_ipv4();
    same_kind && a.prefix_len() >= b.prefix_len() && b.covers(a.addr())
}

/// Whether `value` is in the set of `elements`.
fn holds(elements: &[Element], value: &Value) -> bool {
    elements.iter().any(|e| match (e, value) {
        (Element::Net(p, least, most), Value::Net(net)) => {
            // Of a shorter length: a part of the element is in it.
            let len = net.prefix_len();
            let both = |a: Prefix, b: Prefix| within(a, b);
            (*least..=*most).contains(&len) && (both(*net, *p) || both(*p, *net))
        }
        (Element::Net(p, _, most), Value::Ip(a)) => {
            let host = if a.is_ipv4() { 32 } else { 128 };
            p.covers(*a) && *most == host
        }
        (Element::Range(from, _), Value::Enum(..) | Value::Text(_)) => from == value,
        (Element::Range(from, to), _) => {
            let same = match (from, value) {
                (Value::Ec(a, ..), Value::Ec(b, ..)) => a == b,
                _ => value.order(from).is_some(),
            };
            let numbers = (value.numbers(), from.numbers(), to.numbers());
            same && matches!(numbers, (Some(v), Some(a), Some(b))
                if (0..3).all(|i| (a[i]..=b[i]).contains(&v[i])))
        }
        (Element::Net(..), _) => false,
    })
}

/// Whether all of `path` is as `mask` says.
///
/// Time: O(p m), p the ASes of the path and m the steps of the mask.
fn matches(path: &[Segment], mask: &[Step]) -> bool {
    // What each step may stand for; that of a confederation is not of the path.
    let mut ases: Vec<Vec<u32>> = Vec::new();
    for s in path.iter().filter(|s| !s.is_confederation) {
        if s.is_set {
            ases.push(s.asns.clone());
        } else {
            ases.extend(s.asns.iter().map(|a| vec![*a]));
        }
    }
    // After how many ASes the steps so far may have ended.
    let mut ends = vec![false; ases.len() + 1];
    ends[0] = true;
    for (n, step) in mask.iter().enumerate() {
        let one = |step: &Step, asns: &[u32]| match step {
            Step::Asn(a, b) => asns.iter().any(|n| (a..=b).contains(&n)),
            Step::Set(s) => asns.iter().any(|n| holds(s, &Value::Int(*n))),
            Step::Any | Step::Many | Step::Again => true,
        };
        let mut next = vec![false; ends.len()];
        match step {
            Step::Many => {
                let mut open = false;
                for (end, now) in ends.iter().zip(&mut next) {
                    open |= *end;
                    *now = open;
                }
            }
            Step::Again => {
                // Those there are, and any number of the step before.
                let before = n.checked_sub(1).and_then(|n| mask.get(n));
                next.clone_from(&ends);
                for (i, asns) in ases.iter().enumerate() {
                    next[i + 1] |= next[i] && before.is_some_and(|s| one(s, asns));
                }
            }
            _ => {
                for (i, asns) in ases.iter().enumerate() {
                    next[i + 1] = ends[i] && one(step, asns);
                }
            }
        }
        ends = next;
    }
    ends.last().copied().unwrap_or(false)
}

/// Whether `text` is as `pattern` says, with `*` for any characters and `?` for one.
///
/// Time: O(p t), the lengths of the two.
#[must_use]
pub fn glob(pattern: &str, text: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let mut ends = vec![false; text.len() + 1];
    ends[0] = true;
    for p in pattern.chars() {
        let mut next = vec![false; ends.len()];
        if p == '*' {
            let mut open = false;
            for (end, now) in ends.iter().zip(&mut next) {
                open |= *end;
                *now = open;
            }
        } else {
            for (i, c) in text.iter().enumerate() {
                next[i + 1] = ends[i] && (p == '?' || p == *c);
            }
        }
        ends = next;
    }
    ends.last().copied().unwrap_or(false)
}

/// `items` with a space between.
fn spaced(
    f: &mut fmt::Formatter<'_>,
    items: impl Iterator<Item = impl fmt::Display>,
) -> fmt::Result {
    for (i, item) in items.enumerate() {
        if i > 0 {
            f.write_str(" ")?;
        }
        item.fmt(f)?;
    }
    Ok(())
}

impl fmt::Display for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (open, close) = match (self.is_confederation, self.is_set) {
            (false, false) => return spaced(f, self.asns.iter()),
            (false, true) => ("{", "}"),
            (true, false) => ("(", ")"),
            (true, true) => ("({", "})"),
        };
        f.write_str(open)?;
        spaced(f, self.asns.iter())?;
        f.write_str(close)
    }
}

impl fmt::Display for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Element::Range(a, b) if a == b => a.fmt(f),
            Element::Range(a, b) => write!(f, "{a}..{b}"),
            Element::Net(p, a, b) if *a == p.prefix_len() && a == b => p.fmt(f),
            Element::Net(p, a, b) => write!(f, "{p}{{{a},{b}}}"),
        }
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Step::Asn(a, b) if a == b => a.fmt(f),
            Step::Asn(a, b) => write!(f, "{a}..{b}"),
            Step::Set(s) => {
                f.write_str("[")?;
                for (i, e) in s.iter().enumerate() {
                    write!(f, "{}{e}", if i > 0 { ", " } else { "" })?;
                }
                f.write_str("]")
            }
            Step::Any => f.write_str("?"),
            Step::Many => f.write_str("*"),
            Step::Again => f.write_str("+"),
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Void => f.write_str("(void)"),
            Value::Bool(b) => f.write_str(if *b { "TRUE" } else { "FALSE" }),
            Value::Int(n) => n.fmt(f),
            Value::Enum(kind, n) => write!(f, "(enum {kind}){n}"),
            Value::Pair(a, b) => write!(f, "({a},{b})"),
            Value::Quad(q) => std::net::Ipv4Addr::from_bits(*q).fmt(f),
            Value::Ec(kind, a, b) => write!(f, "({kind}, {a}, {b})"),
            Value::Lc(a, b, c) => write!(f, "({a}, {b}, {c})"),
            Value::Ip(a) => a.fmt(f),
            Value::Net(p) => p.fmt(f),
            Value::Text(t) => f.write_str(t),
            Value::Path(p) => spaced(f, p.iter()),
            Value::List(l) => spaced(f, l.iter()),
            Value::Set(s) => {
                f.write_str("[")?;
                for (i, e) in s.iter().enumerate() {
                    write!(f, "{}{e}", if i > 0 { ", " } else { "" })?;
                }
                f.write_str("]")
            }
            Value::Mask(m) => {
                f.write_str("[= ")?;
                spaced(f, m.iter())?;
                f.write_str(" =]")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::slice::from_ref;

    use super::*;

    fn path(asns: &[u32]) -> Vec<Segment> {
        vec![Segment {
            is_set: false,
            is_confederation: false,
            asns: asns.to_vec(),
        }]
    }

    #[test]
    fn masks_match_all_of_a_path() {
        let p = path(&[1, 2, 3, 3, 4]);
        let is = |mask: &[Step]| matches(&p, mask);
        assert!(is(&[Step::Many]));
        assert!(is(&[Step::Asn(1, 1), Step::Many]));
        assert!(is(&[Step::Many, Step::Asn(4, 4)]));
        assert!(!is(&[Step::Many, Step::Asn(3, 3)]));
        assert!(is(&[
            Step::Asn(1, 2),
            Step::Any,
            Step::Asn(3, 3),
            Step::Again,
            Step::Any
        ]));
        assert!(!is(&[Step::Any, Step::Any, Step::Any, Step::Any]));
        assert!(!is(&[]) && matches(&[], &[]) && matches(&[], &[Step::Many]));
        let set = Segment {
            is_set: true,
            is_confederation: false,
            asns: vec![7, 8],
        };
        assert!(matches(&[set], &[Step::Asn(8, 8)]));
    }

    #[test]
    fn sets_hold_what_is_in_all_of_their_ranges() {
        let any = Element::Range(Value::Pair(65000, 0), Value::Pair(65000, u16::MAX));
        assert!(holds(from_ref(&any), &Value::Pair(65000, 9)));
        assert!(!holds(from_ref(&any), &Value::Pair(65001, 9)));
        assert!(!holds(&[any], &Value::Int(65000)));
        let net = |s: &str| s.parse::<Prefix>().unwrap();
        let more = Element::Net(net("10.0.0.0/8"), 16, 24);
        for (p, is) in [
            ("10.1.0.0/16", true),
            ("10.0.0.0/8", false),
            ("10.1.1.0/25", false),
            ("11.0.0.0/16", false),
        ] {
            assert_eq!(holds(from_ref(&more), &Value::Net(net(p))), is, "{p}");
        }
        // `10.0.0.0/8-`: the prefix and those that it is in.
        let less = Element::Net(net("10.0.0.0/8"), 0, 8);
        assert!(holds(from_ref(&less), &Value::Net(net("0.0.0.0/0"))));
        assert!(!holds(&[less], &Value::Net(net("12.0.0.0/7"))));
    }

    #[test]
    fn patterns_match_as_a_shell_has_them() {
        assert!(glob("up*", "upstream1") && glob("*1", "upstream1") && glob("*", ""));
        assert!(glob("up?", "up1") && !glob("up?", "up") && !glob("up", "up1"));
        assert!(glob("*a*b", "xxaxxb") && !glob("*a*b", "xxbxxa"));
    }
}
