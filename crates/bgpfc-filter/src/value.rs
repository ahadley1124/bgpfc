//! The values of the language, what they are printed as, and how two of them compare.

use std::cmp::Ordering;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use bgpfc_wire::as_path::{AsPath, AsPathSegment, PathRef, SegmentType};
use bgpfc_wire::evpn::Route;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Asn;

use crate::nets::{Flow, show_evpn};
use crate::set::{PrefixSet, Set};

/// The type of a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Type {
    /// Nothing, or not known before it runs.
    Void,
    /// `bool`.
    Bool,
    /// `int`.
    Int,
    /// `pair`.
    Pair,
    /// `quad`.
    Quad,
    /// `ip`.
    Ip,
    /// `rd`.
    Rd,
    /// `mac`.
    Mac,
    /// `prefix`.
    Net,
    /// `ec`.
    Ec,
    /// `lc`.
    Lc,
    /// `string`.
    Text,
    /// `bytestring`.
    Bytes,
    /// One of a few names, by the number of their kind.
    Enum(u8),
    /// `bgppath`.
    Path,
    /// `bgpmask`.
    Mask,
    /// `clist`.
    Clist,
    /// `eclist`.
    Eclist,
    /// `lclist`.
    Lclist,
    /// `int set` and so on.
    Set,
    /// `prefix set`.
    PrefixSet,
    /// What has no value to work with.
    Opaque,
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Type::Void => "void",
            Type::Bool => "bool",
            Type::Int => "int",
            Type::Pair => "pair",
            Type::Quad => "quad",
            Type::Ip => "ip",
            Type::Rd => "rd",
            Type::Mac => "mac",
            Type::Net => "prefix",
            Type::Ec => "ec",
            Type::Lc => "lc",
            Type::Text => "string",
            Type::Bytes => "bytestring",
            Type::Enum(kind) => ENUMS.iter().find(|e| e.0 == *kind).map_or("enum", |e| e.1),
            Type::Path => "bgppath",
            Type::Mask => "bgpmask",
            Type::Clist => "clist",
            Type::Eclist => "eclist",
            Type::Lclist => "lclist",
            Type::Set => "set",
            Type::PrefixSet => "prefix set",
            Type::Opaque => "opaque",
        })
    }
}

/// A name and its number.
type Named = (&'static str, u8);

/// The kinds of names that stand for one value of a few: the number of the kind, what its
/// type is called, and the names each with its number.
pub const ENUMS: [(u8, &str, &[Named]); 11] = [
    (kind::FAMILY, "enum af", &[("AF_IPV4", 1), ("AF_IPV6", 2)]),
    (
        kind::ORIGIN,
        "enum bgp_origin",
        &[
            ("ORIGIN_IGP", 0),
            ("ORIGIN_EGP", 1),
            ("ORIGIN_INCOMPLETE", 2),
        ],
    ),
    (
        kind::RA,
        "enum ra_preference",
        &[
            ("RA_PREF_LOW", 3),
            ("RA_PREF_MEDIUM", 0),
            ("RA_PREF_HIGH", 1),
        ],
    ),
    (
        kind::EVPN,
        "enum net_evpn_type",
        &[
            ("NET_EVPN_EAD", 1),
            ("NET_EVPN_MAC", 2),
            ("NET_EVPN_IMET", 3),
            ("NET_EVPN_ES", 4),
        ],
    ),
    (
        kind::ASPA,
        "enum aspa",
        &[("ASPA_UNKNOWN", 0), ("ASPA_VALID", 1), ("ASPA_INVALID", 2)],
    ),
    (
        kind::SOURCE,
        "enum rts",
        &[
            ("RTS_STATIC", 1),
            ("RTS_INHERIT", 2),
            ("RTS_DEVICE", 3),
            ("RTS_STATIC_DEVICE", 4),
            ("RTS_REDIRECT", 5),
            ("RTS_RIP", 6),
            ("RTS_OSPF", 7),
            ("RTS_OSPF_IA", 8),
            ("RTS_OSPF_EXT1", 9),
            ("RTS_OSPF_EXT2", 10),
            ("RTS_BGP", 11),
            ("RTS_PIPE", 12),
            ("RTS_BABEL", 13),
            ("RTS_RPKI", 14),
            ("RTS_PERF", 15),
            ("RTS_L3VPN", 16),
            ("RTS_AGGREGATED", 17),
            ("RTS_EVPN", 18),
        ],
    ),
    (
        kind::SCOPE,
        "enum scope",
        &[
            ("SCOPE_HOST", 0),
            ("SCOPE_LINK", 1),
            ("SCOPE_SITE", 2),
            ("SCOPE_ORGANIZATION", 3),
            ("SCOPE_UNIVERSE", 4),
            ("SCOPE_UNDEFINED", 5),
        ],
    ),
    (
        kind::MPLS,
        "enum mpls_policy",
        &[
            ("MPLS_POLICY_NONE", 0),
            ("MPLS_POLICY_STATIC", 1),
            ("MPLS_POLICY_PREFIX", 2),
            ("MPLS_POLICY_AGGREGATE", 3),
            ("MPLS_POLICY_VRF", 4),
        ],
    ),
    (
        kind::DEST,
        "enum rtd",
        &[
            ("RTD_UNICAST", 1),
            ("RTD_BLACKHOLE", 2),
            ("RTD_UNREACHABLE", 3),
            ("RTD_PROHIBIT", 4),
        ],
    ),
    (
        kind::ROA,
        "enum roa",
        &[("ROA_UNKNOWN", 0), ("ROA_VALID", 1), ("ROA_INVALID", 2)],
    ),
    (
        kind::NET,
        "enum net_type",
        &[
            ("NET_IP4", 1),
            ("NET_IP6", 2),
            ("NET_VPN4", 3),
            ("NET_VPN6", 4),
            ("NET_ROA4", 5),
            ("NET_ROA6", 6),
            ("NET_FLOW4", 7),
            ("NET_FLOW6", 8),
            ("NET_IP6_SADR", 9),
            ("NET_ETH", 10),
            ("NET_MPLS", 11),
            ("NET_ASPA", 12),
            ("NET_EVPN", 13),
            ("NET_NEIGHBOR", 14),
        ],
    ),
];

/// The numbers of the kinds of [`ENUMS`], as BIRD prints them.
pub mod kind {
    /// `ORIGIN_...`
    pub const ORIGIN: u8 = 0x13;
    /// `RA_PREF_...`
    pub const RA: u8 = 0x15;
    /// `NET_EVPN_...`
    pub const EVPN: u8 = 0x2d;
    /// `ASPA_...`
    pub const ASPA: u8 = 0x2f;
    /// `RTS_...`
    pub const SOURCE: u8 = 0x31;
    /// `SCOPE_...`
    pub const SCOPE: u8 = 0x33;
    /// `MPLS_POLICY_...`
    pub const MPLS: u8 = 0x35;
    /// `RTD_...`
    pub const DEST: u8 = 0x37;
    /// `ROA_...`
    pub const ROA: u8 = 0x39;
    /// `NET_...`
    pub const NET: u8 = 0x3b;
    /// `AF_...`
    pub const FAMILY: u8 = 0x3d;
}

/// What the name of a constant stands for.
#[must_use]
pub fn constant(name: &str) -> Option<Value> {
    ENUMS.iter().find_map(|(kind, _, names)| {
        let found = names.iter().find(|n| n.0 == name)?;
        Some(Value::Enum(*kind, found.1))
    })
}

/// What a route is to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Net {
    /// An IP prefix.
    Ip(Prefix),
    /// One of a VPN, with its route distinguisher.
    Vpn(u64, Prefix),
    /// What a ROA is about: a prefix, the greatest length and the AS.
    Roa(Prefix, u8, u32),
    /// What an ASPA is about: a customer.
    Aspa(u32),
    /// An IPv6 prefix for what comes from another.
    Sadr(Prefix, Prefix),
    /// A MAC address and a VLAN.
    Eth([u8; 6], u16),
    /// A label.
    Mpls(u32),
    /// A neighbor on an interface.
    Neighbor(IpAddr, u32),
    /// A route of an Ethernet VPN, with its route distinguisher.
    Evpn(u64, Route),
    /// A flow specification.
    Flow(Flow),
}

impl Net {
    /// The prefix in it.
    #[must_use]
    pub fn prefix(&self) -> Option<Prefix> {
        match self {
            Net::Ip(p) | Net::Vpn(_, p) | Net::Roa(p, ..) | Net::Sadr(p, _) => Some(*p),
            _ => None,
        }
    }

    /// Its number among the names of `NET_...`.
    #[must_use]
    pub fn kind(&self) -> u8 {
        let v6 = |p: &Prefix| u8::from(matches!(p, Prefix::V6 { .. }));
        match self {
            Net::Ip(p) => 1 + v6(p),
            Net::Vpn(_, p) => 3 + v6(p),
            Net::Roa(p, ..) => 5 + v6(p),
            Net::Sadr(..) => 9,
            Net::Eth(..) => 10,
            Net::Mpls(_) => 11,
            Net::Aspa(_) => 12,
            Net::Flow(f) => 7 + u8::from(f.v6),
            Net::Evpn(..) => 13,
            Net::Neighbor(..) => 14,
        }
    }
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Net::Ip(p) => p.fmt(f),
            Net::Vpn(rd, p) => {
                distinguisher(f, *rd)?;
                write!(f, " {p}")
            }
            Net::Roa(p, max, asn) => write!(f, "{p}-{max} AS{asn}"),
            Net::Aspa(n) | Net::Mpls(n) => n.fmt(f),
            Net::Sadr(p, from) => write!(f, "{p} from {from}"),
            Net::Eth(m, vlan) => {
                hex(f, m)?;
                match vlan {
                    0 => Ok(()),
                    n => write!(f, " vlan {n}"),
                }
            }
            Net::Neighbor(a, interface) => write!(f, "{a}%{interface}"),
            Net::Evpn(rd, route) => show_evpn(f, |f| distinguisher(f, *rd), route),
            Net::Flow(flow) => flow.fmt(f),
        }
    }
}

/// What one or several ASes of a path are to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// One from the first to the last.
    Asn(u32, u32),
    /// One of a set.
    Set(Arc<Set>),
    /// `?`: any one.
    Any,
    /// `*`: any number of them.
    Many,
    /// `+` after another step: one of those at least.
    Again,
}

/// A value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// None: what has not been set.
    Void,
    /// `true` or `false`.
    Bool(bool),
    /// A number.
    Int(u32),
    /// `(65000, 1)`: a community.
    Pair(u32),
    /// A router ID or a cluster ID.
    Quad(u32),
    /// An address.
    Ip(IpAddr),
    /// A route distinguisher.
    Rd(u64),
    /// A MAC address.
    Mac([u8; 6]),
    /// What a route is to.
    Net(Net),
    /// `(rt, 65000, 1)`: an extended community.
    Ec(u64),
    /// `(65000, 1, 2)`: a large community.
    Lc([u32; 3]),
    /// Text.
    Text(Arc<str>),
    /// Octets.
    Bytes(Arc<[u8]>),
    /// What one of [`ENUMS`] stands for: the number of its kind, and its own.
    Enum(u8, u8),
    /// An `AS_PATH`.
    Path(Arc<AsPath>),
    /// `[= * 65000 ? =]`.
    Mask(Arc<[Step]>),
    /// A list of communities or of cluster IDs.
    Clist(Arc<[u32]>),
    /// A list of extended communities.
    Eclist(Arc<[u64]>),
    /// A list of large communities.
    Lclist(Arc<[[u32; 3]]>),
    /// `[ 1, 5..7 ]`.
    Set(Arc<Set>),
    /// `[ 10.0.0.0/8+ ]`.
    PrefixSet(Arc<PrefixSet>),
}

impl Value {
    /// Its type.
    #[must_use]
    pub fn of(&self) -> Type {
        match self {
            Value::Void => Type::Void,
            Value::Bool(_) => Type::Bool,
            Value::Int(_) => Type::Int,
            Value::Pair(_) => Type::Pair,
            Value::Quad(_) => Type::Quad,
            Value::Ip(_) => Type::Ip,
            Value::Rd(_) => Type::Rd,
            Value::Mac(_) => Type::Mac,
            Value::Net(_) => Type::Net,
            Value::Ec(_) => Type::Ec,
            Value::Lc(_) => Type::Lc,
            Value::Text(_) => Type::Text,
            Value::Bytes(_) => Type::Bytes,
            Value::Enum(kind, _) => Type::Enum(*kind),
            Value::Path(_) => Type::Path,
            Value::Mask(_) => Type::Mask,
            Value::Clist(_) => Type::Clist,
            Value::Eclist(_) => Type::Eclist,
            Value::Lclist(_) => Type::Lclist,
            Value::Set(_) => Type::Set,
            Value::PrefixSet(_) => Type::PrefixSet,
        }
    }

    /// What a variable of type `of` has before it is set: a list with nothing in it, or
    /// nothing.
    #[must_use]
    pub fn empty(of: Type) -> Value {
        match of {
            Type::Path => Value::Path(Arc::new(AsPath::empty())),
            Type::Clist => Value::Clist(Arc::default()),
            Type::Eclist => Value::Eclist(Arc::default()),
            Type::Lclist => Value::Lclist(Arc::default()),
            _ => Value::Void,
        }
    }

    /// Whether `defined(...)` of it holds.
    #[must_use]
    pub fn is_defined(&self) -> bool {
        match self {
            Value::Void => false,
            Value::Path(p) => p.segments().next().is_some(),
            Value::Clist(l) => !l.is_empty(),
            Value::Eclist(l) => !l.is_empty(),
            Value::Lclist(l) => !l.is_empty(),
            _ => true,
        }
    }

    /// The number of what sets may have in them, in the order of its type.
    #[must_use]
    pub fn key(&self) -> Option<u128> {
        Some(match self {
            Value::Int(n) | Value::Pair(n) | Value::Quad(n) => (*n).into(),
            Value::Rd(n) | Value::Ec(n) => (*n).into(),
            Value::Enum(_, n) => (*n).into(),
            Value::Mac(m) => m.iter().fold(0, |n, o| n << 8 | u128::from(*o)),
            Value::Lc(c) => lc_key(*c),
            Value::Ip(a) => ip_key(*a),
            _ => return None,
        })
    }

    /// What is of the type `of` and has the number `key`.
    #[must_use]
    pub fn from_key(of: Type, key: u128) -> Value {
        // Each has as many bits as its type.
        let n = u32::try_from(key & u128::from(u32::MAX)).unwrap_or_default();
        let long = u64::try_from(key & u128::from(u64::MAX)).unwrap_or_default();
        match of {
            Type::Int => Value::Int(n),
            Type::Pair => Value::Pair(n),
            Type::Quad => Value::Quad(n),
            Type::Rd => Value::Rd(long),
            Type::Ec => Value::Ec(long),
            Type::Enum(kind) => Value::Enum(kind, n.to_be_bytes()[3]),
            Type::Mac => {
                let o = long.to_be_bytes();
                Value::Mac([o[2], o[3], o[4], o[5], o[6], o[7]])
            }
            Type::Lc => {
                let part = |shift: u32| {
                    u32::try_from(key >> shift & u128::from(u32::MAX)).unwrap_or_default()
                };
                Value::Lc([part(64), part(32), part(0)])
            }
            Type::Ip => Value::Ip(Ipv6Addr::from_bits(key).to_canonical()),
            _ => Value::Void,
        }
    }

    /// Which of the two is less; `None` if they are of types that have no order between
    /// them.
    #[must_use]
    pub fn order(&self, other: &Value) -> Option<Ordering> {
        Some(match (self, other) {
            (Value::Void, Value::Void) => Ordering::Equal,
            (Value::Void, _) => Ordering::Less,
            (_, Value::Void) => Ordering::Greater,
            (Value::Quad(a), Value::Ip(IpAddr::V4(b))) => a.cmp(&b.to_bits()),
            (Value::Ip(IpAddr::V4(a)), Value::Quad(b)) => a.to_bits().cmp(b),
            (Value::Bool(a), Value::Bool(b)) => a.cmp(b),
            (Value::Text(a), Value::Text(b)) => a.cmp(b),
            (Value::Net(a), Value::Net(b)) => a.cmp(b),
            (Value::Path(a), Value::Path(b)) => a.asns().cmp(b.asns()),
            (a, b) if a.of() == b.of() => a.key()?.cmp(&b.key()?),
            _ => return None,
        })
    }

    /// Whether the two are equal, which two of different types are not.
    #[must_use]
    pub fn is(&self, other: &Value) -> bool {
        self.order(other)
            .map_or_else(|| self == other, |o| o == Ordering::Equal)
    }

    /// `self ~ other`; `None` if that has no meaning.
    #[must_use]
    pub fn matches(&self, other: &Value) -> Option<bool> {
        Some(match (self, other) {
            (Value::Path(p), Value::Mask(m)) => path_matches(p.by_ref(), m),
            (Value::Path(p), Value::Set(s)) => path_meets(p.by_ref(), s)?,
            (Value::Int(n), Value::Path(p)) => p.contains(Asn(*n)),
            (Value::Int(n) | Value::Pair(n) | Value::Quad(n), Value::Clist(l)) => l.contains(n),
            (Value::Ip(IpAddr::V4(a)), Value::Clist(l)) => l.contains(&a.to_bits()),
            (Value::Ec(n), Value::Eclist(l)) => l.contains(n),
            (Value::Lc(n), Value::Lclist(l)) => l.contains(n),
            (Value::Text(t), Value::Text(pattern)) => glob(pattern, t),
            (Value::Ip(a), Value::Net(n)) => n.prefix().is_some_and(|p| covers(p, *a)),
            (Value::Net(a), Value::Net(b)) => match (a.prefix(), b.prefix()) {
                (Some(a), Some(b)) => within(a, b),
                _ => a == b,
            },
            (Value::Net(n), Value::PrefixSet(s)) => n.prefix().is_some_and(|p| s.holds(p)),
            (_, Value::Set(s)) => self.is_in(s)?,
            _ => return None,
        })
    }

    /// `self ~ set`; `None` if it is no set of such.
    fn is_in(&self, set: &Set) -> Option<bool> {
        let of = set.of();
        if of == Type::Void {
            return Some(false);
        }
        if self.of() == of {
            return Some(set.holds(self.key()?));
        }
        let lists = |of: Type| match of {
            Type::Int | Type::Pair | Type::Quad => Some(false),
            Type::Ip if set.is_ipv4() => Some(true),
            _ => None,
        };
        let mapped = |n: u32| ip_key(Ipv4Addr::from_bits(n).into());
        match self {
            Value::Quad(n) if set.is_ipv4() => Some(set.holds(mapped(*n))),
            Value::Clist(l) => {
                let as_ip = lists(of)?;
                let key = |n: u32| if as_ip { mapped(n) } else { n.into() };
                Some(l.iter().any(|n| set.holds(key(*n))))
            }
            Value::Eclist(l) if of == Type::Ec => Some(l.iter().any(|n| set.holds((*n).into()))),
            Value::Lclist(l) if of == Type::Lc => Some(l.iter().any(|n| set.holds(lc_key(*n)))),
            _ => None,
        }
    }
}

/// The number of a large community.
#[must_use]
pub fn lc_key(c: [u32; 3]) -> u128 {
    c.iter().fold(0, |n, part| n << 32 | u128::from(*part))
}

/// The number of an address, an IPv4 one as IPv6 has it.
fn ip_key(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(a) => a.to_ipv6_mapped().to_bits(),
        IpAddr::V6(a) => a.to_bits(),
    }
}

/// Whether the address `a` is in `p`.
fn covers(p: Prefix, a: IpAddr) -> bool {
    p.addr().is_ipv4() == a.is_ipv4() && p.covers(a)
}

/// Whether `a` is `b` or in it.
fn within(a: Prefix, b: Prefix) -> bool {
    a.prefix_len() >= b.prefix_len() && covers(b, a.addr())
}

/// Whether one of the ASes of `path` is in `set`; `None` if that is of something else.
#[must_use]
pub fn path_meets(path: PathRef<'_>, set: &Set) -> Option<bool> {
    match set.of() {
        Type::Void => Some(false),
        Type::Int => Some(path.asns().any(|n| set.holds(n.0.into()))),
        _ => None,
    }
}

/// Whether all of `path` is as `mask` says.
///
/// Time: O(p m), p the ASes of the path and m the steps of the mask.
#[must_use]
pub fn path_matches(path: PathRef<'_>, mask: &[Step]) -> bool {
    // What each step may stand for: the ASes of a set are one. Those of a confederation
    // are not of the path.
    let mut places: Vec<(usize, usize)> = Vec::new();
    let mut asns: Vec<u32> = Vec::new();
    for s in path.segments().filter(|s| !s.kind.is_confed()) {
        let from = asns.len();
        asns.extend(s.asns().map(|a| a.0));
        if s.kind.is_set() {
            places.push((from, asns.len()));
        } else {
            places.extend((from..asns.len()).map(|i| (i, i + 1)));
        }
    }
    let fits = |step: &Step, at: usize| {
        let (from, to) = places[at];
        let mut asns = asns[from..to].iter();
        match step {
            Step::Asn(a, b) => asns.any(|n| (a..=b).contains(&n)),
            Step::Set(s) => asns.any(|n| s.holds((*n).into())),
            Step::Any | Step::Many | Step::Again => true,
        }
    };
    // After how many places the steps so far may have ended.
    let mut ends = vec![false; places.len() + 1];
    ends[0] = true;
    for (n, step) in mask.iter().enumerate() {
        match step {
            Step::Many => {
                let mut open = false;
                for end in &mut ends {
                    open |= *end;
                    *end = open;
                }
            }
            Step::Again => {
                // Those there are, and any number of the step before.
                let before = n.checked_sub(1).and_then(|n| mask.get(n));
                for i in 0..places.len() {
                    ends[i + 1] |= ends[i] && before.is_some_and(|s| fits(s, i));
                }
            }
            _ => {
                for i in (0..places.len()).rev() {
                    ends[i + 1] = ends[i] && fits(step, i);
                }
                ends[0] = false;
            }
        }
    }
    ends.last().copied().unwrap_or(false)
}

/// The first AS of `path`, 0 if it does not start with a sequence.
#[must_use]
pub fn path_first(path: PathRef<'_>) -> u32 {
    let first = (path.segments().next()).filter(|s| s.kind == SegmentType::Sequence);
    first.and_then(|s| s.asns().next()).map_or(0, |a| a.0)
}

/// The last AS of `path`, 0 if it ends with a set.
#[must_use]
pub fn path_last(path: PathRef<'_>) -> u32 {
    let mut last = 0;
    for s in path.segments().filter(|s| !s.is_empty()) {
        last = match s.asns().next_back() {
            Some(a) if !s.kind.is_set() => a.0,
            _ => 0,
        };
    }
    last
}

/// The last AS of `path` before any set.
#[must_use]
pub fn path_last_nonaggregated(path: PathRef<'_>) -> u32 {
    let mut last = 0;
    for s in path.segments().filter(|s| !s.is_empty()) {
        if s.kind.is_set() {
            break;
        }
        last = s.asns().next_back().map_or(0, |a| a.0);
    }
    last
}

/// `path` with the ASes alone that are such that `keep`.
#[must_use]
pub fn path_kept(path: PathRef<'_>, keep: impl Fn(u32) -> bool) -> AsPath {
    let kept = path.segments().map(|s| AsPathSegment {
        kind: s.kind,
        asns: s.asns().filter(|a| keep(a.0)).collect(),
    });
    let kept: Vec<AsPathSegment> = kept.filter(|s| !s.asns.is_empty()).collect();
    AsPath::from_segments(&kept)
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
        if p == '*' {
            let mut open = false;
            for end in &mut ends {
                open |= *end;
                *end = open;
            }
        } else {
            for (i, c) in text.iter().enumerate().rev() {
                ends[i + 1] = ends[i] && (p == '?' || p == *c);
            }
            ends[0] = false;
        }
    }
    ends.last().copied().unwrap_or(false)
}

/// An extended community as BIRD writes it.
#[must_use]
pub fn extended_text(c: u64) -> String {
    let o = c.to_be_bytes();
    let kind = u16::from_be_bytes([o[0], o[1]]);
    let name = match kind & 0xf0ff {
        0x0002 => "rt".to_owned(),
        0x0003 => "ro".to_owned(),
        _ => format!("unknown 0x{kind:x}"),
    };
    let long = u32::from_be_bytes([o[2], o[3], o[4], o[5]]);
    let last = u16::from_be_bytes([o[6], o[7]]);
    match o[0] {
        0x00 | 0x40 => {
            let asn = u16::from_be_bytes([o[2], o[3]]);
            let value = u32::from_be_bytes([o[4], o[5], o[6], o[7]]);
            format!("({name}, {asn}, {value})")
        }
        0x01 | 0x41 => format!("({name}, {}, {last})", Ipv4Addr::from_bits(long)),
        0x02 | 0x42 => format!("({name}, {long}, {last})"),
        _ => format!("(generic, 0x{:x}, 0x{:x})", c >> 32, c & 0xffff_ffff),
    }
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

/// A path as BIRD writes it.
#[derive(Clone, Copy, Debug)]
pub struct PathText<'a>(pub PathRef<'a>);

impl fmt::Display for PathText<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, s) in self.0.segments().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            let (open, close) = match (s.kind.is_confed(), s.kind.is_set()) {
                (false, false) => ("", ""),
                (false, true) => ("{", "}"),
                (true, false) => ("(", ")"),
                (true, true) => ("({", "})"),
            };
            f.write_str(open)?;
            spaced(f, s.asns().map(|a| a.0))?;
            f.write_str(close)?;
        }
        Ok(())
    }
}

fn distinguisher(f: &mut fmt::Formatter<'_>, rd: u64) -> fmt::Result {
    let o = rd.to_be_bytes();
    let long = u32::from_be_bytes([o[2], o[3], o[4], o[5]]);
    let last = u16::from_be_bytes([o[6], o[7]]);
    match o[1] {
        0 => {
            let asn = u16::from_be_bytes([o[2], o[3]]);
            write!(f, "{asn}:{}", rd & 0xffff_ffff)
        }
        1 => write!(f, "{}:{last}", Ipv4Addr::from_bits(long)),
        // One of few digits would be read as the first kind.
        2 if long < 0x1_0000 => write!(f, "2:{long}:{last}"),
        _ => write!(f, "{long}:{last}"),
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Step::Asn(a, b) if a == b => a.fmt(f),
            Step::Asn(a, b) => write!(f, "{a}..{b}"),
            Step::Set(s) => s.fmt(f),
            Step::Any => f.write_str("?"),
            Step::Many => f.write_str("*"),
            Step::Again => f.write_str("+"),
        }
    }
}

fn hex(f: &mut fmt::Formatter<'_>, octets: &[u8]) -> fmt::Result {
    for (i, o) in octets.iter().enumerate() {
        let colon = if i > 0 { ":" } else { "" };
        write!(f, "{colon}{o:02x}")?;
    }
    Ok(())
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pair = |n: u32| Value::Pair(n);
        match self {
            Value::Void => f.write_str("(void)"),
            Value::Bool(b) => f.write_str(if *b { "TRUE" } else { "FALSE" }),
            Value::Int(n) => n.fmt(f),
            Value::Pair(n) => write!(f, "({},{})", n >> 16, n & 0xffff),
            Value::Quad(n) => Ipv4Addr::from_bits(*n).fmt(f),
            Value::Ip(a) => a.fmt(f),
            Value::Rd(rd) => distinguisher(f, *rd),
            Value::Mac(m) => hex(f, m),
            Value::Net(n) => n.fmt(f),
            Value::Ec(c) => f.write_str(&extended_text(*c)),
            Value::Lc([a, b, c]) => write!(f, "({a}, {b}, {c})"),
            Value::Text(t) => f.write_str(t),
            Value::Bytes(o) => hex(f, o),
            Value::Enum(kind, n) => write!(f, "(enum {kind:x}){n}"),
            Value::Path(p) => write!(f, "(path {})", PathText(p.by_ref())),
            Value::Mask(m) => {
                f.write_str("[= ")?;
                spaced(f, m.iter())?;
                f.write_str(if m.is_empty() { "=]" } else { " =]" })
            }
            Value::Clist(l) => {
                f.write_str("(clist ")?;
                spaced(f, l.iter().map(|n| pair(*n)))?;
                f.write_str(")")
            }
            Value::Eclist(l) => {
                f.write_str("(eclist ")?;
                spaced(f, l.iter().map(|n| Value::Ec(*n)))?;
                f.write_str(")")
            }
            Value::Lclist(l) => {
                f.write_str("(lclist ")?;
                spaced(f, l.iter().map(|n| Value::Lc(*n)))?;
                f.write_str(")")
            }
            Value::Set(s) => s.fmt(f),
            Value::PrefixSet(s) => s.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(asns: &[u32]) -> AsPath {
        AsPath::sequence(&asns.iter().map(|a| Asn(*a)).collect::<Vec<_>>())
    }

    #[test]
    fn masks_match_all_of_a_path() {
        let p = path(&[1, 2, 3, 3, 4]);
        let is = |mask: &[Step]| path_matches(p.by_ref(), mask);
        let one = |n| Step::Asn(n, n);
        assert!(is(&[Step::Many]));
        assert!(is(&[one(1), Step::Many]));
        assert!(is(&[Step::Many, one(4)]));
        assert!(!is(&[Step::Many, one(3)]));
        assert!(is(&[
            Step::Asn(1, 2),
            Step::Any,
            one(3),
            Step::Again,
            Step::Any
        ]));
        assert!(!is(&[Step::Any, Step::Any, Step::Any, Step::Any]));
        let two = Set::new(Type::Int, vec![(1, 1), (4, 9)]);
        assert!(is(&[Step::Set(Arc::new(two)), one(2), Step::Many]));
        assert!(!path_matches(AsPath::empty().by_ref(), &[Step::Any]));
        assert!(path_matches(AsPath::empty().by_ref(), &[]));
    }

    #[test]
    fn numbers_come_back_from_their_keys() {
        let ip = |a: &str| Value::Ip(a.parse().unwrap());
        for v in [
            Value::Int(7),
            Value::Pair(65000 << 16 | 1),
            Value::Quad(9),
            Value::Rd(2 << 48 | 7),
            Value::Ec(u64::MAX - 1),
            Value::Lc([1, u32::MAX, 3]),
            Value::Mac([1, 2, 3, 4, 5, 6]),
            Value::Enum(kind::ROA, 2),
            ip("192.0.2.1"),
            ip("2001:db8::1"),
        ] {
            assert_eq!(Value::from_key(v.of(), v.key().unwrap()), v);
        }
    }

    #[test]
    fn a_pattern_is_of_the_whole_text() {
        for (pattern, text, is) in [
            ("*", "", true),
            ("eth*", "eth0", true),
            ("eth?", "eth", false),
            ("*a*b", "xaab", true),
            ("a", "ab", false),
        ] {
            assert_eq!(glob(pattern, text), is, "{pattern} {text}");
        }
    }

    #[test]
    fn values_are_no_larger_than_they_need_to_be() {
        assert!(
            std::mem::size_of::<Value>() <= 40,
            "{}",
            std::mem::size_of::<Value>()
        );
    }
}
