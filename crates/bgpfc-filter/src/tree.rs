//! What filters and functions are once they are read: checked, with every name looked up,
//! so that running them looks up none.

use std::fmt::{self, Write as _};
use std::hash::{DefaultHasher, Hasher};
use std::sync::Arc;

use crate::uses::Uses;
use crate::value::{Step, Type, Value, kind};

/// An attribute of a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Attribute {
    /// One of [`KNOWN`].
    Known(Known),
    /// One that the configuration has declared, by its number there.
    Own(u16, Type),
    /// One of BGP that is not known here, by its type code, as octets.
    Bgp(u8),
    /// A metric of the kernel's routes, by the number that the kernel has for it.
    Kernel(u8),
}

macro_rules! known {
    ($($(#[$doc:meta])* $name:ident $text:literal $of:expr, $writable:literal;)*) => {
        /// The attributes that routes have names for.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Known {
            $($(#[$doc])* $name,)*
        }

        /// Every one of them: what it is called, its type, and whether filters may set it.
        pub const KNOWN: &[(Known, &str, Type, bool)] = &[
            $((Known::$name, $text, $of, $writable),)*
        ];
    };
}

known! {
    /// What it is to.
    Net "net" Type::Net, false;
    /// The name of the protocol it is from.
    Proto "proto" Type::Text, false;
    /// What kind of protocol that is.
    Source "source" Type::Enum(kind::SOURCE), false;
    /// Where packets go.
    Dest "dest" Type::Enum(kind::DEST), true;
    /// The first thing that routes are compared by.
    Preference "preference" Type::Int, true;
    /// The router it came from.
    From "from" Type::Ip, true;
    /// The next router.
    Gw "gw" Type::Ip, true;
    /// The interface to it.
    Ifname "ifname" Type::Text, true;
    /// The number of that.
    Ifindex "ifindex" Type::Int, false;
    /// Its part of what goes to several.
    Weight "weight" Type::Int, true;
    /// Whether the next router is taken to be on the link.
    Onlink "onlink" Type::Bool, true;
    /// The label that packets get.
    GwMpls "gw_mpls" Type::Int, true;
    /// How far it is, for routes through it.
    IgpMetric "igp_metric" Type::Int, true;
    /// How far its next hop is.
    LocalMetric "local_metric" Type::Int, true;
    /// The label it has here.
    MplsLabel "mpls_label" Type::Int, true;
    /// How it gets that.
    MplsPolicy "mpls_policy" Type::Enum(kind::MPLS), true;
    /// Which routes it shares it with.
    MplsClass "mpls_class" Type::Int, true;
    /// The Ethernet segment that a MAC address is on (RFC 7432 §5).
    EvpnEsi "evpn_esi" Type::Bytes, true;
    /// The providers of an ASPA.
    AspaProviders "aspa_providers" Type::Clist, false;
    /// `ORIGIN`.
    Origin "bgp_origin" Type::Enum(kind::ORIGIN), true;
    /// `AS_PATH`.
    Path "bgp_path" Type::Path, true;
    /// `NEXT_HOP`.
    NextHop "bgp_next_hop" Type::Ip, true;
    /// `MULTI_EXIT_DISC`.
    Med "bgp_med" Type::Int, true;
    /// `LOCAL_PREF`.
    LocalPref "bgp_local_pref" Type::Int, true;
    /// `ATOMIC_AGGREGATE`.
    AtomicAggregate "bgp_atomic_aggr" Type::Opaque, true;
    /// `AGGREGATOR`.
    Aggregator "bgp_aggregator" Type::Opaque, true;
    /// `COMMUNITIES`.
    Community "bgp_community" Type::Clist, true;
    /// Extended Communities.
    ExtCommunity "bgp_ext_community" Type::Eclist, true;
    /// Large Communities.
    LargeCommunity "bgp_large_community" Type::Lclist, true;
    /// `ORIGINATOR_ID`.
    Originator "bgp_originator_id" Type::Quad, true;
    /// `CLUSTER_LIST`.
    ClusterList "bgp_cluster_list" Type::Clist, true;
    /// Only to Customer.
    Otc "bgp_otc" Type::Int, true;
    /// The accumulated IGP metric.
    Aigp "bgp_aigp" Type::Opaque, true;
    /// The labels it came with.
    LabelStack "bgp_mpls_label_stack" Type::Clist, false;
    /// The address to send from.
    KrtPrefsrc "krt_prefsrc" Type::Ip, true;
    /// The realm of the kernel's route.
    KrtRealm "krt_realm" Type::Int, true;
    /// Its scope.
    KrtScope "krt_scope" Type::Int, true;
    /// The kernel's number of who put it there.
    KrtSource "krt_source" Type::Int, true;
    /// Its metric.
    KrtMetric "krt_metric" Type::Int, true;
    /// The metric of OSPF, or of the first type.
    OspfMetric1 "ospf_metric1" Type::Int, true;
    /// The metric of the second type.
    OspfMetric2 "ospf_metric2" Type::Int, true;
    /// The tag of OSPF.
    OspfTag "ospf_tag" Type::Int, true;
    /// The router that says it.
    OspfRouterId "ospf_router_id" Type::Quad, true;
    /// The metric of RIP.
    RipMetric "rip_metric" Type::Int, true;
    /// The tag of RIP.
    RipTag "rip_tag" Type::Int, true;
    /// The preference of a router that advertises itself.
    RadvPreference "radv_preference" Type::Enum(kind::RA), true;
    /// How long what it says holds.
    RadvLifetime "radv_lifetime" Type::Int, true;
    /// The metric of Babel.
    BabelMetric "babel_metric" Type::Int, true;
    /// The router that says it.
    BabelRouterId "babel_router_id" Type::Opaque, false;
}

/// The metrics of the kernel's routes, by the number that `<linux/rtnetlink.h>` has for
/// each (`RTAX_MTU` and so on).
pub const KERNEL_METRICS: [(&str, u8); 14] = [
    ("krt_mtu", 2),
    ("krt_window", 3),
    ("krt_rtt", 4),
    ("krt_rttvar", 5),
    ("krt_ssthresh", 6),
    ("krt_cwnd", 7),
    ("krt_advmss", 8),
    ("krt_reordering", 9),
    ("krt_hoplimit", 10),
    ("krt_initcwnd", 11),
    ("krt_rto_min", 13),
    ("krt_initrwnd", 14),
    ("krt_quickack", 15),
    ("krt_fastopen_no_cookie", 17),
];

impl Known {
    fn entry(self) -> Option<&'static (Known, &'static str, Type, bool)> {
        KNOWN.iter().find(|k| k.0 == self)
    }
}

impl Attribute {
    /// The one of this name that every configuration has.
    #[must_use]
    pub fn named(name: &str) -> Option<Attribute> {
        if let Some(k) = KNOWN.iter().find(|k| k.1 == name) {
            return Some(Attribute::Known(k.0));
        }
        if let Some(k) = KERNEL_METRICS.iter().find(|k| k.0 == name) {
            return Some(Attribute::Kernel(k.1));
        }
        let code = name.strip_prefix("bgp_unknown_0x")?;
        u8::from_str_radix(code, 16).ok().map(Attribute::Bgp)
    }

    /// Its type.
    #[must_use]
    pub fn of(self) -> Type {
        match self {
            Attribute::Known(k) => k.entry().map_or(Type::Void, |e| e.2),
            Attribute::Own(_, of) => of,
            Attribute::Bgp(_) => Type::Bytes,
            Attribute::Kernel(_) => Type::Int,
        }
    }

    /// Whether filters may set it.
    #[must_use]
    pub fn is_writable(self) -> bool {
        match self {
            Attribute::Known(k) => k.entry().is_some_and(|e| e.3),
            _ => true,
        }
    }
}

impl fmt::Display for Attribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Attribute::Known(k) => f.write_str(k.entry().map_or("", |e| e.1)),
            Attribute::Own(n, _) => write!(f, "attribute {n}"),
            Attribute::Bgp(code) => write!(f, "bgp_unknown_0x{code:02x}"),
            Attribute::Kernel(n) => match KERNEL_METRICS.iter().find(|k| k.1 == *n) {
                Some(k) => f.write_str(k.0),
                None => write!(f, "krt_metric_{n}"),
            },
        }
    }
}

/// What stands between two values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// `+`.
    Add,
    /// `-`.
    Subtract,
    /// `*`.
    Multiply,
    /// `/`.
    Divide,
    /// `&`.
    BitAnd,
    /// `|`.
    BitOr,
    /// `=`.
    Is,
    /// `!=`.
    IsNot,
    /// `<`.
    Less,
    /// `<=`.
    NotMore,
    /// `>`.
    More,
    /// `>=`.
    NotLess,
    /// `~`.
    In,
    /// `!~`.
    NotIn,
}

/// What stands after a value and a dot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// `.type`.
    Type,
    /// `.evpn_type`.
    EvpnType,
    /// `.evpn_tag`.
    EvpnTag,
    /// `.evpn_esi`.
    EvpnEsi,
    /// `.router_ip`.
    RouterIp,
    /// `.len`.
    Len,
    /// `.ip`.
    Ip,
    /// `.rd`.
    Rd,
    /// `.maxlen`.
    MaxLen,
    /// `.asn`.
    Asn,
    /// `.src`.
    Src,
    /// `.dst`.
    Dst,
    /// `.mac`.
    Mac,
    /// `.vlan_id`.
    Vlan,
    /// `.is_v4`.
    IsV4,
    /// `.mask`.
    Mask,
    /// `.first`.
    First,
    /// `.last`.
    Last,
    /// `.last_nonaggregated`.
    LastNonaggregated,
    /// `.data`.
    Data,
    /// `.data1`.
    Data1,
    /// `.data2`.
    Data2,
    /// `.min`.
    Min,
    /// `.max`.
    Max,
    /// `.empty`.
    Empty,
    /// `.prepend(...)`.
    Prepend,
    /// `.append(...)`.
    Append,
    /// `.add(...)`.
    Add,
    /// `.delete(...)`.
    Delete,
    /// `.filter(...)`.
    Filter,
}

/// Part of a path mask that is worked out each time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    /// One that stands there.
    Step(Step),
    /// A number or a set.
    Value(Expr),
}

/// An expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// A constant.
    Is(Value),
    /// A variable, by its place.
    Var(u16),
    /// An attribute of the route.
    Get(Attribute),
    /// Two with an operator between.
    Two(Op, Box<(Expr, Expr)>),
    /// `&&`.
    And(Box<(Expr, Expr)>),
    /// `||`.
    Or(Box<(Expr, Expr)>),
    /// `!`.
    Not(Box<Expr>),
    /// `defined(...)`.
    Defined(Box<Expr>),
    /// `value.method`, with what is in the parentheses after it.
    Of(Method, Box<Expr>, Option<Box<Expr>>),
    /// `(a, b)`.
    Pair(Box<(Expr, Expr)>),
    /// `(kind, a, b)`: the kind as the first two octets have it, or `generic`.
    Ec(Option<u16>, Box<(Expr, Expr)>),
    /// `(a, b, c)`.
    Lc(Box<[Expr; 3]>),
    /// `[= ... =]`.
    Mask(Vec<Piece>),
    /// A function that was defined before.
    Call(Arc<Function>, Vec<Expr>),
    /// The function that this is in.
    Again(Vec<Expr>),
    /// `roa_check(table)`, or with a prefix and an AS.
    Roa(Arc<str>, Option<Box<(Expr, Expr)>>),
    /// `aspa_check(table, path, upstream)`.
    Aspa(Arc<str>, Box<(Expr, Expr)>),
    /// `format(...)`.
    Format(Box<Expr>),
    /// `from_hex(...)`.
    FromHex(Box<Expr>),
}

/// Statements, one after the other.
pub type Block = Vec<Statement>;

/// A statement. Two that differ only in where they stand are the same.
#[derive(Clone)]
pub struct Statement {
    /// The line it stands on.
    pub line: u32,
    /// What it does.
    pub does: Does,
}

impl fmt::Debug for Statement {
    /// Without the line, which makes no difference ([`Filter::outline`]).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.does.fmt(f)
    }
}

impl Eq for Statement {}

impl PartialEq for Statement {
    fn eq(&self, other: &Statement) -> bool {
        self.does == other.does
    }
}

/// What a statement does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Does {
    /// Set a variable.
    Let(u16, Expr),
    /// Set an attribute.
    Set(Attribute, Expr),
    /// Take an attribute away.
    Unset(Attribute),
    /// `if`.
    If(Expr, Block, Block),
    /// `case`: ranges with the block of each, by its place, in order; the blocks; and what
    /// else.
    Case(Expr, Vec<Arm>, Vec<Block>, Block),
    /// `for`: the variable, the list, and what is done for each.
    For(u16, Expr, Block),
    /// `return`.
    Return(Expr),
    /// `accept`.
    Accept,
    /// `reject`.
    Reject,
    /// `print`, with the end of the line or without.
    Print(Vec<Expr>, bool),
    /// A function whose value is of no use.
    Call(Expr),
    /// Another filter, with variables of its own: a route that it rejects is rejected, and one
    /// that it accepts goes on. No file says this: routes on their way through a `pipe` do it,
    /// and what one prints that ran before for another table (`true`) is not printed again.
    Through(Arc<Filter>, bool),
}

/// One range of a `case`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arm {
    /// The type of what is in it.
    pub of: Type,
    /// The first.
    pub from: u128,
    /// The last.
    pub to: u128,
    /// Its block.
    pub block: usize,
}

/// A function.
#[derive(Clone, Debug)]
pub struct Function {
    /// What it is called.
    pub name: Arc<str>,
    /// The types of what it is given.
    pub takes: Vec<Type>,
    /// The type of what it returns.
    pub gives: Type,
    /// How many variables it has, those it is given first.
    pub slots: u16,
    /// What it does.
    pub body: Block,
    /// What that depends on: if what it is given is from the route's attributes alone, and
    /// if not.
    pub uses: [Uses; 2],
}

impl Eq for Function {}

impl PartialEq for Function {
    fn eq(&self, other: &Function) -> bool {
        (&self.name, &self.takes, self.gives, self.slots, &self.body)
            == (
                &other.name,
                &other.takes,
                other.gives,
                other.slots,
                &other.body,
            )
    }
}

/// A filter.
#[derive(Clone, Debug)]
pub struct Filter {
    /// What it is called, if it has a name.
    pub name: Option<Arc<str>>,
    /// How many variables it has.
    pub slots: u16,
    /// What it does.
    pub body: Block,
    /// What that depends on.
    pub uses: Uses,
}

impl Filter {
    /// A number that equal filters have in common, and others mostly not: of the beginning
    /// of what they do.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn outline(&self) -> u64 {
        /// As much of it as counts.
        const MOST: usize = 4096;
        struct Beginning(DefaultHasher, usize);
        impl fmt::Write for Beginning {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                self.0.write(s.as_bytes());
                self.1 += s.len();
                // Which ends it.
                if self.1 > MOST {
                    Err(fmt::Error)
                } else {
                    Ok(())
                }
            }
        }
        let mut hash = Beginning(DefaultHasher::new(), 0);
        let _ = write!(hash, "{:?} {} {:?}", self.name, self.slots, self.body);
        hash.0.finish()
    }
}

impl Eq for Filter {}

impl PartialEq for Filter {
    fn eq(&self, other: &Filter) -> bool {
        (&self.name, self.slots, &self.body) == (&other.name, other.slots, &other.body)
    }
}
