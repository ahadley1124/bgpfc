//! Running filters on routes.

use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::Arc;

use bgpfc_wire::as_path::{AsPath, PathRef};
use bgpfc_wire::evpn::Route as Evpn;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Asn;

use crate::set::Set;
use crate::tree::{Arm, Attribute, Block, Does, Expr, Filter, Function, Known, Method, Op, Piece};
use crate::value::{
    self, Net, Step, Type, Value, extended_text, kind, path_first, path_kept, path_last,
    path_last_nonaggregated, path_matches, path_meets,
};

/// How deep functions may call one another.
const DEEPEST: usize = 100;

/// How many statements and calls a filter may take for one route.
const MOST_STEPS: u32 = 10_000_000;

/// How many ASes or communities a filter may put together in one value. An UPDATE has room for
/// fewer than 16,384 of them in all (RFC 8654 §4), and a loop over a path that prepends to it
/// makes that many in a few lines.
const LONGEST: usize = 20_000;

/// The route that a filter runs on.
pub trait Route {
    /// The value of an attribute, [`Value::Void`] if the route has none.
    fn read(&self, a: Attribute) -> Value;

    /// Give it an attribute. The value is of the attribute's type.
    ///
    /// # Errors
    /// Why the route can not have it.
    fn write(&mut self, a: Attribute, value: Value) -> Result<(), String>;

    /// Take an attribute from it.
    fn remove(&mut self, a: Attribute);

    /// Its `bgp_path`, without a copy.
    fn path(&self) -> PathRef<'_>;

    /// Whether it has a `bgp_path` at all, be it an empty one.
    fn has_path(&self) -> bool {
        true
    }

    /// Whether `is` holds for one of what a list has in it, each by its number
    /// ([`Value::key`]).
    fn any(&self, list: Known, is: &mut dyn FnMut(u128) -> bool) -> bool;

    /// The outcome of origin validation: a value of `ROA_...`, for the route itself if `of`
    /// is `None`.
    ///
    /// # Errors
    /// Why there is none.
    fn roa_check(&self, table: &str, of: Option<(Net, u32)>) -> Result<Value, String>;

    /// The outcome of path verification: a value of `ASPA_...`.
    ///
    /// # Errors
    /// Why there is none.
    fn aspa_check(&self, table: &str, path: &Value, upstream: bool) -> Result<Value, String>;

    /// What the filter prints: a line, or with `false` the start of one.
    fn print(&mut self, text: &str, ends: bool);
}

/// No route, for what is worked out without one.
#[derive(Clone, Copy, Debug)]
pub struct Nothing;

/// Why there is no value without a route.
const NO_ROUTE: &str = "No route to access";

impl Route for Nothing {
    fn read(&self, _: Attribute) -> Value {
        Value::Void
    }

    fn write(&mut self, _: Attribute, _: Value) -> Result<(), String> {
        Err(NO_ROUTE.to_owned())
    }

    fn remove(&mut self, _: Attribute) {}

    fn path(&self) -> PathRef<'_> {
        PathRef::from_words(&[])
    }

    fn any(&self, _: Known, _: &mut dyn FnMut(u128) -> bool) -> bool {
        false
    }

    fn roa_check(&self, _: &str, _: Option<(Net, u32)>) -> Result<Value, String> {
        Err(NO_ROUTE.to_owned())
    }

    fn aspa_check(&self, _: &str, _: &Value, _: bool) -> Result<Value, String> {
        Err(NO_ROUTE.to_owned())
    }

    fn print(&mut self, _: &str, _: bool) {}
}

/// What came of running a filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Whether it accepts the route.
    pub accepts: bool,
    /// What went wrong, with the line; the route is then not accepted.
    pub error: Option<(u32, String)>,
    /// Which way it went: two runs of one filter with the same number took the same way at
    /// every `if`, `case` and `for`. `None` if there were more of them than have a number.
    pub way: Option<u64>,
}

/// Why it does not go on.
enum Stop {
    Accept,
    Reject,
    Return(Value),
    Wrong(String),
}

type Step1<T> = Result<T, Stop>;

fn wrong<T>(message: impl Into<String>) -> Step1<T> {
    Err(Stop::Wrong(message.into()))
}

struct Runner<'r, R> {
    route: &'r mut R,
    vars: Vec<Value>,
    /// Where the variables of the function start that runs.
    base: usize,
    depth: usize,
    steps: u32,
    line: u32,
    /// The function that runs.
    function: Option<Arc<Function>>,
    /// The way so far, below a bit that is set, and whether there is room for more.
    way: Option<u64>,
    /// It has printed all this before.
    silent: bool,
}

impl<'r, R: Route> Runner<'r, R> {
    fn new(route: &'r mut R) -> Self {
        Runner {
            route,
            vars: Vec::new(),
            base: 0,
            depth: 0,
            steps: 0,
            line: 0,
            function: None,
            way: Some(1),
            silent: false,
        }
    }
}

const UNDECIDED: &str = "Filter did not return accept nor reject. Make up your mind";

/// Run `filter` on `route`.
///
/// Time: as the filter is, at most ten million statements, or as much in long lists.
pub fn run<R: Route>(filter: &Filter, route: &mut R) -> Outcome {
    let mut r = Runner::new(route);
    r.vars.resize(filter.slots.into(), Value::Void);
    let stopped = r.block(&filter.body);
    let (accepts, error) = match stopped {
        Err(Stop::Accept) => (true, None),
        Err(Stop::Reject | Stop::Return(_)) => (false, None),
        // BIRD rejects it too, and says so in its log.
        Ok(()) => (false, Some((r.line, UNDECIDED.to_owned()))),
        Err(Stop::Wrong(e)) => (false, Some((r.line, e))),
    };
    Outcome {
        accepts,
        error,
        way: r.way,
    }
}

/// The value of `e`.
///
/// # Errors
/// What went wrong.
pub fn evaluate<R: Route>(e: &Expr, route: &mut R) -> Result<Value, String> {
    match Runner::new(route).expr(e) {
        Ok(v) | Err(Stop::Return(v)) => Ok(v),
        Err(Stop::Wrong(e)) => Err(e),
        Err(Stop::Accept | Stop::Reject) => Err("The function accepts or rejects".to_owned()),
    }
}

impl<R: Route> Runner<'_, R> {
    fn step(&mut self) -> Step1<()> {
        self.charge(1)
    }

    /// It does as much as `n` statements do.
    fn charge(&mut self, n: usize) -> Step1<()> {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        self.steps = self.steps.saturating_add(n);
        if self.steps > MOST_STEPS {
            return wrong("Filter takes too long");
        }
        Ok(())
    }

    /// Note that it goes the way `n` of `ways`.
    fn turn(&mut self, n: usize, ways: usize) {
        let bits = ways.saturating_sub(1).bit_width();
        self.way = (self.way.filter(|w| w.leading_zeros() > bits))
            .map(|w| w << bits | u64::try_from(n).unwrap_or_default());
    }

    fn var(&mut self, at: u16) -> &mut Value {
        // invariant: the parser counted the places, and each call has as many.
        &mut self.vars[self.base + usize::from(at)]
    }

    fn block(&mut self, block: &Block) -> Step1<()> {
        for s in block {
            self.step()?;
            self.line = s.line;
            self.statement(&s.does)?;
        }
        Ok(())
    }

    fn statement(&mut self, does: &Does) -> Step1<()> {
        match does {
            Does::Let(at, e) => {
                let v = self.expr(e)?;
                *self.var(*at) = v;
            }
            Does::Set(a, e) => {
                let v = self.expr(e)?;
                self.set(*a, v)?;
            }
            Does::Unset(a) => self.route.remove(*a),
            Does::If(e, then, other) => {
                let is = self.condition(e)?;
                self.turn(is.into(), 2);
                self.block(if is { then } else { other })?;
            }
            Does::Case(e, arms, blocks, other) => {
                let v = self.look(e)?.into_owned();
                let block = arm(arms, &v);
                self.turn(block.map_or(0, |b| b + 1), blocks.len() + 1);
                self.block(block.and_then(|b| blocks.get(b)).unwrap_or(other))?;
            }
            Does::For(at, list, body) => {
                let list = self.expr(list)?;
                self.each(*at, &list, body)?;
            }
            Does::Return(e) => {
                let v = self.expr(e)?;
                return Err(Stop::Return(v));
            }
            Does::Accept => return Err(Stop::Accept),
            Does::Reject => return Err(Stop::Reject),
            Does::Print(all, ends) => {
                let mut text = String::new();
                for e in all {
                    text += &self.look(e)?.to_string();
                }
                if !self.silent {
                    self.route.print(&text, *ends);
                }
            }
            Does::Call(e) => {
                self.expr(e)?;
            }
            Does::Through(f, again) => self.through(f, *again)?,
        }
        Ok(())
    }

    fn through(&mut self, f: &Filter, again: bool) -> Step1<()> {
        let (start, base) = (self.vars.len(), self.base);
        let silent = self.silent;
        self.silent |= again;
        self.vars.resize(start + usize::from(f.slots), Value::Void);
        self.base = start;
        let done = self.block(&f.body);
        self.base = base;
        self.silent = silent;
        self.vars.truncate(start);
        match done {
            Err(Stop::Accept) => Ok(()),
            Ok(()) => wrong(UNDECIDED),
            Err(Stop::Return(_)) => Err(Stop::Reject),
            Err(stop) => Err(stop),
        }
    }

    fn each(&mut self, at: u16, list: &Value, body: &Block) -> Step1<()> {
        let items: Vec<Value> = match list {
            Value::Path(p) => p.asns().map(|a| Value::Int(a.0)).collect(),
            Value::Clist(l) => l.iter().map(|n| Value::Pair(*n)).collect(),
            Value::Eclist(l) => l.iter().map(|n| Value::Ec(*n)).collect(),
            Value::Lclist(l) => l.iter().map(|n| Value::Lc(*n)).collect(),
            other => return wrong(format!("Type {} is not iterable", other.of())),
        };
        for item in items {
            self.step()?;
            self.turn(1, 2);
            *self.var(at) = item;
            self.block(body)?;
        }
        self.turn(0, 2);
        Ok(())
    }

    fn set(&mut self, a: Attribute, v: Value) -> Step1<()> {
        let v = match (a.of(), v) {
            (Type::Quad, Value::Ip(IpAddr::V4(ip))) => Value::Quad(ip.to_bits()),
            (_, v) => v,
        };
        if v.of() != a.of() {
            return wrong(format!(
                "Attribute {a} must be of type {}, got type {}",
                a.of(),
                v.of()
            ));
        }
        self.route.write(a, v).map_err(Stop::Wrong)
    }

    fn condition(&mut self, e: &Expr) -> Step1<bool> {
        Ok(match e {
            Expr::And(two) => self.condition(&two.0)? && self.condition(&two.1)?,
            Expr::Or(two) => self.condition(&two.0)? || self.condition(&two.1)?,
            Expr::Not(e) => !self.condition(e)?,
            Expr::Two(Op::In, two) => self.is_in(&two.0, &two.1)?,
            Expr::Two(Op::NotIn, two) => !self.is_in(&two.0, &two.1)?,
            Expr::Two(op, two) => {
                let a = self.look(&two.0)?.into_owned();
                let b = self.look(&two.1)?;
                match compare(*op, &a, &b)? {
                    Value::Bool(b) => b,
                    other => return not_bool(&other),
                }
            }
            e => match &*self.look(e)? {
                Value::Bool(b) => *b,
                other => return not_bool(other),
            },
        })
    }

    /// `a ~ b`, without a copy of the lists of the route.
    fn is_in(&mut self, a: &Expr, b: &Expr) -> Step1<bool> {
        if let Expr::Get(Attribute::Known(list)) = a
            && let Expr::Is(b) = b
        {
            match (list, b) {
                (Known::Path, Value::Mask(m)) => return Ok(path_matches(self.route.path(), m)),
                (Known::Path, Value::Set(s)) => {
                    if let Some(is) = path_meets(self.route.path(), s) {
                        return Ok(is);
                    }
                }
                (l, Value::Set(s)) if list_of(*l, s) => {
                    return Ok(self.route.any(*l, &mut |key| s.holds(key)));
                }
                _ => {}
            }
        }
        let a = self.look(a)?.into_owned();
        if let Expr::Get(Attribute::Known(list)) = b {
            match (&a, list.item()) {
                (Value::Int(n), Some(Type::Int)) => return Ok(self.route.path().contains(Asn(*n))),
                (a, Some(of)) if a.of() == of => {
                    let wanted = a.key();
                    return Ok(self.route.any(*list, &mut |key| Some(key) == wanted));
                }
                _ => {}
            }
        }
        let b = self.look(b)?;
        match a.matches(&b) {
            Some(is) => Ok(is),
            None => wrong(format!(
                "~ applied on unknown type pair: {} and {}",
                a.of(),
                b.of()
            )),
        }
    }

    /// The value of `e`, borrowed if it is a constant.
    fn look<'e>(&mut self, e: &'e Expr) -> Step1<Cow<'e, Value>> {
        if let Expr::Is(v) = e {
            return Ok(Cow::Borrowed(v));
        }
        self.expr(e).map(Cow::Owned)
    }

    fn expr(&mut self, e: &Expr) -> Step1<Value> {
        Ok(match e {
            Expr::Is(v) => v.clone(),
            Expr::Var(at) => self.var(*at).clone(),
            Expr::Get(a) => self.route.read(*a),
            Expr::Two(Op::In | Op::NotIn, _) | Expr::And(_) | Expr::Or(_) | Expr::Not(_) => {
                Value::Bool(self.condition(e)?)
            }
            Expr::Two(op, two) => {
                let a = self.look(&two.0)?.into_owned();
                let b = self.look(&two.1)?;
                compare(*op, &a, &b)?
            }
            Expr::Defined(e) => Value::Bool(self.look(e)?.is_defined()),
            Expr::Of(m, e, given) => return self.method(*m, e, given.as_deref()),
            Expr::Pair(two) => {
                let (a, b) = (self.int(&two.0)?, self.int(&two.1)?);
                if a > 0xffff || b > 0xffff {
                    return wrong("Can't operate with value out of bounds in pair constructor");
                }
                Value::Pair(a << 16 | b)
            }
            Expr::Ec(kind, two) => {
                let key = self.look(&two.0)?.into_owned();
                let value = self.int(&two.1)?;
                extended(*kind, &key, value).map_err(Stop::Wrong)?
            }
            Expr::Lc(three) => {
                let [a, b, c] = &**three;
                Value::Lc([self.int(a)?, self.int(b)?, self.int(c)?])
            }
            Expr::Mask(pieces) => self.mask(pieces)?,
            Expr::Call(f, given) => {
                return self.call(f, given);
            }
            Expr::Again(given) => {
                let Some(f) = self.function.clone() else {
                    return wrong("No function to call");
                };
                return self.call(&f, given);
            }
            Expr::Roa(table, of) => {
                let of = match of {
                    None => None,
                    Some(two) => {
                        let net = match self.expr(&two.0)? {
                            Value::Net(n) => n,
                            other => return not_a("ROA_CHECK", Type::Net, &other),
                        };
                        Some((net, self.int(&two.1)?))
                    }
                };
                self.route.roa_check(table, of).map_err(Stop::Wrong)?
            }
            Expr::Aspa(table, two) => {
                let path = self.expr(&two.0)?;
                let up = self.condition(&two.1)?;
                (self.route.aspa_check(table, &path, up)).map_err(Stop::Wrong)?
            }
            Expr::Format(e) => Value::Text(self.look(e)?.to_string().into()),
            Expr::FromHex(e) => {
                let text = self.look(e)?;
                let Value::Text(text) = &*text else {
                    return not_a("FROM_HEX", Type::Text, &text);
                };
                match from_hex(text) {
                    Some(b) => Value::Bytes(b.into()),
                    None => return wrong("Invalid hex string"),
                }
            }
        })
    }

    fn int(&mut self, e: &Expr) -> Step1<u32> {
        match &*self.look(e)? {
            Value::Int(n) => Ok(*n),
            other => not_a("the expression", Type::Int, other),
        }
    }

    fn mask(&mut self, pieces: &[Piece]) -> Step1<Value> {
        let mut steps = Vec::with_capacity(pieces.len());
        for p in pieces {
            steps.push(match p {
                Piece::Step(s) => s.clone(),
                Piece::Value(e) => match self.expr(e)? {
                    Value::Int(n) => Step::Asn(n, n),
                    Value::Set(s) if matches!(s.of(), Type::Int | Type::Void) => Step::Set(s),
                    Value::Set(_) => return wrong("Only integer sets allowed in path mask"),
                    _ => {
                        return wrong("Error resolving path mask template: value not an integer");
                    }
                },
            });
        }
        Ok(Value::Mask(steps.into()))
    }

    fn call(&mut self, f: &Arc<Function>, given: &[Expr]) -> Step1<Value> {
        self.step()?;
        if self.depth >= DEEPEST {
            return wrong("Filter execution stack overflow");
        }
        let start = self.vars.len();
        for (e, of) in given.iter().zip(&f.takes) {
            let v = match (self.expr(e)?, of) {
                (Value::Ip(IpAddr::V4(a)), Type::Quad) => Value::Quad(a.to_bits()),
                (v, _) => v,
            };
            self.vars.push(v);
        }
        self.vars.resize(start + usize::from(f.slots), Value::Void);
        let (base, line) = (self.base, self.line);
        let around = self.function.replace(Arc::clone(f));
        self.base = start;
        self.depth += 1;
        let done = self.block(&f.body);
        self.depth -= 1;
        self.base = base;
        self.function = around;
        self.vars.truncate(start);
        match done {
            Ok(()) => {
                self.line = line;
                Ok(Value::Void)
            }
            Err(Stop::Return(v)) => {
                self.line = line;
                Ok(v)
            }
            Err(stop) => Err(stop),
        }
    }

    fn method(&mut self, m: Method, e: &Expr, given: Option<&Expr>) -> Step1<Value> {
        // What is asked most needs no copy of the path.
        if let Expr::Get(Attribute::Known(Known::Path)) = e
            && given.is_none()
            && self.route.has_path()
            && let Some(v) = of_path(m, self.route.path())
        {
            return Ok(v);
        }
        let v = self.look(e)?;
        let given = match given {
            Some(g) => Some(self.look(g)?),
            None => None,
        };
        if matches!(
            m,
            Method::Add | Method::Delete | Method::Filter | Method::Prepend
        ) {
            // Each of what there is is looked for in what is given, and copied.
            let looks = size(&v).saturating_mul(given.as_deref().map_or(1, size));
            self.charge(looks / LOOKS)?;
        }
        apply(m, &v, given.as_deref())
    }
}

/// How many looks at parts of a list take as long as a statement, about.
const LOOKS: usize = 16;

/// Of how many parts `v` is, as far as methods go through them.
fn size(v: &Value) -> usize {
    let n = match v {
        Value::Path(p) => p.words().len(),
        Value::Clist(l) => l.len(),
        Value::Eclist(l) => l.len(),
        Value::Lclist(l) => l.len(),
        _ => 1,
    };
    n.max(1)
}

impl Known {
    /// The type of what a list has in it; `None` for what is no list.
    fn item(self) -> Option<Type> {
        Some(match self {
            Known::Path => Type::Int,
            Known::Community => Type::Pair,
            Known::ExtCommunity => Type::Ec,
            Known::LargeCommunity => Type::Lc,
            _ => return None,
        })
    }
}

/// Whether `set` is one of what `list` has in it, so that [`Route::any`] may tell.
fn list_of(list: Known, set: &Set) -> bool {
    list != Known::Path && list.item() == Some(set.of())
}

fn not_a<T>(place: &str, wanted: Type, got: &Value) -> Step1<T> {
    wrong(format!(
        "Argument of {place} must be of type {wanted}, got type {}",
        got.of()
    ))
}

fn not_bool<T>(got: &Value) -> Step1<T> {
    not_a("CONDITION", Type::Bool, got)
}

/// The block of the arm that `v` is in.
///
/// Time: O(log a), a the arms.
fn arm(arms: &[Arm], v: &Value) -> Option<usize> {
    let (of, key) = (v.of(), v.key()?);
    // A router ID is in the ranges of addresses.
    let (of, key) = match (of, arms.first()?.of) {
        (Type::Quad, Type::Ip) => {
            let n = u32::try_from(key).unwrap_or_default();
            let ip = Value::Ip(std::net::Ipv4Addr::from_bits(n).into());
            (Type::Ip, ip.key()?)
        }
        _ => (of, key),
    };
    let after = arms.partition_point(|a| a.from <= key);
    let found = arms.get(after.checked_sub(1)?)?;
    (found.of == of && key <= found.to).then_some(found.block)
}

fn compare(op: Op, a: &Value, b: &Value) -> Step1<Value> {
    if let (Value::Int(a), Value::Int(b)) = (a, b) {
        return Ok(match op {
            Op::Add => Value::Int(a.wrapping_add(*b)),
            Op::Subtract => Value::Int(a.wrapping_sub(*b)),
            Op::Multiply => Value::Int(a.wrapping_mul(*b)),
            Op::Divide => match a.checked_div(*b) {
                Some(n) => Value::Int(n),
                None => return wrong("Division by zero"),
            },
            Op::BitAnd => Value::Int(a & b),
            Op::BitOr => Value::Int(a | b),
            Op::Is => Value::Bool(a == b),
            Op::IsNot => Value::Bool(a != b),
            Op::Less => Value::Bool(a < b),
            Op::NotMore => Value::Bool(a <= b),
            Op::More => Value::Bool(a > b),
            Op::NotLess => Value::Bool(a >= b),
            Op::In | Op::NotIn => return wrong("~ applied on unknown type pair"),
        });
    }
    let order = || match a.order(b) {
        Some(o) => Ok(o),
        None => wrong("Can't compare values of incompatible types"),
    };
    Ok(Value::Bool(match op {
        Op::Is => a.is(b),
        Op::IsNot => !a.is(b),
        Op::Less => order()?.is_lt(),
        Op::NotMore => order()?.is_le(),
        Op::More => order()?.is_gt(),
        Op::NotLess => order()?.is_ge(),
        _ => {
            let other = if matches!(a, Value::Int(_)) { b } else { a };
            return not_a("the operator", Type::Int, other);
        }
    }))
}

/// `(kind, key, value)`.
fn extended(kind: Option<u16>, key: &Value, value: u32) -> Result<Value, String> {
    let Some(kind) = kind else {
        let Value::Int(key) = key else {
            return Err("Argument 1 of EC constructor must be integer".to_owned());
        };
        return Ok(Value::Ec(u64::from(*key) << 32 | u64::from(value)));
    };
    let short = |of: &str| {
        u16::try_from(value).map_err(|_| {
            format!("4-byte value {value} can't be used with {of} in extended community")
        })
    };
    let made = |mark: u16, key: u32, value: u16| {
        u64::from(kind | mark) << 48 | u64::from(key) << 16 | u64::from(value)
    };
    Ok(Value::Ec(match key {
        Value::Int(asn) if *asn < 0x1_0000 => {
            u64::from(kind) << 48 | u64::from(*asn) << 32 | u64::from(value)
        }
        Value::Int(asn) => made(0x200, *asn, short("4-byte ASN")?),
        Value::Quad(ip) => made(0x100, *ip, short("IP-address key")?),
        Value::Ip(IpAddr::V4(ip)) => made(0x100, ip.to_bits(), short("IP-address key")?),
        other => {
            return Err(format!(
                "Argument 1 of EC constructor must be integer or IPv4 address, got {}",
                other.of()
            ));
        }
    }))
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = (text.chars())
        .filter(|c| !matches!(c, '.' | ':' | '-' | ' '))
        .map(|c| c.to_digit(16).and_then(|d| u8::try_from(d).ok()))
        .collect::<Option<_>>()?;
    let (two, rest) = digits.as_chunks::<2>();
    rest.is_empty()
        .then(|| two.iter().map(|[a, b]| a << 4 | b).collect())
}

/// What a method without arguments says of a path.
fn of_path(m: Method, p: PathRef<'_>) -> Option<Value> {
    Some(Value::Int(match m {
        Method::Len => u32::try_from(p.hop_count()).unwrap_or(u32::MAX),
        Method::First => path_first(p),
        Method::Last => path_last(p),
        Method::LastNonaggregated => path_last_nonaggregated(p),
        _ => return None,
    }))
}

fn apply(m: Method, v: &Value, given: Option<&Value>) -> Step1<Value> {
    let none = Value::Void;
    let given = given.unwrap_or(&none);
    let len = |n: usize| Value::Int(u32::try_from(n).unwrap_or(u32::MAX));
    let found = match (m, v) {
        (_, Value::Net(n)) => of_net(m, n)?,
        (Method::IsV4, Value::Ip(a)) => Value::Bool(a.is_ipv4()),
        (Method::Mask, Value::Ip(a)) => {
            let Value::Int(n) = given else {
                return not_a("mask", Type::Int, given);
            };
            masked(*a, *n)
        }
        (Method::Empty, v) => Value::empty(v.of()),
        (Method::Asn, Value::Pair(n)) => Value::Int(n >> 16),
        (Method::Data, Value::Pair(n)) => Value::Int(n & 0xffff),
        (Method::Asn, Value::Lc(c)) => Value::Int(c[0]),
        (Method::Data1, Value::Lc(c)) => Value::Int(c[1]),
        (Method::Data2, Value::Lc(c)) => Value::Int(c[2]),
        (Method::Append, Value::Text(a)) => match given {
            Value::Text(b) => Value::Text(format!("{a}{b}").into()),
            other => return not_a("append", Type::Text, other),
        },
        (Method::Append, Value::Bytes(a)) => match given {
            Value::Bytes(b) => Value::Bytes([&a[..], b].concat().into()),
            other => return not_a("append", Type::Bytes, other),
        },
        (_, Value::Path(p)) => return path_method(m, p, given),
        (Method::Len, Value::Clist(l)) => len(l.len()),
        (Method::Len, Value::Eclist(l)) => len(l.len()),
        (Method::Len, Value::Lclist(l)) => len(l.len()),
        // BIRD has zero for the least of none.
        (Method::Min, Value::Clist(l)) => Value::Pair(l.iter().min().copied().unwrap_or(0)),
        (Method::Max, Value::Clist(l)) => Value::Pair(l.iter().max().copied().unwrap_or(0)),
        (Method::Min, Value::Eclist(l)) => Value::Ec(l.iter().min().copied().unwrap_or(0)),
        (Method::Max, Value::Eclist(l)) => Value::Ec(l.iter().max().copied().unwrap_or(0)),
        (Method::Min, Value::Lclist(l)) => Value::Lc(l.iter().min().copied().unwrap_or_default()),
        (Method::Max, Value::Lclist(l)) => Value::Lc(l.iter().max().copied().unwrap_or_default()),
        (Method::Add | Method::Delete | Method::Filter, v) => return edited(m, v, given),
        (_, v) => return wrong(format!("No such method of type {}", v.of())),
    };
    Ok(found)
}

fn masked(a: IpAddr, len: u32) -> Value {
    Value::Ip(match a {
        IpAddr::V4(a) => {
            let mask = u32::MAX.checked_shl(32 - len.min(32)).unwrap_or(0);
            std::net::Ipv4Addr::from_bits(a.to_bits() & mask).into()
        }
        IpAddr::V6(a) => {
            let mask = u128::MAX.checked_shl(128 - len.min(128)).unwrap_or(0);
            std::net::Ipv6Addr::from_bits(a.to_bits() & mask).into()
        }
    })
}

/// The prefix that `n` is about: that of the destination of a flow, which no set of prefixes has.
fn to_prefix(n: &Net) -> Option<Prefix> {
    match n {
        Net::Flow(f) => f.prefix(false),
        n => n.prefix(),
    }
}

/// Of a route of an Ethernet VPN.
fn of_evpn(m: Method, rd: u64, route: &Evpn) -> Step1<Value> {
    let kind = match route {
        Evpn::EthernetAd { .. } => 1,
        Evpn::Mac { .. } => 2,
        Evpn::Multicast { .. } => 3,
        Evpn::Segment { .. } => 4,
        Evpn::Prefix { .. } => 5,
    };
    let nowhere = Value::Ip(std::net::Ipv6Addr::UNSPECIFIED.into());
    Ok(match (m, route) {
        (Method::Rd, _) => Value::Rd(rd),
        (Method::EvpnType, _) => Value::Enum(kind::EVPN, kind),
        (Method::Mac, Evpn::Mac { mac, .. }) => Value::Mac(*mac),
        (Method::Mac, _) => return wrong("Ethernet or EVPN MAC expected"),
        (Method::Ip, Evpn::Mac { ip: Some(ip), .. }) => Value::Ip(*ip),
        (Method::Ip, _) => nowhere,
        // NOTE(interop): what BIRD says of it, which is the type.
        (Method::Len, _) => Value::Int(kind.into()),
        (
            Method::EvpnTag,
            Evpn::EthernetAd { tag, .. }
            | Evpn::Mac { tag, .. }
            | Evpn::Multicast { tag, .. }
            | Evpn::Prefix { tag, .. },
        ) => Value::Int(*tag),
        (Method::EvpnTag, _) => return wrong("EVPN EAD/MAC/IMET address expected"),
        (Method::EvpnEsi, Evpn::EthernetAd { segment, .. } | Evpn::Segment { segment, .. }) => {
            Value::Bytes(segment.0[..].into())
        }
        (Method::EvpnEsi, _) => return wrong("EVPN EAD/ES address expected"),
        (Method::RouterIp, Evpn::Multicast { router, .. } | Evpn::Segment { router, .. }) => {
            Value::Ip(*router)
        }
        (Method::RouterIp, _) => return wrong("EVPN IMET/ES address expected"),
        (Method::Vlan, _) => return wrong("Ethernet address expected"),
        (Method::MaxLen, _) => return wrong("ROA expected"),
        (Method::Asn, _) => return wrong("ROA or ASPA expected"),
        _ => return wrong("No such method of type prefix"),
    })
}

fn of_net(m: Method, n: &Net) -> Step1<Value> {
    Ok(match (m, n) {
        (Method::Type, n) => Value::Enum(kind::NET, n.kind()),
        (Method::Len, Net::Neighbor(..)) => Value::Int(0),
        (Method::Ip, Net::Neighbor(a, _)) => Value::Ip(*a),
        (Method::Src, Net::Sadr(_, p)) | (Method::Dst, Net::Sadr(p, _)) => Value::Net(Net::Ip(*p)),
        (Method::Src | Method::Dst, Net::Flow(f)) => {
            let is_source = m == Method::Src;
            let Some(p) = f.prefix(is_source) else {
                return Ok(Value::Void);
            };
            Value::Net(Net::Ip(p))
        }
        (Method::Src | Method::Dst, _) => return wrong("Flow or SADR expected"),
        (_, Net::Evpn(rd, route)) => return of_evpn(m, *rd, route),
        (Method::Mac, Net::Eth(m, _)) => Value::Mac(*m),
        (Method::Mac, _) => return wrong("Ethernet or EVPN MAC expected"),
        (Method::Vlan, Net::Eth(_, vlan)) => Value::Int((*vlan).into()),
        (Method::Vlan, _) => return wrong("Ethernet address expected"),
        (Method::Len | Method::Ip, n) => match (m, to_prefix(n)) {
            (Method::Len, Some(p)) => Value::Int(p.prefix_len().into()),
            (_, Some(p)) => Value::Ip(p.addr()),
            _ => return wrong("IP prefix expected"),
        },
        (Method::Rd, Net::Vpn(rd, _)) => Value::Rd(*rd),
        (Method::Rd, _) => return wrong("VPN or EVPN address expected"),
        (Method::EvpnType | Method::EvpnTag | Method::EvpnEsi | Method::RouterIp, _) => {
            return wrong("EVPN address expected");
        }
        (Method::MaxLen, Net::Roa(_, max, _)) => Value::Int((*max).into()),
        (Method::MaxLen, _) => return wrong("ROA expected"),
        (Method::Asn, Net::Roa(_, _, asn) | Net::Aspa(asn)) => Value::Int(*asn),
        (Method::Asn, _) => return wrong("ROA or ASPA expected"),
        _ => return wrong("No such method of type prefix"),
    })
}

fn path_method(m: Method, p: &AsPath, given: &Value) -> Step1<Value> {
    if let Some(v) = of_path(m, p.by_ref()) {
        return Ok(v);
    }
    let made = match (m, given) {
        (Method::Prepend, Value::Int(_)) if p.words().len() > LONGEST => {
            return wrong("AS path is too long for any message");
        }
        (Method::Prepend, Value::Int(n)) => p.prepend(Asn(*n)),
        (Method::Delete, Value::Int(n)) => path_kept(p.by_ref(), |a| a != *n),
        (Method::Delete | Method::Filter, Value::Set(s))
            if matches!(s.of(), Type::Int | Type::Void) =>
        {
            let keep = m == Method::Filter;
            path_kept(p.by_ref(), |a| s.holds(a.into()) == keep)
        }
        (_, Value::Set(_)) => return wrong("Mismatched set type"),
        (_, other) => return not_a("the method", Type::Int, other),
    };
    Ok(Value::Path(Arc::new(made)))
}

/// A list with something added to it, or taken from it.
fn edited(m: Method, v: &Value, given: &Value) -> Step1<Value> {
    // What is given, of which the list has some: alone, a list or a set.
    let is_given = |item: Value| match given {
        Value::Set(_) => item.matches(given),
        list => {
            // A cluster list has its numbers as pairs have them.
            let same = |a: u32| Some(a) == number(&item);
            Some(match list {
                Value::Clist(l) => l.iter().any(|a| same(*a)),
                Value::Eclist(l) => l.iter().any(|a| Value::Ec(*a) == item),
                Value::Lclist(l) => l.iter().any(|a| Value::Lc(*a) == item),
                one => match number(one) {
                    Some(n) => same(n),
                    None => *one == item,
                },
            })
        }
    };
    let keep = |item: Value| {
        let Some(is) = is_given(item) else {
            return wrong("Mismatched set type");
        };
        Ok(is == (m == Method::Filter))
    };
    let mismatch = || wrong(format!("Mismatched types: {} and {}", v.of(), given.of()));
    macro_rules! list {
        ($list:expr, $of:path, $item:path, $more:expr) => {{
            let mut all = $list.to_vec();
            if m == Method::Add {
                let more: Vec<_> = $more;
                for item in more {
                    if !all.contains(&item) {
                        all.push(item);
                    }
                }
                if all.len() > LONGEST {
                    return wrong("List is too long for any message");
                }
            } else {
                let mut kept = Vec::with_capacity(all.len());
                for item in all {
                    if keep($item(item))? {
                        kept.push(item);
                    }
                }
                all = kept;
            }
            $of(all.into())
        }};
    }
    Ok(match v {
        Value::Clist(l) => {
            let as_ip =
                matches!(given, Value::Set(s) if s.of() == Type::Ip || s.of() == Type::Quad);
            let item = if as_ip { Value::Quad } else { Value::Pair };
            let int = matches!(given, Value::Set(s) if s.of() == Type::Int);
            let item = if int { Value::Int } else { item };
            list!(
                l,
                Value::Clist,
                item,
                match given {
                    Value::Clist(more) => more.to_vec(),
                    one => match number(one) {
                        Some(n) => vec![n],
                        None => return mismatch(),
                    },
                }
            )
        }
        Value::Eclist(l) => list!(
            l,
            Value::Eclist,
            Value::Ec,
            match given {
                Value::Eclist(more) => more.to_vec(),
                Value::Ec(one) => vec![*one],
                _ => return mismatch(),
            }
        ),
        Value::Lclist(l) => list!(
            l,
            Value::Lclist,
            Value::Lc,
            match given {
                Value::Lclist(more) => more.to_vec(),
                Value::Lc(one) => vec![*one],
                _ => return mismatch(),
            }
        ),
        _ => return mismatch(),
    })
}

/// The number of what a list of communities or of cluster IDs may have in it.
fn number(v: &Value) -> Option<u32> {
    match v {
        Value::Int(n) | Value::Pair(n) | Value::Quad(n) => Some(*n),
        Value::Ip(IpAddr::V4(a)) => Some(a.to_bits()),
        _ => None,
    }
}

/// `value` as `show route` has it: a list without what kind it is.
#[must_use]
pub fn plain(value: &Value) -> String {
    let joined = |all: Vec<String>| all.join(" ");
    match value {
        Value::Path(p) => value::PathText(p.by_ref()).to_string(),
        Value::Clist(l) => joined(l.iter().map(|n| Value::Pair(*n).to_string()).collect()),
        Value::Eclist(l) => joined(l.iter().map(|n| extended_text(*n)).collect()),
        Value::Lclist(l) => joined(l.iter().map(|n| Value::Lc(*n).to_string()).collect()),
        other => other.to_string(),
    }
}
