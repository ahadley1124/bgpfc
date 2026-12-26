//! Filter expressions, as `show route where` and `eval` have them, and the filters that
//! `show route filter { ... }` has: read from the tokens of a command, and asked of one
//! route after the other.

use std::net::IpAddr;

use bgpfc_wire::prefix::Prefix;

use crate::value::{Element, Step, Value, constant};
use crate::words::{Token, Tokens};

/// How deep expressions may be within each other.
const DEEPEST: usize = 64;

/// Who a filter is asked about.
pub trait Subject {
    /// The value of the attribute `name`; `None` if there is no such attribute, and
    /// [`Value::Void`] if it is not there.
    fn attribute(&self, name: &str) -> Option<Value>;

    /// `roa_check(table)` or `roa_check(table, net, asn)`: `ROA_VALID` and so on.
    fn roa_check(&self, _of: Option<(Prefix, u32)>) -> Option<Value> {
        None
    }
}

/// The attributes a route may have.
pub const ATTRIBUTES: [&str; 28] = [
    "net",
    "proto",
    "source",
    "scope",
    "dest",
    "preference",
    "from",
    "gw",
    "ifname",
    "ifindex",
    "igp_metric",
    "weight",
    "onlink",
    "bgp_origin",
    "bgp_path",
    "bgp_next_hop",
    "bgp_med",
    "bgp_local_pref",
    "bgp_atomic_aggr",
    "bgp_aggregator",
    "bgp_community",
    "bgp_ext_community",
    "bgp_large_community",
    "bgp_originator_id",
    "bgp_cluster_list",
    "bgp_otc",
    "bgp_aigp",
    "bgp_mpls_label_stack",
];

/// No route: `eval` has none.
#[derive(Clone, Copy, Debug)]
pub struct Nothing;

impl Subject for Nothing {
    fn attribute(&self, _: &str) -> Option<Value> {
        None
    }
}

/// An expression.
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    /// A constant.
    Is(Value),
    /// An attribute of the route.
    Attribute(String),
    /// `!`.
    Not(Box<Expr>),
    /// Two with an operator between.
    Two(&'static str, Box<Expr>, Box<Expr>),
    /// `value.name`.
    Of(Box<Expr>, String),
    /// `defined(value)`.
    Defined(Box<Expr>),
    /// `roa_check(table)`, or with a prefix and an AS.
    RoaCheck(Option<Box<(Expr, Expr)>>),
}

/// What a filter does.
#[derive(Clone, Debug, PartialEq)]
pub enum Statement {
    /// `accept`.
    Accept,
    /// `reject`.
    Reject,
    /// `if ... then ... else ...`.
    If(Expr, Vec<Statement>, Vec<Statement>),
}

/// The kinds of extended communities.
const KINDS: [&str; 3] = ["rt", "ro", "generic"];

/// Read an expression.
///
/// # Errors
/// What is wrong with it.
pub fn expression(t: &mut Tokens) -> Result<Expr, String> {
    either(t, 0)
}

fn deeper(depth: usize) -> Result<usize, String> {
    if depth < DEEPEST {
        Ok(depth + 1)
    } else {
        Err("Expression too deep".to_owned())
    }
}

fn two(op: &'static str, a: Expr, b: Expr) -> Expr {
    Expr::Two(op, Box::new(a), Box::new(b))
}

/// Those of one precedence, from the left.
fn chain(
    t: &mut Tokens,
    depth: usize,
    ops: &[&'static str],
    next: fn(&mut Tokens, usize) -> Result<Expr, String>,
) -> Result<Expr, String> {
    let mut a = next(t, depth)?;
    while let Some(op) = ops.iter().find(|op| t.sign(op)) {
        a = two(op, a, next(t, depth)?);
    }
    Ok(a)
}

fn either(t: &mut Tokens, depth: usize) -> Result<Expr, String> {
    chain(t, deeper(depth)?, &["||"], |t, depth| {
        chain(t, depth, &["&&"], comparison)
    })
}

fn comparison(t: &mut Tokens, depth: usize) -> Result<Expr, String> {
    let ops = ["=", "!=", "<=", ">=", "<", ">", "~", "!~"];
    chain(t, depth, &ops, |t, depth| {
        chain(t, depth, &["+", "-"], |t, depth| {
            chain(t, depth, &["*", "/"], single)
        })
    })
}

fn single(t: &mut Tokens, depth: usize) -> Result<Expr, String> {
    let depth = deeper(depth)?;
    if t.sign("!") {
        return Ok(Expr::Not(Box::new(single(t, depth)?)));
    }
    let mut e = term(t, depth)?;
    // Not the end of a statement, and not a range.
    while matches!(t.peek(), Some(Token::Sign("."))) {
        t.next();
        let Some(Token::Word(name)) = t.next() else {
            return Err("Name expected after `.'".to_owned());
        };
        e = Expr::Of(Box::new(e), name);
    }
    Ok(e)
}

fn term(t: &mut Tokens, depth: usize) -> Result<Expr, String> {
    if t.sign("(") {
        return parenthesis(t, depth);
    }
    if t.sign("[=") {
        return mask(t).map(|m| Expr::Is(Value::Mask(m)));
    }
    if t.sign("[") {
        return set(t).map(|s| Expr::Is(Value::Set(s)));
    }
    let wrong = t.unexpected();
    Ok(match t.next().ok_or(wrong.clone())? {
        Token::Number(n) => Expr::Is(Value::Int(n)),
        Token::Ip(a) => Expr::Is(Value::Ip(a)),
        Token::Net(p) => Expr::Is(Value::Net(p)),
        Token::Text(s) => Expr::Is(Value::Text(s)),
        Token::Word(w) => word(t, &w, depth)?,
        Token::Name(_) | Token::Sign(_) => return Err(wrong),
    })
}

fn word(t: &mut Tokens, w: &str, depth: usize) -> Result<Expr, String> {
    if let Some(value) = constant(w) {
        return Ok(Expr::Is(value));
    }
    Ok(match w {
        // Lists with nothing in them.
        "+empty+" => Expr::Is(Value::Path(Vec::new())),
        "-empty-" | "--empty--" | "---empty---" => Expr::Is(Value::List(Vec::new())),
        "true" => Expr::Is(Value::Bool(true)),
        "false" => Expr::Is(Value::Bool(false)),
        "defined" => {
            t.expect("(")?;
            let e = either(t, depth)?;
            t.expect(")")?;
            Expr::Defined(Box::new(e))
        }
        "roa_check" => {
            t.expect("(")?;
            // The table: there is one set of VRPs.
            if !matches!(t.next(), Some(Token::Word(_) | Token::Name(_))) {
                return Err("Table expected".to_owned());
            }
            let of = if t.sign(",") {
                let net = either(t, depth)?;
                t.expect(",")?;
                Some(Box::new((net, either(t, depth)?)))
            } else {
                None
            };
            t.expect(")")?;
            Expr::RoaCheck(of)
        }
        w if ATTRIBUTES.contains(&w) => Expr::Attribute(w.to_owned()),
        w => return Err(format!("syntax error, unexpected CF_SYM_UNDEFINED: {w}")),
    })
}

/// After `(`: an expression, or a community of one of the kinds.
fn parenthesis(t: &mut Tokens, depth: usize) -> Result<Expr, String> {
    if let Some(e) = community(t, false)? {
        return Ok(Expr::Is(e.0));
    }
    let e = either(t, depth)?;
    t.expect(")")?;
    Ok(e)
}

fn short(n: u32) -> Result<u16, String> {
    u16::try_from(n)
        .map_err(|_| "Can't operate with value out of bounds in pair constructor".into())
}

/// A number of a community: one, in a set a range or `*` too.
fn part(t: &mut Tokens, in_set: bool, most: u32) -> Result<(u32, u32), String> {
    if in_set && t.sign("*") {
        return Ok((0, most));
    }
    if let Some(Token::Ip(IpAddr::V4(a))) = t.peek() {
        let n = a.to_bits();
        t.next();
        return Ok((n, n));
    }
    let wrong = t.unexpected();
    let Some(Token::Number(a)) = t.next() else {
        return Err(wrong);
    };
    if in_set && t.sign("..") {
        let wrong = t.unexpected();
        let Some(Token::Number(b)) = t.next() else {
            return Err(wrong);
        };
        return Ok((a, b));
    }
    Ok((a, a))
}

/// After `(`: a community, the first and the last if it is one of a set; `None`, with
/// nothing taken, for what is none.
fn community(t: &mut Tokens, in_set: bool) -> Result<Option<(Value, Value)>, String> {
    let kind = match (t.peek(), t.peek_at(1)) {
        (Some(Token::Word(k)), Some(Token::Sign(","))) if KINDS.contains(&k.as_str()) => {
            Some(k.clone())
        }
        (Some(Token::Number(_) | Token::Ip(_)), Some(Token::Sign("," | ".."))) => None,
        (Some(Token::Sign("*")), _) if in_set => None,
        _ => return Ok(None),
    };
    if let Some(kind) = kind {
        t.next();
        t.expect(",")?;
        let a = part(t, in_set, u32::MAX)?;
        t.expect(",")?;
        let b = part(t, in_set, u32::MAX)?;
        t.expect(")")?;
        let ec = |a, b| Value::Ec(kind.clone(), a, b);
        return Ok(Some((ec(a.0, b.0), ec(a.1, b.1))));
    }
    let a = part(t, in_set, u32::MAX)?;
    t.expect(",")?;
    let b = part(t, in_set, u32::MAX)?;
    if t.sign(",") {
        let c = part(t, in_set, u32::MAX)?;
        t.expect(")")?;
        return Ok(Some((Value::Lc(a.0, b.0, c.0), Value::Lc(a.1, b.1, c.1))));
    }
    t.expect(")")?;
    // `*` is all of the sixteen bits here.
    let last = |n: u32| short(if n == u32::MAX { u16::MAX.into() } else { n });
    let first = Value::Pair(short(a.0)?, short(b.0)?);
    Ok(Some((first, Value::Pair(last(a.1)?, last(b.1)?))))
}

/// After `[`: the elements of a set.
fn set(t: &mut Tokens) -> Result<Vec<Element>, String> {
    let mut all = Vec::new();
    if t.sign("]") {
        return Ok(all);
    }
    loop {
        all.push(element(t)?);
        if t.sign("]") {
            return Ok(all);
        }
        t.expect(",")?;
    }
}

fn element(t: &mut Tokens) -> Result<Element, String> {
    if t.sign("(") {
        let wrong = t.unexpected();
        let (from, to) = community(t, true)?.ok_or(wrong)?;
        // `(1,2)..(1,9)`.
        if t.sign("..") {
            t.expect("(")?;
            let wrong = t.unexpected();
            let (to, _) = community(t, false)?.ok_or(wrong)?;
            return Ok(Element::Range(from, to));
        }
        return Ok(Element::Range(from, to));
    }
    let wrong = t.unexpected();
    let first = match t.next().ok_or(wrong.clone())? {
        Token::Net(p) => return lengths(t, p),
        Token::Number(n) => Value::Int(n),
        Token::Ip(a) => Value::Ip(a),
        Token::Text(s) => Value::Text(s),
        Token::Word(w) => constant(&w).ok_or(wrong)?,
        Token::Name(_) | Token::Sign(_) => return Err(wrong),
    };
    if !t.sign("..") {
        return Ok(Element::Range(first.clone(), first));
    }
    let wrong = t.unexpected();
    let last = match t.next() {
        Some(Token::Number(n)) => Value::Int(n),
        Some(Token::Ip(a)) => Value::Ip(a),
        _ => return Err(wrong),
    };
    Ok(Element::Range(first, last))
}

/// `net`, `net+`, `net-` or `net{from,to}`.
fn lengths(t: &mut Tokens, p: Prefix) -> Result<Element, String> {
    let host = if p.addr().is_ipv4() { 32 } else { 128 };
    let len = p.prefix_len();
    if t.sign("+") {
        return Ok(Element::Net(p, len, host));
    }
    if t.sign("-") {
        return Ok(Element::Net(p, 0, len));
    }
    if !t.sign("{") {
        return Ok(Element::Net(p, len, len));
    }
    let mut number = || match t.next() {
        Some(Token::Number(n)) => u8::try_from(n).ok().filter(|n| *n <= host),
        _ => None,
    };
    let wrong = "Invalid prefix pattern range";
    let least = number().ok_or(wrong)?;
    t.expect(",")?;
    let most = match t.next() {
        Some(Token::Number(n)) => u8::try_from(n).ok().filter(|n| *n <= host),
        _ => None,
    };
    let most = most.filter(|m| *m >= least).ok_or(wrong)?;
    t.expect("}")?;
    Ok(Element::Net(p, least, most))
}

/// After `[=`: the steps of a path mask.
fn mask(t: &mut Tokens) -> Result<Vec<Step>, String> {
    let mut steps = Vec::new();
    while !t.sign("=]") {
        steps.push(if t.sign("*") {
            Step::Many
        } else if t.sign("?") {
            Step::Any
        } else if t.sign("+") {
            Step::Again
        } else if t.sign("[") {
            Step::Set(set(t)?)
        } else {
            let wrong = t.unexpected();
            let Some(Token::Number(from)) = t.next() else {
                return Err(wrong);
            };
            let mut to = from;
            if t.sign("..") {
                let wrong = t.unexpected();
                let Some(Token::Number(n)) = t.next() else {
                    return Err(wrong);
                };
                to = n;
            }
            Step::Asn(from, to)
        });
    }
    Ok(steps)
}

/// Read a filter: `{ ... }`.
///
/// # Errors
/// What is wrong with it.
pub fn filter(t: &mut Tokens) -> Result<Vec<Statement>, String> {
    t.expect("{")?;
    block(t, 0)
}

fn block(t: &mut Tokens, depth: usize) -> Result<Vec<Statement>, String> {
    let mut all = Vec::new();
    while !t.sign("}") {
        all.extend(statement(t, deeper(depth)?)?);
    }
    Ok(all)
}

fn statement(t: &mut Tokens, depth: usize) -> Result<Vec<Statement>, String> {
    if t.sign("{") {
        return block(t, depth);
    }
    if t.word("if") {
        let depth = deeper(depth)?;
        let when = either(t, depth)?;
        if !t.word("then") {
            return Err(t.unexpected());
        }
        let then = statement(t, depth)?;
        let otherwise = if t.word("else") {
            statement(t, depth)?
        } else {
            Vec::new()
        };
        return Ok(vec![Statement::If(when, then, otherwise)]);
    }
    let end = if t.word("accept") {
        Statement::Accept
    } else if t.word("reject") {
        Statement::Reject
    } else {
        return Err(t.unexpected());
    };
    t.expect(";")?;
    Ok(vec![end])
}

/// Whether a filter accepts `of`, `None` if it says nothing of it. An error rejects it.
#[must_use]
pub fn accepts(filter: &[Statement], of: &dyn Subject) -> Option<bool> {
    for s in filter {
        let done = match s {
            Statement::Accept => Some(true),
            Statement::Reject => Some(false),
            Statement::If(when, then, otherwise) => match when.holds(of) {
                Ok(true) => accepts(then, of),
                Ok(false) => accepts(otherwise, of),
                Err(_) => Some(false),
            },
        };
        if done.is_some() {
            return done;
        }
    }
    None
}

impl Expr {
    /// Whether it is true of `of`.
    ///
    /// # Errors
    /// Why it is neither true nor false.
    pub fn holds(&self, of: &dyn Subject) -> Result<bool, String> {
        match self.value(of)? {
            Value::Bool(b) => Ok(b),
            v => Err(format!("{v} is no condition")),
        }
    }

    /// Its value for `of`.
    ///
    /// # Errors
    /// Why it has none.
    pub fn value(&self, of: &dyn Subject) -> Result<Value, String> {
        Ok(match self {
            Expr::Is(v) => v.clone(),
            Expr::Attribute(name) => (of.attribute(name))
                .ok_or_else(|| format!("syntax error, unexpected CF_SYM_UNDEFINED: {name}"))?,
            Expr::Not(e) => Value::Bool(!e.holds(of)?),
            Expr::Defined(e) => Value::Bool(e.value(of)? != Value::Void),
            Expr::RoaCheck(args) => {
                let args = match args.as_deref() {
                    None => None,
                    Some((net, asn)) => match (net.value(of)?, asn.value(of)?) {
                        (Value::Net(p), Value::Int(n)) => Some((p, n)),
                        _ => return Err("roa_check needs a prefix and an AS".to_owned()),
                    },
                };
                (of.roa_check(args)).ok_or("There is no RPKI data")?
            }
            Expr::Two("&&", a, b) => Value::Bool(a.holds(of)? && b.holds(of)?),
            Expr::Two("||", a, b) => Value::Bool(a.holds(of)? || b.holds(of)?),
            Expr::Two(op, a, b) => apply(op, &a.value(of)?, &b.value(of)?)?,
            Expr::Of(e, name) => {
                let v = e.value(of)?;
                member(&v, name).ok_or_else(|| format!("{v} has no {name}"))?
            }
        })
    }
}

fn apply(op: &str, a: &Value, b: &Value) -> Result<Value, String> {
    let wrong = || format!("{a} {op} {b} has no meaning");
    let order = |is: fn(std::cmp::Ordering) -> bool| a.order(b).map(is);
    let truth = match op {
        "=" => Some(a.is(b)),
        "!=" => Some(!a.is(b)),
        "<" => order(std::cmp::Ordering::is_lt),
        "<=" => order(std::cmp::Ordering::is_le),
        ">" => order(std::cmp::Ordering::is_gt),
        ">=" => order(std::cmp::Ordering::is_ge),
        "~" => a.matches(b),
        "!~" => a.matches(b).map(|is| !is),
        _ => {
            let (Value::Int(a), Value::Int(b)) = (a, b) else {
                return Err(wrong());
            };
            // As BIRD does it: 32 bits, and nothing said of more.
            return Ok(Value::Int(match op {
                "+" => a.wrapping_add(*b),
                "-" => a.wrapping_sub(*b),
                "*" => a.wrapping_mul(*b),
                _ => a.checked_div(*b).ok_or("Division by zero")?,
            }));
        }
    };
    truth.map(Value::Bool).ok_or_else(wrong)
}

fn member(v: &Value, name: &str) -> Option<Value> {
    let count = |n: usize| u32::try_from(n).ok().map(Value::Int);
    match (v, name) {
        (Value::Net(p), "len") => Some(Value::Int(p.prefix_len().into())),
        (Value::Net(p), "ip") => Some(Value::Ip(p.addr())),
        (Value::Net(p), "type") => constant(if p.addr().is_ipv4() {
            "NET_IP4"
        } else {
            "NET_IP6"
        }),
        (Value::Ip(a), "is_v4") => Some(Value::Bool(a.is_ipv4())),
        (Value::Path(p), "len") => {
            let of = |s: &crate::value::Segment| match (s.is_confederation, s.is_set) {
                (true, _) => 0,
                (_, true) => 1,
                _ => s.asns.len(),
            };
            count(p.iter().map(of).sum())
        }
        (Value::Path(p), "empty") => Some(Value::Bool(p.is_empty())),
        (Value::Path(p), "first") => {
            let first = p.first().filter(|s| !s.is_set);
            Some(Value::Int(
                first.map_or(0, |s| s.asns.first().copied().unwrap_or(0)),
            ))
        }
        (Value::Path(p), "last") => {
            let last = p.last().filter(|s| !s.is_set);
            Some(Value::Int(
                last.map_or(0, |s| s.asns.last().copied().unwrap_or(0)),
            ))
        }
        (Value::Path(p), "last_nonaggregated") => {
            let last = p.iter().rfind(|s| !s.is_set);
            Some(Value::Int(
                last.map_or(0, |s| s.asns.last().copied().unwrap_or(0)),
            ))
        }
        (Value::List(l), "len") => count(l.len()),
        (Value::List(l), "empty") => Some(Value::Bool(l.is_empty())),
        (Value::Pair(a, _), "asn") | (Value::Pair(_, a), "data") => Some(Value::Int((*a).into())),
        (Value::Lc(a, ..), "asn")
        | (Value::Lc(_, a, _), "data1")
        | (Value::Lc(_, _, a), "data2") => Some(Value::Int(*a)),
        _ => None,
    }
}

impl Value {
    /// As `eval` prints it, which names the kind of a list.
    #[must_use]
    pub fn evaluated(&self) -> String {
        let named = |kind: &str| match self.to_string() {
            empty if empty.is_empty() => format!("({kind} )"),
            all => format!("({kind} {all})"),
        };
        match self {
            Value::Path(_) => named("path"),
            Value::List(l) => named(match l.first() {
                Some(Value::Ec(..)) => "eclist",
                Some(Value::Lc(..)) => "lclist",
                _ => "clist",
            }),
            v => v.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::Segment;

    struct Route;

    impl Subject for Route {
        fn attribute(&self, name: &str) -> Option<Value> {
            Some(match name {
                "net" => Value::Net("192.0.2.0/24".parse().unwrap()),
                "proto" => Value::Text("up1".to_owned()),
                "source" => constant("RTS_BGP")?,
                "bgp_path" => Value::Path(vec![Segment {
                    is_set: false,
                    is_confederation: false,
                    asns: vec![65001, 3356, 174, 64999],
                }]),
                "bgp_community" => Value::List(vec![Value::Pair(3356, 100), Value::Pair(174, 9)]),
                "bgp_ext_community" => Value::List(vec![Value::Ec("rt".to_owned(), 1, 2)]),
                "bgp_large_community" => Value::List(Vec::new()),
                "bgp_local_pref" => Value::Int(200),
                "bgp_med" => Value::Void,
                "from" => Value::Ip("10.0.0.7".parse().unwrap()),
                _ => return None,
            })
        }

        fn roa_check(&self, of: Option<(Prefix, u32)>) -> Option<Value> {
            constant(if of.is_none() {
                "ROA_INVALID"
            } else {
                "ROA_VALID"
            })
        }
    }

    fn value(text: &str) -> Result<Value, String> {
        let mut t = Tokens::new(text)?;
        let e = expression(&mut t)?;
        assert!(t.is_empty(), "{text}: {}", t.unexpected());
        e.value(&Route)
    }

    #[test]
    fn conditions_are_judged_as_in_a_filter() {
        for (text, is) in [
            ("bgp_path ~ [= * 3356 * =]", true),
            ("bgp_path ~ [= 65001 ? 174 * =]", true),
            ("bgp_path ~ [= * 174 =]", false),
            ("bgp_path ~ [ 174, 9000..9999 ]", true),
            ("3356 ~ bgp_path && bgp_path.len = 4", true),
            ("bgp_path.last = 64999 && bgp_path.first = 65001", true),
            ("net ~ 192.0.0.0/16 && net.len > 23", true),
            ("net ~ [ 192.0.0.0/16{17,23}, 10.0.0.0/8+ ]", false),
            ("net ~ [ 192.0.0.0/16+ ]", true),
            ("net = 192.0.2.0/24", true),
            ("(3356,100) ~ bgp_community", true),
            ("bgp_community ~ [ (3356,*), (1,2) ]", true),
            ("bgp_community ~ [ (3356,1..99) ]", false),
            ("bgp_community !~ [ (*,9) ]", false),
            ("bgp_ext_community ~ [ (rt, 1, *) ]", true),
            ("bgp_ext_community ~ [ (ro, 1, *) ]", false),
            ("bgp_large_community ~ [ (1, 2, 3) ]", false),
            ("bgp_local_pref >= 100 && !(bgp_local_pref > 200)", true),
            ("defined(bgp_med) || defined( bgp_local_pref )", true),
            ("bgp_med = 5", false),
            (
                "source = RTS_BGP && proto = \"up1\" && proto ~ \"up*\"",
                true,
            ),
            ("roa_check(r4) = ROA_INVALID", true),
            ("roa_check(r4, net, bgp_path.last) = ROA_VALID", true),
            ("from ~ 10.0.0.0/8 && from ~ [ 10.0.0.1..10.0.0.9 ]", true),
            ("true && false || true", true),
            ("1 + 2 * 3 = 7 && 7 / 2 = 3", true),
        ] {
            assert_eq!(value(text), Ok(Value::Bool(is)), "{text}");
        }
    }

    #[test]
    fn values_print_as_bird_has_them() {
        for (text, shown) in [
            ("bgp_path", "(path 65001 3356 174 64999)"),
            ("bgp_community", "(clist (3356,100) (174,9))"),
            ("(rt, 65000, 1)", "(rt, 65000, 1)"),
            ("(1,2,3)", "(1, 2, 3)"),
            ("[= * 1..5 ? [7, 9] =]", "[= * 1..5 ? [7, 9] =]"),
            ("net.ip", "192.0.2.0"),
            ("true", "TRUE"),
            ("bgp_med", "(void)"),
        ] {
            assert_eq!(value(text).unwrap().evaluated(), shown, "{text}");
        }
    }

    #[test]
    fn what_has_no_meaning_is_an_error_and_no_panic() {
        for text in [
            "net > 5",
            "bgp_path",
            "nothing_known",
            "1 / 0 = 1",
            "net.first = 1",
            "(70000,1)",
            "[ 10.0.0.0/8{9,40} ]",
            "roa_check()",
            "(",
            "1 +",
            "bgp_med < 5",
            "",
            "[= x =]",
            "1 . 5",
        ] {
            let judged = Tokens::new(text)
                .and_then(|mut t| expression(&mut t))
                .and_then(|e| e.holds(&Route));
            assert!(judged.is_err(), "{text}: {judged:?}");
        }
        // However deep.
        for deep in ["(", "!", "!("] {
            let mut t = Tokens::new(&deep.repeat(100_000)).unwrap();
            assert!(expression(&mut t).is_err());
        }
    }

    #[test]
    fn filters_end_with_what_they_come_to_first() {
        let mut t = Tokens::new(
            "{ if net.len > 24 then reject; if proto = \"up1\" then { accept; } else reject; }",
        )
        .unwrap();
        let f = filter(&mut t).unwrap();
        assert!(t.is_empty());
        assert_eq!(accepts(&f, &Route), Some(true));
        let mut t = Tokens::new("{ if net.len > 5 && bgp_med > 3 then accept; accept; }").unwrap();
        assert_eq!(
            accepts(&filter(&mut t).unwrap(), &Route),
            Some(false),
            "an error"
        );
        for bad in ["{ accept }", "{ if true accept; }", "accept;", "{"] {
            assert!(filter(&mut Tokens::new(bad).unwrap()).is_err(), "{bad}");
        }
    }
}
