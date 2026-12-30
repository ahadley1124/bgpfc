//! The language on a route of the tests' own. What `expressions.txt` says of each expression
//! is what `eval` of BIRD 3.4.1 answers.

use std::collections::HashMap;
use std::sync::Arc;

use bgpfc_filter::nets::Flow;
use bgpfc_filter::run::evaluate;
use bgpfc_filter::tree::{Does, Expr, Statement};
use bgpfc_filter::{
    Attribute, Error, Filter, Known, Lexer, Net, Outcome, Parser, Route, Symbol, Symbols, Token,
    Uses, Value, run, value,
};
use bgpfc_wire::as_path::{AsPath, PathRef};
use bgpfc_wire::flow::{self, Component, Field, Pattern, Term, Test};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Asn;
use proptest::prelude::*;

/// A route of nothing but what filters may see.
#[derive(Clone, Default)]
struct Fake {
    all: HashMap<Attribute, Value>,
    path: AsPath,
    printed: String,
}

impl Route for Fake {
    fn read(&self, a: Attribute) -> Value {
        if a == Attribute::Known(Known::Path) {
            return Value::Path(self.path.clone().into());
        }
        let v = self.all.get(&a).cloned();
        v.unwrap_or_else(|| Value::empty(a.of()))
    }

    fn write(&mut self, a: Attribute, v: Value) -> Result<(), String> {
        if let (Attribute::Known(Known::Path), Value::Path(p)) = (a, &v) {
            self.path = (**p).clone();
        }
        self.all.insert(a, v);
        Ok(())
    }

    fn remove(&mut self, a: Attribute) {
        self.all.remove(&a);
    }

    fn path(&self) -> PathRef<'_> {
        self.path.by_ref()
    }

    fn any(&self, list: Known, is: &mut dyn FnMut(u128) -> bool) -> bool {
        match self.read(Attribute::Known(list)) {
            Value::Clist(l) => l.iter().any(|n| is((*n).into())),
            Value::Eclist(l) => l.iter().any(|n| is((*n).into())),
            Value::Lclist(l) => l.iter().any(|n| is(value::lc_key(*n))),
            _ => false,
        }
    }

    fn roa_check(&self, table: &str, of: Option<(Net, u32)>) -> Result<Value, String> {
        assert_eq!(table, "r4");
        let is = if of.is_some() {
            "ROA_VALID"
        } else {
            "ROA_INVALID"
        };
        Ok(value::constant(is).unwrap())
    }

    fn aspa_check(&self, _: &str, _: &Value, upstream: bool) -> Result<Value, String> {
        let is = if upstream {
            "ASPA_VALID"
        } else {
            "ASPA_INVALID"
        };
        Ok(value::constant(is).unwrap())
    }

    fn print(&mut self, text: &str, ends: bool) {
        self.printed += text;
        if ends {
            self.printed.push('\n');
        }
    }
}

fn route() -> Fake {
    let mut r = Fake {
        path: AsPath::sequence(&[Asn(65001), Asn(65002), Asn(65002), Asn(65003)]),
        ..Fake::default()
    };
    let net = Net::Ip("10.1.0.0/16".parse().unwrap());
    let known = Attribute::Known;
    r.all.insert(known(Known::Net), Value::Net(net));
    let communities = [65000 << 16 | 1, 65000 << 16 | 2];
    r.all.insert(
        known(Known::Community),
        Value::Clist(communities.to_vec().into()),
    );
    r.all.insert(known(Known::LocalPref), Value::Int(100));
    r
}

/// The names that `text` defines.
fn read(text: &str) -> Result<Symbols, Error> {
    let mut symbols = Symbols::default();
    symbols.define("r4", Symbol::Table(5));
    symbols.define("aspas", Symbol::Table(12));
    let mut p = Parser::new(Lexer::new("t", text.to_owned(), None), symbols);
    loop {
        match p.words.take()? {
            Token::End => return Ok(p.symbols),
            Token::Sign(";") => {}
            Token::Word(w) => match w.as_str() {
                "define" => p.definition()?,
                "attribute" => p.attribute()?,
                "function" => p.function()?,
                "filter" => p.filter()?,
                _ => return Err(p.wrong(format!("unexpected {w}"))),
            },
            t => return Err(p.wrong(format!("unexpected {t}"))),
        }
    }
}

/// The filter `f` of `text`.
fn filter(text: &str) -> Filter {
    let symbols = read(text).unwrap_or_else(|e| panic!("{e}: {text}"));
    match symbols.get("f") {
        Some(Symbol::Filter(f)) => (**f).clone(),
        other => panic!("{other:?}"),
    }
}

fn ran(text: &str) -> (Outcome, Fake) {
    let mut r = route();
    (run(&filter(text), &mut r), r)
}

/// What the filter `f` of `text` prints, which has to accept the route.
fn printed(text: &str) -> String {
    let (o, r) = ran(text);
    assert_eq!((o.accepts, &o.error), (true, &None), "{text}");
    r.printed
}

#[test]
fn expressions_are_what_bird_says_they_are() {
    for line in include_str!("expressions.txt").lines() {
        let (text, wanted) = line.rsplit_once(" = ").unwrap();
        let mut p = Parser::new(Lexer::new("t", text.to_owned(), None), Symbols::default());
        let (e, of) = p.term().unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(p.words.take(), Ok(Token::End), "{text}");
        let v = evaluate(&e, &mut bgpfc_filter::run::Nothing).unwrap();
        assert_eq!(v.to_string(), wanted, "{text}");
        assert_eq!(v.of(), of, "{text}");
    }
}

#[test]
fn a_filter_sees_and_changes_the_route() {
    let text = "
        define ours = 65000;
        attribute int mark;
        function is_ours(prefix p) -> bool { return p ~ [ 10.0.0.0/8{8,24} ]; }
        function hops(int least) -> bool
        int n;
        {
            n = bgp_path.len;
            return n > least;
        }
        filter f {
            if ! is_ours(net) then reject \"foreign\";
            if hops(3) && (ours, 2) ~ bgp_community then {
                bgp_local_pref = bgp_local_pref + 50;
                bgp_community.add((ours, 3));
                bgp_community.delete([(ours, 1)]);
                bgp_path.prepend(ours);
                bgp_med = 7;
                mark = 1;
            }
            print bgp_local_pref, \" \", bgp_community, \" \", bgp_path;
            printn defined(mark), defined(bgp_large_community);
            unset(mark);
            print defined(mark), \" \", bgp_path ~ [= 65000 * 65002+ ? =];
            accept;
        }";
    assert_eq!(
        printed(text),
        "150 (clist (65000,2) (65000,3)) (path 65000 65001 65002 65002 65003)\n\
         TRUEFALSEFALSE TRUE\n"
    );
}

#[test]
fn loops_and_cases() {
    let text = "
        function which(int asn) -> string {
            case asn {
                65001: return \"first\";
                65002, 65010..65020: return \"middle\";
                else: return \"other\";
            }
        }
        function sum(int n) -> int { if n = 0 then return 0; return n + sum(n - 1); }
        filter f {
            int seen = 0;
            for int asn in bgp_path do {
                int asn2 = asn;
                if asn2 = 65002 then seen = seen + 1;
                printn which(asn), \" \";
            }
            print seen, \" \", sum(10);
            for pair c in bgp_community do printn c.data;
            case roa_check(r4) { ROA_VALID: reject; ROA_INVALID: print \" bad\"; }
            if roa_check(r4, net, bgp_path.last) != ROA_VALID then reject;
            if aspa_check_upstream(aspas) != ASPA_VALID then reject;
            accept;
        }";
    assert_eq!(printed(text), "first middle middle other 2 55\n12 bad\n");
}

#[test]
fn turns_of_a_loop_count_even_if_nothing_is_done_in_them() {
    // Each level goes through 200 ASes: 200^5 turns, and few statements for so many.
    let double = "p.prepend(1); ".repeat(200);
    let loops = ["a", "b", "c", "d", "e"].map(|v| format!("for int {v} in p do "));
    let loops = loops.concat();
    let text = format!("filter f {{ bgppath p = +empty+; {double} {loops} {{ }} accept; }}");
    let (o, _) = ran(&text);
    let (_, message) = o.error.unwrap();
    assert!(!o.accepts && message.contains("too long"), "{message}");
}

#[test]
fn what_is_done_with_long_lists_counts() {
    // 2^13 communities, each looked for among all of them, 200 times over.
    let mut text = "filter f { clist l = -empty-; int n = 0; bgppath p = +empty+; ".to_owned();
    text.push_str(&"p.prepend(1); ".repeat(91));
    text.push_str("for int a in p do for int b in p do { n = n + 1; l.add((1, n)); } ");
    text.push_str(&"l.filter(l); ".repeat(200));
    text.push_str("accept; }");
    let (o, _) = ran(&text);
    let (_, message) = o.error.unwrap();
    assert!(!o.accepts && message.contains("too long"), "{message}");
}

#[test]
fn a_filter_that_goes_wrong_rejects_and_says_where() {
    for (text, line, what) in [
        (
            "filter f {\nint a = 0;\nbgp_med = 1 / a;\naccept; }",
            3,
            "zero",
        ),
        (
            "filter f { bgp_med = igp_metric;\n accept; }",
            1,
            "type void",
        ),
        (
            "filter f { if bgp_med > 1 then accept; }",
            1,
            "accept nor reject",
        ),
        (
            "function g() -> int { return g(); } filter f { bgp_med = g(); accept; }",
            1,
            "overflow",
        ),
        (
            "filter f { bgp_community.add((70000 - 0 * bgp_local_pref, 1)); accept; }",
            1,
            "bounds",
        ),
    ] {
        let (o, _) = ran(text);
        let (at, message) = o.error.unwrap_or_else(|| panic!("{text}"));
        assert!(
            !o.accepts && at == line && message.contains(what),
            "{at} {message}"
        );
    }
}

#[test]
fn what_is_wrong_is_said_before_anything_runs() {
    for (text, what) in [
        (
            "filter f { bgp_med = \"a\"; }",
            "t:1:22 bgp_med must be int, got string",
        ),
        ("filter f { net = 10.0.0.0/8; }", "read-only"),
        ("filter f { if 1 then accept; }", "bool"),
        ("filter f { nothing = 1; }", "CF_SYM_UNDEFINED: nothing"),
        ("filter f { accept }", "unexpected '}'"),
        ("filter f { return 1; }", "non-function"),
        (
            "filter f { bgp_path.prepend(1.2.3.4); }",
            "Cannot infer method prepend",
        ),
        ("filter f { int a; int a; }", "already defined"),
        (
            "filter f { for ip a in bgp_path do accept; }",
            "must be of type int",
        ),
        (
            "filter f { case bgp_med { 1..5: accept; 3: reject; } }",
            "Overlaping",
        ),
        ("filter f { unset(net); }", "read-only"),
        ("filter f { roa_check(aspas); }", "another type"),
        (
            "function g(int a) { return 1; } function h() { return g(); }",
            "expects 1 arguments",
        ),
        (
            "function g() -> int { return true; }",
            "Can't return type bool",
        ),
        ("define a = 1; define a = 2;", "already defined"),
        ("define a = 10.0.0.1/8;", "maybe you wanted 10.0.0.0/8"),
        ("define a = 10.0.0.0/33;", "Invalid prefix length"),
        ("define a = [ 10.0.0.0/8{9,8} ];", "Invalid prefix pattern"),
        ("define a = [ 1, (1,2) ];", "Set of int"),
        ("define a = [ (1, *, 5) ];", "ranges"),
        ("define a = [ 5..1 ];", "lower or equal"),
        ("define a = [= + 1 =];", "first"),
        ("define a = (70000, 1);", "bounds"),
        ("define a = 1 / 0;", "Division by zero"),
        ("attribute bgp 0 bytestring a;", "1-255"),
        ("define a = flow4 { };", "Empty NLRI"),
        ("define a = flow4 { dst 2001:db8::/32; };", "IPv4 network"),
        (
            "define a = flow4 { dport 70000; };",
            "dport value 70000 out of range (0-65535)",
        ),
        (
            "define a = flow4 { dport 1; sport 3; dport 2; };",
            "each component once",
        ),
        (
            "define a = flow4 { label 5; };",
            "Flow label not valid in flow4",
        ),
        (
            "define a = flow6 { fragment dont_fragment; };",
            "Flag dont_fragment not valid in flow6",
        ),
        (
            "define a = flow4 { tcp flags 5/2; };",
            "Value 0x5 outside bitmask 0x2",
        ),
        (
            "define a = flow4 { tcp flags 0x1000/0x1000; };",
            "must not exceed 0xfff",
        ),
        (
            "define a = flow4 { tcp flags !1/3; };",
            "For negation, value must be zero or bitmask",
        ),
        (
            "define a = flow6 { dst 2001:db8::/32 offset 33; };",
            "Prefix offset is higher than prefix length",
        ),
        (
            "define a = evpn ead 65000:1 0 hex:00:11;",
            "Invalid ESI length 2",
        ),
        ("define a = evpn foo 65000:1 0;", "unexpected foo"),
    ] {
        let e = read(text).unwrap_err().to_string();
        assert!(e.contains(what), "{text}: {e}");
    }
}

#[test]
fn names_of_the_configuration_come_before_words_of_the_language() {
    assert_eq!(
        printed("define last = 7; filter f { print last; accept; }"),
        "7\n"
    );
    assert_eq!(
        printed(
            "function add(int a; int b) -> int { return a + b; } filter f { print add(1, 2); accept; }"
        ),
        "3\n"
    );
    assert_eq!(
        printed("filter f { int ip = 5; ip = ip + 1; print ip; accept; }"),
        "6\n"
    );
}

#[test]
fn what_a_filter_depends_on() {
    let has = |text: &str, what| filter(text).uses.has(what);
    let plain = "filter f { if bgp_path.len > 5 then bgp_med = 1; accept; }";
    assert!(!has(plain, Uses::NET) && has(plain, Uses::SETS) && !has(plain, Uses::CARRIES));
    // Where it goes depends on the net, what it does there does not.
    let turns = "filter f { if net ~ [ 10.0.0.0/8+ ] then bgp_med = 1; accept; }";
    assert!(has(turns, Uses::NET) && !has(turns, Uses::CARRIES));
    for carries in [
        "filter f { bgp_med = net.len; accept; }",
        "filter f { int n = net.len; bgp_med = n; accept; }",
        "function g() { return net.len; } filter f { bgp_med = g(); accept; }",
        "function g(int n) { bgp_med = n; } filter f { g(net.len); accept; }",
        "filter f { int n; for int a in bgp_path do { bgp_med = n; n = net.len; } accept; }",
    ] {
        assert!(has(carries, Uses::CARRIES), "{carries}");
    }
    assert!(has(
        "filter f { if roa_check(r4) = ROA_VALID then accept; }",
        Uses::VALIDITY
    ));
    assert!(has(
        "filter f { if proto = \"a\" then accept; }",
        Uses::PEER
    ));
}

#[test]
fn the_way_it_went_has_a_number() {
    let text = "filter f { if net.len = 16 then bgp_med = 1; else bgp_med = 2; accept; }";
    let f = filter(text);
    let mut one = route();
    let mut other = route();
    let longer = Net::Ip("10.1.1.0/24".parse().unwrap());
    other
        .write(Attribute::Known(Known::Net), Value::Net(longer))
        .unwrap();
    let ways = [
        run(&f, &mut one.clone()).way,
        run(&f, &mut one).way,
        run(&f, &mut other).way,
    ];
    assert!(ways[0].is_some() && ways[0] == ways[1] && ways[0] != ways[2]);
    // More turns than there are bits.
    let (o, _) = ran("function g(int n) { if n > 0 then g(n - 1); } filter f { g(80); accept; }");
    assert_eq!((o.accepts, o.way), (true, None));
}

/// What a `pipe` makes of routes: the filters of the way, one after the other.
#[test]
fn a_filter_goes_through_others() {
    let through = |filters: &[(&str, bool)]| {
        let steps = filters
            .iter()
            .map(|(text, again)| Does::Through(Arc::new(filter(text)), *again));
        let steps = steps.chain([Does::Accept]);
        let body: Vec<Statement> = steps.map(|does| Statement { line: 0, does }).collect();
        let f = Filter {
            name: None,
            slots: 0,
            uses: Uses::of(&body),
            body,
        };
        let mut r = route();
        (f.uses, run(&f, &mut r), r)
    };
    let set = |n: u32| {
        format!(
            "function g(int a) {{ return a + 1; }} filter f {{ int i = {n}; \
             if net.len > 4 then {{ bgp_med = g(i); print i; accept; }} reject; }}"
        )
    };
    let (uses, o, r) = through(&[(&set(1), true), (&set(5), false)]);
    assert!(o.accepts && o.error.is_none());
    assert_eq!(r.printed, "5\n");
    assert_eq!(r.all[&Attribute::Known(Known::Med)], Value::Int(6));
    assert!(uses.has(Uses::NET) && uses.has(Uses::SETS) && uses.has(Uses::PRINTS));
    assert!(!through(&[(&set(1), true)]).0.has(Uses::PRINTS));
    // Those after it do not see what one rejects, or goes wrong with.
    let last = "filter f { print \"here\"; accept; }";
    for first in ["filter f { reject; }", "filter f { bgp_med = 1; }"] {
        let (_, o, r) = through(&[(first, false), (last, false)]);
        assert!(!o.accepts && r.printed.is_empty(), "{first}");
        assert_eq!(o.error.is_some(), first.contains("med"));
    }
}

#[test]
fn filters_are_the_same_wherever_they_stand() {
    assert_eq!(
        filter("filter f { accept; }"),
        filter("\n\nfilter f {\n accept;\n}")
    );
    let with = |n: u32| {
        filter(&format!(
            "function g() {{ return {n}; }} filter f {{ bgp_med = g(); accept; }}"
        ))
    };
    assert!(with(1) == with(1) && with(1) != with(2));
}

/// The terms of a field of numbers up to `most`, or of bits.
fn terms(field: Field, most: u64) -> impl Strategy<Value = Vec<Term>> {
    let one = move |(and, a, b, c, value): (bool, bool, bool, bool, u64)| Term {
        and,
        test: if field.is_bits() {
            Test::Bits { all: a, not: b }
        } else {
            Test::Compare {
                lt: a,
                gt: b,
                eq: c,
            }
        },
        value,
    };
    let term = (any::<(bool, bool, bool, bool)>(), 1..=most);
    let term = term.prop_map(move |((and, a, b, c), n)| one((and, a, b, c, n)));
    proptest::collection::vec(term, 1..5).prop_map(|mut all| {
        all[0].and = false;
        all
    })
}

fn flow_component() -> impl Strategy<Value = Component> {
    let fields = [
        (Field::Protocol, 0xff),
        (Field::Port, 0xffff),
        (Field::DestinationPort, 0xffff),
        (Field::IcmpType, 0xff),
        (Field::TcpFlags, 0xfff),
        (Field::Length, 0xffff),
        (Field::Dscp, 0x3f),
        (Field::Fragment, 0xf),
        (Field::FlowLabel, 0xf_ffff),
    ];
    let field = proptest::sample::select(fields.to_vec()).prop_flat_map(|(field, most)| {
        // Of a fragment BIRD has words for one bit at a time.
        let bit = proptest::sample::select(vec![2_u64, 4, 8]);
        (terms(field, most), bit).prop_map(move |(mut all, bit)| {
            if field == Field::Fragment {
                for t in &mut all {
                    let not = matches!(t.test, Test::Bits { not: true, .. });
                    (t.value, t.test) = (bit, Test::Bits { all: !not, not });
                }
            }
            Component::Field(field, all)
        })
    });
    let pattern = (any::<u128>(), 1..=128_u8, any::<u8>()).prop_map(|(bits, len, offset)| {
        let offset = offset % len;
        let addr = std::net::Ipv6Addr::from_bits(bits & (u128::MAX >> offset));
        let prefix = Prefix::new(addr.into(), len).unwrap();
        Component::Destination(Pattern {
            addr: prefix.addr(),
            offset,
            len,
        })
    });
    prop_oneof![pattern, field]
}

proptest! {
    /// What is shown of a flow specification is read as the same.
    #[test]
    fn flows_are_read_as_they_are_shown(mut all in proptest::collection::vec(flow_component(), 1..6)) {
        let place = |c: &Component| match c {
            Component::Field(f, _) => Some(*f),
            _ => None,
        };
        all.sort_by_key(place);
        all.dedup_by_key(|c| place(c));
        let flow = Net::Flow(Flow { v6: true, rule: flow::rule(&all, true).into() });
        let mut p = Parser::new(Lexer::new("t", flow.to_string(), None), Symbols::default());
        let (again, _) = p.term().unwrap_or_else(|e| panic!("{flow}: {e}"));
        let Expr::Is(Value::Net(again)) = again else { panic!("{again:?}") };
        prop_assert_eq!(again.to_string(), flow.to_string());
        let Net::Flow(again) = again else { panic!("{again:?}") };
        prop_assert_eq!(flow::components(&again.rule, true), Some(all));
    }

    /// Whatever stands there is a filter or an error.
    #[test]
    fn no_text_is_a_panic(words in proptest::collection::vec(0usize..60, 0..40)) {
        const WORDS: [&str; 60] = [
            "filter", "f", "{", "}", "(", ")", "[", "]", "[=", "=]", "=", "~", "!~", "!", "&&",
            "||", "+", "-", "*", "/", ".", "..", ",", ";", ":", "else:", "if", "then", "else",
            "case", "for", "in", "do", "return", "accept", "reject", "print", "unset", "defined",
            "int", "prefix", "set", "net", "bgp_path", "bgp_community", "add", "delete", "len",
            "1", "65536", "10.0.0.0", "8", "2001:db8::", "\"a\"", "rt", "true", "mask", "empty",
            "roa_check", "r4",
        ];
        let text: Vec<&str> = words.iter().map(|w| WORDS[*w]).collect();
        let text = text.join(" ");
        if let Ok(symbols) = read(&format!("filter f {{ {text} }}"))
            && let Some(Symbol::Filter(f)) = symbols.get("f")
        {
            run(f, &mut route());
        }
        let _ = read(&text);
    }

    #[test]
    fn no_octets_are_a_panic(text in ".{0,60}") {
        let mut l = Lexer::new("t", text, None);
        while !matches!(l.take(), Ok(Token::End) | Err(_)) {}
    }
}
