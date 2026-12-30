//! What a filter reads, sets and checks, the functions it calls included.

use std::sync::Arc;

use crate::tree::{Attribute, Block, Does, Expr, Function, Known, Method, Piece, Statement};

/// One thing that a filter does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// It reads an attribute.
    Reads(Attribute),
    /// It sets one or takes it away.
    Sets(Attribute),
    /// It asks for the origin validation of the route itself: `roa_check(table)`, or with
    /// `net` and the last AS of `bgp_path`.
    ChecksOrigin,
    /// It asks for that of the route's prefix with another AS.
    ChecksOther,
    /// It asks for that of another prefix.
    ChecksPrefix,
    /// It asks for the verification of a path.
    ChecksPath,
}

/// Call `each` with everything that `body` may do, and the line that it stands on. What it does
/// twice is told twice, but for what a function does that is called again from within a call.
pub fn visit(body: &Block, each: &mut dyn FnMut(Act, u32)) {
    let mut visitor = Visitor {
        each,
        line: 0,
        inside: Vec::new(),
        told: Vec::new(),
    };
    visitor.block(body, &[]);
}

struct Visitor<'a> {
    each: &'a mut dyn FnMut(Act, u32),
    line: u32,
    /// The functions that this is in.
    inside: Vec<Arc<Function>>,
    /// Those that were called since this was in none, all of whose acts have been told with the
    /// line that this is still at, each with what it was given. Functions that call each other
    /// twice would double the work with each of them.
    told: Vec<(Arc<Function>, Vec<Option<Expr>>)>,
}

/// Whether `body` gives the variable `n` another value.
fn assigns(body: &Block, n: u16) -> bool {
    body.iter().any(|s| match &s.does {
        Does::Let(v, _) => *v == n,
        Does::If(_, a, b) => assigns(a, n) || assigns(b, n),
        Does::Case(_, _, blocks, other) => {
            blocks.iter().any(|b| assigns(b, n)) || assigns(other, n)
        }
        Does::For(v, _, b) => *v == n || assigns(b, n),
        _ => false,
    })
}

impl Visitor<'_> {
    fn tell(&mut self, act: Act) {
        (self.each)(act, self.line);
    }

    /// `given` is what the variables are that a function was given and does not change.
    fn block(&mut self, block: &Block, given: &[Option<Expr>]) {
        for Statement { line, does } in block {
            // One of a function counts where it was called.
            if self.inside.is_empty() {
                self.line = *line;
            }
            match does {
                Does::Let(_, e) | Does::Return(e) | Does::Call(e) => self.expr(e, given),
                Does::Set(a, e) => {
                    self.expr(e, given);
                    self.tell(Act::Sets(*a));
                }
                Does::Unset(a) => self.tell(Act::Sets(*a)),
                Does::If(e, a, b) => {
                    self.expr(e, given);
                    self.block(a, given);
                    self.block(b, given);
                }
                Does::Case(e, _, blocks, other) => {
                    self.expr(e, given);
                    for b in blocks {
                        self.block(b, given);
                    }
                    self.block(other, given);
                }
                Does::For(_, e, b) => {
                    self.expr(e, given);
                    self.block(b, given);
                }
                Does::Print(all, _) => {
                    for e in all {
                        self.expr(e, given);
                    }
                }
                Does::Accept | Does::Reject => {}
                Does::Through(f, _) => self.block(&f.body, &[]),
            }
        }
    }

    fn expr(&mut self, e: &Expr, given: &[Option<Expr>]) {
        match e {
            Expr::Is(_) | Expr::Var(_) => {}
            Expr::Get(a) => self.tell(Act::Reads(*a)),
            Expr::Two(_, two)
            | Expr::And(two)
            | Expr::Or(two)
            | Expr::Pair(two)
            | Expr::Ec(_, two) => {
                self.expr(&two.0, given);
                self.expr(&two.1, given);
            }
            Expr::Not(e) | Expr::Defined(e) | Expr::Format(e) | Expr::FromHex(e) => {
                self.expr(e, given);
            }
            Expr::Of(_, e, with) => {
                self.expr(e, given);
                if let Some(with) = with {
                    self.expr(with, given);
                }
            }
            Expr::Lc(three) => {
                for e in &**three {
                    self.expr(e, given);
                }
            }
            Expr::Mask(pieces) => {
                for p in pieces {
                    if let Piece::Value(e) = p {
                        self.expr(e, given);
                    }
                }
            }
            Expr::Call(f, args) => {
                for a in args {
                    self.expr(a, given);
                }
                self.call(f, args, given);
            }
            // What it does is told already.
            Expr::Again(args) => {
                for a in args {
                    self.expr(a, given);
                }
            }
            Expr::Roa(_, None) => self.tell(Act::ChecksOrigin),
            Expr::Roa(_, Some(two)) => {
                let is_net = is_net(known(&two.0, given));
                let is_its_origin = is_origin(known(&two.1, given));
                self.tell(match (is_net, is_its_origin) {
                    (true, true) => Act::ChecksOrigin,
                    (true, false) => Act::ChecksOther,
                    (false, _) => Act::ChecksPrefix,
                });
            }
            Expr::Aspa(_, two) => {
                self.expr(&two.0, given);
                self.expr(&two.1, given);
                self.tell(Act::ChecksPath);
            }
        }
    }

    fn call(&mut self, f: &Arc<Function>, args: &[Expr], given: &[Option<Expr>]) {
        // One that calls another that calls it is told once.
        if self.inside.iter().any(|i| Arc::ptr_eq(i, f)) {
            return;
        }
        let passed = args.iter().enumerate().map(|(i, a)| {
            let n = u16::try_from(i).ok()?;
            // Nothing else makes a difference to anything that is told.
            let a = Some(known(a, given)).filter(|a| is_net(a) || is_origin(a));
            a.filter(|_| !assigns(&f.body, n)).cloned()
        });
        let passed: Vec<Option<Expr>> = passed.collect();
        if self.inside.is_empty() {
            self.told.clear();
        }
        if (self.told.iter()).any(|(t, with)| Arc::ptr_eq(t, f) && *with == passed) {
            return;
        }
        self.told.push((Arc::clone(f), passed.clone()));
        self.inside.push(Arc::clone(f));
        self.block(&f.body, &passed);
        self.inside.pop();
    }
}

/// What `e` is, if it is a variable that a function was given.
fn known<'e>(e: &'e Expr, given: &'e [Option<Expr>]) -> &'e Expr {
    match e {
        Expr::Var(n) => given
            .get(usize::from(*n))
            .and_then(Option::as_ref)
            .unwrap_or(e),
        _ => e,
    }
}

/// Whether `e` is the prefix of the route itself: `net`.
fn is_net(e: &Expr) -> bool {
    *e == Expr::Get(Attribute::Known(Known::Net))
}

/// Whether `e` is the AS that a route originates in: `bgp_path.last`.
fn is_origin(e: &Expr) -> bool {
    let Expr::Of(Method::Last | Method::LastNonaggregated, of, None) = e else {
        return false;
    };
    **of == Expr::Get(Attribute::Known(Known::Path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Lexer, Parser, Symbols};

    fn acts(text: &str) -> Vec<(Act, u32)> {
        let words = Lexer::new("", text.to_owned(), None);
        let mut symbols = Symbols::default();
        // Of the kind that `roa4` is.
        symbols.define("r", crate::Symbol::Table(5));
        let mut p = Parser::new(words, symbols);
        while p.words.word("function").unwrap() {
            p.function().unwrap();
        }
        let filter = p.a_filter().unwrap();
        let mut all = Vec::new();
        visit(&filter.body, &mut |a, line| all.push((a, line)));
        all
    }

    #[test]
    fn what_a_filter_does_is_told_with_its_line() {
        let gw = Attribute::Known(Known::Gw);
        let med = Attribute::Known(Known::Med);
        assert_eq!(
            acts("{\n if gw = 10.0.0.1 then\n bgp_med = 1;\n unset(bgp_med); accept; }"),
            [
                (Act::Reads(gw), 2),
                (Act::Sets(med), 3),
                (Act::Sets(med), 4)
            ]
        );
    }

    #[test]
    fn what_a_function_is_given_is_known() {
        let check = |args: &str| {
            let text = format!(
                "function bad(prefix n; int a) {{ return roa_check(r, n, a) = ROA_INVALID; }}\n\
                 {{ if bad({args}) then reject; accept; }}"
            );
            let is_check = |(a, _): &(Act, u32)| {
                let all = [Act::ChecksOrigin, Act::ChecksOther, Act::ChecksPrefix];
                all.contains(a)
            };
            acts(&text).into_iter().find(is_check).unwrap()
        };
        assert_eq!(check("net, bgp_path.last"), (Act::ChecksOrigin, 2));
        assert_eq!(check("net, 65000"), (Act::ChecksOther, 2));
        assert_eq!(check("10.0.0.0/8, bgp_path.last"), (Act::ChecksPrefix, 2));
        // One that is given another value there is not what it was.
        let text = "function bad(int a) { a = 5; return roa_check(r, net, a) = ROA_VALID; }\n\
                    { if bad(bgp_path.last) then reject; accept; }";
        assert!(acts(text).contains(&(Act::ChecksOther, 2)));
    }

    #[test]
    fn functions_that_call_others_twice_are_told_of_once() {
        // 2^60 calls, were each looked at.
        let mut text =
            "function f0(int a) { return roa_check(r, net, a) = ROA_INVALID; }\n".to_owned();
        for n in 1..=60 {
            let m = n - 1;
            let next = format!("function f{n}(int a) {{ return f{m}(a) || f{m}(a); }}\n");
            text.push_str(&next);
        }
        text += "{\n if f60(bgp_path.last) then reject;\n if f60(65000) then reject; accept; }";
        let all = acts(&text);
        assert!(all.contains(&(Act::ChecksOrigin, 63)) && all.contains(&(Act::ChecksOther, 64)));
        assert!(!all.contains(&(Act::ChecksOther, 63)));
        // One that is given something else within one call is another.
        let text = "function bad(int a) { return roa_check(r, net, a) = ROA_INVALID; }\n\
                    function two() { return bad(bgp_path.last) || bad(65000); }\n\
                    { if two() then reject; accept; }";
        let all = acts(text);
        assert!(all.contains(&(Act::ChecksOrigin, 3)) && all.contains(&(Act::ChecksOther, 3)));
    }
}
