//! What the outcome of a filter depends on, so that it need not run again for a route it
//! must do the same with.

use crate::tree::{Attribute, Block, Does, Expr, Function, Known, Op, Piece};
use crate::value::{Value, kind};
use crate::visit::{Act, visit};

/// What a filter or a function looks at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Uses(u16);

impl Uses {
    /// What the route is to.
    pub const NET: Uses = Uses(1);
    /// Its validation state, of the origin or of the path.
    pub const VALIDITY: Uses = Uses(2);
    /// Who it came from.
    pub const PEER: Uses = Uses(4);
    /// Where the kernel sends packets to its next hop.
    pub const WAY: Uses = Uses(8);
    /// It sets something of the route from what of it is not an attribute: which way it
    /// went does not say what it did.
    pub const CARRIES: Uses = Uses(16);
    /// What a function returns comes from what of the route is not an attribute.
    const RETURNS: Uses = Uses(32);
    /// It sets something of the route.
    pub const SETS: Uses = Uses(64);
    /// It prints.
    pub const PRINTS: Uses = Uses(128);
    /// It has a state of validity that it treats like no other: `ROA_UNKNOWN`, `ROA_VALID` and
    /// `ROA_INVALID`. One that only asks for the last does the same with the other two.
    pub const STATES: [Uses; 3] = [Uses(256), Uses(512), Uses(1024)];
    /// It has paths verified: the ASPA records make a difference.
    pub const PATHS: Uses = Uses(2048);
    /// It may ask for the origin validation of the route with another origin than it came with.
    pub const ORIGINS: Uses = Uses(4096);

    /// What a filter with this body does.
    #[must_use]
    pub fn of(body: &Block) -> Uses {
        let mut all = of(body, false);
        let mut has_path = true;
        visit(body, &mut |act, _| match act {
            Act::Sets(Attribute::Known(Known::Path)) => has_path = false,
            Act::ChecksOrigin if has_path => {}
            Act::ChecksOrigin | Act::ChecksOther | Act::ChecksPrefix => all.add(Uses::ORIGINS),
            Act::ChecksPath => all.add(Uses::PATHS),
            Act::Reads(_) | Act::Sets(_) => {}
        });
        all
    }

    /// Whether it does all of `what`.
    #[must_use]
    pub fn has(self, what: Uses) -> bool {
        self.0 & what.0 == what.0
    }

    fn add(&mut self, what: Uses) {
        self.0 |= what.0;
    }
}

/// What is looked at while going through one body.
struct Walk {
    all: Uses,
    /// Whether a variable may have come from what is not an attribute.
    vars: bool,
}

/// What `body` depends on. `given` says whether what a function is given may be from what
/// of the route is not an attribute, which it has to take as so.
pub(crate) fn of(body: &Block, given: bool) -> Uses {
    // A variable set after it is read in a loop, or before, counts all the same.
    let mut vars = given;
    loop {
        let mut walk = Walk {
            all: Uses::default(),
            vars,
        };
        walk.block(body);
        if walk.vars == vars {
            return walk.all;
        }
        vars = walk.vars;
    }
}

impl Walk {
    fn block(&mut self, block: &Block) {
        for s in block {
            self.statement(&s.does);
        }
    }

    fn statement(&mut self, does: &Does) {
        match does {
            Does::Let(_, e) => {
                let from = self.expr(e);
                self.vars |= from;
            }
            Does::Set(_, e) => {
                self.all.add(Uses::SETS);
                if self.expr(e) {
                    self.all.add(Uses::CARRIES);
                }
            }
            Does::Unset(_) => self.all.add(Uses::SETS),
            Does::If(e, a, b) => {
                self.expr(e);
                self.block(a);
                self.block(b);
            }
            Does::Case(e, _, blocks, other) => {
                self.expr(e);
                for b in blocks {
                    self.block(b);
                }
                self.block(other);
            }
            Does::For(_, e, b) => {
                let from = self.expr(e);
                self.vars |= from;
                self.block(b);
            }
            Does::Return(e) => {
                if self.expr(e) {
                    self.all.add(Uses::RETURNS);
                }
            }
            Does::Accept | Does::Reject => {}
            Does::Through(f, again) => {
                let silent = if *again { Uses::PRINTS.0 } else { 0 };
                self.all.add(Uses(f.uses.0 & !Uses::RETURNS.0 & !silent));
            }
            Does::Print(all, _) => {
                self.all.add(Uses::PRINTS);
                for e in all {
                    self.expr(e);
                }
            }
            Does::Call(e) => {
                self.expr(e);
            }
        }
    }

    /// Whether the value of `e` may be from what of the route is not an attribute.
    fn expr(&mut self, e: &Expr) -> bool {
        match e {
            Expr::Is(_) => false,
            Expr::Var(_) => self.vars,
            Expr::Get(a) => self.attribute(*a),
            Expr::Two(Op::Is | Op::IsNot, two)
                if let (Expr::Roa(_, of), Expr::Is(Value::Enum(kind::ROA, n)))
                | (Expr::Is(Value::Enum(kind::ROA, n)), Expr::Roa(_, of)) = &**two =>
            {
                self.all.add(Uses::VALIDITY);
                self.all.add(Uses::STATES[usize::from(*n).min(2)]);
                if let Some(of) = of {
                    self.expr(&of.0);
                    self.expr(&of.1);
                }
                true
            }
            Expr::Two(_, two)
            | Expr::And(two)
            | Expr::Or(two)
            | Expr::Pair(two)
            | Expr::Ec(_, two) => {
                let a = self.expr(&two.0);
                self.expr(&two.1) || a
            }
            Expr::Not(e) | Expr::Defined(e) | Expr::Format(e) | Expr::FromHex(e) => self.expr(e),
            Expr::Of(_, e, given) => {
                let a = self.expr(e);
                given.as_ref().is_some_and(|g| self.expr(g)) || a
            }
            Expr::Lc(three) => self.each(&**three),
            Expr::Mask(pieces) => pieces.iter().fold(false, |a, p| match p {
                Piece::Step(_) => a,
                Piece::Value(e) => self.expr(e) || a,
            }),
            Expr::Call(f, given) => self.call(f, given),
            Expr::Again(given) => {
                let from = self.each(given);
                self.vars |= from;
                // What it returns may be from there.
                true
            }
            Expr::Roa(_, of) => {
                self.all.add(Uses::VALIDITY);
                self.any_state();
                if let Some(of) = of {
                    self.expr(&of.0);
                    self.expr(&of.1);
                }
                true
            }
            Expr::Aspa(_, two) => {
                self.all.add(Uses::VALIDITY);
                self.any_state();
                self.expr(&two.0);
                self.expr(&two.1);
                true
            }
        }
    }

    /// It may tell any state of validity from any other.
    fn any_state(&mut self) {
        for s in Uses::STATES {
            self.all.add(s);
        }
    }

    /// Every one of `all`, and whether one is from there.
    fn each(&mut self, all: &[Expr]) -> bool {
        let mut from = false;
        for e in all {
            from |= self.expr(e);
        }
        from
    }

    fn call(&mut self, f: &Function, given: &[Expr]) -> bool {
        let from = self.each(given);
        let own = f.uses[usize::from(from)];
        self.all.add(Uses(own.0 & !Uses::RETURNS.0));
        own.has(Uses::RETURNS)
    }

    fn attribute(&mut self, a: Attribute) -> bool {
        let Attribute::Known(k) = a else {
            return false;
        };
        let what = match k {
            Known::Net => Uses::NET,
            Known::Proto | Known::From | Known::Source => Uses::PEER,
            Known::Gw
            | Known::Ifname
            | Known::Ifindex
            | Known::Weight
            | Known::Onlink
            | Known::GwMpls
            | Known::IgpMetric
            | Known::LocalMetric => Uses::WAY,
            _ => return false,
        };
        self.all.add(what);
        // All routes of one UPDATE are from one neighbor.
        what != Uses::PEER
    }
}
