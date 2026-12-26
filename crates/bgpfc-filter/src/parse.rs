//! From words to filters: what a program is made of is looked up and checked here, once.
//!
//! The syntax is that of the manual of BIRD 3, chapter "Filters".

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use bgpfc_wire::prefix::Prefix;

use crate::lexer::{Error, Lexer, Token};
use crate::run::{self, Nothing};
use crate::set::{Pattern, PrefixSet, Set};
use crate::tree::{
    Arm, Attribute, Block, Does, Expr, Filter, Function, Method, Op, Piece, Statement,
};
use crate::uses;
use crate::value::{ENUMS, Net, Step, Type, Value, constant};

/// How deep expressions and statements may be within each other.
const DEEPEST: usize = 200;

/// How many variables a function may have.
const MOST_VARIABLES: u16 = 255;

/// The most ranges that one item of a set may stand for.
const MOST_RANGES: u32 = 0x1_0000;

/// What a name stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Symbol {
    /// `define`.
    Constant(Value),
    /// `function`.
    Function(Arc<Function>),
    /// `filter`.
    Filter(Arc<Filter>),
    /// `attribute`.
    Attribute(Attribute),
    /// A routing table, by the number of what it is of among the names of `NET_...`.
    Table(u8),
    /// A protocol.
    Protocol,
    /// A template.
    Template,
    /// What filters have nothing to do with.
    Other(&'static str),
}

/// The names of a configuration.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Symbols {
    all: HashMap<Arc<str>, Symbol>,
    /// How many attributes of its own it has declared.
    attributes: u16,
}

impl std::fmt::Debug for Symbols {
    /// The names alone, in their order.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut names: Vec<&Arc<str>> = self.all.keys().collect();
        names.sort_unstable();
        f.debug_set().entries(names).finish()
    }
}

impl Symbols {
    /// What `name` stands for.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Symbol> {
        self.all.get(name)
    }

    /// Every name, in no order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Symbol)> {
        self.all.iter().map(|(n, s)| (&**n, s))
    }

    /// Have `name` stand for `symbol`; what it stood for if it did for something.
    pub fn define(&mut self, name: &str, symbol: Symbol) -> Option<Symbol> {
        self.all.insert(name.into(), symbol)
    }
}

/// The kind of an extended community.
#[derive(Clone, Copy)]
enum Kind {
    /// By the number that the first two octets have.
    Of(u16),
    /// `generic`.
    Generic,
}

impl Kind {
    fn number(self) -> Option<u16> {
        match self {
            Kind::Of(n) => Some(n),
            Kind::Generic => None,
        }
    }
}

/// A number in the parentheses of a set, or a range of them; `None` is `*`.
type Part = Option<(Value, Option<u32>)>;

/// The type of what an item of a set stands for, and the ranges of it.
type Item = (Type, Vec<(u128, u128)>);

/// An expression and the type of its value.
type Typed = (Expr, Type);

/// The function or filter that is being read.
#[derive(Debug, Default)]
struct Frame {
    /// The variables that may be used here, the last of a name counts.
    vars: Vec<(String, u16, Type)>,
    /// How many places are in use, and how many ever were.
    used: u16,
    most: u16,
    /// Of a function: its name, what it takes, and what it returns, once known.
    function: Option<(String, Vec<Type>, Type)>,
}

/// Reads a configuration.
#[derive(Debug)]
pub struct Parser<'a> {
    /// Its words.
    pub words: Lexer<'a>,
    /// What names stand for.
    pub symbols: Symbols,
    frame: Frame,
    depth: usize,
}

/// The outcome of reading something.
pub type Read<T> = Result<T, Error>;

impl<'a> Parser<'a> {
    /// A reader of `words`, with names that are there already.
    #[must_use]
    pub fn new(words: Lexer<'a>, symbols: Symbols) -> Parser<'a> {
        Parser {
            words,
            symbols,
            frame: Frame::default(),
            depth: 0,
        }
    }

    /// An error at the word last taken.
    #[must_use]
    pub fn wrong(&self, message: impl Into<String>) -> Error {
        self.words.wrong(message)
    }

    /// The name that comes next, which may be any word.
    ///
    /// # Errors
    /// It is no name.
    pub fn name(&mut self) -> Read<String> {
        match self.words.peek()? {
            Token::Word(w) | Token::Name(w) => {
                let w = w.clone();
                self.words.take()?;
                Ok(w)
            }
            _ => Err(self.words.unexpected("a name")?),
        }
    }

    /// Have `name` stand for `symbol`, which it must not do twice.
    ///
    /// # Errors
    /// It stands for something already.
    pub fn define(&mut self, name: &str, symbol: Symbol) -> Read<()> {
        if self.symbols.get(name).is_some() {
            return Err(self.wrong(format!("Symbol '{name}' already defined")));
        }
        self.symbols.define(name, symbol);
        Ok(())
    }

    /// The value of a constant expression: a literal, a name, or a term in parentheses.
    ///
    /// # Errors
    /// It is none.
    pub fn value(&mut self) -> Read<Value> {
        let simple = match self.words.peek()? {
            Token::Number(n) => Some(Value::Int(*n)),
            Token::Text(t) => Some(Value::Text(t.as_str().into())),
            Token::Bytes(b) => Some(Value::Bytes(b.as_slice().into())),
            _ => None,
        };
        if let Some(v) = simple {
            self.words.take()?;
            return Ok(v);
        }
        if let Token::Ip4(_) | Token::Ip6(_) | Token::Rd(_) = self.words.peek()? {
            return self.literal();
        }
        if self.words.sign("(")? {
            let v = self.constant_term()?;
            self.words.expect(")")?;
            return Ok(v);
        }
        if let Token::Word(w) | Token::Name(w) = self.words.peek()? {
            if let Some(Symbol::Constant(v)) = self.symbols.get(w) {
                let v = v.clone();
                self.words.take()?;
                return Ok(v);
            }
            if w == "from_hex" {
                return self.constant_term();
            }
        }
        Err(self.words.unexpected("")?)
    }

    /// A route distinguisher with a prefix or an address, which is one with all of its bits.
    ///
    /// # Errors
    /// It is none.
    pub fn host(&mut self) -> Read<Net> {
        let Token::Rd(rd) = *self.words.peek()? else {
            return Err(self.words.unexpected("VPN_RD")?);
        };
        self.words.take()?;
        match self.literal()? {
            Value::Net(Net::Ip(p)) => Ok(Net::Vpn(rd, p)),
            Value::Ip(a) => Ok(Net::Vpn(rd, Prefix::host(a))),
            _ => Err(self.wrong("Prefix expected")),
        }
    }

    /// The number of a constant expression.
    ///
    /// # Errors
    /// It has none.
    pub fn number(&mut self) -> Read<u32> {
        match self.value()? {
            Value::Int(n) => Ok(n),
            _ => Err(self.wrong("Number constant expected")),
        }
    }

    /// The text of a constant expression.
    ///
    /// # Errors
    /// It is none.
    pub fn text(&mut self) -> Read<Arc<str>> {
        match self.value()? {
            Value::Text(t) => Ok(t),
            _ => Err(self.wrong("String constant expected")),
        }
    }

    /// The value of a term that can be worked out here and now.
    ///
    /// # Errors
    /// It cannot.
    pub fn constant_term(&mut self) -> Read<Value> {
        let (e, _) = self.term()?;
        self.work_out(&e)
    }

    fn work_out(&self, e: &Expr) -> Read<Value> {
        if let Expr::Is(v) = e {
            return Ok(v.clone());
        }
        run::evaluate(e, &mut Nothing).map_err(|m| self.wrong(m))
    }

    /// `define name = term;`, after its first word.
    ///
    /// # Errors
    /// What is wrong with it.
    pub fn definition(&mut self) -> Read<()> {
        let name = self.name()?;
        self.words.expect("=")?;
        let value = self.constant_term()?;
        self.define(&name, Symbol::Constant(value))?;
        self.words.expect(";")
    }

    /// `attribute type name;` or `attribute bgp number type name;`, after its first word.
    ///
    /// # Errors
    /// What is wrong with it.
    pub fn attribute(&mut self) -> Read<()> {
        let attribute = if self.words.word("bgp")? {
            let code = self.number()?;
            let code = u8::try_from(code).ok().filter(|c| *c > 0);
            let code = code
                .ok_or_else(|| self.wrong("Invalid attribute number. (Given is not in 1-255.)"))?;
            if self.kind()? != Type::Bytes {
                return Err(self.wrong(format!("Attribute {code} type must be bytestring")));
            }
            Attribute::Bgp(code)
        } else {
            let of = self.kind()?;
            if matches!(of, Type::Mask | Type::PrefixSet | Type::Net) {
                return Err(self.wrong(format!("Attributes can not have the type {of}")));
            }
            let number = self.symbols.attributes;
            self.symbols.attributes += 1;
            Attribute::Own(number, of)
        };
        let name = self.name()?;
        self.define(&name, Symbol::Attribute(attribute))?;
        self.words.expect(";")
    }

    /// The type that comes next, if one does.
    fn maybe_kind(&mut self) -> Read<Option<Type>> {
        let Token::Word(w) = self.words.peek()? else {
            return Ok(None);
        };
        let w = w.clone();
        let of = match w.as_str() {
            "int" => Type::Int,
            "bool" => Type::Bool,
            "ip" => Type::Ip,
            "rd" => Type::Rd,
            "mac" => Type::Mac,
            "prefix" => Type::Net,
            "pair" => Type::Pair,
            "quad" => Type::Quad,
            "ec" => Type::Ec,
            "lc" => Type::Lc,
            "string" => Type::Text,
            "bytestring" => Type::Bytes,
            "bgpmask" => Type::Mask,
            "bgppath" => Type::Path,
            "clist" => Type::Clist,
            "eclist" => Type::Eclist,
            "lclist" => Type::Lclist,
            "enum" => Type::Enum(0),
            _ => return Ok(None),
        };
        // What the configuration has called so is no type.
        if self.symbols.get(&w).is_some() || self.is_variable(&w) {
            return Ok(None);
        }
        self.words.take()?;
        if of == Type::Enum(0) {
            let name = format!("enum {}", self.name()?);
            let kind = ENUMS.iter().find(|e| e.1 == name);
            let kind = kind.ok_or_else(|| self.wrong(format!("no such type: {name}")))?;
            let of = Type::Enum(kind.0);
            let is_set = self.words.word("set")?;
            return Ok(Some(if is_set { Type::Set } else { of }));
        }
        if !self.words.word("set")? {
            return Ok(Some(of));
        }
        match of {
            Type::Int
            | Type::Pair
            | Type::Quad
            | Type::Ec
            | Type::Lc
            | Type::Rd
            | Type::Ip
            | Type::Mac => Ok(Some(Type::Set)),
            Type::Net => Ok(Some(Type::PrefixSet)),
            _ => Err(self.wrong("You can't create sets of this type.")),
        }
    }

    fn kind(&mut self) -> Read<Type> {
        match self.maybe_kind()? {
            Some(of) => Ok(of),
            None => Err(self.words.unexpected("a type")?),
        }
    }

    /// `function name(...) { ... }`, after its first word.
    ///
    /// # Errors
    /// What is wrong with it.
    pub fn function(&mut self) -> Read<()> {
        let name = self.name()?;
        if self.symbols.get(&name).is_some() {
            return Err(self.wrong(format!("Symbol '{name}' already defined")));
        }
        self.frame = Frame::default();
        self.words.expect("(")?;
        let mut takes = Vec::new();
        if !self.words.sign(")")? {
            loop {
                let of = self.kind()?;
                let arg = self.name()?;
                self.variable(arg, of)?;
                takes.push(of);
                if self.words.sign(")")? {
                    break;
                }
                self.words.expect(";")?;
            }
        }
        let gives = if self.words.sign("->")? {
            self.kind()?
        } else {
            Type::Void
        };
        self.frame.function = Some((name.clone(), takes.clone(), gives));
        let body = self.body()?;
        let frame = std::mem::take(&mut self.frame);
        let function = Function {
            uses: [uses::of(&body, false), uses::of(&body, true)],
            name: name.as_str().into(),
            takes,
            gives: frame.function.map_or(Type::Void, |f| f.2),
            slots: frame.most,
            body,
        };
        self.define(&name, Symbol::Function(Arc::new(function)))
    }

    /// `filter name { ... }`, after its first word.
    ///
    /// # Errors
    /// What is wrong with it.
    pub fn filter(&mut self) -> Read<()> {
        let name = self.name()?;
        if self.symbols.get(&name).is_some() {
            return Err(self.wrong(format!("Symbol '{name}' already defined")));
        }
        let filter = self.block_filter(Some(name.as_str().into()))?;
        self.define(&name, Symbol::Filter(Arc::new(filter)))
    }

    /// The name of a filter, or one that stands here: `{ ... }`.
    ///
    /// # Errors
    /// It is none.
    pub fn a_filter(&mut self) -> Read<Arc<Filter>> {
        if let Token::Word(w) | Token::Name(w) = self.words.peek()? {
            match self.symbols.get(w) {
                Some(Symbol::Filter(f)) => {
                    let f = Arc::clone(f);
                    self.words.take()?;
                    return Ok(f);
                }
                Some(_) => {
                    let w = w.clone();
                    self.words.take()?;
                    return Err(self.wrong(format!("'{w}' is no filter")));
                }
                None if !starts_type(w) => {
                    let text = format!("syntax error, unexpected {w}: no such filter");
                    self.words.take()?;
                    return Err(self.wrong(text));
                }
                None => {}
            }
        }
        self.block_filter(None).map(Arc::new)
    }

    fn block_filter(&mut self, name: Option<Arc<str>>) -> Read<Filter> {
        self.frame = Frame::default();
        let body = self.body()?;
        Ok(self.made(name, body))
    }

    fn made(&mut self, name: Option<Arc<str>>, body: Block) -> Filter {
        let frame = std::mem::take(&mut self.frame);
        Filter {
            uses: uses::Uses::of(&body),
            name,
            slots: frame.most,
            body,
        }
    }

    /// Statements up to `}` that say what a route of our own is like, as a filter that
    /// accepts it with that.
    ///
    /// # Errors
    /// What is wrong with them.
    pub fn settings(&mut self) -> Read<Arc<Filter>> {
        self.frame = Frame::default();
        let mut body = self.block()?;
        let line = self.words.last().line;
        body.push(Statement {
            line,
            does: Does::Accept,
        });
        Ok(Arc::new(self.made(None, body)))
    }

    /// The term after `where`, as a filter that accepts what it holds for.
    ///
    /// # Errors
    /// What is wrong with it.
    pub fn condition(&mut self) -> Read<Arc<Filter>> {
        self.frame = Frame::default();
        let (e, of) = self.term()?;
        self.is_a(Type::Bool, of, "the condition")?;
        let line = self.words.last().line;
        let one = |does| vec![Statement { line, does }];
        let body = one(Does::If(e, one(Does::Accept), one(Does::Reject)));
        Ok(Arc::new(self.made(None, body)))
    }

    /// `type name; ... { ... }`: the old way to have variables, and the statements.
    fn body(&mut self) -> Read<Block> {
        while let Some(of) = self.maybe_kind()? {
            let name = self.name()?;
            self.variable(name, of)?;
            self.words.expect(";")?;
        }
        self.words.expect("{")?;
        self.block()
    }

    fn variable(&mut self, name: String, of: Type) -> Read<u16> {
        let at = self.frame.used;
        if at >= MOST_VARIABLES {
            return Err(self.wrong("Too many variables, at most 255 allowed"));
        }
        self.frame.used += 1;
        self.frame.most = self.frame.most.max(self.frame.used);
        self.frame.vars.push((name, at, of));
        Ok(at)
    }

    /// Do `read` one deeper.
    fn deeper<T>(&mut self, read: impl FnOnce(&mut Self) -> Read<T>) -> Read<T> {
        if self.depth >= DEEPEST {
            return Err(self.wrong("Too deep"));
        }
        self.depth += 1;
        let read = read(self);
        self.depth -= 1;
        read
    }

    /// Statements up to `}`, whose variables end there.
    fn block(&mut self) -> Read<Block> {
        let (vars, used) = (self.frame.vars.len(), self.frame.used);
        let mut all = Vec::new();
        while !self.words.sign("}")? {
            if let Some(of) = self.maybe_kind()? {
                all.push(self.declaration(of, vars)?);
            } else {
                self.command(&mut all)?;
            }
        }
        self.frame.vars.truncate(vars);
        self.frame.used = used;
        Ok(all)
    }

    /// `type name;` or `type name = term;`, after the type.
    fn declaration(&mut self, of: Type, outside: usize) -> Read<Statement> {
        let name = self.name()?;
        let line = self.words.last().line;
        let here = self.frame.vars.get(outside..).unwrap_or_default();
        if here.iter().any(|v| v.0 == name) {
            return Err(self.wrong(format!("Symbol '{name}' already defined")));
        }
        let value = if self.words.sign("=")? {
            let given = self.term()?;
            self.fit(of, given, &name)?
        } else {
            Expr::Is(Value::empty(of))
        };
        let at = self.variable(name, of)?;
        self.words.expect(";")?;
        Ok(Statement {
            line,
            does: Does::Let(at, value),
        })
    }

    /// Whether what has the type `given` may be where a `wanted` is.
    fn is_a(&self, wanted: Type, given: Type, place: &str) -> Read<()> {
        let fits = wanted == given
            // Known when it runs.
            || given == Type::Void
            || wanted == Type::Void
            || (wanted, given) == (Type::Quad, Type::Ip);
        if fits {
            return Ok(());
        }
        Err(self.wrong(format!("{place} must be {wanted}, got {given}")))
    }

    /// `e` as what is `wanted`: `[ ]` is an empty set of either kind.
    fn fit(&self, wanted: Type, e: Typed, place: &str) -> Read<Expr> {
        if wanted == Type::PrefixSet && is_empty_set(&e.0) {
            return Ok(Expr::Is(Value::PrefixSet(Arc::new(PrefixSet::empty()))));
        }
        self.is_a(wanted, e.1, place)?;
        Ok(e.0)
    }

    /// One command, whose own variables are those of the block around it.
    fn command_block(&mut self) -> Read<Block> {
        let mut all = Vec::new();
        self.deeper(|p| p.command(&mut all))?;
        Ok(all)
    }

    fn command(&mut self, all: &mut Block) -> Read<()> {
        if self.words.sign("{")? {
            let block = self.deeper(Self::block)?;
            all.extend(block);
            return Ok(());
        }
        // A name of the configuration is no word of the language.
        let word = match self.words.peek()? {
            Token::Word(w) => w.clone(),
            Token::Name(_) => String::new(),
            _ => return Err(self.words.unexpected("")?),
        };
        let is_name = self.symbols.get(&word).is_some() || self.is_variable(&word);
        let word = if is_name { String::new() } else { word };
        let line = |p: &Self| p.words.last().line;
        let mut push = |line, does| all.push(Statement { line, does });
        match word.as_str() {
            "if" => {
                self.words.take()?;
                let at = line(self);
                let (e, of) = self.term()?;
                self.is_a(Type::Bool, of, "Argument 1 of CONDITION")?;
                self.keyword("then")?;
                let then = self.command_block()?;
                let other = if self.words.word("else")? {
                    self.command_block()?
                } else {
                    Vec::new()
                };
                push(at, Does::If(e, then, other));
            }
            "case" => {
                self.words.take()?;
                let at = line(self);
                let does = self.case()?;
                push(at, does);
            }
            "for" => {
                self.words.take()?;
                let at = line(self);
                let does = self.for_loop()?;
                push(at, does);
            }
            "accept" | "reject" | "error" | "print" | "printn" => {
                self.words.take()?;
                let at = line(self);
                let said = self.list(";")?;
                let ends = word != "printn";
                if !said.is_empty() || word.starts_with("print") {
                    let said = said.into_iter().map(|s| s.0).collect();
                    push(at, Does::Print(said, ends));
                }
                match word.as_str() {
                    "accept" => push(at, Does::Accept),
                    "reject" | "error" => push(at, Does::Reject),
                    _ => {}
                }
            }
            "return" => {
                self.words.take()?;
                let at = line(self);
                let e = self.returned()?;
                push(at, Does::Return(e));
            }
            "unset" => {
                self.words.take()?;
                let at = line(self);
                self.words.expect("(")?;
                let name = self.name()?;
                let a = self.attribute_of(&name);
                let a = a.ok_or_else(|| self.wrong(format!("Can't unset {name}")))?;
                if !a.is_writable() {
                    return Err(self.wrong(format!("Attribute {name} is read-only")));
                }
                self.words.expect(")")?;
                self.words.expect(";")?;
                push(at, Does::Unset(a));
            }
            _ => {
                let does = self.setting()?;
                push(line(self), does);
            }
        }
        Ok(())
    }

    fn keyword(&mut self, word: &str) -> Read<()> {
        if self.words.word(word)? {
            return Ok(());
        }
        Err(self.words.unexpected(&word.to_uppercase())?)
    }

    fn returned(&mut self) -> Read<Expr> {
        let (e, of) = self.term()?;
        self.words.expect(";")?;
        let Some((name, _, gives)) = &mut self.frame.function else {
            return Err(
                self.wrong("Can't return from a non-function, use accept or reject instead.")
            );
        };
        if *gives == Type::Void {
            *gives = of;
        } else if *gives != of && of != Type::Void {
            let text = format!("Can't return type {of} from function {name}, expected {gives}");
            return Err(self.wrong(text));
        }
        Ok(e)
    }

    /// `name = term;`, `name.method;` or `name(...);`.
    fn setting(&mut self) -> Read<Does> {
        let name = self.name()?;
        if matches!(self.words.peek()?, Token::Sign("(")) {
            let (e, _) = self.named(&name)?;
            self.words.expect(";")?;
            return Ok(Does::Call(e));
        }
        let (getter, of) = self.named(&name)?;
        let value = if self.words.sign("=")? {
            let given = self.term()?;
            self.fit(of, given, &name)?
        } else if self.words.sign(".")? {
            let (e, given) = self.method((getter.clone(), of))?;
            self.is_a(of, given, &name)?;
            e
        } else {
            return Err(self.words.unexpected("")?);
        };
        self.words.expect(";")?;
        match getter {
            Expr::Var(at) => Ok(Does::Let(at, value)),
            Expr::Get(a) if !a.is_writable() => {
                Err(self.wrong("This static attribute is read-only."))
            }
            Expr::Get(a) if a.of() == Type::Opaque => {
                Err(self.wrong("Setting opaque attribute is not allowed"))
            }
            Expr::Get(a) => Ok(Does::Set(a, value)),
            _ => Err(self.wrong(format!("Constant {name} is read-only"))),
        }
    }

    fn for_loop(&mut self) -> Read<Does> {
        let Some(of) = self.maybe_kind()? else {
            self.words.take()?;
            return Err(self.wrong("Use of a pre-defined variable in for loop is not allowed"));
        };
        let name = self.name()?;
        self.keyword("in")?;
        let (list, given) = self.term()?;
        let item = match given {
            Type::Path => Type::Int,
            Type::Clist => Type::Pair,
            Type::Eclist => Type::Ec,
            Type::Lclist => Type::Lc,
            _ => {
                return Err(self.wrong(format!(
                    "Type {given} is not iterable, can't be used in FOR"
                )));
            }
        };
        if item != of {
            let text = format!("Loop variable '{name}' in FOR must be of type {item}, got {of}");
            return Err(self.wrong(text));
        }
        self.keyword("do")?;
        let (vars, used) = (self.frame.vars.len(), self.frame.used);
        let at = self.variable(name, of)?;
        let body = self.command_block()?;
        self.frame.vars.truncate(vars);
        self.frame.used = used;
        Ok(Does::For(at, list, body))
    }

    fn case(&mut self) -> Read<Does> {
        let (e, _) = self.term()?;
        self.words.expect("{")?;
        let (mut arms, mut blocks, mut other) = (Vec::<Arm>::new(), Vec::new(), Vec::new());
        while !self.words.sign("}")? {
            if matches!(self.words.peek()?, Token::ElseColon) {
                self.words.take()?;
                other = self.command_block()?;
                continue;
            }
            loop {
                let (of, ranges) = self.set_item()?;
                arms.extend(ranges.into_iter().map(|(from, to)| Arm {
                    of,
                    from,
                    to,
                    block: blocks.len(),
                }));
                if !self.words.sign(",")? {
                    break;
                }
            }
            self.words.expect(":")?;
            blocks.push(self.command_block()?);
        }
        // Which block it is stands here already: the first that fits.
        if let Expr::Is(v) = &e {
            let fits =
                |a: &&Arm| v.of() == a.of && v.key().is_some_and(|k| (a.from..=a.to).contains(&k));
            let block = arms
                .iter()
                .find(fits)
                .map_or(other, |a| blocks.swap_remove(a.block));
            return Ok(Does::If(Expr::Is(Value::Bool(true)), block, Vec::new()));
        }
        arms.sort_by_key(|a| a.from);
        if arms.windows(2).any(|w| w[1].from <= w[0].to) {
            return Err(self.wrong("Overlaping intervals in switch cases not allowed"));
        }
        Ok(Does::Case(e, arms, blocks, other))
    }

    /// Terms with commas between, up to `end`.
    fn list(&mut self, end: &str) -> Read<Vec<Typed>> {
        let mut all = Vec::new();
        if self.words.sign(end)? {
            return Ok(all);
        }
        loop {
            all.push(self.term()?);
            if self.words.sign(end)? {
                return Ok(all);
            }
            self.words.expect(",")?;
        }
    }

    /// Read a term.
    ///
    /// # Errors
    /// What is wrong with it.
    pub fn term(&mut self) -> Read<Typed> {
        self.deeper(|p| {
            let mut a = p.comparison()?;
            loop {
                let and = p.words.sign("&&")?;
                if !and && !p.words.sign("||")? {
                    return Ok(a);
                }
                let b = p.comparison()?;
                let name = if and { "AND" } else { "OR" };
                p.is_a(Type::Bool, a.1, &format!("Argument 1 of {name}"))?;
                p.is_a(Type::Bool, b.1, &format!("Argument 2 of {name}"))?;
                let two = Box::new((a.0, b.0));
                a = (if and { Expr::And(two) } else { Expr::Or(two) }, Type::Bool);
            }
        })
    }

    fn comparison(&mut self) -> Read<Typed> {
        let mut a = self.bits()?;
        let ops = [
            ("=", Op::Is),
            ("!=", Op::IsNot),
            ("<=", Op::NotMore),
            (">=", Op::NotLess),
            ("<", Op::Less),
            (">", Op::More),
            ("~", Op::In),
            ("!~", Op::NotIn),
        ];
        for (sign, op) in ops {
            if self.words.sign(sign)? {
                let mut b = self.bits()?;
                let of = Type::PrefixSet;
                if b.1 == of && is_empty_set(&a.0) {
                    a = (self.fit(of, a, "")?, of);
                } else if a.1 == of && is_empty_set(&b.0) {
                    b = (self.fit(of, b, "")?, of);
                }
                return Ok((self.two(op, a.0, b.0)?, Type::Bool));
            }
        }
        Ok(a)
    }

    /// Two constants make one.
    fn two(&self, op: Op, a: Expr, b: Expr) -> Read<Expr> {
        let is_constant = matches!((&a, &b), (Expr::Is(_), Expr::Is(_)));
        let e = Expr::Two(op, Box::new((a, b)));
        if is_constant {
            return Ok(Expr::Is(self.work_out(&e)?));
        }
        Ok(e)
    }

    fn numbers(&self, op: Op, a: Typed, b: Typed) -> Read<Typed> {
        self.is_a(Type::Int, a.1, "Argument 1 of the operator")?;
        self.is_a(Type::Int, b.1, "Argument 2 of the operator")?;
        Ok((self.two(op, a.0, b.0)?, Type::Int))
    }

    fn bits(&mut self) -> Read<Typed> {
        let mut a = self.sum()?;
        loop {
            let op = if self.words.sign("&")? {
                Op::BitAnd
            } else if self.words.sign("|")? {
                Op::BitOr
            } else {
                return Ok(a);
            };
            let b = self.sum()?;
            a = self.numbers(op, a, b)?;
        }
    }

    fn sum(&mut self) -> Read<Typed> {
        let mut a = self.product()?;
        loop {
            if self.words.sign("++")? {
                let b = self.product()?;
                a = self.applied("append", a, Some(b))?;
                continue;
            }
            let op = if self.words.sign("+")? {
                Op::Add
            } else if self.words.sign("-")? {
                Op::Subtract
            } else {
                return Ok(a);
            };
            let b = self.product()?;
            a = self.numbers(op, a, b)?;
        }
    }

    fn product(&mut self) -> Read<Typed> {
        let mut a = self.single()?;
        loop {
            let op = if self.words.sign("*")? {
                Op::Multiply
            } else if self.words.sign("/")? {
                Op::Divide
            } else {
                return Ok(a);
            };
            let b = self.single()?;
            a = self.numbers(op, a, b)?;
        }
    }

    fn single(&mut self) -> Read<Typed> {
        if self.words.sign("!")? {
            let (e, of) = self.deeper(Self::single)?;
            self.is_a(Type::Bool, of, "Argument 1 of NOT")?;
            return Ok((Expr::Not(Box::new(e)), Type::Bool));
        }
        let mut e = self.primary()?;
        while self.words.sign(".")? {
            e = self.method(e)?;
        }
        Ok(e)
    }

    /// What a literal stands for: a number, an address, a prefix or what there is of them.
    fn literal(&mut self) -> Read<Value> {
        let rd = match self.words.peek()? {
            Token::Rd(rd) => Some(*rd),
            _ => None,
        };
        if let Some(rd) = rd {
            self.words.take()?;
            if !matches!(self.words.peek()?, Token::Ip4(_) | Token::Ip6(_)) {
                return Ok(Value::Rd(rd));
            }
            return match self.literal()? {
                Value::Net(Net::Ip(p)) => Ok(Value::Net(Net::Vpn(rd, p))),
                _ => Err(self.wrong("Prefix expected")),
            };
        }
        let address = match self.words.take()? {
            Token::Ip4(a) => IpAddr::V4(a),
            Token::Ip6(a) => IpAddr::V6(a),
            _ => return Err(self.wrong("Address expected")),
        };
        if !matches!(self.words.peek()?, Token::Sign("/"))
            || !matches!(self.words.peek_at(1)?, Token::Number(_))
        {
            return Ok(Value::Ip(address));
        }
        let prefix = self.prefix(address)?;
        if !address.is_ipv4()
            && matches!(self.words.peek()?, Token::Word(w) if w == "from")
            && matches!(self.words.peek_at(1)?, Token::Ip6(_))
        {
            self.words.take()?;
            return match self.literal()? {
                Value::Net(Net::Ip(from)) => Ok(Value::Net(Net::Sadr(prefix, from))),
                _ => Err(self.wrong("Prefix expected")),
            };
        }
        if !self.words.word("max")? {
            return Ok(Value::Net(Net::Ip(prefix)));
        }
        let host = if address.is_ipv4() { 32 } else { 128 };
        let max = u8::try_from(self.number()?).ok();
        let max = max.filter(|m| *m <= host && *m >= prefix.prefix_len());
        let max = max.ok_or_else(|| {
            self.wrong(format!(
                "Invalid max prefix length, must be {}-{host}",
                prefix.prefix_len()
            ))
        })?;
        self.keyword("as")?;
        Ok(Value::Net(Net::Roa(prefix, max, self.number()?)))
    }

    /// `/len` after `address`.
    fn prefix(&mut self, address: IpAddr) -> Read<Prefix> {
        self.words.expect("/")?;
        let Token::Number(n) = self.words.take()? else {
            return Err(self.wrong("Prefix length expected"));
        };
        let host = if address.is_ipv4() { 32 } else { 128 };
        let len = u8::try_from(n).ok().filter(|l| *l <= host);
        let len = len.ok_or_else(|| self.wrong(format!("Invalid prefix length {n}")))?;
        let p = Prefix::new(address, len);
        let p = p.ok_or_else(|| self.wrong(format!("Invalid prefix length {n}")))?;
        if p.addr() != address {
            let text = format!(
                "Invalid IPv{} prefix {address}/{len}, maybe you wanted {p}",
                if address.is_ipv4() { 4 } else { 6 }
            );
            return Err(self.wrong(text));
        }
        Ok(p)
    }

    fn primary(&mut self) -> Read<Typed> {
        let is = |v: Value| {
            let of = v.of();
            (Expr::Is(v), of)
        };
        match self.words.peek()?.clone() {
            Token::Number(n) => {
                self.words.take()?;
                Ok(is(Value::Int(n)))
            }
            Token::Ip4(_) | Token::Ip6(_) | Token::Rd(_) => Ok(is(self.literal()?)),
            Token::Mac(m) => {
                self.words.take()?;
                Ok(is(Value::Mac(m)))
            }
            Token::Text(t) => {
                self.words.take()?;
                Ok(is(Value::Text(t.into())))
            }
            Token::Bytes(b) => {
                self.words.take()?;
                Ok(is(Value::Bytes(b.into())))
            }
            Token::Sign("(") => {
                self.words.take()?;
                self.parenthesis()
            }
            Token::Sign("[") => {
                self.words.take()?;
                self.set().map(is)
            }
            Token::Sign("[=") => {
                self.words.take()?;
                self.mask()
            }
            Token::Sign(sign @ ("+" | "-")) => self.nothing_in_it(sign).map(is),
            Token::Word(w) | Token::Name(w) => {
                self.words.take()?;
                self.named(&w)
            }
            _ => Err(self.words.unexpected("")?),
        }
    }

    /// `+empty+`, `-empty-` and so on: lists with nothing in them.
    fn nothing_in_it(&mut self, sign: &str) -> Read<Value> {
        let mut signs = 0;
        while self.words.sign(sign)? {
            signs += 1;
        }
        self.keyword("empty")?;
        for _ in 0..signs {
            self.words.expect(sign)?;
        }
        Ok(Value::empty(match (sign, signs) {
            ("+", 1) => Type::Path,
            ("-", 1) => Type::Clist,
            ("-", 2) => Type::Eclist,
            ("-", 3) => Type::Lclist,
            _ => return Err(self.wrong("syntax error")),
        }))
    }

    fn is_variable(&self, name: &str) -> bool {
        self.frame.vars.iter().any(|v| v.0 == name)
    }

    fn attribute_of(&self, name: &str) -> Option<Attribute> {
        match self.symbols.get(name) {
            Some(Symbol::Attribute(a)) => Some(*a),
            Some(_) => None,
            None => Attribute::named(name),
        }
    }

    /// What `name`, just taken, stands for in an expression.
    fn named(&mut self, name: &str) -> Read<Typed> {
        if let Some((_, at, of)) = self.frame.vars.iter().rev().find(|v| v.0 == name) {
            return Ok((Expr::Var(*at), *of));
        }
        match self.symbols.get(name) {
            Some(Symbol::Constant(v)) => return Ok((Expr::Is(v.clone()), v.of())),
            Some(Symbol::Attribute(a)) => return Ok((Expr::Get(*a), a.of())),
            Some(Symbol::Function(f)) if *self.words.peek()? == Token::Sign("(") => {
                let f = Arc::clone(f);
                let given = self.arguments(name, &f.takes)?;
                let returns = f.gives;
                return Ok((Expr::Call(f, given), returns));
            }
            Some(_) => {
                self.words.take()?;
                return Err(self.wrong("Variable name or attribute name required"));
            }
            None => {}
        }
        if let Some((own, takes, gives)) = &self.frame.function
            && own == name
        {
            let (takes, returns) = (takes.clone(), *gives);
            let given = self.arguments(name, &takes)?;
            return Ok((Expr::Again(given), returns));
        }
        if let Some(a) = Attribute::named(name) {
            return Ok((Expr::Get(a), a.of()));
        }
        if let Some(v) = constant(name) {
            let of = v.of();
            return Ok((Expr::Is(v), of));
        }
        self.built_in(name)
    }

    fn arguments(&mut self, name: &str, takes: &[Type]) -> Read<Vec<Expr>> {
        self.words.expect("(")?;
        let given = self.list(")")?;
        if given.len() != takes.len() {
            return Err(self.wrong(format!(
                "Function '{name}' expects {} arguments, got {} arguments",
                takes.len(),
                given.len()
            )));
        }
        let given = takes.iter().zip(given).enumerate();
        given
            .map(|(i, (wanted, e))| {
                self.fit(*wanted, e, &format!("Argument {} of '{name}'", i + 1))
            })
            .collect()
    }

    fn built_in(&mut self, name: &str) -> Read<Typed> {
        match name {
            "true" | "yes" | "on" => return Ok((Expr::Is(Value::Bool(true)), Type::Bool)),
            "false" | "no" | "off" => return Ok((Expr::Is(Value::Bool(false)), Type::Bool)),
            "defined" | "format" | "from_hex" => {
                self.words.expect("(")?;
                let (e, _) = self.term()?;
                self.words.expect(")")?;
                let e = Box::new(e);
                return Ok(match name {
                    "defined" => (Expr::Defined(e), Type::Bool),
                    "format" => (Expr::Format(e), Type::Text),
                    _ => (Expr::FromHex(e), Type::Bytes),
                });
            }
            "prepend" | "append" | "add" | "delete" | "filter" => {
                self.words.expect("(")?;
                let a = self.term()?;
                self.words.expect(",")?;
                let b = self.term()?;
                self.words.expect(")")?;
                return self.applied(name, a, Some(b));
            }
            "roa_check" => {
                self.words.expect("(")?;
                let table = self.table(&[5, 6])?;
                let of = if self.words.sign(",")? {
                    let net = self.term()?;
                    self.is_a(Type::Net, net.1, "Argument 1 of ROA_CHECK")?;
                    self.words.expect(",")?;
                    let asn = self.term()?;
                    self.is_a(Type::Int, asn.1, "Argument 2 of ROA_CHECK")?;
                    Some(Box::new((net.0, asn.0)))
                } else {
                    None
                };
                self.words.expect(")")?;
                return Ok((Expr::Roa(table, of), Type::Enum(crate::value::kind::ROA)));
            }
            "aspa_check" => {
                self.words.expect("(")?;
                let table = self.table(&[12])?;
                self.words.expect(",")?;
                let path = self.term()?;
                self.is_a(Type::Path, path.1, "Argument 1 of ASPA_CHECK")?;
                self.words.expect(",")?;
                let up = self.term()?;
                self.is_a(Type::Bool, up.1, "Argument 2 of ASPA_CHECK")?;
                self.words.expect(")")?;
                let of = Type::Enum(crate::value::kind::ASPA);
                return Ok((Expr::Aspa(table, Box::new((path.0, up.0))), of));
            }
            "aspa_check_upstream" | "aspa_check_downstream" => {
                self.words.expect("(")?;
                let table = self.table(&[12])?;
                self.words.expect(")")?;
                let path = Expr::Get(Attribute::Known(crate::tree::Known::Path));
                let up = Expr::Is(Value::Bool(name == "aspa_check_upstream"));
                let of = Type::Enum(crate::value::kind::ASPA);
                return Ok((Expr::Aspa(table, Box::new((path, up))), of));
            }
            _ => {}
        }
        let net = self.net_of(name)?;
        Ok((Expr::Is(Value::Net(net)), Type::Net))
    }

    /// What no address starts, after its first word.
    fn net_of(&mut self, name: &str) -> Read<Net> {
        match name {
            "aspa" => Ok(Net::Aspa(self.number()?)),
            "mpls" => Ok(Net::Mpls(self.number()?)),
            "eth" => {
                let Token::Mac(mac) = self.words.take()? else {
                    return Err(self.wrong("MAC address expected"));
                };
                let vlan = if self.words.word("vlan")? {
                    self.number()?
                } else {
                    0
                };
                let vlan = u16::try_from(vlan).ok().filter(|v| *v < 0x1000);
                let vlan = vlan.ok_or_else(|| self.wrong("VLAN ID must be less than 4096"))?;
                Ok(Net::Eth(mac, vlan))
            }
            "neighbor" => {
                let Value::Ip(address) = self.value()? else {
                    return Err(self.wrong("Address expected"));
                };
                self.words.expect("%")?;
                Ok(Net::Neighbor(address, self.number()?))
            }
            "evpn" => self.evpn(),
            "flow4" => self.flow(false),
            "flow6" => self.flow(true),
            _ => Err(self.wrong(format!("syntax error, unexpected CF_SYM_UNDEFINED: {name}"))),
        }
    }

    /// The name of a table of one of these kinds.
    fn table(&mut self, kinds: &[u8]) -> Read<Arc<str>> {
        let name = self.name()?;
        match self.symbols.get(&name) {
            Some(Symbol::Table(kind)) if kinds.contains(kind) => Ok(name.into()),
            Some(Symbol::Table(_)) => {
                Err(self.wrong(format!("{name}: a table of another type is needed")))
            }
            _ => Err(self.wrong(format!("{name}: no such table"))),
        }
    }

    /// The method after `value` and a dot.
    fn method(&mut self, value: Typed) -> Read<Typed> {
        let name = self.name()?;
        let given = if matches!(
            name.as_str(),
            "prepend" | "append" | "add" | "delete" | "filter" | "mask"
        ) {
            self.words.expect("(")?;
            let e = self.term()?;
            self.words.expect(")")?;
            Some(e)
        } else {
            None
        };
        self.applied(&name, value, given)
    }

    fn applied(&self, name: &str, value: Typed, given: Option<Typed>) -> Read<Typed> {
        let (e, of) = value;
        if of == Type::Void {
            return Err(self.wrong(
                "Can't infer type to properly call a method, please assign the value to a \
                 variable",
            ));
        }
        let with = given.as_ref().map_or(Type::Void, |g| g.1);
        let Some((method, returns)) = method(of, name, with) else {
            return Err(self.wrong(if given.is_some() {
                format!("Cannot infer method {name} of {of} for an argument of type {with}")
            } else {
                format!("syntax error, unexpected {name}: no method of {of}")
            }));
        };
        let is_constant =
            matches!(e, Expr::Is(_)) && given.as_ref().is_none_or(|g| matches!(g.0, Expr::Is(_)));
        let made = Expr::Of(method, Box::new(e), given.map(|g| Box::new(g.0)));
        if is_constant {
            return Ok((Expr::Is(self.work_out(&made)?), returns));
        }
        Ok((made, returns))
    }

    /// The kind of an extended community, if that is what comes.
    fn community_kind(&mut self) -> Read<Option<Kind>> {
        let Token::Word(w) = self.words.peek()? else {
            return Ok(None);
        };
        let w = w.clone();
        if self.symbols.get(&w).is_some() || self.is_variable(&w) {
            return Ok(None);
        }
        let numbered = matches!(self.words.peek_at(1)?, Token::Number(_));
        let kind = match w.as_str() {
            "rt" => Kind::Of(2),
            "ro" => Kind::Of(3),
            "generic" => Kind::Generic,
            "unknown" if numbered => {
                self.words.take()?;
                let n = self.number()?;
                let n = u16::try_from(n).map_err(|_| self.wrong("Value out of range"))?;
                self.words.expect(",")?;
                return Ok(Some(Kind::Of(n)));
            }
            _ => return Ok(None),
        };
        self.words.take()?;
        self.words.expect(",")?;
        Ok(Some(kind))
    }

    /// After `(`: a term in parentheses, or a pair or one of the communities.
    fn parenthesis(&mut self) -> Read<Typed> {
        if let Some(kind) = self.community_kind()? {
            let a = self.term()?;
            self.words.expect(",")?;
            let b = self.term()?;
            self.is_a(Type::Int, b.1, "Argument 2 of EC constructor")?;
            self.words.expect(")")?;
            return self.constructed(Expr::Ec(kind.number(), Box::new((a.0, b.0))), Type::Ec);
        }
        let a = self.term()?;
        if self.words.sign(")")? {
            return Ok(a);
        }
        self.words.expect(",")?;
        let b = self.term()?;
        self.is_a(Type::Int, a.1, "Argument 1 of the constructor")?;
        self.is_a(Type::Int, b.1, "Argument 2 of the constructor")?;
        if self.words.sign(")")? {
            return self.constructed(Expr::Pair(Box::new((a.0, b.0))), Type::Pair);
        }
        self.words.expect(",")?;
        let c = self.term()?;
        self.is_a(Type::Int, c.1, "Argument 3 of the constructor")?;
        self.words.expect(")")?;
        self.constructed(Expr::Lc(Box::new([a.0, b.0, c.0])), Type::Lc)
    }

    /// `e`, worked out if all in it are constants.
    fn constructed(&self, e: Expr, of: Type) -> Read<Typed> {
        let is = |e: &Expr| matches!(e, Expr::Is(_));
        let constant = match &e {
            Expr::Pair(two) | Expr::Ec(_, two) => is(&two.0) && is(&two.1),
            Expr::Lc(three) => three.iter().all(is),
            _ => false,
        };
        if constant {
            return Ok((Expr::Is(self.work_out(&e)?), of));
        }
        Ok((e, of))
    }

    /// After `[`: a set.
    fn set(&mut self) -> Read<Value> {
        if self.words.sign("]")? {
            return Ok(Value::Set(Arc::new(Set::new(Type::Void, Vec::new()))));
        }
        let is_prefix = matches!(self.words.peek()?, Token::Ip4(_) | Token::Ip6(_))
            && matches!(self.words.peek_at(1)?, Token::Sign("/"));
        if is_prefix {
            return self.prefix_set();
        }
        let (of, mut all) = self.set_item()?;
        while self.words.sign(",")? {
            let (other, ranges) = self.set_item()?;
            if other != of {
                return Err(self.wrong(format!("Set of {of} has {other} in it")));
            }
            all.extend(ranges);
        }
        self.words.expect("]")?;
        Ok(Value::Set(Arc::new(Set::new(of, all))))
    }

    fn prefix_set(&mut self) -> Read<Value> {
        let mut all = Vec::new();
        loop {
            let address = match self.words.take()? {
                Token::Ip4(a) => IpAddr::V4(a),
                Token::Ip6(a) => IpAddr::V6(a),
                _ => return Err(self.wrong("Prefix expected")),
            };
            let prefix = self.prefix(address)?;
            let (own, host) = (
                prefix.prefix_len(),
                if address.is_ipv4() { 32 } else { 128 },
            );
            let (least, most) = if self.words.sign("+")? {
                (own, host)
            } else if self.words.sign("-")? {
                (0, own)
            } else if self.words.sign("{")? {
                let least = self.number()?;
                self.words.expect(",")?;
                let most = self.number()?;
                self.words.expect("}")?;
                let short = |n: u32| u8::try_from(n).ok().filter(|n| *n <= host);
                match (short(least), short(most)) {
                    (Some(a), Some(b)) if a <= b => (a, b),
                    _ => {
                        return Err(self
                            .wrong(format!("Invalid prefix pattern range: {{{least}, {most}}}")));
                    }
                }
            } else {
                (own, own)
            };
            all.push(Pattern {
                prefix,
                least,
                most,
            });
            if self.words.sign("]")? {
                break;
            }
            self.words.expect(",")?;
        }
        let set = PrefixSet::new(&all);
        let set = set.ok_or_else(|| self.wrong("Mixed IPv4 and IPv6 prefixes in a set"))?;
        Ok(Value::PrefixSet(Arc::new(set)))
    }

    /// One item of a set: its type, and the ranges that it stands for.
    fn set_item(&mut self) -> Read<Item> {
        if self.words.sign("(")? {
            return self.set_parenthesis();
        }
        let from = self.set_value()?;
        self.up_to(&from)
    }

    /// The range from `from`, which is one alone without `..` after it.
    fn up_to(&mut self, from: &Value) -> Read<Item> {
        let of = from.of();
        let key = |p: &Self, v: &Value| {
            v.key()
                .ok_or_else(|| p.wrong(format!("Sets can't have a value of type {of} in them")))
        };
        let a = key(self, from)?;
        if !self.words.sign("..")? {
            return Ok((of, vec![(a, a)]));
        }
        let to = if self.words.sign("(")? {
            let (e, _) = self.parenthesis()?;
            self.work_out(&e)?
        } else {
            self.set_value()?
        };
        let b = key(self, &to)?;
        if to.of() != of {
            return Err(self.wrong("From and To values must be of same type"));
        }
        if a > b {
            return Err(self.wrong("From value must be lower or equal to To value"));
        }
        Ok((of, vec![(a, b)]))
    }

    /// One value of a set that is not in parentheses.
    fn set_value(&mut self) -> Read<Value> {
        match self.words.peek()?.clone() {
            Token::Number(n) => {
                self.words.take()?;
                Ok(Value::Int(n))
            }
            Token::Mac(m) => {
                self.words.take()?;
                Ok(Value::Mac(m))
            }
            Token::Ip4(_) | Token::Ip6(_) | Token::Rd(_) => self.literal(),
            Token::Word(w) | Token::Name(w) => {
                self.words.take()?;
                match self.symbols.get(&w) {
                    Some(Symbol::Constant(v)) => Ok(v.clone()),
                    Some(_) => Err(self.wrong(format!("{w} is no constant"))),
                    None => constant(&w).ok_or_else(|| {
                        self.wrong(format!("syntax error, unexpected CF_SYM_UNDEFINED: {w}"))
                    }),
                }
            }
            _ => Err(self.words.unexpected("")?),
        }
    }

    /// A number in the parentheses of a set, or a range of them; `*` is `None`.
    fn part(&mut self) -> Read<Part> {
        if self.words.sign("*")? {
            return Ok(None);
        }
        let from = self.constant_term()?;
        if !self.words.sign("..")? {
            return Ok(Some((from, None)));
        }
        match self.constant_term()? {
            Value::Int(to) => Ok(Some((from, Some(to)))),
            _ => Err(self.wrong("Integer expression expected")),
        }
    }

    /// The range of numbers that a part stands for.
    fn range(&self, part: Option<&(Value, Option<u32>)>, most: u32) -> Read<(u32, u32)> {
        let Some((from, to)) = part else {
            return Ok((0, most));
        };
        let Value::Int(from) = from else {
            return Err(self.wrong("Integer expression expected"));
        };
        let to = to.unwrap_or(*from);
        if to < *from {
            return Err(self.wrong("From value cannot be higher that To value in sets"));
        }
        if to > most {
            return Err(self.wrong(format!("Value {to} out of range (0-{most})")));
        }
        Ok((*from, to))
    }

    /// After `(` in a set: a value in parentheses, or communities.
    fn set_parenthesis(&mut self) -> Read<Item> {
        if let Some(kind) = self.community_kind()? {
            return self.extended_item(kind.number());
        }
        let a = self.part()?;
        if self.words.sign(")")? {
            let Some((value, None)) = a else {
                return Err(self.wrong("Value expected"));
            };
            return self.up_to(&value);
        }
        self.words.expect(",")?;
        let b = self.part()?;
        if self.words.sign(",")? {
            let c = self.part()?;
            self.words.expect(")")?;
            return self.large_item(&[a, b, c]);
        }
        self.words.expect(")")?;
        let (a, b) = (
            self.range(a.as_ref(), 0xffff)?,
            self.range(b.as_ref(), 0xffff)?,
        );
        let key = |a: u32, b: u32| u128::from(a << 16 | b);
        if a.0 == a.1 && b.0 == b.1 {
            // `(1,2)..(3,4)`.
            return self.up_to(&Value::Pair(a.0 << 16 | b.0));
        }
        if b == (0, 0xffff) {
            return Ok((Type::Pair, vec![(key(a.0, 0), key(a.1, 0xffff))]));
        }
        // invariant: there are no more of them than sixteen bits have.
        debug_assert!(a.1 - a.0 < MOST_RANGES);
        let all = (a.0..=a.1).map(|a| (key(a, b.0), key(a, b.1)));
        Ok((Type::Pair, all.collect()))
    }

    fn large_item(&mut self, parts: &[Part; 3]) -> Read<Item> {
        let mut from = [0; 3];
        let mut to = [0; 3];
        for (i, p) in parts.iter().enumerate() {
            (from[i], to[i]) = self.range(p.as_ref(), u32::MAX)?;
        }
        if from == to {
            return self.up_to(&Value::Lc(from));
        }
        // What follows a range has to be all there is.
        let first = (0..3).find(|i| from[*i] != to[*i]).unwrap_or(2);
        if (first + 1..3).any(|i| (from[i], to[i]) != (0, u32::MAX)) {
            return Err(self.wrong("syntax error, ranges are of the last part but `*` alone"));
        }
        let key = crate::value::lc_key;
        Ok((Type::Lc, vec![(key(from), key(to))]))
    }

    fn extended_item(&mut self, kind: Option<u16>) -> Read<Item> {
        let key = self.constant_term()?;
        self.words.expect(",")?;
        let part = self.part()?;
        self.words.expect(")")?;
        let is_short = |v: &Value| matches!(v, Value::Int(n) if *n < 0x1_0000);
        let most = if kind.is_none() || is_short(&key) {
            u32::MAX
        } else {
            0xffff
        };
        let (from, to) = self.range(part.as_ref(), most)?;
        let made = |n: u32| {
            let two = Box::new((Expr::Is(key.clone()), Expr::Is(Value::Int(n))));
            let v = self.work_out(&Expr::Ec(kind, two))?;
            v.key().ok_or_else(|| self.wrong("Community expected"))
        };
        Ok((Type::Ec, vec![(made(from)?, made(to)?)]))
    }

    /// After `[=`: a path mask.
    fn mask(&mut self) -> Read<Typed> {
        let mut pieces = Vec::new();
        while !self.words.sign("=]")? {
            let signs = [("*", Step::Many), ("?", Step::Any), ("+", Step::Again)];
            let mut found = None;
            for (sign, step) in signs {
                if self.words.sign(sign)? {
                    found = Some(step);
                    break;
                }
            }
            if matches!(found, Some(Step::Again)) && pieces.is_empty() {
                return Err(self.wrong("Path mask iterator '+' cannot be first"));
            }
            if let Some(step) = found {
                pieces.push(Piece::Step(step));
            } else if self.words.sign("[")? {
                let Value::Set(s) = self.set()? else {
                    return Err(self.wrong("Only integer sets allowed in path mask"));
                };
                if !matches!(s.of(), Type::Int | Type::Void) {
                    return Err(self.wrong("Only integer sets allowed in path mask"));
                }
                pieces.push(Piece::Step(Step::Set(s)));
            } else if let Token::Number(from) = *self.words.peek()? {
                self.words.take()?;
                let mut to = from;
                if self.words.sign("..")? {
                    let Token::Number(n) = self.words.take()? else {
                        return Err(self.wrong("Number expected"));
                    };
                    to = n;
                }
                pieces.push(Piece::Step(Step::Asn(from, to)));
            } else if self.words.sign("(")? {
                let (e, _) = self.term()?;
                self.words.expect(")")?;
                pieces.push(Piece::Value(e));
            } else {
                let name = self.name()?;
                pieces.push(Piece::Value(self.named(&name)?.0));
            }
        }
        let is_constant = |p: &Piece| matches!(p, Piece::Step(_) | Piece::Value(Expr::Is(_)));
        let constant = pieces.iter().all(is_constant);
        let e = Expr::Mask(pieces);
        if constant {
            return Ok((Expr::Is(self.work_out(&e)?), Type::Mask));
        }
        Ok((e, Type::Mask))
    }
}

/// Whether `e` is `[ ]`.
fn is_empty_set(e: &Expr) -> bool {
    matches!(e, Expr::Is(Value::Set(s)) if s.of() == Type::Void)
}

/// Whether `word` may be the first of the variables before a filter's statements.
fn starts_type(word: &str) -> bool {
    matches!(
        word,
        "int"
            | "bool"
            | "ip"
            | "rd"
            | "mac"
            | "prefix"
            | "pair"
            | "quad"
            | "ec"
            | "lc"
            | "enum"
            | "string"
            | "bytestring"
            | "bgpmask"
            | "bgppath"
            | "clist"
            | "eclist"
            | "lclist"
    )
}

/// The method `name` of a value of type `of`, given one of type `with`, and the type of
/// what it gives.
fn method(of: Type, name: &str, with: Type) -> Option<(Method, Type)> {
    use Type::{Bytes, Clist, Ec, Eclist, Int, Ip, Lc, Lclist, Net, Pair, Path, Quad, Rd, Text};
    let list = matches!(of, Clist | Eclist | Lclist);
    let item = match of {
        Clist => Pair,
        Eclist => Ec,
        Lclist => Lc,
        _ => Int,
    };
    let is_item = with == item || (of == Clist && matches!(with, Int | Quad | Ip));
    // Its type is known when it runs.
    let any = with == Type::Void;
    Some(match (of, name) {
        (Net, "type") => (Method::Type, Type::Enum(crate::value::kind::NET)),
        (Net | Path | Clist | Eclist | Lclist, "len") => (Method::Len, Int),
        (Net, "ip") => (Method::Ip, Ip),
        (Net, "rd") => (Method::Rd, Rd),
        (Net, "maxlen") => (Method::MaxLen, Int),
        (Net | Pair | Lc, "asn") => (Method::Asn, Int),
        (Net, "src") => (Method::Src, Net),
        (Net, "dst") => (Method::Dst, Net),
        (Net, "mac") => (Method::Mac, Type::Mac),
        (Net, "vlan_id") => (Method::Vlan, Int),
        (Net, "evpn_type") => (Method::EvpnType, Type::Enum(crate::value::kind::EVPN)),
        (Net, "evpn_tag") => (Method::EvpnTag, Int),
        (Net, "evpn_esi") => (Method::EvpnEsi, Bytes),
        (Net, "router_ip") => (Method::RouterIp, Ip),
        (Ip, "is_v4") => (Method::IsV4, Type::Bool),
        (Ip, "mask") if with == Int || any => (Method::Mask, Ip),
        (Path, "first") => (Method::First, Int),
        (Path, "last") => (Method::Last, Int),
        (Path, "last_nonaggregated") => (Method::LastNonaggregated, Int),
        (Pair, "data") => (Method::Data, Int),
        (Lc, "data1") => (Method::Data1, Int),
        (Lc, "data2") => (Method::Data2, Int),
        (_, "min") if list => (Method::Min, item),
        (_, "max") if list => (Method::Max, item),
        (Path | Clist | Eclist | Lclist, "empty") => (Method::Empty, of),
        (Path, "prepend") if with == Int || any => (Method::Prepend, Path),
        (Path, "delete") if matches!(with, Int | Type::Set) || any => (Method::Delete, Path),
        (Path, "filter") if with == Type::Set || any => (Method::Filter, Path),
        (Text, "append") if with == Text || any => (Method::Append, Text),
        (Bytes, "append") if with == Bytes || any => (Method::Append, Bytes),
        (_, "add") if list && (is_item || with == of || any) => (Method::Add, of),
        (_, "delete") if list && (is_item || with == of || with == Type::Set || any) => {
            (Method::Delete, of)
        }
        (_, "filter") if list && (with == of || with == Type::Set || any) => (Method::Filter, of),
        _ => return None,
    })
}
