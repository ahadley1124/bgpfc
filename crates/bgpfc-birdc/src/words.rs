//! What a command consists of: words, numbers, addresses, prefixes and signs.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use bgpfc_filter::{Lexer, Parser, Symbols};
use bgpfc_wire::prefix::Prefix;

/// One of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Token {
    /// A keyword or a name.
    Word(String),
    /// A name between single quotes, which is no keyword.
    Name(String),
    /// Between double quotes.
    Text(String),
    /// A number, decimal or hexadecimal.
    Number(u32),
    /// An address.
    Ip(IpAddr),
    /// A prefix.
    Net(Prefix),
    /// An operator or a bracket.
    Sign(&'static str),
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Token::Word(w) => f.write_str(w),
            Token::Name(n) => write!(f, "'{n}'"),
            Token::Text(t) => write!(f, "\"{t}\""),
            Token::Number(n) => n.fmt(f),
            Token::Ip(a) => a.fmt(f),
            Token::Net(p) => p.fmt(f),
            Token::Sign(s) => f.write_str(s),
        }
    }
}

/// The signs, the longer before those they begin with.
const SIGNS: [&str; 33] = [
    "[=", "=]", "||", "&&", "!=", "<=", ">=", "!~", "..", "++", "{", "}", "(", ")", "[", "]", "<",
    ">", "=", "~", "!", "+", "-", "*", "/", ".", ",", ";", ":", "?", "|", "&", "@",
];

/// Lists with nothing in them, of ASes and of the three kinds of communities.
const EMPTY: [&str; 4] = ["+empty+", "---empty---", "--empty--", "-empty-"];

/// Those of `line`, each with where it starts, up to what cannot be read, and what is wrong
/// with that.
fn split(line: &str) -> (Vec<(Token, usize)>, Option<String>) {
    let mut tokens = Vec::new();
    let mut rest = line.trim_start();
    while let Some(first) = rest.chars().next() {
        if first == '#' {
            break;
        }
        match next(rest, first) {
            Ok((token, after)) => {
                tokens.push((token, line.len() - rest.len()));
                rest = after.trim_start();
            }
            Err(e) => return (tokens, Some(e)),
        }
    }
    (tokens, None)
}

/// The octets at the beginning of `s` of characters for which `is`.
fn run(s: &str, is: impl Fn(char) -> bool) -> &str {
    let end = s.find(|c| !is(c)).unwrap_or(s.len());
    s.get(..end).unwrap_or_default()
}

fn after<'a>(s: &'a str, first: &str) -> &'a str {
    s.get(first.len()..).unwrap_or_default()
}

fn next(rest: &str, first: char) -> Result<(Token, &str), String> {
    if let quote @ ('"' | '\'') = first {
        let body = after(rest, "\"");
        let (body, left) = body.split_once(quote).ok_or("Unterminated string")?;
        let token = if quote == '"' {
            Token::Text(body.to_owned())
        } else {
            Token::Name(body.to_owned())
        };
        return Ok((token, left));
    }
    if let Some(found) = address(rest)? {
        return Ok(found);
    }
    if let Some(empty) = EMPTY.into_iter().find(|e| rest.starts_with(e)) {
        return Ok((Token::Word(empty.to_owned()), after(rest, empty)));
    }
    if first.is_ascii_digit() {
        let (digits, radix, left) = match rest.strip_prefix("0x") {
            Some(hex) => (run(hex, |c| c.is_ascii_hexdigit()), 16, hex),
            None => (run(rest, |c| c.is_ascii_digit()), 10, rest),
        };
        let n = u32::from_str_radix(digits, radix).map_err(|_| "Number out of range")?;
        return Ok((Token::Number(n), after(left, digits)));
    }
    if first.is_ascii_alphabetic() || first == '_' {
        let word = run(rest, |c| c.is_ascii_alphanumeric() || c == '_');
        return Ok((Token::Word(word.to_owned()), after(rest, word)));
    }
    let sign = SIGNS.into_iter().find(|s| rest.starts_with(s));
    let sign = sign.ok_or_else(|| format!("Unexpected character `{first}'"))?;
    Ok((Token::Sign(sign), after(rest, sign)))
}

/// An address or a prefix at the beginning of `rest`.
///
/// # Errors
/// It is a prefix with bits set after its length.
fn address(rest: &str) -> Result<Option<(Token, &str)>, String> {
    let text = run(rest, |c| c.is_ascii_hexdigit() || c == ':' || c == '.');
    // An IPv4 one ends with its fourth number, whatever follows: `10.0.0.1..10.0.0.9`, or
    // `10.0.0.1.is_v4`.
    let digits = |s: &str| run(s, |c| c.is_ascii_digit()).len();
    let mut end = digits(text);
    for _ in 0..3 {
        let more = text.get(end..).and_then(|r| r.strip_prefix('.'));
        end += more.map_or(0, |r| 1 + digits(r));
    }
    let v4 = text.get(..end).filter(|v4| v4.parse::<IpAddr>().is_ok());
    let text = v4.filter(|_| !text.contains(':')).unwrap_or(text);
    // A range of numbers has two dots, and a word may be of these letters.
    if !text.contains(':') && text.matches('.').count() < 3 {
        return Ok(None);
    }
    let Ok(addr) = text.parse::<IpAddr>() else {
        return Ok(None);
    };
    let left = after(rest, text);
    if let Some(rest) = left.strip_prefix('/') {
        let digits = run(rest, |c| c.is_ascii_digit());
        if let Ok(len) = digits.parse()
            && let Some(prefix) = Prefix::new(addr, len)
        {
            if prefix.addr() != addr {
                let v = if addr.is_ipv4() { 4 } else { 6 };
                return Err(format!(
                    "Invalid IPv{v} prefix {addr}/{len}, maybe you wanted {prefix}"
                ));
            }
            return Ok(Some((Token::Net(prefix), after(rest, digits))));
        }
    }
    Ok(Some((Token::Ip(addr), left)))
}

/// The tokens of a command, taken one after the other.
#[derive(Clone, Debug)]
pub struct Tokens {
    line: String,
    all: Vec<(Token, usize)>,
    at: usize,
    /// What is wrong with what comes after them.
    wrong: Option<String>,
    /// What names stand for in filters.
    symbols: Arc<Symbols>,
}

impl Tokens {
    /// Those of `line`, with what names stand for in the filters in it.
    #[must_use]
    pub fn new(line: &str, symbols: &Arc<Symbols>) -> Tokens {
        let (all, wrong) = split(line);
        Tokens {
            line: line.to_owned(),
            all,
            at: 0,
            wrong,
            symbols: Arc::clone(symbols),
        }
    }

    /// Have `read` read what comes next as a configuration has it, and go on after that.
    ///
    /// # Errors
    /// What is wrong with it.
    pub fn filter<T>(
        &mut self,
        read: impl FnOnce(&mut Parser<'static>) -> Result<T, bgpfc_filter::Error>,
    ) -> Result<T, String> {
        let start = match self.all.get(self.at) {
            Some((_, start)) => *start,
            None => match self.wrong.take() {
                // What this has no word for may be one of filters.
                Some(_) => (self.all.last()).map_or(0, |(t, at)| at + self.length_of(t, *at)),
                None => return Err(self.unexpected()),
            },
        };
        let text = self.line.get(start..).unwrap_or_default().to_owned();
        let symbols = Symbols::clone(&self.symbols);
        let mut parser = Parser::new(Lexer::new("", text, None), symbols);
        let done = read(&mut parser).map_err(|e| e.message)?;
        let end = parser.words.next_at().map_err(|e| e.message)?;
        let after = start + usize::try_from(end.col).unwrap_or(1) - 1;
        // The line without what was read, so that where words start stays true.
        let (rest, wrong) = split(self.line.get(after..).unwrap_or_default());
        self.all = rest.into_iter().map(|(t, at)| (t, at + after)).collect();
        (self.at, self.wrong) = (0, wrong);
        Ok(done)
    }

    /// How much of the line the token `t` takes that starts `at`.
    fn length_of(&self, _: &Token, at: usize) -> usize {
        let rest = self.line.get(at..).unwrap_or_default();
        let first = rest.chars().next().unwrap_or_default();
        next(rest, first).map_or(0, |(_, after)| rest.len() - after.len())
    }

    /// The next, left in place.
    #[must_use]
    pub fn peek(&self) -> Option<&Token> {
        self.peek_at(0)
    }

    /// The one after `n` more, likewise.
    #[must_use]
    pub fn peek_at(&self, n: usize) -> Option<&Token> {
        self.all.get(self.at + n).map(|t| &t.0)
    }

    /// Whether there are none left.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.peek().is_none() && self.wrong.is_none()
    }

    /// Take the next one if it is the keyword `word`.
    pub fn word(&mut self, word: &str) -> bool {
        let is = matches!(self.peek(), Some(Token::Word(w)) if w == word);
        self.at += usize::from(is);
        is
    }

    /// Take the next one if it is `sign`.
    pub fn sign(&mut self, sign: &str) -> bool {
        let is = matches!(self.peek(), Some(Token::Sign(s)) if *s == sign);
        self.at += usize::from(is);
        is
    }

    /// The same where nothing else will do.
    ///
    /// # Errors
    /// What is there instead.
    pub fn expect(&mut self, sign: &str) -> Result<(), String> {
        if self.sign(sign) {
            Ok(())
        } else {
            Err(self.unexpected())
        }
    }

    /// The error that the next one does not belong here.
    #[must_use]
    pub fn unexpected(&self) -> String {
        match self.peek() {
            Some(t) => format!("syntax error, unexpected {t}"),
            None => {
                (self.wrong.clone()).unwrap_or_else(|| "syntax error, unexpected END".to_owned())
            }
        }
    }
}

impl Iterator for Tokens {
    type Item = Token;

    fn next(&mut self) -> Option<Token> {
        let token = self.peek().cloned();
        self.at += usize::from(token.is_some());
        token
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Result<Vec<Token>, String> {
        let (all, wrong) = split(line);
        wrong.map_or(Ok(all.into_iter().map(|t| t.0).collect()), Err)
    }

    fn shown(line: &str) -> Vec<String> {
        words(line).unwrap().iter().map(Token::to_string).collect()
    }

    #[test]
    fn a_command_is_split_as_bird_does() {
        assert_eq!(
            shown("show route for 192.0.2.1 table master4 all"),
            [
                "show",
                "route",
                "for",
                "192.0.2.1",
                "table",
                "master4",
                "all"
            ]
        );
        let line =
            "where bgp_path ~ [= * 65000 3..5 ? =] && net!~[10.0.0.0/8+, 2001:db8::/32{48,64}]";
        assert_eq!(
            shown(line),
            [
                "where",
                "bgp_path",
                "~",
                "[=",
                "*",
                "65000",
                "3",
                "..",
                "5",
                "?",
                "=]",
                "&&",
                "net",
                "!~",
                "[",
                "10.0.0.0/8",
                "+",
                ",",
                "2001:db8::/32",
                "{",
                "48",
                ",",
                "64",
                "}",
                "]"
            ]
        );
        assert_eq!(shown("enable \"up*\" # all of them"), ["enable", "\"up*\""]);
        assert_eq!(
            shown("0x1F (rt, 1, 2)"),
            ["31", "(", "rt", ",", "1", ",", "2", ")"]
        );
        // Hexadecimal letters alone are a word, and so is what begins with them.
        assert_eq!(words("add").unwrap(), [Token::Word("add".to_owned())]);
        assert_eq!(
            words("bed::1").unwrap(),
            [Token::Ip("bed::1".parse().unwrap())]
        );
        assert_eq!(
            words("'my-peer.1'").unwrap(),
            [Token::Name("my-peer.1".to_owned())]
        );
    }

    #[test]
    fn what_cannot_be_read_is_an_error() {
        assert!(words("show \"route").is_err());
        assert!(words("4294967296").is_err());
        assert!(words("show %").unwrap_err().contains('%'));
        let e = words("10.0.0.1/8").unwrap_err();
        assert!(e.contains("10.0.0.0/8"), "{e}");
    }
}
