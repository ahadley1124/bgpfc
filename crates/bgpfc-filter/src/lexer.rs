//! The words of a configuration file, read as they are asked for: a list of prefixes may
//! have a million of them, which need not be in memory at once.

use std::collections::VecDeque;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Where in the configuration something stands.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct At {
    /// The file.
    pub file: Arc<str>,
    /// The line, from 1.
    pub line: u32,
    /// The character in it, from 1.
    pub col: u32,
}

impl fmt::Display for At {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.file, self.line, self.col)
    }
}

/// What is wrong, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// Where; `None` for what is wrong with the whole.
    pub at: Option<At>,
    /// What.
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(at) = &self.at {
            write!(f, "{at} ")?;
        }
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// One word, or what stands for one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Token {
    /// A name or a word of the language.
    Word(String),
    /// A name in apostrophes, which is no word of the language.
    Name(String),
    /// A number.
    Number(u32),
    /// An IPv4 address.
    Ip4(Ipv4Addr),
    /// An IPv6 address.
    Ip6(Ipv6Addr),
    /// A route distinguisher, as its eight octets are sent.
    Rd(u64),
    /// A MAC address.
    Mac([u8; 6]),
    /// Octets in hexadecimal digits.
    Bytes(Vec<u8>),
    /// Text in quotes.
    Text(String),
    /// Punctuation.
    Sign(&'static str),
    /// `else:`, which is one word.
    ElseColon,
    /// There is no more.
    End,
}

impl fmt::Display for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Token::Word(w) | Token::Name(w) => f.write_str(w),
            Token::Number(_) => f.write_str("NUM"),
            Token::Ip4(_) => f.write_str("IP4"),
            Token::Ip6(_) => f.write_str("IP6"),
            Token::Rd(_) => f.write_str("VPN_RD"),
            Token::Mac(_) => f.write_str("MAC_"),
            Token::Bytes(_) => f.write_str("BYTETEXT"),
            Token::Text(_) => f.write_str("TEXT"),
            Token::Sign(s) => write!(f, "'{s}'"),
            Token::ElseColon => f.write_str("ELSECOL"),
            Token::End => f.write_str("END"),
        }
    }
}

/// Two characters come before one, as the longer of what fits counts.
const SIGNS: [&str; 34] = [
    "!=", "!~", "<=", ">=", "&&", "||", "->", "++", "[=", "=]", "..", "=", "{", "}", ":", ";", ",",
    ".", "(", ")", "+", "*", "/", "%", "<", ">", "~", "[", "]", "?", "!", "|", "&", "-",
];

/// How many files may include one another.
const DEEPEST: usize = 8;

/// How the files that others include are read: given the name as it stands, and the file it
/// stands in, those it is, each with its text.
pub type Include<'a> = dyn FnMut(&str, &Path) -> Result<Vec<(PathBuf, String)>, String> + 'a;

struct Source {
    file: Arc<str>,
    text: String,
    /// The next octet to read.
    next: usize,
    line: u32,
    /// Where the line starts.
    start: usize,
}

/// The words of a file and of those it includes.
pub struct Lexer<'a> {
    sources: Vec<Source>,
    include: Option<&'a mut Include<'a>>,
    ahead: VecDeque<(Token, At)>,
    /// Where the word last taken stands.
    last: At,
}

impl fmt::Debug for Lexer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Lexer at {}", self.last)
    }
}

impl<'a> Lexer<'a> {
    /// The words of `text`, which is the file `name`. Without `include` a file includes no
    /// other.
    #[must_use]
    pub fn new(name: &str, text: String, include: Option<&'a mut Include<'a>>) -> Lexer<'a> {
        let file: Arc<str> = name.into();
        Lexer {
            last: At {
                file: Arc::clone(&file),
                line: 1,
                col: 1,
            },
            sources: vec![Source {
                file,
                text,
                next: 0,
                line: 1,
                start: 0,
            }],
            include,
            ahead: VecDeque::new(),
        }
    }

    /// Where the word last taken stands.
    #[must_use]
    pub fn last(&self) -> &At {
        &self.last
    }

    /// An error at the word last taken.
    #[must_use]
    pub fn wrong(&self, message: impl Into<String>) -> Error {
        Error {
            at: Some(self.last.clone()),
            message: message.into(),
        }
    }

    /// The next word, which stays.
    ///
    /// # Errors
    /// What is there is no word.
    pub fn peek(&mut self) -> Result<&Token, Error> {
        self.peek_at(0)
    }

    /// The word `n` after the next.
    ///
    /// # Errors
    /// What is there is no word.
    pub fn peek_at(&mut self, n: usize) -> Result<&Token, Error> {
        while self.ahead.len() <= n {
            let next = self.read()?;
            self.ahead.push_back(next);
        }
        Ok(&self.ahead[n].0)
    }

    /// Where the next word stands.
    ///
    /// # Errors
    /// What is there is no word.
    pub fn next_at(&mut self) -> Result<At, Error> {
        self.peek()?;
        // invariant: it is there.
        Ok(self.ahead[0].1.clone())
    }

    /// Take the next word.
    ///
    /// # Errors
    /// What is there is no word.
    pub fn take(&mut self) -> Result<Token, Error> {
        let (token, at) = match self.ahead.pop_front() {
            Some(next) => next,
            None => self.read()?,
        };
        self.last = at;
        Ok(token)
    }

    /// Take the next word if it is `sign`.
    ///
    /// # Errors
    /// What is there is no word.
    pub fn sign(&mut self, sign: &str) -> Result<bool, Error> {
        let is = matches!(self.peek()?, Token::Sign(s) if *s == sign);
        if is {
            self.take()?;
        }
        Ok(is)
    }

    /// Take the next word if it is `word`.
    ///
    /// # Errors
    /// What is there is no word.
    pub fn word(&mut self, word: &str) -> Result<bool, Error> {
        let is = matches!(self.peek()?, Token::Word(w) if w == word);
        if is {
            self.take()?;
        }
        Ok(is)
    }

    /// Take the next word, which is to be `sign`.
    ///
    /// # Errors
    /// It is another.
    pub fn expect(&mut self, sign: &str) -> Result<(), Error> {
        if self.sign(sign)? {
            return Ok(());
        }
        Err(self.unexpected(&format!("'{sign}'"))?)
    }

    /// Take the next word, which is not `expected`, to say so.
    ///
    /// # Errors
    /// What is there is no word.
    pub fn unexpected(&mut self, expected: &str) -> Result<Error, Error> {
        let token = self.take()?;
        let more = if expected.is_empty() {
            String::new()
        } else {
            format!(", expecting {expected}")
        };
        Ok(self.wrong(format!("syntax error, unexpected {token}{more}")))
    }

    /// Read on until there is a word.
    fn read(&mut self) -> Result<(Token, At), Error> {
        loop {
            // invariant: the first source stays.
            let depth = self.sources.len();
            let s = &mut self.sources[depth - 1];
            s.skip()?;
            let at = s.at();
            let rest = s.rest();
            if rest.is_empty() {
                if depth == 1 {
                    return Ok((Token::End, at));
                }
                self.sources.pop();
                continue;
            }
            if let Some(name) = s.includes()? {
                let wrong = |message| Error {
                    at: Some(at.clone()),
                    message,
                };
                if depth >= DEEPEST {
                    return Err(wrong("Max include depth reached".to_owned()));
                }
                let Some(include) = &mut self.include else {
                    return Err(wrong("Include not allowed here".to_owned()));
                };
                let files = include(&name, Path::new(&*at.file)).map_err(wrong)?;
                for (path, text) in files.into_iter().rev() {
                    self.sources.push(Source {
                        file: path.display().to_string().into(),
                        text,
                        next: 0,
                        line: 1,
                        start: 0,
                    });
                }
                continue;
            }
            let (token, len) = token(s.rest()).map_err(|message| Error {
                at: Some(at.clone()),
                message,
            })?;
            s.next += len;
            return Ok((token, at));
        }
    }
}

impl Source {
    fn at(&self) -> At {
        At {
            file: Arc::clone(&self.file),
            line: self.line,
            col: u32::try_from(self.next - self.start).unwrap_or(u32::MAX - 1) + 1,
        }
    }

    fn rest(&self) -> &str {
        self.text.get(self.next..).unwrap_or_default()
    }

    /// Pass over what is between words: blanks and comments.
    fn skip(&mut self) -> Result<(), Error> {
        let mut comment = None;
        loop {
            let octets = self.text.as_bytes();
            let two = (octets.get(self.next), octets.get(self.next + 1));
            match (comment, two) {
                (Some('*'), (None, _)) => {
                    return Err(Error {
                        at: Some(self.at()),
                        message: "Unterminated comment".to_owned(),
                    });
                }
                (_, (None, _)) => return Ok(()),
                (_, (Some(b'\n'), _)) => {
                    self.next += 1;
                    self.line += 1;
                    self.start = self.next;
                    if comment == Some('#') {
                        comment = None;
                    }
                }
                (None, (Some(b'#'), _)) => comment = Some('#'),
                (None, (Some(b'/'), Some(b'*'))) => {
                    self.next += 2;
                    comment = Some('*');
                }
                (Some('*'), (Some(b'*'), Some(b'/'))) => {
                    self.next += 2;
                    comment = None;
                }
                (None, (Some(b' ' | b'\t' | b'\r'), _)) | (Some(_), _) => self.next += 1,
                (None, _) => return Ok(()),
            }
        }
    }

    /// The name of the file that stands to be included here, if this is the start of a
    /// line that says so.
    fn includes(&mut self) -> Result<Option<String>, Error> {
        let before = self.text.get(self.start..self.next).unwrap_or_default();
        let starts = before.bytes().all(|b| b.is_ascii_whitespace());
        let Some(rest) = self.rest().strip_prefix("include").filter(|_| starts) else {
            return Ok(None);
        };
        let Some(quoted) = rest.trim_start_matches([' ', '\t']).strip_prefix('"') else {
            return Ok(None);
        };
        let wrong = |message: &str| Error {
            at: Some(self.at()),
            message: message.to_owned(),
        };
        let line = quoted.split('\n').next().unwrap_or_default();
        let (name, after) = (line.split_once('"')).ok_or_else(|| wrong("Unterminated include"))?;
        let end = after.trim_start_matches([' ', '\t']);
        if !end.starts_with(';') {
            return Err(wrong("Unterminated include"));
        }
        if name.is_empty() {
            return Err(wrong("Include with empty argument"));
        }
        let name = name.to_owned();
        // To the end of the line but for what stands after the semicolon.
        let used = self.rest().len() - quoted.len() + line.len() - end.len() + 1;
        self.next += used;
        // What follows is on this line, but is not its start for another `include`.
        Ok(Some(name))
    }
}

/// The word that `text`, which is not empty, starts with, and how many octets it takes: the
/// longest that fits.
fn token(text: &str) -> Result<(Token, usize), String> {
    let first = text.chars().next().unwrap_or_default();
    match first {
        '"' => {
            let inner = text.get(1..).unwrap_or_default();
            let line = inner.split('\n').next().unwrap_or_default();
            let (inside, _) = line.split_once('"').ok_or("Unterminated string")?;
            return Ok((Token::Text(inside.to_owned()), inside.len() + 2));
        }
        '\'' => {
            let inner = text.get(1..).unwrap_or_default();
            let line = inner.split('\n').next().unwrap_or_default();
            let (name, _) = line.split_once('\'').ok_or("Unterminated symbol")?;
            let fits = |c: char| c.is_ascii_alphanumeric() || "_-.:".contains(c);
            if !name.chars().all(fits) {
                return Err("Invalid character in apostrophed symbol".to_owned());
            }
            return Ok((Token::Name(name.to_owned()), name.len() + 2));
        }
        c if c.is_ascii_alphanumeric() || c == '_' || c == ':' => {
            if let Some((token, len)) = alphanumeric(text) {
                return Ok((token?, len));
            }
        }
        _ => {}
    }
    let sign = SIGNS.iter().find(|s| text.starts_with(**s));
    let sign = sign.ok_or("Unknown character")?;
    Ok((Token::Sign(sign), sign.len()))
}

/// What a text may start with, or what is wrong with it if nothing longer fits, and how
/// long it is.
type Found = Option<(Result<Token, String>, usize)>;

/// How many octets of `text` from its start are such that `fits`.
fn run(text: &str, fits: impl Fn(u8) -> bool) -> usize {
    (text.bytes().position(|b| !fits(b))).unwrap_or(text.len())
}

/// What starts with a letter, a digit or a colon; `None` for a colon alone.
fn alphanumeric(text: &str) -> Found {
    let digits = run(text, |b| b.is_ascii_digit());
    // `else:` is before a name of the same start, being longer.
    if text.starts_with("else:") {
        return Some((Ok(Token::ElseColon), 5));
    }
    let mut best: Found = None;
    // The first of those as long as one another counts.
    let mut offer = |found: Found| {
        if let Some(found) = found
            && best.as_ref().is_none_or(|b| found.1 > b.1)
        {
            best = Some(found);
        }
    };
    if digits > 0 {
        offer(distinguisher(text));
        offer(ipv4(text));
    }
    offer(octets(text));
    offer(ipv6(text));
    if digits > 0 {
        offer(Some(number(text, digits)));
    } else {
        let word = run(text, |b| b.is_ascii_alphanumeric() || b == b'_');
        offer((word > 0).then(|| (Ok(Token::Word(text[..word].to_owned())), word)));
    }
    best
}

fn number(text: &str, digits: usize) -> (Result<Token, String>, usize) {
    let made = |n: Result<u32, _>| {
        n.map(Token::Number)
            .map_err(|_| "Number out of range".to_owned())
    };
    if let Some(hex) = text.strip_prefix("0x") {
        let len = run(hex, |b| b.is_ascii_hexdigit());
        if len > 0 {
            return (made(u32::from_str_radix(&hex[..len], 16)), len + 2);
        }
    }
    (made(text[..digits].parse()), digits)
}

/// Four numbers with dots between, as the text starts with them.
fn dotted(text: &str) -> Option<&str> {
    let mut len = 0;
    for part in 0..4 {
        if part > 0 {
            len += usize::from(text.as_bytes().get(len) == Some(&b'.'));
        }
        let digits = run(text.get(len..)?, |b| b.is_ascii_digit());
        if digits == 0 {
            return None;
        }
        len += digits;
        if part < 3 && text.as_bytes().get(len) != Some(&b'.') {
            return None;
        }
    }
    text.get(..len)
}

fn ipv4(text: &str) -> Found {
    let address = dotted(text)?;
    let ip = address.parse().map(Token::Ip4);
    let ip = ip.map_err(|_| format!("Invalid IPv4 address {address}"));
    Some((ip, address.len()))
}

/// A route distinguisher of `kind`.
fn administered(kind: u64, asn: u64, n: u64) -> Result<Token, String> {
    let shift = if kind == 0 { 32 } else { 16 };
    if asn >> (48 - shift) != 0 {
        return Err("ASN out of range".to_owned());
    }
    if n >> shift != 0 {
        return Err("Number out of range".to_owned());
    }
    Ok(Token::Rd(kind << 48 | asn << shift | n))
}

/// Two numbers with a colon between, and how long they are.
fn pair(text: &str) -> Option<(u64, u64, usize)> {
    let a = run(text, |b| b.is_ascii_digit());
    let rest = text.get(a..)?.strip_prefix(':')?;
    let b = run(rest, |b| b.is_ascii_digit());
    // More digits than there is a number for make one that is out of range.
    let n = |s: &str| s.parse::<u64>().unwrap_or(u64::MAX);
    (a > 0 && b > 0).then(|| (n(&text[..a]), n(&rest[..b]), a + 1 + b))
}

/// `asn:number`, `address:number`, or `0:asn:number` and `2:asn:number`.
fn distinguisher(text: &str) -> Found {
    if let Some(address) = dotted(text) {
        let rest = text[address.len()..].strip_prefix(':')?;
        let len = run(rest, |b| b.is_ascii_digit());
        let n = rest[..len].parse().unwrap_or(u64::MAX);
        let made = match address.parse::<Ipv4Addr>() {
            Ok(ip) => administered(1, ip.to_bits().into(), n),
            Err(_) => Err(format!(
                "Invalid IPv4 address {address} in Route Distinguisher"
            )),
        };
        return (len > 0).then_some((made, address.len() + 1 + len));
    }
    let of_kind = |kind: u64, mark: &str| {
        let (asn, n, len) = pair(text.strip_prefix(mark)?)?;
        Some((administered(kind, asn, n), 2 + len))
    };
    of_kind(0, "0:").or_else(|| of_kind(2, "2:")).or_else(|| {
        let (asn, n, len) = pair(text)?;
        let kind = if asn >> 16 == 0 { 0 } else { 2 };
        Some((administered(kind, asn, n), len))
    })
}

/// Octets of two hexadecimal digits: six with colons are a MAC address, more, or those
/// after `hex:`, are octets.
fn octets(text: &str) -> Found {
    let digit = |b: u8| char::from(b).to_digit(16);
    let two = |at: usize, text: &str| -> Option<u8> {
        let b = text.as_bytes();
        let (high, low) = (digit(*b.get(at)?)?, digit(*b.get(at + 1)?)?);
        u8::try_from(high * 16 + low).ok()
    };
    let (marked, body) = match text.strip_prefix("hex:") {
        Some(body) => (true, body),
        None => (false, text),
    };
    let skipped = text.len() - body.len();
    let mut with_colons = Vec::new();
    while let Some(b) = two(with_colons.len() * 3, body) {
        with_colons.push(b);
        if body.as_bytes().get(with_colons.len() * 3 - 1) != Some(&b':') {
            break;
        }
    }
    let mut together = Vec::new();
    while let Some(b) = two(together.len() * 2, body) {
        together.push(b);
    }
    let least = if marked { 0 } else { 10 };
    let long = if together.len() * 2 >= with_colons.len() * 3 {
        let len = together.len() * 2;
        (together, len)
    } else {
        let len = (with_colons.len() * 3).saturating_sub(1);
        (with_colons.clone(), len)
    };
    if long.0.len() >= least {
        return Some((Ok(Token::Bytes(long.0)), long.1 + skipped));
    }
    let mac: [u8; 6] = with_colons.get(..6)?.try_into().ok()?;
    Some((Ok(Token::Mac(mac)), 17))
}

/// How long the IPv6 address is that the text starts with.
fn ipv6_len(text: &str) -> Option<usize> {
    let hex = |s: &str| run(s, |b| b.is_ascii_hexdigit());
    let mut groups = 0;
    let mut len = 0;
    let mut double = false;
    loop {
        let rest = text.get(len..)?;
        let n = hex(rest);
        if rest.as_bytes().get(n) != Some(&b':') {
            // `::` at least, or three colons.
            if !(double || groups >= 3) {
                return None;
            }
            let tail = dotted(rest).map_or(n, str::len);
            return Some(len + tail);
        }
        double |= n == 0 && groups > 0;
        groups += 1;
        len += n + 1;
    }
}

fn ipv6(text: &str) -> Found {
    let len = ipv6_len(text)?;
    let address = &text[..len];
    let ip = address.parse().map(Token::Ip6);
    Some((
        ip.map_err(|_| format!("Invalid IPv6 address {address}")),
        len,
    ))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use super::*;

    fn all(text: &str) -> Result<Vec<Token>, String> {
        let mut l = Lexer::new("t", text.to_owned(), None);
        let mut out = Vec::new();
        loop {
            match l.take().map_err(|e| e.to_string())? {
                Token::End => return Ok(out),
                t => out.push(t),
            }
        }
    }

    fn one(text: &str) -> Token {
        let mut all = all(text).unwrap();
        assert_eq!(all.len(), 1, "{text}: {all:?}");
        all.remove(0)
    }

    #[test]
    fn numbers_and_addresses() {
        assert_eq!(one("4294967295"), Token::Number(u32::MAX));
        assert_eq!(one("0x1F"), Token::Number(31));
        assert_eq!(one("192.0.2.1"), Token::Ip4([192, 0, 2, 1].into()));
        for ip in [
            "::",
            "::1",
            "2001:db8::",
            "2001:db8::1",
            "1:2:3:4:5:6:7:8",
            "::ffff:192.0.2.1",
            "fe80::12:34",
        ] {
            assert_eq!(one(ip), Token::Ip6(ip.parse().unwrap()), "{ip}");
        }
        assert_eq!(one("65000:7"), Token::Rd(65000 << 32 | 7));
        assert_eq!(one("0:65000:7"), Token::Rd(65000 << 32 | 7));
        assert_eq!(one("70000:7"), Token::Rd(2 << 48 | 70000 << 16 | 7));
        assert_eq!(one("2:7:7"), Token::Rd(2 << 48 | 7 << 16 | 7));
        assert_eq!(
            one("192.0.2.1:7"),
            Token::Rd(1 << 48 | 0xc000_0201 << 16 | 7)
        );
        assert_eq!(one("02:00:00:00:00:0a"), Token::Mac([2, 0, 0, 0, 0, 10]));
        assert_eq!(one("hex:"), Token::Bytes(vec![]));
        assert_eq!(one("hex:12:34:56"), Token::Bytes(vec![0x12, 0x34, 0x56]));
        assert_eq!(one("0123456789abcdef0123").to_string(), "BYTETEXT");
        for bad in [
            "4294967296",
            "300.0.0.1",
            "\"abc",
            "'a b'",
            "/* a",
            "$",
            "1:2:3::4::5",
        ] {
            assert!(all(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn words_signs_and_comments() {
        let text = "a_1 # b\n'c-d:1' /* e\n */ \"f g\" [= 1..5 ? * =] else: 10.0.0.0/8{16,24}";
        let said: Vec<String> = all(text).unwrap().iter().map(Token::to_string).collect();
        assert_eq!(
            said.join(" "),
            "a_1 c-d:1 TEXT '[=' NUM '..' NUM '?' '*' '=]' ELSECOL IP4 '/' NUM '{' NUM ',' NUM '}'"
        );
    }

    #[test]
    fn files_are_included() {
        let mut include = |name: &str, _: &Path| match name {
            "one" => Ok(vec![("one".into(), "1\n  include \"two\"; 2".to_owned())]),
            "two" => Ok(vec![("2a".into(), "a".into()), ("2b".into(), "b".into())]),
            "self" => Ok(vec![("self".into(), "include \"self\";".into())]),
            _ => Err("no such file".to_owned()),
        };
        let mut read = |text: &str| {
            let mut l = Lexer::new("t", text.to_owned(), Some(&mut include));
            let mut out = String::new();
            loop {
                match l.take()? {
                    Token::End => return Ok::<_, Error>(out),
                    t => write!(out, "{t}@{} ", l.last()).unwrap(),
                }
            }
        };
        assert_eq!(
            read("x\ninclude \"one\";; y include").unwrap(),
            "x@t:1:1 NUM@one:1:1 a@2a:1:1 b@2b:1:1 NUM@one:2:18 ';'@t:2:15 y@t:2:17 include@t:2:19 "
        );
        assert!(
            read("include \"self\";")
                .unwrap_err()
                .message
                .contains("depth")
        );
        assert!(read("include \"none\";").is_err());
        assert!(read("include \"one\"").is_err());
    }
}
