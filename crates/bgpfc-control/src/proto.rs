//! The line protocol between `bgpfcctl` and `bgpfcd` (`docs/control.md`):
//! one request line of words, one response of a status line, body lines
//! and a terminating `.` line.
//!
//! ```text
//! request  = word { " " word } "\n" ;
//! response = ( "+ok" | "-error: " message ) "\n" { line "\n" } ".\n" ;
//! ```
//!
//! Words may be double-quoted to contain spaces (`"a b"`); a body line
//! that would start with `.` is sent as `..` (dot-stuffing, as in SMTP).

use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};

/// Longest request line accepted.
pub const MAX_REQUEST_LEN: usize = 4096;

/// A parsed request: the words of the line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The words, quotes removed.
    pub words: Vec<String>,
}

/// A malformed request line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestError {
    /// Nothing on the line.
    Empty,
    /// A quote was not closed.
    UnterminatedQuote,
    /// Longer than [`MAX_REQUEST_LEN`].
    TooLong,
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RequestError::Empty => "empty request",
            RequestError::UnterminatedQuote => "unterminated quote",
            RequestError::TooLong => "request too long",
        })
    }
}

impl std::error::Error for RequestError {}

impl Request {
    /// Parse one line (without its newline).
    ///
    /// # Errors
    /// [`RequestError`] for an empty, over-long or badly quoted line.
    pub fn parse(line: &str) -> Result<Request, RequestError> {
        if line.len() > MAX_REQUEST_LEN {
            return Err(RequestError::TooLong);
        }
        let mut words = Vec::new();
        let mut chars = line.trim().chars().peekable();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
                continue;
            }
            let mut word = String::new();
            if c == '"' {
                chars.next();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '"' {
                        closed = true;
                        break;
                    }
                    word.push(c);
                }
                if !closed {
                    return Err(RequestError::UnterminatedQuote);
                }
            } else {
                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() {
                        break;
                    }
                    word.push(c);
                    chars.next();
                }
            }
            words.push(word);
        }
        if words.is_empty() {
            return Err(RequestError::Empty);
        }
        Ok(Request { words })
    }

    /// Quote the words back into a line, for the client.
    #[must_use]
    pub fn format(words: &[String]) -> String {
        let mut out = String::new();
        for (i, w) in words.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            if w.is_empty() || w.chars().any(|c| c.is_whitespace() || c == '"') {
                out.push('"');
                out.push_str(&w.replace('"', ""));
                out.push('"');
            } else {
                out.push_str(w);
            }
        }
        out.push('\n');
        out
    }
}

/// What the server answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// `Ok(())` or the error message.
    pub status: Result<(), String>,
    /// Body lines, without newlines.
    pub lines: Vec<String>,
}

impl Response {
    /// A successful response with these lines.
    #[must_use]
    pub fn ok(lines: Vec<String>) -> Response {
        Response {
            status: Ok(()),
            lines,
        }
    }

    /// An error response.
    #[must_use]
    pub fn error(message: impl Into<String>) -> Response {
        Response {
            status: Err(message.into()),
            lines: Vec::new(),
        }
    }

    /// Write the response in wire form.
    ///
    /// # Errors
    /// The write failure.
    pub fn write_to(&self, w: &mut impl Write) -> io::Result<()> {
        match &self.status {
            Ok(()) => w.write_all(b"+ok\n")?,
            Err(m) => {
                w.write_all(b"-error: ")?;
                w.write_all(m.replace('\n', " ").as_bytes())?;
                w.write_all(b"\n")?;
            }
        }
        let mut lines = Lines { w };
        for l in &self.lines {
            lines.line(l)?;
        }
        lines.end()
    }

    /// Read a response in wire form, for the client.
    ///
    /// # Errors
    /// An I/O error, or `InvalidData` for a malformed status line or a
    /// stream that ends before the `.` line.
    pub fn read_from(r: &mut impl BufRead) -> io::Result<Response> {
        let status = read_status(r)?;
        let mut lines = Vec::new();
        read_lines(r, |_, line| {
            lines.push(String::from_utf8_lossy(line).into_owned());
            Ok(())
        })?;
        Ok(Response { status, lines })
    }

    /// Read a response in wire form and write its lines to `w` as they come, for
    /// one that is too long to hold whole. The status is what it returns.
    ///
    /// # Errors
    /// As [`Response::read_from`], and the write failure.
    pub fn relay(
        r: &mut BufReader<impl Read>,
        w: &mut impl Write,
    ) -> io::Result<Result<(), String>> {
        let status = read_status(r)?;
        read_lines(r, |r, line| {
            w.write_all(line)?;
            w.write_all(b"\n")?;
            // Before there may be a wait for more.
            if r.buffer().is_empty() {
                w.flush()
            } else {
                Ok(())
            }
        })?;
        w.flush()?;
        Ok(status)
    }
}

fn read_status(r: &mut impl BufRead) -> io::Result<Result<(), String>> {
    let mut status = String::new();
    if r.read_line(&mut status)? == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no response"));
    }
    let status = status.trim_end_matches(['\r', '\n']);
    if status == "+ok" {
        Ok(Ok(()))
    } else if let Some(m) = status.strip_prefix("-error: ") {
        Ok(Err(m.to_owned()))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad status line",
        ))
    }
}

/// Give `each` the lines of a body as they come, without what the wire form adds.
fn read_lines<R: BufRead>(
    r: &mut R,
    mut each: impl FnMut(&R, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        if r.read_until(b'\n', &mut line)? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "response not terminated",
            ));
        }
        while let Some(b'\r' | b'\n') = line.last() {
            line.pop();
        }
        match &line[..] {
            b"." => return Ok(()),
            [b'.', rest @ ..] => each(r, rest)?,
            whole => each(r, whole)?,
        }
    }
}

/// A successful response written a line at a time, for answers too long
/// to hold whole (a full routing table). A writer dropped before
/// [`Lines::end`] leaves the response unterminated, which the client
/// reports as an error.
pub struct Lines<'a, W: Write> {
    w: &'a mut W,
}

impl<'a, W: Write> Lines<'a, W> {
    /// Write the status line.
    ///
    /// # Errors
    /// The write failure.
    pub fn begin(w: &'a mut W) -> io::Result<Lines<'a, W>> {
        w.write_all(b"+ok\n")?;
        Ok(Lines { w })
    }

    /// Write one body line, without its newline.
    ///
    /// # Errors
    /// The write failure.
    pub fn line(&mut self, l: &str) -> io::Result<()> {
        if l.starts_with('.') {
            self.w.write_all(b".")?;
        }
        self.w.write_all(l.as_bytes())?;
        self.w.write_all(b"\n")
    }

    /// Terminate the response.
    ///
    /// # Errors
    /// The write failure.
    pub fn end(self) -> io::Result<()> {
        self.w.write_all(b".\n")?;
        self.w.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_parse_and_format() {
        let r = Request::parse("show  neighbor 10.0.0.1 \"a b\"").unwrap();
        assert_eq!(r.words, ["show", "neighbor", "10.0.0.1", "a b"]);
        assert_eq!(Request::parse("  "), Err(RequestError::Empty));
        assert_eq!(
            Request::parse("x \"open"),
            Err(RequestError::UnterminatedQuote)
        );
        assert_eq!(
            Request::parse(&"x".repeat(5000)),
            Err(RequestError::TooLong)
        );
        let line = Request::format(&["clear".into(), "a b".into(), String::new(), "q\"".into()]);
        assert_eq!(line, "clear \"a b\" \"\" \"q\"\n");
        let back = Request::parse(line.trim_end()).unwrap();
        assert_eq!(back.words, ["clear", "a b", "", "q"]);
        assert_eq!(RequestError::Empty.to_string(), "empty request");
    }

    /// Line by line as they come, and an end without the last line is an error.
    #[test]
    fn a_response_is_relayed_as_it_is_read() {
        for r in [
            Response::ok(vec!["a".into(), ".b".into(), String::new(), ".".into()]),
            Response::error("no"),
        ] {
            let mut wire = Vec::new();
            r.write_to(&mut wire).unwrap();
            for room in [1, 3, 100] {
                let mut out = Vec::new();
                let mut reader = BufReader::with_capacity(room, &wire[..]);
                assert_eq!(Response::relay(&mut reader, &mut out).unwrap(), r.status);
                let out = String::from_utf8(out).unwrap();
                assert_eq!(out.split_terminator('\n').collect::<Vec<_>>(), r.lines);
            }
            let cut = &wire[..wire.len() - 2];
            let e = Response::relay(&mut BufReader::new(cut), &mut Vec::new()).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
        }
    }

    #[test]
    fn a_response_written_line_by_line_is_the_same() {
        let r = Response::ok(vec!["a".into(), ".b".into()]);
        let mut whole = Vec::new();
        r.write_to(&mut whole).unwrap();
        let mut parts = Vec::new();
        let mut lines = Lines::begin(&mut parts).unwrap();
        lines.line("a").unwrap();
        lines.line(".b").unwrap();
        lines.end().unwrap();
        assert_eq!(parts, whole);
        // Unterminated: the client sees an error, not a short answer.
        let mut cut = Vec::new();
        Lines::begin(&mut cut).unwrap().line("a").unwrap();
        assert!(Response::read_from(&mut &cut[..]).is_err());
    }

    #[test]
    fn responses_round_trip_with_dot_stuffing() {
        let r = Response::ok(vec!["line".into(), ".dot".into(), String::new()]);
        let mut buf = Vec::new();
        r.write_to(&mut buf).unwrap();
        assert_eq!(buf, b"+ok\nline\n..dot\n\n.\n");
        let back = Response::read_from(&mut &buf[..]).unwrap();
        assert_eq!(back, r);
        let e = Response::error("no such\nneighbor");
        let mut buf = Vec::new();
        e.write_to(&mut buf).unwrap();
        assert_eq!(buf, b"-error: no such neighbor\n.\n");
        let back = Response::read_from(&mut &buf[..]).unwrap();
        assert_eq!(back.status, Err("no such neighbor".to_owned()));
        assert!(Response::read_from(&mut &b""[..]).is_err());
        assert!(Response::read_from(&mut &b"?\n.\n"[..]).is_err());
        assert!(Response::read_from(&mut &b"+ok\nx\n"[..]).is_err());
    }
}
