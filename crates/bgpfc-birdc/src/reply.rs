//! What goes over the socket: a line for each command, and lines with a number of four
//! digits in answer. A minus sign after the number says that more lines follow, and a space
//! in place of number and sign that the line has the number of the one before.

use std::io::{self, BufRead, Read as _, Write};

/// The numbers of answers.
pub mod code {
    /// Done, with nothing to say.
    pub const OK: u16 = 0;
    /// The greeting.
    pub const WELCOME: u16 = 1;
    /// A configuration is being read.
    pub const READING: u16 = 2;
    /// It is applied.
    pub const RECONFIGURED: u16 = 3;
    /// The daemon stops.
    pub const SHUTDOWN: u16 = 7;
    /// It is disabled already.
    pub const WAS_DISABLED: u16 = 8;
    /// It is disabled now.
    pub const DISABLED: u16 = 9;
    /// It is enabled already.
    pub const WAS_ENABLED: u16 = 10;
    /// It is enabled now.
    pub const ENABLED: u16 = 11;
    /// It was restarted.
    pub const RESTARTED: u16 = 12;
    /// How the daemon does.
    pub const STATUS: u16 = 13;
    /// How many routes there are.
    pub const ROUTE_COUNT: u16 = 14;
    /// Routes are imported or exported again.
    pub const RELOADING: u16 = 15;
    /// Only what changes nothing is allowed from here on.
    pub const RESTRICTED: u16 = 16;
    /// The configuration is confirmed.
    pub const CONFIRMED: u16 = 18;
    /// There is nothing to undo or to confirm.
    pub const NOTHING: u16 = 19;
    /// The configuration is right.
    pub const CONFIG_OK: u16 = 20;
    /// The configuration before is to come back.
    pub const UNDO: u16 = 21;
    /// It is to come back unless this one is confirmed.
    pub const UNDO_SCHEDULED: u16 = 22;
    /// The value of an expression.
    pub const VALUE: u16 = 23;
    /// The graceful restart under way.
    pub const RESTART_STATUS: u16 = 24;
    /// The daemon stops for a graceful restart.
    pub const RESTART: u16 = 25;
    /// The version.
    pub const VERSION: u16 = 1000;
    /// An interface.
    pub const INTERFACE: u16 = 1001;
    /// A protocol.
    pub const PROTOCOL: u16 = 1002;
    /// An address of an interface.
    pub const ADDRESS: u16 = 1003;
    /// The flags of an interface.
    pub const INTERFACE_FLAGS: u16 = 1004;
    /// A line of the summary of interfaces.
    pub const INTERFACE_SUMMARY: u16 = 1005;
    /// Something of a protocol.
    pub const PROTOCOL_DETAILS: u16 = 1006;
    /// A route.
    pub const ROUTE: u16 = 1007;
    /// Its type.
    pub const ROUTE_TYPE: u16 = 1008;
    /// A route of our own.
    pub const STATIC_ROUTE: u16 = 1009;
    /// A name of the configuration.
    pub const SYMBOL: u16 = 1010;
    /// Since when, and who.
    pub const UPTIME: u16 = 1011;
    /// An attribute of a route.
    pub const ATTRIBUTE: u16 = 1012;
    /// The memory in use.
    pub const MEMORY: u16 = 1018;
    /// A BFD session.
    pub const BFD: u16 = 1020;
    /// A range of labels.
    pub const MPLS: u16 = 1026;
    /// OSPF's neighbors.
    pub const OSPF_NEIGHBORS: u16 = 1013;
    /// OSPF.
    pub const OSPF: u16 = 1014;
    /// OSPF's interfaces.
    pub const OSPF_INTERFACES: u16 = 1015;
    /// OSPF's routers and networks.
    pub const OSPF_TOPOLOGY: u16 = 1016;
    /// RIP's interfaces.
    pub const RIP_INTERFACES: u16 = 1021;
    /// RIP's neighbors.
    pub const RIP_NEIGHBORS: u16 = 1022;
    /// The interfaces with router advertisements.
    pub const RADV_INTERFACES: u16 = 1028;
    /// OSPF's LSAs.
    pub const OSPF_LSAS: u16 = 1017;
    /// Babel's interfaces.
    pub const BABEL_INTERFACES: u16 = 1023;
    /// Babel's neighbors.
    pub const BABEL_NEIGHBORS: u16 = 1024;
    /// What Babel knows of prefixes.
    pub const BABEL_ENTRIES: u16 = 1025;
    /// The heading of the protocols.
    pub const PROTOCOLS: u16 = 2002;
    /// The heading of the summary of interfaces.
    pub const INTERFACES: u16 = 2005;
    /// There is no such route.
    pub const NO_ROUTE: u16 = 8001;
    /// The configuration is wrong.
    pub const CONFIG_ERROR: u16 = 8002;
    /// There is no such protocol.
    pub const NO_PROTOCOL: u16 = 8003;
    /// The routes cannot be had again.
    pub const RELOAD_FAILED: u16 = 8006;
    /// It is not allowed.
    pub const DENIED: u16 = 8007;
    /// The expression has no value.
    pub const EVAL_FAILED: u16 = 8008;
    /// A file cannot be written.
    pub const NO_FILE: u16 = 8009;
    /// The command is too long.
    pub const TOO_LONG: u16 = 9000;
    /// The command is wrong.
    pub const PARSE_ERROR: u16 = 9001;
    /// That name is not of what it should be.
    pub const WRONG_SYMBOL: u16 = 9002;

    /// What is shown of a protocol that has commands of its own
    /// ([`Command::ShowOther`](crate::command::Command::ShowOther)).
    #[must_use]
    pub fn of_other(kind: &str, what: &str) -> u16 {
        match (kind, what) {
            ("RIP", "interfaces") => RIP_INTERFACES,
            ("RIP", _) => RIP_NEIGHBORS,
            ("RAdv", _) => RADV_INTERFACES,
            _ => PROTOCOL_DETAILS,
        }
    }
}

/// The request that has a connection to the socket of `bgpfcctl` go on as one of `birdc`'s.
pub const SWITCH: &str = "bird";

/// The version of BIRD whose commands and answers these are.
pub const VERSION: &str = "3.4.1";

/// The longest command.
pub const LONGEST: usize = 4096;

/// Where an answer goes.
pub trait Out {
    /// A line of it, with more to come.
    ///
    /// # Errors
    /// Of writing.
    fn line(&mut self, code: u16, text: &str) -> io::Result<()>;

    /// The last line.
    ///
    /// # Errors
    /// Of writing.
    fn end(&mut self, code: u16, text: &str) -> io::Result<()>;
}

/// Answer the commands that come from `from`, one after the other, until the client goes:
/// `answer` has one in full, and where its answer goes. `hello` greets the client.
///
/// # Errors
/// Of reading and writing.
pub fn serve(
    from: &mut impl BufRead,
    to: impl Write,
    hello: &str,
    mut answer: impl FnMut(&str, &mut dyn Out) -> io::Result<()>,
) -> io::Result<()> {
    let mut reply = Reply::new(to);
    reply.end(code::WELCOME, hello)?;
    loop {
        let mut raw = Vec::new();
        let limit = u64::try_from(LONGEST).unwrap_or(u64::MAX);
        if from.take(limit).read_until(b'\n', &mut raw)? == 0 {
            return Ok(());
        }
        if raw.last() != Some(&b'\n') {
            // What is left of it would be taken for the next one.
            return reply.end(code::TOO_LONG, "Command too long");
        }
        let line = String::from_utf8_lossy(&raw);
        match line.trim() {
            "" => reply.end(code::OK, "")?,
            line => answer(line, &mut reply)?,
        }
    }
}

/// Writes one answer after the other.
pub struct Reply<W> {
    out: W,
    last: Option<u16>,
}

impl<W: Write> Out for Reply<W> {
    fn line(&mut self, code: u16, text: &str) -> io::Result<()> {
        Reply::line(self, code, text)
    }

    fn end(&mut self, code: u16, text: &str) -> io::Result<()> {
        Reply::end(self, code, text)
    }
}

impl<W: Write> Reply<W> {
    /// To write to `out`.
    pub fn new(out: W) -> Reply<W> {
        Reply { out, last: None }
    }

    /// A line of an answer that goes on.
    ///
    /// # Errors
    /// Of writing.
    pub fn line(&mut self, code: u16, text: &str) -> io::Result<()> {
        for part in text.split('\n') {
            if self.last == Some(code) {
                self.out.write_all(b" ")?;
                self.out.write_all(part.as_bytes())?;
                self.out.write_all(b"\n")?;
            } else {
                writeln!(self.out, "{code:04}-{part}")?;
            }
            self.last = Some(code);
        }
        Ok(())
    }

    /// The last line of an answer.
    ///
    /// # Errors
    /// Of writing.
    pub fn end(&mut self, code: u16, text: &str) -> io::Result<()> {
        self.last = None;
        writeln!(self.out, "{code:04} {text}")?;
        self.out.flush()
    }
}

/// A line that came from the daemon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// Its number, if it says one.
    pub code: Option<u16>,
    /// Whether it ends the answer.
    pub is_last: bool,
    /// What it says.
    pub text: String,
}

impl Line {
    /// Read one from `line`.
    #[must_use]
    pub fn read(line: &str) -> Line {
        let line = line.trim_end_matches(['\r', '\n']);
        if let Some((number, rest)) = line.split_at_checked(4)
            && number.bytes().all(|b| b.is_ascii_digit())
            && let Ok(code) = number.parse()
            && let Some(text) = rest
                .strip_prefix(['-', ' '])
                .or(Some(rest).filter(|r| r.is_empty()))
        {
            return Line {
                code: Some(code),
                is_last: !rest.starts_with('-'),
                text: text.to_owned(),
            };
        }
        let text = line.strip_prefix([' ', '+']).unwrap_or(line);
        Line {
            code: None,
            is_last: false,
            text: text.to_owned(),
        }
    }
}

/// Print the answer that `from` has to `out`. The number it ended with; an error if it was
/// cut short.
///
/// # Errors
/// Of reading and writing.
pub fn relay(from: &mut impl BufRead, out: &mut impl Write) -> io::Result<u16> {
    relay_as(from, out, false)
}

/// The same, with the numbers of the lines as they came `with_numbers`.
///
/// # Errors
/// Likewise.
pub fn relay_as(
    from: &mut impl BufRead,
    out: &mut impl Write,
    with_numbers: bool,
) -> io::Result<u16> {
    let mut raw = String::new();
    loop {
        raw.clear();
        if from.read_line(&mut raw)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let line = Line::read(&raw);
        // An empty last line only ends the answer.
        if with_numbers {
            // One with the number of the line before is set under that.
            let indent = if raw.starts_with(' ') { "    " } else { "" };
            write!(out, "{indent}{raw}")?;
        } else if !(line.is_last && line.text.is_empty()) {
            writeln!(out, "{}", line.text)?;
        }
        if line.is_last {
            out.flush()?;
            return Ok(line.code.unwrap_or(code::OK));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_go_and_come_back() {
        let mut raw = Vec::new();
        let mut r = Reply::new(&mut raw);
        r.line(code::PROTOCOLS, "Name Proto").unwrap();
        r.line(code::PROTOCOL, "up1 BGP").unwrap();
        r.line(code::PROTOCOL, "up2 BGP").unwrap();
        r.end(code::OK, "").unwrap();
        r.line(code::PROTOCOL, "up1 BGP\nmore").unwrap();
        r.end(code::NO_PROTOCOL, "No protocols match").unwrap();
        assert_eq!(
            String::from_utf8(raw.clone()).unwrap(),
            "2002-Name Proto\n1002-up1 BGP\n up2 BGP\n0000 \n1002-up1 BGP\n more\n8003 No protocols match\n"
        );
        let mut from = raw.as_slice();
        let mut shown = Vec::new();
        assert_eq!(relay(&mut from, &mut shown).unwrap(), 0);
        assert_eq!(shown, b"Name Proto\nup1 BGP\nup2 BGP\n");
        assert_eq!(
            relay(&mut from, &mut Vec::new()).unwrap(),
            code::NO_PROTOCOL
        );
        assert!(relay(&mut from, &mut Vec::new()).is_err(), "nothing left");
    }

    #[test]
    fn text_that_looks_like_a_number_is_told_apart() {
        assert_eq!(Line::read(" 1234 routes\n").text, "1234 routes");
        assert_eq!(Line::read("0000\n").code, Some(0));
        assert!(Line::read("0000\n").is_last);
        assert_eq!(Line::read("x").code, None);
        assert_eq!(Line::read("12\\u{e9}4").code, None);
    }
}
