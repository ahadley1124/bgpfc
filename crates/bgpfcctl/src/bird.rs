//! BIRD's commands (`docs/control.md`), one of the command line or as many as are typed, with
//! the short forms and the help that `birdc` has.

use std::io::{self, BufRead, BufReader, IsTerminal as _, Write as _};
use std::os::unix::net::UnixStream;

use bgpfc_birdc::reply::{self, SWITCH};
use bgpfc_birdc::table;

/// Whether `words` may be one of them.
pub(crate) fn knows(words: &[String]) -> bool {
    table::expand(&words.join(" ")).is_ok()
}

/// Have the command of `words` carried out, or those that are typed if there are none. What
/// the process is to end with: 1 if one alone could not be done, as with bgpfcctl's own.
pub(crate) fn run(socket: &str, words: &[String]) -> i32 {
    let done = connect(socket).and_then(|mut to| {
        if words.is_empty() {
            return typed(&mut to).map(|()| 0);
        }
        one(&mut to, &words.join(" "))
    });
    match done {
        Ok(status) => status,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => 0,
        Err(e) => {
            eprintln!("bgpfcctl: {socket}: {e}");
            1
        }
    }
}

/// A connection on which BIRD's commands are answered.
struct Daemon {
    from: BufReader<UnixStream>,
}

fn connect(socket: &str) -> io::Result<Daemon> {
    let stream = UnixStream::connect(socket)?;
    let mut d = Daemon {
        from: BufReader::new(stream),
    };
    d.send(SWITCH)?;
    // The greeting.
    reply::relay(&mut d.from, &mut io::sink())?;
    Ok(d)
}

impl Daemon {
    fn send(&mut self, line: &str) -> io::Result<()> {
        // In one write, and of another kind than when nobody reads what is printed.
        (self
            .from
            .get_mut()
            .write_all(format!("{line}\n").as_bytes()))
        .map_err(io::Error::other)
    }
}

/// Carry out one command.
fn one(to: &mut Daemon, line: &str) -> io::Result<i32> {
    let line = match table::expand(line) {
        Ok(line) => line,
        Err(e) => {
            eprintln!("bgpfcctl: {e}");
            return Ok(1);
        }
    };
    to.send(&line)?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    let code = reply::relay(&mut to.from, &mut out)?;
    Ok(i32::from(code >= 8000))
}

/// Those that are typed, until `exit` or the end.
fn typed(to: &mut Daemon) -> io::Result<()> {
    let stdin = io::stdin().lock();
    let asks = stdin.is_terminal();
    let ask = || {
        if asks {
            print!("bird> ");
        }
        io::stdout().flush()
    };
    ask()?;
    for line in stdin.lines() {
        let line = line?;
        let line = line.trim();
        if let Some(before) = line.strip_suffix('?') {
            println!("{}", table::help(before));
        } else if matches!(line, "exit" | "quit") {
            return Ok(());
        } else if !line.is_empty() {
            one(to, line)?;
        }
        ask()?;
    }
    Ok(())
}
