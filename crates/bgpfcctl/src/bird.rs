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

/// Where BIRD has its socket.
const SOCKET: &str = "/run/bird/bird.ctl";

const USAGE: &str = "Usage: birdc [-s <control-socket>] [-v] [-r] [-l]";

/// What `birdc` was started with.
#[derive(Debug, PartialEq, Eq)]
struct Options {
    socket: String,
    /// `-r`: nothing that changes anything.
    restricted: bool,
    /// `-v`: with the numbers of the lines.
    numbers: bool,
    command: Vec<String>,
}

impl Options {
    /// Of the arguments; `None` for one that there is not.
    fn read(args: &[String]) -> Option<Options> {
        let mut o = Options {
            socket: SOCKET.to_owned(),
            restricted: false,
            numbers: false,
            command: Vec::new(),
        };
        let mut args = args.iter();
        while let Some(a) = args.next() {
            let Some(flags) = a.strip_prefix('-').filter(|f| !f.is_empty()) else {
                // The rest is the command.
                o.command = std::iter::once(a).chain(args).cloned().collect();
                break;
            };
            // Several may stand together, and a value right after its letter.
            let mut flags = flags.chars();
            while let Some(f) = flags.next() {
                match f {
                    's' => {
                        let rest = flags.as_str();
                        let value = if rest.is_empty() {
                            args.next()?.clone()
                        } else {
                            rest.to_owned()
                        };
                        o.socket = value;
                        break;
                    }
                    'r' => o.restricted = true,
                    'v' => o.numbers = true,
                    'l' => "bird.ctl".clone_into(&mut o.socket),
                    _ => return None,
                }
            }
        }
        Some(o)
    }
}

/// Be `birdc`, which bgpfcctl is where a link gives it that name: with its arguments, and
/// over the socket that bgpfcd has where BIRD has it.
pub(crate) fn birdc(args: &[String]) -> i32 {
    let Some(o) = Options::read(args) else {
        eprintln!("{USAGE}");
        return 1;
    };
    let stream = match UnixStream::connect(&o.socket) {
        Ok(stream) => stream,
        Err(e) => {
            // Without the number that Rust puts after it.
            let text = e.to_string();
            let text = text.split(" (os error").next().unwrap_or_default();
            println!(
                "Unable to connect to server control socket ({}): {text}",
                o.socket
            );
            return 1;
        }
    };
    let mut to = Daemon {
        from: BufReader::new(stream),
        numbers: o.numbers,
    };
    let done = greeted(&mut to, o.restricted).and_then(|()| {
        if o.command.is_empty() {
            return typed(&mut to).map(|()| 0);
        }
        one(&mut to, &o.command.join(" "))
    });
    match done {
        Ok(status) => status,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => 0,
        Err(_) => {
            println!("Connection closed by server");
            1
        }
    }
}

fn greeted(to: &mut Daemon, restricted: bool) -> io::Result<()> {
    reply::relay_as(&mut to.from, &mut io::stdout().lock(), to.numbers)?;
    if restricted {
        to.send("restrict")?;
        reply::relay_as(&mut to.from, &mut io::stdout().lock(), to.numbers)?;
    }
    Ok(())
}

/// A connection on which BIRD's commands are answered.
struct Daemon {
    from: BufReader<UnixStream>,
    /// Whether the numbers of the lines are shown.
    numbers: bool,
}

fn connect(socket: &str) -> io::Result<Daemon> {
    let stream = UnixStream::connect(socket)?;
    let mut d = Daemon {
        from: BufReader::new(stream),
        numbers: false,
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
            println!("{e}");
            return Ok(1);
        }
    };
    to.send(&line)?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    let code = reply::relay_as(&mut to.from, &mut out, to.numbers)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_arguments_of_birdc_are_read() {
        let read = |line: &str| {
            let args: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
            Options::read(&args)
        };
        let o = read("show protocols all").unwrap();
        assert_eq!((o.socket.as_str(), o.command.len()), (SOCKET, 3));
        let o = read("-rv -s /x/bird.ctl show status").unwrap();
        assert!(o.restricted && o.numbers);
        assert_eq!((o.socket.as_str(), o.command.len()), ("/x/bird.ctl", 2));
        let o = read("-s/x/y").unwrap();
        assert_eq!((o.socket.as_str(), o.command.len()), ("/x/y", 0));
        assert_eq!(read("-l").unwrap().socket, "bird.ctl");
        assert_eq!((read("-x"), read("-s")), (None, None));
    }
}
