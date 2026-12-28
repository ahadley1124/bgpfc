//! `bgpfcctl`: command-line client for `bgpfcd` over its Unix socket
//! (`docs/control.md`). The words on the command line are the request;
//! the daemon's body lines are printed as they are. What is no command of its own is taken
//! for one of BIRD's ([`bird`]).
#![forbid(unsafe_code)]

mod bird;

use std::io::{BufReader, BufWriter, Write};
use std::os::unix::net::UnixStream;

use bgpfc_control::proto::{Request, Response};

/// The socket `contrib/bgpfc.conf` configures.
const DEFAULT_SOCKET: &str = "/run/bgpfc/bgpfc.sock";

const USAGE: &str = "\
usage: bgpfcctl [-s SOCKET] COMMAND...

  -s, --socket PATH   control socket (default /run/bgpfc/bgpfc.sock,
                      or $BGPFC_SOCKET)

commands:
  show neighbors
  show neighbor ADDR
  show routes [FAMILY] [PREFIX] [held]
  show routes [FAMILY] refused-to NEIGHBOR
  show fib
  show nexthops
  show status
  show convergence
  show damping [ADDR]
  show memory
  show rpki
  show rpki transitions
  show rpki validate PREFIX ASN
  show rpki aspa ASN
  show mrt
  show flowspec
  show bmp
  clear neighbor ADDR [MESSAGE]
  clear neighbor ADDR soft
  clear neighbor ADDR hard-reset [MESSAGE]
  clear damping [ADDR]
  graceful-shutdown ADDR|all [wait SECONDS] [message TEXT]
  graceful-shutdown ADDR|all cancel
  dump mrt FILE
  reload
  fib mode dry-run|install
  stats                     (bgpfcd built with --features profiling)

BIRD's commands, as birdc takes them, in full or in short:
  show protocols [all]      and all others: `bgpfcctl show route for ADDR`
  bird COMMAND              for one that bgpfcctl has too, as `show status`
  bird                      to type them one after the other; `?` lists them
";

fn main() {
    let mut args = std::env::args();
    let program = args.next().unwrap_or_default();
    let mut args: Vec<String> = args.collect();
    // A link to it with the name of BIRD's client, or of the one without an editor for lines.
    if matches!(program.rsplit('/').next(), Some("birdc" | "birdcl")) {
        std::process::exit(bird::birdc(&args));
    }
    let mut socket = std::env::var("BGPFC_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET.to_owned());
    while let Some(first) = args.first() {
        match first.as_str() {
            "-s" | "--socket" => {
                if args.len() < 2 {
                    eprintln!("bgpfcctl: {first} needs a value");
                    std::process::exit(2);
                }
                socket.clone_from(&args[1]);
                args.drain(..2);
            }
            "-h" | "--help" => {
                print!("{USAGE}");
                return;
            }
            _ => break,
        }
    }
    if args.is_empty() {
        eprint!("{USAGE}");
        std::process::exit(2);
    }
    if args[0] == "bird" {
        std::process::exit(bird::run(&socket, &args[1..]));
    }
    match talk(&socket, &args) {
        // `docs/control.md`, "BIRD's commands".
        Ok(Err(m)) if m.starts_with("unknown command") && bird::knows(&args) => {
            std::process::exit(bird::run(&socket, &args));
        }
        Ok(Ok(())) => {}
        Ok(Err(m)) => {
            eprintln!("bgpfcctl: {m}");
            std::process::exit(1);
        }
        // Whoever read the lines has enough of them.
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => {
            eprintln!("bgpfcctl: {socket}: {e}");
            std::process::exit(1);
        }
    }
}

/// Print the answer to `words` as it comes. What it returns is whether bgpfcd did
/// what it was asked.
fn talk(socket: &str, words: &[String]) -> std::io::Result<Result<(), String>> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(90)))?;
    // Of another kind than when nobody reads what is printed.
    (stream.write_all(Request::format(words).as_bytes())).map_err(std::io::Error::other)?;
    let mut reader = BufReader::new(stream);
    let mut out = BufWriter::new(std::io::stdout().lock());
    Response::relay(&mut reader, &mut out)
}

#[cfg(test)]
mod tests {
    use super::USAGE;

    /// The forms `bgpfcd` accepts for `clear neighbor` (its `Command::parse`,
    /// `docs/control.md`), including the RFC 8538 §3 Hard Reset.
    #[test]
    fn the_usage_lists_every_form_of_clear_neighbor() {
        for form in [
            "clear neighbor ADDR [MESSAGE]",
            "clear neighbor ADDR soft",
            "clear neighbor ADDR hard-reset [MESSAGE]",
        ] {
            assert!(
                USAGE.lines().any(|l| l.trim() == form),
                "`{form}` is not in the usage:\n{USAGE}"
            );
        }
    }
}
