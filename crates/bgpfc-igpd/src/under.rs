//! Running under bgpfcd, for the `ospf`, `rip`, `radv` and `babel` protocols of a file in BIRD's language
//! (`docs/bird.md`): bgpfcd has the one table that there is, so that the routes go to it and
//! not to the kernel, and it says what to tell others of. Standard input is the socket for
//! both ([`bgpfc_control::igp`]), and standard output one for commands.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Sender, SyncSender, channel};

use bgpfc_control::igp::{Asked, Kind, Path, Said};
use bgpfc_ospf::PathKind;

use crate::bird;
use crate::daemon::Msg;
use crate::kernel::spawn;

/// What goes to bgpfcd.
pub(crate) struct Link {
    /// To the thread that writes, so that ours never waits.
    tx: Sender<Said>,
    /// What was said of the neighbors of each protocol.
    neighbors: BTreeMap<String, bool>,
    /// Which it was told last that BFD is to watch.
    watched: BTreeMap<String, Vec<(IpAddr, IpAddr, u32)>>,
}

fn socket(fd: BorrowedFd<'_>) -> Result<UnixStream, String> {
    let own = fd.try_clone_to_owned();
    own.map(UnixStream::from)
        .map_err(|e| format!("no socket of bgpfcd's: {e}"))
}

impl Link {
    /// Listen to bgpfcd, whose words come as messages.
    ///
    /// # Errors
    /// There are no sockets, or no threads for them.
    pub(crate) fn start(to: SyncSender<Msg>) -> Result<Link, String> {
        let (words, commands) = (std::io::stdin(), std::io::stdout());
        let (words, commands) = (socket(words.as_fd())?, socket(commands.as_fd())?);
        let mut out = words
            .try_clone()
            .map_err(|e| format!("no socket of bgpfcd's: {e}"))?;
        let (tx, rx) = channel::<Said>();
        spawn("to-bgpfcd", move || {
            while let Ok(first) = rx.recv() {
                let all = std::iter::once(first).chain(rx.try_iter().take(1000));
                let mut lines: Vec<String> = all.map(|s| s.to_string()).collect();
                lines.push(String::new());
                // bgpfcd is gone, which the thread that reads finds out.
                if out.write_all(lines.join("\n").as_bytes()).is_err() {
                    return;
                }
            }
        })?;
        let asked = to.clone();
        spawn("from-bgpfcd", move || {
            for line in BufReader::new(words).lines().map_while(Result::ok) {
                let what = match line.parse::<Asked>() {
                    Ok(what) => what,
                    Err(e) => {
                        bgpfc_log::error!("bgpfcd says", error = e);
                        continue;
                    }
                };
                if asked.send(Msg::Asked(what)).is_err() {
                    return;
                }
            }
            let _ = asked.send(Msg::Alone);
        })?;
        spawn("commands", move || {
            bird::client(&mut BufReader::new(&commands), &commands, &to);
        })?;
        Ok(Link {
            tx,
            neighbors: BTreeMap::new(),
            watched: BTreeMap::new(),
        })
    }

    pub(crate) fn say(&self, said: Said) {
        let _ = self.tx.send(said);
    }

    /// Say which neighbors of `protocol` BFD is to watch, if that is news.
    pub(crate) fn watch(&mut self, protocol: &str, sessions: Vec<(IpAddr, IpAddr, u32)>) {
        let before = self.watched.get(protocol);
        if before.map_or(sessions.is_empty(), |b| *b == sessions) {
            return;
        }
        self.watched.insert(protocol.to_owned(), sessions.clone());
        let protocol = protocol.to_owned();
        self.say(Said::Watched { protocol, sessions });
    }

    /// Say whether `protocol` has a neighbor that knows all that it does, if that is news.
    pub(crate) fn neighbors(&mut self, protocol: &str, any: bool) {
        if self.neighbors.get(protocol) != Some(&any) {
            self.neighbors.insert(protocol.to_owned(), any);
            let protocol = protocol.to_owned();
            self.say(Said::Neighbors { protocol, any });
        }
    }
}

/// `p` as bgpfcd is told of it, `on` being the kernel's number of an interface and how much of the
/// traffic goes there; `None` if it is to a network that is told of alone, and that
/// we are not on.
pub(crate) fn path(p: &bgpfc_ospf::Path, on: impl Fn(u32) -> (u32, u16)) -> Option<Path> {
    // Two interfaces of OSPF may be on one of the kernel's.
    let hops: BTreeMap<_, _> = (p.hops.iter())
        .map(|h| {
            let (interface, weight) = on(h.interface);
            ((h.gateway, interface), weight)
        })
        .collect();
    let hops: Vec<_> = hops.into_iter().collect();
    if hops.is_empty() {
        return None;
    }
    Some(Path {
        kind: match p.kind {
            PathKind::IntraArea => Kind::Intra,
            PathKind::InterArea => Kind::Inter,
            PathKind::External1 => Kind::External1,
            PathKind::External2 => Kind::External2,
        },
        cost: p.cost,
        external: p.external,
        tag: p.tag,
        router: p.router.into(),
        hops,
    })
}
