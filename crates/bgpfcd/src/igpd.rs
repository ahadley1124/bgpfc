//! OSPF, RIP, Babel and router advertisements for a file in BIRD's language (`docs/bird.md`): a
//! `bgpfc-igpd` of our own speaks them, which bgpfcd starts, and starts again should it end, and
//! which ends with bgpfcd. A fault in it leaves BGP alone. Its routes come to the RIB thread like
//! any others, and what it is to tell its neighbors goes back, a line for each
//! ([`bgpfc_control::igp`]).
//!
//! # Threads
//! One starts the process, reads what it says and waits for it; one writes to it, so that the
//! RIB thread never waits; and one hands on what it logs.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bgpfc_bfd::Params;
use bgpfc_birdc::reply::Line;
use bgpfc_config::Config;
use bgpfc_config::bird::Interface;
use bgpfc_control::igp::{self, Asked, BabelPath, Kind, Path, Said};
use bgpfc_log::Level;
use bgpfc_policy::{OfBabel, OfOspf, OfRip};
use bgpfc_rib::local::Learned;
use bgpfc_rib::{Rib, Sink};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::scope;

use crate::bfd::{Bfd, Other, OtherReport, Part, Tell};
use crate::messages::RibMsg;

/// The program, which lies beside bgpfcd.
const PROGRAM: &str = "bgpfc-igpd";
/// How long to wait before it is started again, and how long that may become if it goes on
/// ending at once.
const PAUSE: Duration = Duration::from_secs(1);
const LONGEST: Duration = Duration::from_mins(1);
/// One that ran for so long has not ended at once.
const LONG: Duration = Duration::from_secs(30);
/// How long it may take to tell its neighbors that it goes.
const PATIENCE: Duration = Duration::from_secs(3);
/// How many routes are handed on at a time.
const TOGETHER: usize = 1000;
/// How long an answer to a command may take.
const ANSWER: Duration = Duration::from_secs(10);
/// How long the greeting may, which comes once the process has read its configuration and the
/// interfaces: without it there are no answers later.
const GREETING: Duration = Duration::from_mins(1);

/// A route of the protocol with this name, or that there is none.
pub(crate) type Found = (String, Prefix, Option<Learned>);

/// What it is started with.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Run {
    file: PathBuf,
    router_id: Ipv4Addr,
    /// The protocols of the file that it is to run, by their names.
    names: Vec<String>,
}

/// Who it is to be instead of root, and of which group.
pub(crate) type User = Option<(String, Option<String>)>;

/// What the RIB thread is told.
#[derive(Clone, Debug)]
pub(crate) enum IgpMsg {
    /// The protocols that it runs, each with its name and its place among all protocols, and
    /// where what they are to tell their neighbors goes; sent after a change of the policies.
    Protocols(Vec<(String, u16)>, Sender<Asked>),
    /// What they have found.
    Found(Vec<Found>),
    /// They know nothing any more.
    FoundNothing,
    /// It has to be told everything again that it is to tell its neighbors.
    TellAgain,
}

/// The same with the numbers that the RIB has for the protocols.
pub(crate) enum Told {
    /// Each goes by the second number, and no longer by the first; and the one in each place
    /// among them is in this one now, or gone.
    Moved(Vec<(u16, u16)>, Vec<Option<usize>>),
    /// These routes.
    Learned(Vec<(u16, Routes)>),
    /// Everything is to be told again.
    Again,
}

impl Told {
    /// Have `rib` do what they ask for.
    pub(crate) fn heed(self, rib: &mut Rib, now: Instant, out: &mut impl Sink) {
        match self {
            Told::Moved(moved, places) => {
                rib.move_igps(&places);
                rib.learn_from(&moved, now, out);
                rib.tell_igps(false, out);
            }
            Told::Learned(all) => {
                for (source, routes) in all {
                    rib.learn(source, routes, now, out);
                }
            }
            Told::Again => rib.tell_igps(true, out),
        }
    }
}

/// What the RIB thread knows of the protocols that it runs.
#[derive(Debug, Default)]
pub(crate) struct Igps {
    /// Their names, in the order of [`bgpfc_rib::Policies::igps`], each with the place of the
    /// protocol among all.
    names: Vec<(String, u16)>,
    /// Where what they are to tell goes.
    asked: Option<Sender<Asked>>,
}

impl Igps {
    /// Have the protocol in the place `igp` tell others of `prefix`, or no longer.
    pub(crate) fn tell(&self, igp: usize, prefix: Prefix, told: Option<bgpfc_rib::igp::Told>) {
        let (Some((name, _)), Some(asked)) = (self.names.get(igp), &self.asked) else {
            return;
        };
        let _ = asked.send(Asked::Tell {
            protocol: name.clone(),
            prefix,
            told: told.map(|t| igp::Told {
                type_2: t.type_2,
                is_its_own: t.is_its_own,
                metric: t.metric,
                tag: t.tag,
                via: t.via.map(|(a, i)| (Some(bgpfc_wire::scope::raw(a)), i)),
                of: t.of,
            }),
        });
    }

    /// What `msg` is to the RIB.
    pub(crate) fn take(&mut self, msg: IgpMsg) -> Told {
        match msg {
            IgpMsg::Protocols(names, asked) => {
                let moved = |(name, was): &(String, u16)| {
                    let now = names.iter().find(|n| n.0 == *name)?;
                    Some((*was, now.1))
                };
                let place = |(name, _): &(String, u16)| names.iter().position(|n| n.0 == *name);
                let places = self.names.iter().map(place).collect();
                let moved = self.names.iter().filter_map(moved).collect();
                (self.names, self.asked) = (names, Some(asked));
                Told::Moved(moved, places)
            }
            IgpMsg::Found(found) => Told::Learned(self.learned(found)),
            IgpMsg::FoundNothing => {
                Told::Moved(Vec::new(), (0..self.names.len()).map(Some).collect())
            }
            IgpMsg::TellAgain => Told::Again,
        }
    }

    /// What was found, by the place of the protocol, as the RIB takes it.
    fn learned(&self, found: Vec<Found>) -> Vec<(u16, Routes)> {
        let mut all: Vec<(u16, Routes)> = Vec::new();
        for (name, prefix, path) in found {
            let Some((_, source)) = self.names.iter().find(|n| n.0 == name) else {
                continue;
            };
            let route = (prefix, path);
            match all.last_mut() {
                Some((last, routes)) if last == source => routes.push(route),
                _ => all.push((*source, vec![route])),
            }
        }
        all
    }
}

/// Routes, each with its destination, and those that are gone.
type Routes = Vec<(Prefix, Option<Learned>)>;

fn learned(p: &Path) -> Learned {
    let kind = match p.kind {
        Kind::Intra => Some(0),
        Kind::Inter => Some(1),
        Kind::External1 => Some(2),
        Kind::External2 => Some(3),
        Kind::Rip => None,
    };
    let own = match (kind, p.router) {
        (Some(kind), IpAddr::V4(router)) => OfOspf {
            kind,
            cost: p.cost,
            external: p.external,
            tag: p.tag,
            router,
        }
        .kept(),
        _ => OfRip {
            metric: p.cost,
            tag: p.tag,
            from: Some(p.router).filter(|a| !a.is_unspecified()),
        }
        .kept(),
    };
    Learned {
        ways: (p.hops.iter())
            .map(|((gateway, oif), weight)| (*gateway, *oif, *weight))
            .collect(),
        cost: p.cost,
        rank: if kind.is_none() { p.cost } else { 0 },
        own,
    }
}

fn learned_of_babel(path: &BabelPath) -> Learned {
    let BabelPath::Route(r) = path else {
        return Learned {
            ways: Vec::new(),
            cost: 0,
            rank: 0,
            own: OfBabel::kept(None),
        };
    };
    let of = OfBabel {
        metric: r.metric,
        router: r.router,
        seqno: r.seqno,
        from: r.from,
    };
    Learned {
        ways: vec![(Some(r.gateway), r.interface, 1)],
        cost: r.metric.into(),
        rank: r.metric.into(),
        own: OfBabel::kept(Some(&of)),
    }
}

/// What the threads share.
#[derive(Debug, Default)]
struct Shared {
    /// What it is to run; `None` for nothing.
    run: Option<Run>,
    /// There is a thread that sees to it.
    is_watched: bool,
    /// That has tried to start the process.
    tried: bool,
    /// bgpfcd is privileged no longer, so that none can be started.
    dropped: bool,
    user: User,
    /// When the process that ran was told to end, if it was.
    told: Option<Instant>,
    /// Where to write to it.
    words: Option<UnixStream>,
    /// The connection for commands, past its greeting.
    commands: Option<Arc<Mutex<BufReader<UnixStream>>>>,
    /// The protocols that have a neighbor which knows all that they do.
    running: HashMap<String, bool>,
    /// The neighbors that BFD is to watch, by protocol.
    watched: HashMap<String, Vec<(IpAddr, IpAddr, u32)>>,
    /// Who does, and with what on which interfaces.
    bfd: Option<(Bfd, Links)>,
}

/// The handle.
#[derive(Clone, Debug)]
pub(crate) struct Igpd {
    shared: Arc<Mutex<Shared>>,
    rib: SyncSender<RibMsg>,
    asked: Sender<Asked>,
}

/// What sessions of BFD run with, by interface.
pub(crate) type Links = Vec<(Vec<Interface>, Params)>;

/// The same for `config`.
///
/// # Errors
/// As [`crate::bfd::params`].
pub(crate) fn links(config: &Config) -> Result<Links, String> {
    let all = config.bird.iter().flat_map(|b| &b.bfd);
    let one = |(names, bfd): &(Vec<Interface>, _)| Ok((names.clone(), crate::bfd::params(bfd)?));
    all.map(one).collect()
}

/// Have BFD watch the neighbors that are to be watched, and no others.
fn watch_neighbors(s: &Shared, asked: &Sender<Asked>) {
    let Some((bfd, links)) = &s.bfd else {
        return;
    };
    let mut all = Vec::new();
    for (protocol, sessions) in &s.watched {
        for (ours, its, on) in sessions {
            // An interface that has just gone has no name.
            let Ok(name) = bgpfc_sys::interface_name(*on) else {
                continue;
            };
            let on_it = |a: IpAddr| match a {
                IpAddr::V6(a) => scope::scoped(a, &name).unwrap_or(a).into(),
                IpAddr::V4(_) => a,
            };
            let found = links
                .iter()
                .find(|l| Interface::is_among(&l.0, &name, *ours));
            let Some((_, params)) = found else { continue };
            all.push(Other {
                path: bgpfc_bfd::Path {
                    local: on_it(*ours),
                    remote: on_it(*its),
                    multihop: false,
                },
                params: params.clone(),
                on: Some(name.clone()),
                tell: Tell::Igp(
                    asked.clone(),
                    Asked::Lost {
                        protocol: protocol.clone(),
                        neighbor: *its,
                        interface: *on,
                    },
                ),
            });
        }
    }
    bfd.others(Part::Igp, all);
}

/// What the other threads have done to it is done.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The names of the protocols of `config` that `bgpfc-igpd` runs, each with its place among all.
pub(crate) fn protocols(config: &Config) -> Vec<(String, u16)> {
    let all = config.bird.iter().flat_map(|b| b.igps());
    all.map(|p| (p.name.to_owned(), p.source)).collect()
}

impl Igpd {
    /// None yet.
    ///
    /// # Errors
    /// There is no room for a thread.
    pub(crate) fn new(rib: SyncSender<RibMsg>, user: User) -> Result<Igpd, String> {
        let shared = Arc::new(Mutex::new(Shared {
            user,
            ..Shared::default()
        }));
        let (asked, rx) = channel();
        let to = Arc::clone(&shared);
        spawn("to-igpd", move || write(&rx, &to))?;
        Ok(Igpd { shared, rib, asked })
    }

    /// What the RIB thread is told of the protocols of `config`.
    pub(crate) fn protocols(&self, config: &Config) -> RibMsg {
        RibMsg::Igp(IgpMsg::Protocols(protocols(config), self.asked.clone()))
    }

    /// Run those protocols of `config`, which is that of `file`, or nothing if it has none. What
    /// runs already goes on, with what changed.
    pub(crate) fn configure(&self, config: &Config, file: &std::path::Path) {
        let names: Vec<String> = protocols(config).into_iter().map(|p| p.0).collect();
        let mut shared = lock(&self.shared);
        // Once it has ended there may be no right to start it again.
        let stays = shared.dropped && shared.words.is_some();
        let run = (!names.is_empty() || stays).then(|| Run {
            file: file.to_owned(),
            router_id: config.router_id.to_u32().into(),
            names,
        });
        let was = std::mem::replace(&mut shared.run, run.clone());
        let Some(run) = run else {
            end(&mut shared);
            return;
        };
        if was.is_some() && shared.words.is_some() {
            let file = run.file.display().to_string();
            let asked = Asked::Configure(run.router_id, run.names, file);
            let _ = self.asked.send(asked);
        }
        if shared.is_watched {
            return;
        }
        if shared.dropped {
            bgpfc_log::error!(
                "OSPF, RIP, RAdv and Babel take a restart: bgpfcd has not the privileges to start them"
            );
            return;
        }
        let (own, rib) = (Arc::clone(&self.shared), self.rib.clone());
        let asked = self.asked.clone();
        shared.is_watched = true;
        if let Err(e) = spawn("igpd", move || watch(&own, &rib, &asked)) {
            shared.is_watched = false;
            bgpfc_log::error!("cannot start bgpfc-igpd", error = e);
        }
    }

    /// Have `bfd` watch its neighbors, with `links`.
    pub(crate) fn watch_with(&self, bfd: &Bfd, links: Links) {
        let mut shared = lock(&self.shared);
        shared.bfd = Some((bfd.clone(), links));
        watch_neighbors(&shared, &self.asked);
    }

    /// The sessions of BFD that are for its neighbors.
    pub(crate) fn sessions(&self) -> Vec<OtherReport> {
        let bfd = lock(&self.shared).bfd.as_ref().map(|b| b.0.clone());
        bfd.map_or_else(Vec::new, |b| b.report_others())
    }

    /// Have it go back to what it ran before.
    pub(crate) fn undo(&self) {
        let _ = self.asked.send(Asked::Undo);
    }

    /// Nothing can be started from now on that needs privileges: once this is back, what there
    /// is to start has been.
    pub(crate) fn unprivileged(&self) {
        let until = Instant::now() + PATIENCE;
        let mut shared = lock(&self.shared);
        while shared.is_watched && !shared.tried && Instant::now() < until {
            drop(shared);
            std::thread::sleep(Duration::from_millis(1));
            shared = lock(&self.shared);
        }
        shared.dropped = true;
    }

    /// End it, and wait until it has said good-bye.
    pub(crate) fn stop(&self) {
        let until = Instant::now() + PATIENCE;
        let mut shared = lock(&self.shared);
        shared.run = None;
        end(&mut shared);
        while shared.is_watched && Instant::now() < until {
            drop(shared);
            std::thread::sleep(Duration::from_millis(10));
            shared = lock(&self.shared);
        }
    }

    /// Whether the protocol called `name` has a neighbor that knows all that it does.
    pub(crate) fn is_running(&self, name: &str) -> bool {
        lock(&self.shared).running.get(name) == Some(&true)
    }

    /// The answer to `command`, one of BIRD's.
    ///
    /// # Errors
    /// There is none.
    pub(crate) fn ask(&self, command: &str) -> Result<Vec<(u16, String)>, String> {
        let commands = lock(&self.shared).commands.clone();
        let commands = commands.ok_or("bgpfc-igpd is not running")?;
        let mut stream = lock(&commands);
        let asked = writeln!(stream.get_mut(), "{command}");
        asked.map_err(|e| format!("bgpfc-igpd: {e}"))?;
        answer(&mut stream)
    }
}

/// One answer.
fn answer(from: &mut BufReader<UnixStream>) -> Result<Vec<(u16, String)>, String> {
    let mut lines: Vec<(u16, String)> = Vec::new();
    loop {
        let mut line = String::new();
        match from.read_line(&mut line) {
            Ok(0) => return Err("bgpfc-igpd is gone".to_owned()),
            Ok(_) => {}
            Err(e) => return Err(format!("bgpfc-igpd: {e}")),
        }
        let line = Line::read(&line);
        let before = lines.last().map_or(0, |l| l.0);
        lines.push((line.code.unwrap_or(before), line.text));
        if line.is_last {
            return Ok(lines);
        }
    }
}

/// Have the process find that we are gone.
fn end(shared: &mut Shared) {
    if let Some(words) = shared.words.take() {
        shared.told = Some(Instant::now());
        let _ = words.shutdown(Shutdown::Both);
    }
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> Result<(), String> {
    let started = std::thread::Builder::new().name(name.to_owned()).spawn(f);
    started.map(drop).map_err(|e| e.to_string())
}

/// Write what the process is to know. What there is nobody for is said again to the next one.
fn write(rx: &Receiver<Asked>, shared: &Mutex<Shared>) {
    while let Ok(first) = rx.recv() {
        let all = std::iter::once(first).chain(rx.try_iter().take(TOGETHER));
        let mut lines: Vec<String> = all.map(|a| a.to_string()).collect();
        lines.push(String::new());
        let words = lock(shared).words.as_ref().map(UnixStream::try_clone);
        if let Some(Ok(mut words)) = words {
            // One that is gone is found out by who reads.
            let _ = words.write_all(lines.join("\n").as_bytes());
        }
    }
}

/// The process, with its ends of the sockets.
struct Started {
    child: Child,
    words: UnixStream,
    commands: UnixStream,
}

fn start(run: &Run, user: &User) -> std::io::Result<Started> {
    let (words, its_words) = UnixStream::pair()?;
    let (commands, its_commands) = UnixStream::pair()?;
    commands.set_read_timeout(Some(ANSWER))?;
    commands.set_write_timeout(Some(ANSWER))?;
    let beside = std::env::current_exe()?.with_file_name(PROGRAM);
    // Installed elsewhere, it is looked for like any program.
    let program = if beside.exists() {
        beside
    } else {
        PROGRAM.into()
    };
    let end = |s: UnixStream| Stdio::from(OwnedFd::from(s));
    let mut command = Command::new(program);
    if let Some((user, group)) = user {
        command.args(["--user", user]);
        command.args(group.iter().flat_map(|g| ["--group", g]));
    }
    let child = command
        .arg("-c")
        .arg(&run.file)
        .args(["--under", &run.router_id.to_string()])
        .args(["--only", &run.names.join(",")])
        .stdin(end(its_words))
        .stdout(end(its_commands))
        .stderr(Stdio::piped())
        .spawn()?;
    Ok(Started {
        child,
        words,
        commands,
    })
}

/// Run the process for as long as there is something for it to run.
fn watch(shared: &Mutex<Shared>, rib: &SyncSender<RibMsg>, asked: &Sender<Asked>) {
    let mut pause = PAUSE;
    loop {
        let (run, user) = {
            let mut s = lock(shared);
            let Some(run) = s.run.clone() else {
                s.is_watched = false;
                return;
            };
            (run, s.user.clone())
        };
        let began = Instant::now();
        let started = start(&run, &user);
        lock(shared).tried = true;
        match started {
            Ok(started) => {
                bgpfc_log::info!("bgpfc-igpd started", pid = started.child.id());
                follow(started, shared, rib, asked);
            }
            Err(e) => bgpfc_log::error!("cannot start bgpfc-igpd", program = PROGRAM, error = e),
        }
        let is_told = {
            let mut s = lock(shared);
            (s.words, s.commands) = (None, None);
            s.running.clear();
            s.watched.clear();
            watch_neighbors(&s, asked);
            let is_told = s.told.take().is_some();
            if s.run.is_none() {
                continue;
            }
            is_told
        };
        // Its neighbors have lost it too.
        let _ = rib.send(RibMsg::Igp(IgpMsg::FoundNothing));
        if lock(shared).dropped {
            bgpfc_log::error!("bgpfc-igpd is gone until bgpfcd is started again");
            lock(shared).is_watched = false;
            return;
        }
        if is_told {
            // There is something to run again, as after `restart` of the one protocol.
            pause = PAUSE;
            continue;
        }
        if began.elapsed() > LONG {
            pause = PAUSE;
        }
        bgpfc_log::error!(
            "bgpfc-igpd ended, and is started again",
            in_seconds = pause.as_secs()
        );
        std::thread::sleep(pause);
        pause = (pause * 2).min(LONGEST);
    }
}

/// Hand on what the process says until it ends.
fn follow(
    started: Started,
    shared: &Mutex<Shared>,
    rib: &SyncSender<RibMsg>,
    asked: &Sender<Asked>,
) {
    let Started {
        mut child,
        words,
        commands,
    } = started;
    if let Some(log) = child.stderr.take() {
        let _ = spawn("igpd-log", move || hand_on(log));
    }
    let mut commands = BufReader::new(commands);
    let patient = |c: &BufReader<UnixStream>, time| c.get_ref().set_read_timeout(Some(time));
    let greeted = patient(&commands, GREETING).is_ok()
        && answer(&mut commands).is_ok()
        && patient(&commands, ANSWER).is_ok();
    {
        let mut s = lock(shared);
        s.words = words.try_clone().ok();
        s.commands = greeted.then(|| Arc::new(Mutex::new(commands)));
        if s.run.is_none() {
            end(&mut s);
        }
    }
    // It knows nothing yet of what to tell others.
    let _ = rib.send(RibMsg::Igp(IgpMsg::TellAgain));
    let mut from = BufReader::new(words);
    let mut found: Vec<Found> = Vec::new();
    let mut line = String::new();
    while from.read_line(&mut line).is_ok_and(|n| n > 0) {
        match line.trim_end().parse() {
            Ok(Said::Route {
                protocol,
                prefix,
                path,
            }) => found.push((protocol, prefix, path.as_ref().map(learned))),
            Ok(Said::Babel {
                protocol,
                prefix,
                path,
            }) => found.push((protocol, prefix, Some(learned_of_babel(&path)))),
            Ok(Said::Neighbors { protocol, any }) => {
                lock(shared).running.insert(protocol, any);
            }
            Ok(Said::Watched { protocol, sessions }) => {
                let mut s = lock(shared);
                s.watched.insert(protocol, sessions);
                watch_neighbors(&s, asked);
            }
            Ok(Said::Done) => {}
            Err(e) => bgpfc_log::error!("bgpfc-igpd says", error = e),
        }
        line.clear();
        // As long as there is more to read, that goes with it.
        if found.len() >= TOGETHER || !from.buffer().contains(&b'\n') && !found.is_empty() {
            let _ = rib.send(RibMsg::Igp(IgpMsg::Found(std::mem::take(&mut found))));
        }
    }
    finish(&mut child);
}

/// Wait for the process, which has closed its socket, and not without end.
fn finish(child: &mut Child) {
    let until = Instant::now() + PATIENCE;
    loop {
        match child.try_wait() {
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
            Ok(Some(status)) => {
                bgpfc_log::info!("bgpfc-igpd ended", status = status);
                return;
            }
            Err(_) => return,
        }
    }
}

/// Have what the process logs go where our own lines do.
fn hand_on(from: ChildStderr) {
    for line in BufReader::new(from).lines().map_while(Result::ok) {
        // The time, the level and the rest.
        let mut parts = line.splitn(3, ' ');
        let level = parts.nth(1).and_then(Level::parse);
        let rest = parts.next().map(str::trim_start);
        match (level, rest) {
            (Some(level), Some(rest)) => bgpfc_log::hand_on(level, rest),
            _ => bgpfc_log::hand_on(Level::Warn, &line),
        }
    }
}
