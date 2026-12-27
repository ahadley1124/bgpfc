//! BIRD's commands (`docs/control.md`, "BIRD's commands"): `control { bird-socket PATH; }`
//! is a socket that `birdc` itself connects to, and `bgpfcctl` has a connection to the other
//! socket turned into one like it.
//!
//! What they show is put together from the same reports as what bgpfc's own commands show,
//! in the lines that BIRD 3.4.1 has for it, so that a program that reads those can read
//! these. Where bgpfcd has no such thing as BIRD, or does not count it, it says so in the
//! place of the number.

use std::collections::HashMap;
use std::io::{self, BufReader, BufWriter, Write};
use std::net::IpAddr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::{Duration, Instant, SystemTime};

use bgpfc_birdc::command::{Command, Mask, Protocols, Reload, TimeFormat};
use bgpfc_birdc::reply::{self, Out, VERSION, code};
use bgpfc_birdc::undefined;
use bgpfc_config::Config;
use bgpfc_config::bird::{self as config, Times};
use bgpfc_filter::Symbols;
use bgpfc_filter::run::evaluate;

use crate::control::{self, Clerks, CoordMsg, Ctx};
use crate::messages::RestartReport;

mod babel;
pub(crate) mod coordinator;
mod labels;
mod pipes;
mod protocols;
mod route;
mod show;
mod tables;

use coordinator::{Ask, View};

/// How long the coordinator may take: a reload stops a slow Routinator first.
const COORDINATOR: Duration = Duration::from_mins(1);

/// A client that says nothing for so long is let go.
const IDLE: Duration = Duration::from_hours(24);

/// How long a client may take to read.
const SLOW: Duration = Duration::from_mins(1);

/// What a command does: its last line, or why it could not be done.
type Done = Result<(u16, String), Failed>;

/// Why there is no answer.
pub(crate) enum Failed {
    /// The client has gone.
    Io(io::Error),
    /// With this number.
    Said(u16, String),
}

impl From<io::Error> for Failed {
    fn from(e: io::Error) -> Failed {
        Failed::Io(e)
    }
}

/// How times of bgpfcd itself are shown.
const LONG: config::TimeFormat = config::TimeFormat::Iso {
    long: true,
    digits: 3,
};

/// `format` of a configuration as a command has it.
fn time_format(format: &config::TimeFormat) -> TimeFormat {
    match format {
        config::TimeFormat::Iso { long, digits } => TimeFormat::Iso {
            long: *long,
            digits: *digits,
        },
        config::TimeFormat::Own { format, limit } => TimeFormat::Own {
            format: format.as_ref().to_owned(),
            limit: (limit.as_ref()).map(|(after, other)| (*after, other.as_ref().to_owned())),
        },
    }
}

impl From<String> for Failed {
    /// A thread of bgpfcd did not answer.
    fn from(e: String) -> Failed {
        Failed::Said(code::RELOAD_FAILED, e)
    }
}

/// The last line of what is done, with nothing to say.
fn nothing() -> (u16, String) {
    (code::OK, String::new())
}

fn silent() -> Failed {
    "the coordinator did not answer".to_owned().into()
}

/// What runs, or the promise of it.
enum Asked {
    Known(Box<View>),
    Coming(Receiver<View>),
}

impl Asked {
    fn get(self) -> Result<View, Failed> {
        match self {
            Asked::Known(view) => Ok(*view),
            Asked::Coming(rx) => rx.recv_timeout(COORDINATOR).map_err(|_| silent()),
        }
    }
}

/// A client's session.
struct Session<'a> {
    ctx: &'a Ctx,
    /// The socket, if it is one of a `cli`.
    at: Option<&'a Path>,
    /// After `restrict`.
    restricted: bool,
    /// After `timeformat`.
    time: Option<TimeFormat>,
    /// How the configuration has them.
    usual: Times,
    /// To ask of the coordinator once the command is answered.
    last: Option<Ask>,
}

/// The sockets for BIRD's commands: that of the options or the configuration, and that of every
/// other `cli` of a file in BIRD's language.
pub(crate) fn sockets(config: &Config) -> impl Iterator<Item = &Path> {
    let first = config.control.bird_socket.as_deref();
    let all = config.bird.iter().flat_map(|b| &b.sockets);
    let others = all.map(|(path, _)| Path::new(&**path));
    first
        .into_iter()
        .chain(others.filter(move |p| Some(*p) != first))
}

/// Listen on the Unix socket at `path`, with a thread for each client.
///
/// # Errors
/// That of binding it.
pub(crate) fn serve(path: &Path, ctx: Ctx) -> io::Result<()> {
    if path.exists() {
        // Left by an earlier run, as in `control::serve_unix`.
        std::fs::remove_file(path)?;
    }
    // `/run/bird` is made by whoever starts BIRD, if that is there at all.
    if let Some(dir) = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty() && !d.exists())
    {
        std::fs::create_dir_all(dir)?;
    }
    let listener = UnixListener::bind(path)?;
    let at = path.to_owned();
    bgpfc_log::info!("socket for bird's commands", path = path.display());
    Clerks::start("control-bird", listener, move |stream| {
        client(&mut BufReader::new(stream), stream, &ctx, Some(&at));
    })
}

/// Answer the commands that come from `reader`, one after the other, until the client goes. `at`
/// is the socket if it is one of a `cli`.
pub(crate) fn client(
    reader: &mut BufReader<&UnixStream>,
    stream: &UnixStream,
    ctx: &Ctx,
    at: Option<&Path>,
) {
    let _ = stream.set_read_timeout(Some(IDLE));
    let _ = stream.set_write_timeout(Some(SLOW));
    let hello = format!(
        "BIRD {VERSION} ready (bgpfc {}).",
        env!("CARGO_PKG_VERSION")
    );
    let mut session = Session {
        ctx,
        at,
        restricted: false,
        time: None,
        usual: Times::default(),
        last: None,
    };
    let to = BufWriter::with_capacity(1 << 16, stream);
    let _ = reply::serve(reader, to, &hello, |line, out| session.answer(line, out));
}

impl Session<'_> {
    fn answer(&mut self, line: &str, out: &mut dyn Out) -> io::Result<()> {
        let command = match Command::parse_with(line, &self.names_in(line)) {
            Ok(command) => command,
            Err(e) => return out.end(code::PARSE_ERROR, &self.as_bird_says(line, e)),
        };
        if command.is_restricted() && (self.restricted || self.only_looks()) {
            return out.end(code::DENIED, "Access denied");
        }
        let has_times = matches!(
            command,
            Command::ShowStatus
                | Command::ShowProtocols { .. }
                | Command::ShowRoute(_)
                | Command::ShowBfdSessions(_)
        );
        if has_times && self.time.is_none() {
            let view = self.view().ok();
            let times = view.and_then(|v| v.config.bird.as_ref().map(|b| b.times.clone()));
            self.usual = times.unwrap_or_default();
        }
        let of_igp = match &command {
            Command::ShowOspf(o) => Some(("OSPF", "", &o.name)),
            Command::ShowOther {
                kind, what, name, ..
            } => Some((*kind, *what, name)),
            _ => None,
        };
        if let Some((kind, what, name)) = of_igp
            && let Ok(v) = self.view()
        {
            let all = v.config.bird.iter().flat_map(|b| &b.protocols);
            let mut its = all.filter(|p| p.kind == kind);
            // One that is there and not running says so.
            let named = |p: &&bgpfc_config::bird::Protocol| Some(&*p.name) == name.as_deref();
            if its.clone().filter(named).any(|p| p.disabled) && !what.is_empty() {
                let text = format!("{}: is not up", name.as_deref().unwrap_or_default());
                out.line(code::of_other(kind, what), &text)?;
                return out.end(code::OK, "");
            }
            if its.any(|p| !p.disabled) {
                return self.of_igp(line, out);
            }
        }
        let answered = match self.run(&command, out) {
            // Without the number that std has for an error of the system's.
            Ok((code, text)) | Err(Failed::Said(code, text)) => {
                let text = if code == code::PARSE_ERROR {
                    self.as_bird_says(line, text)
                } else {
                    text
                };
                out.end(code, text.split(" (os error").next().unwrap_or_default())
            }
            Err(Failed::Io(e)) => Err(e),
        };
        if let Some(ask) = self.last.take() {
            let _ = self.ctx.coord.send(CoordMsg::Bird(ask));
        }
        answered
    }

    /// What `line` asks of a protocol that `bgpfc-igpd` runs.
    fn of_igp(&self, line: &str, out: &mut dyn Out) -> io::Result<()> {
        let mut lines = match self.ctx.igpd.ask(line) {
            Ok(lines) => lines,
            Err(e) => return out.end(code::RELOAD_FAILED, &e),
        };
        let mut last = lines.pop().unwrap_or_default();
        for (code, text) in lines {
            out.line(code, &text)?;
        }
        if last.0 == code::PARSE_ERROR {
            last.1 = self.as_bird_says(line, last.1);
        }
        out.end(last.0, &last.1)
    }

    /// The error `text` of `line`, in the words of BIRD if a name is not there.
    fn as_bird_says(&self, line: &str, text: String) -> String {
        let is_defined = |n: &str| {
            self.symbols(None, Some(n), &mut Written(io::sink()))
                .is_ok()
        };
        match undefined::name_of(&text, is_defined) {
            Some(name) => undefined::undefined(line, name),
            None => text,
        }
    }

    /// What names stand for in `line`: those of the configuration, if there is a filter or
    /// an expression in it.
    fn names_in(&self, line: &str) -> Arc<Symbols> {
        let mut words = line.split(|c: char| !c.is_ascii_alphabetic());
        // Any word may be cut short.
        let needs = |w: &str| w == "where" || w == "filter" || w.starts_with('e');
        if !words.any(needs) {
            return Arc::default();
        }
        let view = self.view().ok();
        let settings = view.and_then(|v| v.config.bird.as_ref().map(|b| Arc::clone(&b.symbols)));
        settings.unwrap_or_default()
    }

    fn run(&mut self, command: &Command, out: &mut dyn Out) -> Done {
        match command {
            Command::ShowStatus => self.status(out),
            Command::ShowMemory => show::memory(out),
            Command::ShowThreads => show::threads(out),
            Command::ShowProtocols { which, verbose } => self.protocols(which, *verbose, out),
            Command::ShowInterfaces { summary } => show::interfaces(*summary, out),
            Command::ShowRoute(r) => self.routes(r, out),
            Command::ShowStatic(name) => self.own_routes(name.as_deref(), out),
            Command::ShowSymbols { class, name } => self.symbols(*class, name.as_deref(), out),
            Command::ShowBfdSessions(args) => self.bfd(args, out),
            Command::ShowMplsRanges(of) => self.labels(of, out),
            // `answer` has asked for those.
            Command::ShowOspf(o) => Err(Session::not_running("OSPF", o.name.as_deref())),
            Command::ShowBabel(b) => self.babel(b, out),
            Command::ShowOther { kind, name, .. } => {
                Err(Session::not_running(kind, name.as_deref()))
            }
            Command::Disable { which, message } => {
                self.switch(which, true, message.as_deref(), out)
            }
            Command::Enable { which, message } => {
                self.switch(which, false, message.as_deref(), out)
            }
            Command::Restart { which, message } => self.restart(which, message.as_deref(), out),
            Command::Reload { which, what, how } => {
                self.reload(which, (*what, *how == Reload::Bgp), out)
            }
            Command::Configure {
                file,
                soft,
                timeout,
            } => self.configure(file.as_deref(), *soft, *timeout, out),
            Command::ConfigureCheck { file } => self.check(file.as_deref(), out),
            Command::ConfigureConfirm => {
                let confirmed = self.ask(Ask::Confirm)?;
                Ok(if confirmed {
                    (code::CONFIRMED, "Reconfiguration confirmed".to_owned())
                } else {
                    (code::NOTHING, "Nothing to do".to_owned())
                })
            }
            Command::ConfigureUndo => self.undo(out),
            Command::ConfigureStatus => self.config_status(out),
            Command::Down => Ok(self.stop(false)),
            Command::GracefulRestart => Ok(self.stop(true)),
            Command::Restrict => {
                self.restricted = true;
                Ok((code::RESTRICTED, "Access restricted".to_owned()))
            }
            Command::TimeFormat(format) => {
                self.time = Some(format.clone());
                Ok(nothing())
            }
            Command::Eval(e) => match evaluate(e, &mut self.validity()) {
                Ok(v) => Ok((code::VALUE, v.to_string())),
                // BIRD works out what it can while it reads the command.
                Err(e) => Err(Failed::Said(
                    code::PARSE_ERROR,
                    format!("filter preevaluation, line 1: {e}"),
                )),
            },
            Command::Debug { which, mask } => self.debug(which, mask),
            Command::MrtDump { table, to, filter } => {
                self.mrt_dump(table.as_deref(), to.as_deref(), filter.is_some())
            }
            Command::Dump { what, file } => self.dump(what, file),
            Command::Echo { mask, .. } => match mask {
                Mask::Off => Ok(nothing()),
                _ => Err(unlike(
                    "the log goes to standard error, and is not shown here",
                )),
            },
            Command::MrtDumpLog { which, mask } => match mask {
                Mask::Off => self.named(&self.view()?, which).map(|_| nothing()),
                _ => Err(unlike(
                    "`mrt { updates FILE; }` in the configuration has every UPDATE written",
                )),
            },
        }
    }

    /// Ask the coordinator.
    fn ask<T>(&self, ask: impl FnOnce(SyncSender<T>) -> Ask) -> Result<T, Failed> {
        let (tx, rx) = sync_channel(1);
        (self.ctx.coord.send(CoordMsg::Bird(ask(tx))))
            .map_err(|_| "bgpfcd is stopping".to_owned())?;
        rx.recv_timeout(COORDINATOR).map_err(|_| silent())
    }

    /// Whether the configuration says `restrict` of the socket.
    fn only_looks(&self) -> bool {
        let Some(at) = self.at else {
            return false;
        };
        // Who cannot tell lets nobody do anything.
        let Ok(view) = self.view() else {
            return true;
        };
        let bird = view.config.bird.as_ref();
        bird.is_some_and(|b| {
            b.sockets
                .iter()
                .any(|(p, only)| *only && Path::new(&**p) == at)
        })
    }

    fn view(&self) -> Result<View, Failed> {
        self.ask_view()?.get()
    }

    /// Ask for it, to ask others as well before it is there, unless it is known.
    fn ask_view(&self) -> Result<Asked, Failed> {
        if let Some(view) = self.ctx.latest.get() {
            return Ok(Asked::Known(Box::new(view)));
        }
        let (tx, rx) = sync_channel(1);
        let sent = self.ctx.coord.send(CoordMsg::Bird(Ask::View(tx)));
        sent.map_err(|_| "bgpfcd is stopping".to_owned())?;
        Ok(Asked::Coming(rx))
    }

    /// `time` as the session has it, or as the configuration has `usual`, or else as BIRD
    /// shows it.
    fn time(&self, time: SystemTime, usual: Option<&config::TimeFormat>) -> String {
        let now = SystemTime::now();
        match (&self.time, usual) {
            (Some(format), _) => format.show(time, now),
            (None, Some(usual)) => time_format(usual).show(time, now),
            (None, None) => TimeFormat::SHORT.show(time, now),
        }
    }

    /// The time that was so long ago.
    fn ago(&self, ago: Duration, usual: Option<&config::TimeFormat>) -> String {
        let time = SystemTime::now()
            .checked_sub(ago)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        self.time(time, usual)
    }

    fn status(&self, out: &mut dyn Out) -> Done {
        let (v, restart) = (self.ask_view()?, control::rib_restart(self.ctx, None));
        let v = v.get()?;
        let named = v.config.bird.as_ref().and_then(|b| b.hostname.as_deref());
        let host = named.map_or_else(
            || std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default(),
            str::to_owned,
        );
        out.line(
            code::VERSION,
            &format!("BIRD {VERSION} (bgpfc {})", env!("CARGO_PKG_VERSION")),
        )?;
        let usual = self.usual.base.as_ref().unwrap_or(&LONG);
        let time = |t| self.time(t, Some(usual));
        for text in [
            format!("Router ID is {}", v.config.router_id),
            format!("Hostname is {}", host.trim()),
            format!("Current server time is {}", time(SystemTime::now())),
            format!("Last reboot on {}", time(v.started)),
            format!("Last reconfiguration on {}", time(v.loaded)),
        ] {
            out.line(code::UPTIME, &text)?;
        }
        waiting_for_routes(&restart.get()?, out)?;
        let how = if v.stopping {
            "Shutdown in progress"
        } else {
            "Daemon is up and running"
        };
        Ok((code::STATUS, how.to_owned()))
    }

    /// Stop bgpfcd, once this is answered: it may be gone at once.
    fn stop(&mut self, restart: bool) -> (u16, String) {
        self.last = Some(Ask::Stop { restart });
        if restart {
            (code::RESTART, "Graceful restart requested".to_owned())
        } else {
            (code::SHUTDOWN, "Shutdown requested".to_owned())
        }
    }

    fn configure(
        &self,
        file: Option<&str>,
        soft: bool,
        timeout: Option<u32>,
        out: &mut dyn Out,
    ) -> Done {
        let path = match file {
            Some(f) => f.into(),
            None => self.view()?.file,
        };
        out.line(
            code::READING,
            &format!("Reading configuration from {}", path.display()),
        )?;
        let done = self.ask(|reply| Ask::Configure {
            file: file.map(Into::into),
            soft,
            timeout: timeout.map(|t| Duration::from_secs(t.into())),
            reply,
        })?;
        done.map_err(|e| Failed::Said(code::CONFIG_ERROR, e))?;
        if let Some(t) = timeout {
            out.line(code::UNDO_SCHEDULED, &format!("Undo scheduled in {t} s"))?;
        }
        Ok((code::RECONFIGURED, "Reconfigured".to_owned()))
    }

    fn check(&self, file: Option<&str>, out: &mut dyn Out) -> Done {
        let path = match file {
            Some(f) => f.into(),
            None => self.view()?.file,
        };
        out.line(
            code::READING,
            &format!("Reading configuration from {}", path.display()),
        )?;
        self.ask(|reply| Ask::Check { file: path, reply })?
            .map_err(|e| Failed::Said(code::CONFIG_ERROR, e))?;
        Ok((code::CONFIG_OK, "Configuration OK".to_owned()))
    }

    fn undo(&self, out: &mut dyn Out) -> Done {
        out.line(code::UNDO, "Undo requested")?;
        let Some(done) = self.ask(Ask::Undo)? else {
            return Ok((code::NOTHING, "Nothing to do".to_owned()));
        };
        done.map_err(|e| Failed::Said(code::CONFIG_ERROR, e))?;
        Ok((code::RECONFIGURED, "Reconfigured".to_owned()))
    }

    fn config_status(&self, out: &mut dyn Out) -> Done {
        let v = self.view()?;
        if v.stopping {
            out.line(6, "Shutdown in progress")?;
        } else {
            out.line(code::RECONFIGURED, "Daemon is up and running")?;
        }
        let left = |at: Instant| at.saturating_duration_since(Instant::now());
        if let Some(left) = v.undo_at.map(left) {
            let text = format!(
                "Configuration unconfirmed, undo in {} s",
                protocols::seconds(left)
            );
            out.line(code::UNDO_SCHEDULED, &text)?;
        }
        Ok(nothing())
    }

    /// There is one log for all, so its level changes for all.
    fn debug(&self, which: &Protocols, mask: &Mask) -> Done {
        let v = self.view()?;
        self.named(&v, which)?;
        bgpfc_log::init(match mask {
            Mask::Off => v.config.log_level,
            Mask::All | Mask::These(_) => v.config.log_level.max(bgpfc_log::Level::Debug),
        });
        Ok(nothing())
    }

    fn mrt_dump(&self, table: Option<&str>, to: Option<&str>, filtered: bool) -> Done {
        if filtered {
            return Err(unlike("a dump has every route"));
        }
        let said = |text: &str| Failed::Said(code::PARSE_ERROR, text.to_owned());
        let table = table.ok_or_else(|| said("Table not specified"))?;
        if !table.starts_with("master") && table != "*" {
            return Err(said("No valid tables"));
        }
        let to = to.ok_or_else(|| said("File not specified"))?;
        let written = self.ctx.mrt.dump(Path::new(to));
        let partial = format!("{to}.partial: ");
        written.map_err(|e| {
            let of_open = e.strip_prefix(&partial);
            let text = of_open.map(|e| format!("Unable to open MRT file '{to}': {e}"));
            Failed::Said(code::NO_FILE, text.unwrap_or(e))
        })?;
        Ok(nothing())
    }

    /// What there is to write of `what`, as the command that shows it has it.
    fn dump(&mut self, what: &str, file: &str) -> Done {
        let line = match what {
            "routes" => "show route table all all",
            "protocols" => "show protocols all",
            "interfaces" => "show interfaces",
            "resources" => "show memory",
            _ => return Err(unlike("there is nothing of that kind to write")),
        };
        let failed =
            |e: io::Error| Failed::Said(code::NO_FILE, format!("Failed to open file {file}: {e}"));
        // Only its owner may read it, and nothing that is there is written over.
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let f = options.open(file).map_err(failed)?;
        let mut to = Written(BufWriter::new(f));
        let command = Command::parse(line).map_err(|e| Failed::Said(code::PARSE_ERROR, e))?;
        match self.run(&command, &mut to) {
            Ok(_) => {}
            Err(Failed::Io(e)) => return Err(failed(e)),
            Err(e) => return Err(e),
        }
        to.0.flush().map_err(failed)?;
        Ok(nothing())
    }

    /// No protocol of `kind` runs, and `name`, if there is one, is of another.
    fn not_running(kind: &str, name: Option<&str>) -> Failed {
        let text = match name {
            Some(n) => format!("{n}: Not a {kind} protocol"),
            // It has a program and commands of its own (docs/igp.md).
            None if kind == "OSPF" => {
                "There is no OSPF protocol running in bgpfcd: ask bgpfc-igpd (docs/igp.md)"
                    .to_owned()
            }
            None => format!("There is no {kind} protocol running"),
        };
        Failed::Said(code::PARSE_ERROR, text)
    }

    /// The names of the neighbors, by address.
    fn names(v: &View) -> HashMap<IpAddr, Arc<str>> {
        let names = v.config.protocol_names().into_iter();
        names.map(|(a, n)| (a, n.into())).collect()
    }
}

/// The families whose routes are not chosen yet after a restart (RFC 4724 §4.1).
fn waiting_for_routes(restart: &RestartReport, out: &mut dyn Out) -> io::Result<()> {
    let Some(left) = restart.deferred.iter().map(|(.., left)| *left).max() else {
        return Ok(());
    };
    let peers: usize = restart.deferred.iter().map(|(_, peers, _)| *peers).sum();
    for text in [
        "Graceful restart recovery in progress".to_owned(),
        format!("  Waiting for {peers} channels to recover"),
        format!("  Wait timer is {}", protocols::seconds(left)),
    ] {
        out.line(code::RESTART_STATUS, &text)?;
    }
    Ok(())
}

/// Lines without numbers, for a file.
struct Written<W>(W);

impl<W: Write> Out for Written<W> {
    fn line(&mut self, _: u16, text: &str) -> io::Result<()> {
        writeln!(self.0, "{text}")
    }

    fn end(&mut self, _: u16, _: &str) -> io::Result<()> {
        Ok(())
    }
}

/// bgpfcd is not like BIRD in this.
fn unlike(why: &str) -> Failed {
    Failed::Said(code::DENIED, format!("Not in bgpfc: {why}"))
}
