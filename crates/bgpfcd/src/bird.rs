//! BIRD's commands (`docs/control.md`, "BIRD's commands"): `control { bird-socket PATH; }`
//! is a socket that `birdc` itself connects to, and `bgpfcctl` has a connection to the other
//! socket turned into one like it.
//!
//! What they show is put together from the same reports as what bgpfc's own commands show,
//! in the lines that BIRD 2.20.1 has for it, so that a program that reads those can read
//! these. Where bgpfcd has no such thing as BIRD, or does not count it, it says so in the
//! place of the number.

use std::collections::HashMap;
use std::io::{self, BufRead as _, BufReader, BufWriter, Read as _, Write};
use std::net::IpAddr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::{Duration, SystemTime};

use bgpfc_birdc::command::{Command, Mask, Protocols, TimeFormat};
use bgpfc_birdc::reply::{LONGEST, Reply, code};

use crate::control::{self, Clerks, CoordMsg, Ctx};
use crate::messages::RestartReport;

pub(crate) mod coordinator;
mod protocols;
mod route;
mod show;

use coordinator::{Ask, View};

/// The version whose commands these are.
const BIRD: &str = "2.20.1";

/// How long the coordinator may take: a reload stops a slow Routinator first.
const COORDINATOR: Duration = Duration::from_mins(1);

/// A client that says nothing for so long is let go.
const IDLE: Duration = Duration::from_hours(24);

/// How long a client may take to read.
const SLOW: Duration = Duration::from_mins(1);

/// Where an answer goes.
pub(crate) trait Out {
    /// A line of it, with more to come.
    fn line(&mut self, code: u16, text: &str) -> io::Result<()>;
    /// The last line.
    fn end(&mut self, code: u16, text: &str) -> io::Result<()>;
}

impl<W: Write> Out for Reply<W> {
    fn line(&mut self, code: u16, text: &str) -> io::Result<()> {
        Reply::line(self, code, text)
    }

    fn end(&mut self, code: u16, text: &str) -> io::Result<()> {
        Reply::end(self, code, text)
    }
}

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

/// A client's session.
struct Session<'a> {
    ctx: &'a Ctx,
    /// After `restrict`.
    restricted: bool,
    /// After `timeformat`.
    time: Option<TimeFormat>,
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
    let listener = UnixListener::bind(path)?;
    bgpfc_log::info!("socket for bird's commands", path = path.display());
    Clerks::start("control-bird", listener, move |stream| {
        client(&mut BufReader::new(stream), stream, &ctx);
    })
}

/// Answer the commands that come from `reader`, one after the other, until the client goes.
pub(crate) fn client(
    reader: &mut BufReader<&UnixStream>,
    stream: &UnixStream,
    ctx: &Ctx,
) -> Option<()> {
    stream.set_read_timeout(Some(IDLE)).ok()?;
    stream.set_write_timeout(Some(SLOW)).ok()?;
    let mut reply = Reply::new(BufWriter::with_capacity(1 << 16, stream));
    let hello = format!("BIRD {BIRD} ready (bgpfc {}).", env!("CARGO_PKG_VERSION"));
    reply.end(code::WELCOME, &hello).ok()?;
    let mut session = Session {
        ctx,
        restricted: false,
        time: None,
    };
    loop {
        let mut raw = Vec::new();
        let limit = u64::try_from(LONGEST).unwrap_or(u64::MAX);
        let n = reader.take(limit).read_until(b'\n', &mut raw).ok()?;
        if n == 0 {
            return None;
        }
        if raw.last() != Some(&b'\n') {
            // What is left of it would be taken for the next one.
            let _ = reply.end(code::TOO_LONG, "Command too long");
            return None;
        }
        let line = String::from_utf8_lossy(&raw);
        session.answer(line.trim(), &mut reply).ok()?;
    }
}

impl Session<'_> {
    fn answer(&mut self, line: &str, out: &mut dyn Out) -> io::Result<()> {
        // `birdc` ends without a word; others may take leave.
        if line.is_empty() {
            return out.end(code::OK, "");
        }
        let command = match Command::parse(line) {
            Ok(command) => command,
            Err(e) => return out.end(code::PARSE_ERROR, &e),
        };
        if self.restricted && command.is_restricted() {
            return out.end(code::DENIED, "Access denied");
        }
        match self.run(&command, out) {
            Ok((code, text)) | Err(Failed::Said(code, text)) => out.end(code, &text),
            Err(Failed::Io(e)) => Err(e),
        }
    }

    fn run(&mut self, command: &Command, out: &mut dyn Out) -> Done {
        match command {
            Command::ShowStatus => self.status(out),
            Command::ShowMemory => show::memory(out),
            Command::ShowProtocols { which, verbose } => self.protocols(which, *verbose, out),
            Command::ShowInterfaces { summary } => show::interfaces(*summary, out),
            Command::ShowRoute(r) => self.routes(r, out),
            Command::ShowStatic(name) => self.own_routes(name.as_deref(), out),
            Command::ShowSymbols { class, name } => self.symbols(*class, name.as_deref(), out),
            Command::ShowBfdSessions(args) => self.bfd(args, out),
            Command::ShowMplsRanges => self.labels(out),
            Command::ShowOther { kind, name } => Err(Session::not_running(kind, name.as_deref())),
            Command::Disable { which, message } => {
                self.switch(which, true, message.as_deref(), out)
            }
            Command::Enable { which, message } => {
                self.switch(which, false, message.as_deref(), out)
            }
            Command::Restart { which, message } => self.restart(which, message.as_deref(), out),
            Command::Reload { which, what } => self.reload(which, *what, out),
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
            Command::Down => self.stop(false),
            Command::GracefulRestart => self.stop(true),
            Command::Restrict => {
                self.restricted = true;
                Ok((code::RESTRICTED, "Access restricted".to_owned()))
            }
            Command::TimeFormat(format) => {
                self.time = Some(format.clone());
                Ok(nothing())
            }
            Command::Eval(e) => match e.value(&bgpfc_birdc::expr::Nothing) {
                Ok(v) => Ok((code::VALUE, v.evaluated())),
                Err(e) => {
                    // BIRD works out what it can while it reads the command.
                    let text = if e.starts_with("syntax error") {
                        e
                    } else {
                        format!("filter preevaluation, line 1: {e}")
                    };
                    Err(Failed::Said(code::PARSE_ERROR, text))
                }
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
            Command::MrtDumpLog { mask, .. } => match mask {
                Mask::Off => Ok(nothing()),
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

    fn view(&self) -> Result<View, Failed> {
        self.ask_view()?
            .recv_timeout(COORDINATOR)
            .map_err(|_| silent())
    }

    /// Ask for it, to ask others as well before it is there.
    fn ask_view(&self) -> Result<Receiver<View>, Failed> {
        let (tx, rx) = sync_channel(1);
        let sent = self.ctx.coord.send(CoordMsg::Bird(Ask::View(tx)));
        sent.map_err(|_| "bgpfcd is stopping".to_owned())?;
        Ok(rx)
    }

    /// `time` as the session has it, or as `usual`.
    fn time(&self, time: SystemTime, usual: &TimeFormat) -> String {
        let format = self.time.as_ref().unwrap_or(usual);
        format.show(time, SystemTime::now())
    }

    /// The time that was so long ago.
    fn ago(&self, ago: Duration) -> String {
        let time = SystemTime::now()
            .checked_sub(ago)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        self.time(time, &TimeFormat::SHORT)
    }

    fn status(&self, out: &mut dyn Out) -> Done {
        let (v, restart) = (self.ask_view()?, control::rib_restart(self.ctx, None));
        let v = v.recv_timeout(COORDINATOR).map_err(|_| silent())?;
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        out.line(
            code::VERSION,
            &format!("BIRD {BIRD} (bgpfc {})", env!("CARGO_PKG_VERSION")),
        )?;
        let time = |t| self.time(t, &TimeFormat::LONG);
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

    fn stop(&self, restart: bool) -> Done {
        let ask = CoordMsg::Bird(Ask::Stop { restart });
        self.ctx
            .coord
            .send(ask)
            .map_err(|_| "bgpfcd is stopping".to_owned())?;
        Ok(if restart {
            (code::RESTART, "Graceful restart ordered".to_owned())
        } else {
            (code::SHUTDOWN, "Shutdown requested".to_owned())
        })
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
        if let Some(left) = v.undo_in {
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
        written.map_err(|e| Failed::Said(code::NO_FILE, e))?;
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
        let failed = |e: io::Error| Failed::Said(code::NO_FILE, format!("{file}: {e}"));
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
    fn names(v: &View) -> HashMap<IpAddr, String> {
        v.config.protocol_names().into_iter().collect()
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
