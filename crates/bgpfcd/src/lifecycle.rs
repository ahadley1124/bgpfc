//! What bgpfcd tells the rest of the machine about its start and its end:
//! systemd, over its notification socket, and the operator's own programs
//! (`on-converged`, `on-stopping`), which have the IGP attract transit
//! traffic or stop doing so (RFC 6987, RFC 3277).
//!
//! A stop with `on-stopping` or `drain` goes through [`Stopping`]: the
//! program first, a wait for the IGP to act on it, the graceful shutdown of
//! the external sessions (RFC 8326), and only then the end.

use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::SyncSender;
use std::thread;
use std::time::{Duration, Instant};

use bgpfc_config::ast::Convergence;

use crate::control::CoordMsg;

/// How long one of the operator's programs may run before it is killed.
const HOOK_LIMIT: Duration = Duration::from_secs(30);

/// What a stop takes beyond its stages, at the most (`contrib/bgpfcd.service`,
/// `TimeoutStopSec`).
const STOP_LIMIT: Duration = Duration::from_secs(40);

/// systemd's notification socket (`sd_notify(3)`), if it gave us one.
#[derive(Debug, Default)]
pub(crate) struct Systemd(Option<UnixDatagram>);

impl Systemd {
    /// The socket that `NOTIFY_SOCKET` names. To be opened before bgpfcd
    /// joins a network namespace, since an abstract name is one of the
    /// namespace systemd is in.
    pub(crate) fn from_env() -> Systemd {
        let Some(name) = std::env::var_os("NOTIFY_SOCKET") else {
            return Systemd(None);
        };
        Systemd(match connect(name.as_encoded_bytes()) {
            Ok(socket) => Some(socket),
            Err(e) => {
                bgpfc_log::warn!("cannot reach systemd", error = e);
                None
            }
        })
    }

    /// Send `state`, lines of `NAME=value`.
    pub(crate) fn notify(&self, state: &str) {
        if let Some(socket) = &self.0
            && let Err(e) = socket.send(state.as_bytes())
        {
            bgpfc_log::warn!("cannot notify systemd", error = e);
        }
    }

    /// `state`, and `time` more than systemd would give what is going on.
    fn allow(&self, state: &str, time: Duration) {
        self.notify(&format!(
            "{state}\nEXTEND_TIMEOUT_USEC={}",
            time.as_micros()
        ));
    }

    /// bgpfcd runs. It is ready, unless that waits for convergence.
    pub(crate) fn started(&self, c: &Convergence) {
        if c.ready_when_converged {
            let wait = Duration::from_secs(u64::from(c.startup_wait));
            self.allow("STATUS=BGP is converging", wait + STOP_LIMIT);
        } else {
            self.notify("READY=1\nSTATUS=BGP is converging");
        }
    }
}

/// A datagram socket to `name`, a path or, after `@`, an abstract name.
fn connect(name: &[u8]) -> std::io::Result<UnixDatagram> {
    use std::os::unix::ffi::OsStrExt as _;
    let socket = UnixDatagram::unbound()?;
    // systemd reads its socket; should it not, no thread of ours waits.
    socket.set_nonblocking(true)?;
    match name.strip_prefix(b"@") {
        Some(name) => socket.connect_addr(&SocketAddr::from_abstract_name(name)?)?,
        None => socket.connect(Path::new(std::ffi::OsStr::from_bytes(name)))?,
    }
    Ok(socket)
}

/// Run the operator's `program` for `event` on a thread of its own, and tell
/// `done`, if somebody waits, when it has ended.
///
/// It has none of our capabilities, environment and descriptors but standard
/// error, and a group of its own, which is killed if it runs for more than
/// [`HOOK_LIMIT`].
pub(crate) fn run_hook(
    program: &Path,
    event: &'static str,
    seconds: u64,
    done: Option<SyncSender<CoordMsg>>,
) {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("BGPFC_EVENT", event)
        .env("BGPFC_SECONDS", seconds.to_string())
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .process_group(0);
    bgpfc_sys::clear_ambient_capabilities(&mut command);
    bgpfc_sys::inherit_only_standard_streams(&mut command);
    let name = program.display().to_string();
    let spawned = thread::Builder::new()
        .name("hook".to_owned())
        .spawn(move || {
            match wait(&mut command, HOOK_LIMIT) {
                Ok(how) => bgpfc_log::info!("hook ended", event = event, program = name, how = how),
                Err(e) => {
                    bgpfc_log::error!("hook failed", event = event, program = name, error = e);
                }
            }
            if let Some(done) = done {
                let _ = done.send(CoordMsg::HookEnded);
            }
        });
    if let Err(e) = spawned {
        bgpfc_log::error!("cannot start a hook", error = e);
    }
}

/// Run `command` to its end, for `limit` at the most.
fn wait(command: &mut Command, limit: Duration) -> Result<String, String> {
    let mut child = command.spawn().map_err(|e| e.to_string())?;
    let until = Instant::now() + limit;
    loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) if status.success() => return Ok(status.to_string()),
            Some(status) => return Err(status.to_string()),
            None if Instant::now() < until => thread::sleep(Duration::from_millis(20)),
            None => {
                // Not reaped yet, so its id, and its group's, are still its.
                let _ = bgpfc_sys::send_signal_to_group(child.id(), bgpfc_sys::ChildSignal::Kill);
                let _ = child.wait();
                return Err(format!("killed after {}s", limit.as_secs()));
            }
        }
    }
}

/// What a stop has reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// `on-stopping` runs.
    Hook,
    /// The IGP moves the traffic: `stop-wait`.
    Wait,
    /// The external neighbors move theirs: `drain`.
    Drain,
    /// bgpfcd ends.
    End,
}

/// A stop on its way.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Stopping {
    stage: Stage,
    /// When the stage is over, whatever happens.
    until: Instant,
    wait: Duration,
    drain: Duration,
}

impl Stopping {
    /// The first stage of a stop as `c` has it.
    pub(crate) fn begin(c: &Convergence, now: Instant) -> Stopping {
        let seconds = |n: u32| Duration::from_secs(u64::from(n));
        let mut s = Stopping {
            stage: Stage::Hook,
            until: now + HOOK_LIMIT + Duration::from_secs(1),
            wait: seconds(c.stop_wait),
            drain: seconds(c.drain),
        };
        if c.on_stopping.is_none() {
            s.enter(Stage::Drain, now);
        }
        s
    }

    fn enter(&mut self, stage: Stage, now: Instant) {
        self.stage = stage;
        self.until = match stage {
            Stage::Hook => self.until,
            Stage::Wait => now + self.wait,
            Stage::Drain => now + self.drain,
            Stage::End => now,
        };
        if stage == Stage::Drain && self.drain.is_zero() {
            self.stage = Stage::End;
        }
    }

    /// The stage at `now`; `ended` says that `on-stopping` has ended.
    /// Whether it is another than before comes with it.
    pub(crate) fn follow(&mut self, ended: bool, now: Instant) -> (Stage, bool) {
        let before = self.stage;
        if ended && self.stage == Stage::Hook {
            self.enter(Stage::Wait, now);
        }
        while self.stage != Stage::End && now >= self.until {
            let next = match self.stage {
                Stage::Hook => Stage::Wait,
                Stage::Wait => Stage::Drain,
                Stage::Drain | Stage::End => Stage::End,
            };
            self.enter(next, now);
        }
        (self.stage, self.stage != before)
    }

    /// The stage.
    pub(crate) fn stage(&self) -> Stage {
        self.stage
    }

    /// When the stage is over.
    pub(crate) fn until(&self) -> Instant {
        self.until
    }

    /// Tell systemd that the stop has begun, and how long it may take.
    pub(crate) fn announce(&self, systemd: &Systemd) {
        let all = HOOK_LIMIT + self.wait + self.drain + STOP_LIMIT;
        systemd.allow("STOPPING=1\nSTATUS=Stopping", all);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(hook: bool, stop_wait: u32, drain: u32) -> Convergence {
        Convergence {
            on_stopping: hook.then(|| "/x".into()),
            stop_wait,
            drain,
            ..Convergence::default()
        }
    }

    #[test]
    fn a_stop_goes_through_what_is_configured() {
        let t = Instant::now();
        let s = |n: u64| Duration::from_secs(n);
        // Nothing to do first: at once, as always.
        assert_eq!(Stopping::begin(&block(false, 5, 0), t).stage(), Stage::End);
        let mut only = Stopping::begin(&block(false, 5, 60), t);
        assert_eq!(only.stage(), Stage::Drain);
        assert_eq!(only.follow(false, t + s(59)), (Stage::Drain, false));
        assert_eq!(only.follow(false, t + s(60)), (Stage::End, true));
        // The wait counts from the end of the program.
        let mut all = Stopping::begin(&block(true, 5, 60), t);
        assert_eq!(all.follow(false, t + s(3)), (Stage::Hook, false));
        assert_eq!(all.follow(true, t + s(4)), (Stage::Wait, true));
        assert_eq!(all.until(), t + s(9));
        assert_eq!(all.follow(false, t + s(9)), (Stage::Drain, true));
        assert_eq!(all.follow(false, t + s(69)), (Stage::End, true));
        // One whose end is never told is not waited for for ever.
        let mut lost = Stopping::begin(&block(true, 0, 0), t);
        assert_eq!(lost.follow(false, t + s(31)), (Stage::End, true));
    }

    #[test]
    fn hooks_are_run_and_ended() {
        let sh = |script: &str| {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", script]).process_group(0);
            c
        };
        let limit = Duration::from_millis(300);
        assert_eq!(wait(&mut sh("exit 0"), limit).unwrap(), "exit status: 0");
        assert_eq!(
            wait(&mut sh("exit 3"), limit).unwrap_err(),
            "exit status: 3"
        );
        let begun = Instant::now();
        let e = wait(&mut sh("sleep 20 & sleep 20"), limit).unwrap_err();
        assert!(e.starts_with("killed"), "{e}");
        assert!(begun.elapsed() < Duration::from_secs(5));
        assert!(wait(&mut Command::new("/no/such"), limit).is_err());
    }

    /// `sd_notify(3)`: a datagram of assignments, to a path or to an abstract
    /// name.
    #[test]
    fn systemd_is_told() {
        let dir = std::env::temp_dir().join(format!("bgpfcd-notify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s");
        let name = format!("bgpfcd-notify-{}", std::process::id());
        let abstract_name = SocketAddr::from_abstract_name(&name).unwrap();
        for (server, to) in [
            (
                UnixDatagram::bind(&path).unwrap(),
                path.display().to_string(),
            ),
            (
                UnixDatagram::bind_addr(&abstract_name).unwrap(),
                format!("@{name}"),
            ),
        ] {
            let read = || {
                let mut buf = [0; 200];
                let n = server.recv(&mut buf).unwrap();
                String::from_utf8(buf[..n].to_vec()).unwrap()
            };
            let systemd = Systemd(Some(connect(to.as_bytes()).unwrap()));
            systemd.started(&Convergence::default());
            assert_eq!(read(), "READY=1\nSTATUS=BGP is converging");
            systemd.started(&Convergence {
                ready_when_converged: true,
                ..Convergence::default()
            });
            assert_eq!(
                read(),
                "STATUS=BGP is converging\nEXTEND_TIMEOUT_USEC=220000000"
            );
            Stopping::begin(&block(true, 5, 0), Instant::now()).announce(&systemd);
            assert_eq!(
                read(),
                "STOPPING=1\nSTATUS=Stopping\nEXTEND_TIMEOUT_USEC=75000000"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
        Systemd::default().notify("nobody");
    }
}
