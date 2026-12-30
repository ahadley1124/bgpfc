//! What the coordinator does for BIRD's commands: neighbors stopped and started, and the
//! configuration changed, for a while if nobody confirms it.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use bgpfc_config::Config;
use bgpfc_policy::Engine;

use crate::Coordinator;
use crate::messages::RibMsg;

/// What bgpfcd is running.
#[derive(Clone, Debug)]
pub(crate) struct View {
    /// The configuration.
    pub(crate) config: Arc<Config>,
    /// Its file.
    pub(crate) file: PathBuf,
    /// When bgpfcd started.
    pub(crate) started: SystemTime,
    /// When the configuration was read.
    pub(crate) loaded: SystemTime,
    /// When the one before comes back, unless this one is confirmed.
    pub(crate) undo_at: Option<Instant>,
    /// What was said to the neighbors that are down by order.
    pub(crate) messages: Vec<(IpAddr, String)>,
    /// Whether bgpfcd is about to stop.
    pub(crate) stopping: bool,
    /// The tables beside the main ones, in the order of their planes.
    pub(crate) planes: Arc<[Arc<str>]>,
    /// Since when the protocols are as they are that are no neighbors, if not since the start.
    pub(crate) since: Arc<HashMap<Arc<str>, SystemTime>>,
}

/// What the coordinator said last of what runs, until that may be another: nearly every command
/// needs it, and to wake a thread for it takes longer than all the rest.
#[derive(Clone, Debug, Default)]
pub(crate) struct Latest(Arc<Mutex<Option<View>>>);

impl Latest {
    pub(crate) fn get(&self) -> Option<View> {
        let view = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        view.clone()
    }

    fn set(&self, view: Option<View>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = view;
    }
}

/// What a command asks of the coordinator.
#[derive(Debug)]
pub(crate) enum Ask {
    /// What runs.
    View(SyncSender<View>),
    /// Stop these neighbors, or start them again; those that were not so already.
    Stopped {
        neighbors: Vec<IpAddr>,
        stopped: bool,
        message: Option<String>,
        reply: SyncSender<Vec<IpAddr>>,
    },
    /// Have these protocols that are no neighbors be disabled, or not, or start again (`None`).
    /// What is there of them before the next `Configure`.
    Switched {
        protocols: Vec<Arc<str>>,
        disabled: Option<bool>,
        reply: SyncSender<Result<(), String>>,
    },
    /// Run another configuration.
    Configure {
        /// Its file, if it is not the usual one.
        file: Option<PathBuf>,
        /// Whether routes are left alone that only changed policies concern.
        soft: bool,
        /// Go back after this time.
        timeout: Option<Duration>,
        reply: SyncSender<Result<String, String>>,
    },
    /// Whether bgpfcd could run this file.
    Check {
        file: PathBuf,
        reply: SyncSender<Result<(), String>>,
    },
    /// Keep the configuration. Whether there was something to confirm.
    Confirm(SyncSender<bool>),
    /// Go back to the configuration before; `None` if there is none.
    Undo(SyncSender<Option<Result<String, String>>>),
    /// Stop bgpfcd, with the kernel's routes and the neighbors' left for a graceful
    /// restart if so.
    Stop { restart: bool },
}

/// The configurations of BIRD's commands, beside the one that runs.
pub(crate) struct History {
    latest: Latest,
    started: SystemTime,
    loaded: SystemTime,
    /// The one that runs, for those who ask.
    now: Option<Arc<Config>>,
    /// The one before.
    before: Option<Config>,
    /// When that comes back.
    undo_at: Option<Instant>,
    /// The file that is being applied, if it is not the usual one.
    file: Option<PathBuf>,
    /// It is the one before that is being applied.
    undoing: bool,
    /// What commands have switched since the file was read: whether it is disabled now.
    switched: BTreeMap<Arc<str>, bool>,
    /// They are switching something now.
    switching: bool,
    /// Since when protocols are as they are, if not since the start.
    since: HashMap<Arc<str>, SystemTime>,
}

impl History {
    /// `latest` is where commands find what runs.
    pub(crate) fn new(latest: Latest) -> History {
        let now = SystemTime::now();
        History {
            latest,
            started: now,
            loaded: now,
            now: None,
            before: None,
            undo_at: None,
            file: None,
            undoing: false,
            switched: BTreeMap::new(),
            switching: false,
            since: HashMap::new(),
        }
    }

    /// Something may be about to change: whoever wants to know what runs has to ask.
    pub(crate) fn may_change(&mut self) {
        self.latest.set(None);
    }

    /// The configuration has other neighbors than before, of a range.
    pub(crate) fn config_differs(&mut self) {
        self.now = None;
        self.may_change();
    }

    /// Whether a command is switching protocols, and no file is read.
    pub(crate) fn is_switching(&self) -> bool {
        self.switching
    }

    /// Whether what is being applied ran before.
    pub(crate) fn is_undoing(&self) -> bool {
        self.undoing
    }

    /// The file that is being applied.
    pub(crate) fn file<'a>(&'a self, opts: &'a crate::args::Args) -> &'a std::path::Path {
        self.file.as_deref().unwrap_or(&opts.config)
    }

    /// Another configuration runs in place of `before`.
    pub(crate) fn changed(&mut self, before: Config, now: &Config) {
        let time = SystemTime::now();
        self.now = None;
        let disabled = |c: &Config| -> HashMap<Arc<str>, bool> {
            let all = c.bird.iter().flat_map(|b| &b.protocols);
            all.map(|p| (Arc::clone(&p.name), p.disabled)).collect()
        };
        let (was, is) = (disabled(&before), disabled(now));
        self.since.retain(|name, _| is.contains_key(name));
        for (name, disabled) in is {
            if was.get(&name) != Some(&disabled) {
                self.since.insert(name, time);
            }
        }
        if self.switching {
            return;
        }
        self.loaded = time;
        self.switched.clear();
        self.before = Some(before);
        self.undo_at = None;
    }

    /// When the coordinator has to go back to the one before.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.undo_at
    }
}

impl Coordinator<'_> {
    /// Do what is asked. Whether bgpfcd is to end.
    pub(crate) fn for_bird(&mut self, ask: Ask) -> bool {
        let now = Instant::now();
        match ask {
            Ask::View(reply) => {
                let view = self.view();
                self.history.latest.set(Some(view.clone()));
                let _ = reply.send(view);
            }
            Ask::Stopped {
                neighbors,
                stopped,
                message,
                reply,
            } => {
                let done = if stopped {
                    self.drains.stop(&neighbors, message.as_deref(), now)
                } else {
                    self.drains.start(&neighbors)
                };
                if !done.is_empty() {
                    let draining = RibMsg::SetDraining(self.drains.peers());
                    let _ = self.rib_tx.send(draining);
                    self.follow_drains(now);
                }
                let _ = reply.send(done);
            }
            Ask::Switched {
                protocols,
                disabled,
                reply,
            } => {
                let done = match disabled {
                    Some(disabled) => self.switch(&protocols, disabled),
                    None => (self.switch(&protocols, true))
                        .and_then(|()| self.switch(&protocols, false)),
                };
                let _ = reply.send(done);
            }
            Ask::Configure {
                file,
                soft,
                timeout,
                reply,
            } => {
                let done = self.configure(file, soft);
                if done.is_ok() {
                    self.history.undo_at = timeout.and_then(|t| now.checked_add(t));
                }
                let _ = reply.send(done);
            }
            Ask::Check { file, reply } => {
                let mut opts = self.opts.clone();
                opts.config = file;
                let _ = reply.send(crate::load_checked(&opts).map(drop));
            }
            Ask::Confirm(reply) => {
                let _ = reply.send(self.history.undo_at.take().is_some());
            }
            Ask::Undo(reply) => {
                let _ = reply.send(self.undo());
            }
            Ask::Stop { restart: false } => {
                bgpfc_log::info!("shutting down", signal = "down");
                return self.stop(now);
            }
            Ask::Stop { restart: true } => {
                bgpfc_log::info!("shutting down for a graceful restart");
                self.leave();
                return true;
            }
        }
        false
    }

    /// Go back to the configuration before if nobody confirmed the one there is.
    pub(crate) fn undo_due(&mut self, now: Instant) {
        if self.history.undo_at.is_some_and(|at| at <= now) {
            bgpfc_log::warn!("configuration not confirmed in time, going back to the one before");
            if let Some(Err(e)) = self.undo() {
                bgpfc_log::error!("cannot go back to it", error = e);
            }
        }
    }

    fn view(&mut self) -> View {
        let config = &self.config;
        let config = (self.history.now).get_or_insert_with(|| Arc::new(config.clone()));
        View {
            config: Arc::clone(config),
            file: self.opts.config.clone(),
            started: self.history.started,
            loaded: self.history.loaded,
            undo_at: self.history.undo_at,
            messages: self.drains.messages(),
            stopping: self.stopping.is_some(),
            planes: self.planes.tables(),
            since: Arc::new(self.history.since.clone()),
        }
    }

    fn configure(&mut self, file: Option<PathBuf>, soft: bool) -> Result<String, String> {
        let mut opts = self.opts.clone();
        opts.config = file.clone().unwrap_or(opts.config);
        let (new, engine) = self.steady(crate::load_checked(&opts)?);
        self.history.file = file;
        let done = self.apply(new, engine, soft);
        self.history.file = None;
        match &done {
            Ok(summary) => bgpfc_log::info!("reloaded", summary = summary),
            Err(e) => {
                bgpfc_log::error!("reload failed; running configuration kept", error = e);
            }
        }
        done
    }

    /// `new` with the main tables that there are now, if its file still has them, although it
    /// would choose others by itself: a neighbor's session is not to end because nobody else has
    /// a table any more.
    pub(crate) fn steady(&self, new: (Config, Engine)) -> (Config, Engine) {
        let (Some(old), Some(bird)) = (&self.config.bird, &new.0.bird) else {
            return new;
        };
        let source = bird.source.as_ref().filter(|_| old.main != bird.main);
        let check = &crate::rpki::check_config;
        let same = source.and_then(|s| s.switched(&BTreeMap::new(), &old.main, check).ok());
        let same = same.and_then(|mut config| {
            crate::override_with(self.opts, &mut config);
            let engine = crate::planes::engine(&config).ok()?;
            Some((config, engine))
        });
        same.unwrap_or(new)
    }

    /// Have `protocols` be disabled, or not, until the next configuration.
    fn switch(&mut self, protocols: &[Arc<str>], disabled: bool) -> Result<(), String> {
        let source = self.config.bird.as_ref().and_then(|b| b.source.clone());
        let source = source.ok_or("only the configuration changes that")?;
        let mut switched = self.history.switched.clone();
        switched.extend(protocols.iter().map(|p| (Arc::clone(p), disabled)));
        let main = self.config.bird.as_ref().map_or(&[][..], |b| &b.main);
        let new = source.switched(&switched, main, &crate::rpki::check_config);
        let mut new = new.map_err(|e| e.to_string())?;
        crate::override_with(self.opts, &mut new);
        let engine = crate::planes::engine(&new)?;
        self.history.switching = true;
        let done = self.apply(new, engine, false);
        self.history.switching = false;
        done?;
        self.history.switched = switched;
        let word = if disabled { "disabled" } else { "enabled" };
        bgpfc_log::info!(
            "protocols switched",
            protocols = protocols.join(","),
            to = word
        );
        Ok(())
    }

    fn undo(&mut self) -> Option<Result<String, String>> {
        let before = self.history.before.take()?;
        self.history.undo_at = None;
        // It ran, so that it does again.
        let Ok(engine) = bgpfc_policy::Engine::new(&before) else {
            self.history.before = Some(before);
            return Some(Err("the configuration before cannot run".to_owned()));
        };
        self.history.undoing = true;
        let done = self.apply(before.clone(), engine, false);
        self.history.undoing = false;
        if done.is_err() {
            // What it lacks may be there again when it is next asked for.
            self.history.before = Some(before);
        }
        Some(done)
    }

    /// End without a word to the neighbors, which then keep our routes (RFC 4724 §4.2), and
    /// leave the kernel's where they are for the next start.
    fn leave(&mut self) {
        self.igpd.stop();
        self.rpki.begin_stop().finish();
        self.mrt.stop();
        self.remove_sockets();
        bgpfc_log::info!("bgpfcd stopped");
    }

    /// Nobody is to find a socket that nobody answers on.
    pub(crate) fn remove_sockets(&self) {
        let own = self.config.control.socket.as_deref();
        for path in own.into_iter().chain(super::sockets(&self.config)) {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What commands find without asking is never of before something that may have changed it.
    #[test]
    fn what_runs_is_asked_again_once_it_may_differ() {
        let latest = Latest::default();
        let mut history = History::new(latest.clone());
        assert!(latest.get().is_none());
        let config = bgpfc_config::parse_str("test", "router-id 192.0.2.1; local-as 65000;");
        let view = View {
            config: Arc::new(config.unwrap()),
            file: PathBuf::from("a"),
            started: history.started,
            loaded: history.loaded,
            undo_at: None,
            messages: Vec::new(),
            stopping: false,
            planes: Arc::default(),
            since: Arc::default(),
        };
        for change in [History::may_change, |h: &mut History| h.config_differs()] {
            latest.set(Some(view.clone()));
            assert!(latest.get().is_some());
            change(&mut history);
            assert!(latest.get().is_none());
        }
    }
}
