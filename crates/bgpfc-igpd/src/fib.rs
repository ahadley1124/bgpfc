//! The thread that changes the kernel's routes. The kernel takes its time over many of
//! them, and Hellos cannot wait for it.

use std::collections::BTreeMap;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use bgpfc_config::ast::FibMode;
use bgpfc_config::igp;
use bgpfc_fib::{Applied, Change, Fib, Hops, Merge, Mode, Op};
use bgpfc_wire::prefix::Prefix;

use crate::kernel::{RTPROT_OSPF, spawn};

/// Failures that are logged by themselves, of those that come together.
const SHOWN: usize = 3;

/// What the thread is told.
#[derive(Debug)]
pub(crate) enum FibMsg {
    /// The routes to these are now these, with their metrics.
    Set(Vec<(Prefix, Option<(Hops, u32)>)>),
    /// The kernel may have removed some by itself.
    Verify,
    /// Install, or only say what would be done.
    Mode(FibMode),
    /// How it stands.
    Report(Sender<FibReport>),
    /// Remove all, and say when that is done.
    Clear(Sender<()>),
}

/// How the thread stands.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FibReport {
    pub(crate) mode: FibMode,
    /// Routes that there should be.
    pub(crate) wanted: usize,
    /// Changes that failed since the start.
    pub(crate) failed: u64,
}

struct Writer {
    fib: Fib,
    wanted: BTreeMap<Prefix, (Hops, u32)>,
    failed: u64,
}

fn mode(m: FibMode) -> Mode {
    match m {
        FibMode::DryRun => Mode::DryRun,
        FibMode::Install => Mode::Install,
    }
}

/// Start the thread, which removes what a run before left behind.
///
/// # Errors
/// The netlink socket's.
pub(crate) fn start(config: igp::Fib) -> Result<Sender<FibMsg>, String> {
    let mut fib = Fib::new(mode(config.mode), config.table, RTPROT_OSPF).with_metric(config.metric);
    fib.open()
        .map_err(|e| format!("cannot open a netlink socket: {e}"))?;
    let (tx, rx) = channel();
    let mut writer = Writer {
        fib,
        wanted: BTreeMap::new(),
        failed: 0,
    };
    writer.sync();
    spawn("fib", move || writer.run(&rx))?;
    Ok(tx)
}

impl Writer {
    /// Learn what is installed under our number and remove it: twice, as a prefix may
    /// have one route for each metric.
    fn sync(&mut self) {
        for _ in 0..2 {
            match self.fib.sync() {
                Ok(done) => self.report(&done, "stale routes"),
                Err(e) => bgpfc_log::error!("cannot read the routes of the kernel", error = e),
            }
        }
    }

    fn run(&mut self, rx: &Receiver<FibMsg>) {
        while let Ok(msg) = rx.recv() {
            match msg {
                FibMsg::Set(changes) => self.set(changes),
                FibMsg::Verify => {
                    let mut done = Vec::new();
                    if let Err(e) = self.fib.verify(&mut done) {
                        bgpfc_log::error!("cannot read the routes of the kernel", error = e);
                    }
                    self.report(&done, "routes put back");
                }
                FibMsg::Mode(new) => self.set_mode(new),
                FibMsg::Report(to) => {
                    let _ = to.send(FibReport {
                        mode: match self.fib.mode() {
                            Mode::DryRun => FibMode::DryRun,
                            Mode::Install => FibMode::Install,
                        },
                        wanted: self.wanted.len(),
                        failed: self.failed,
                    });
                }
                FibMsg::Clear(to) => {
                    let done = self.fib.clear();
                    self.report(&done, "routes removed");
                    let _ = to.send(());
                }
            }
        }
    }

    fn set(&mut self, changes: Vec<(Prefix, Option<(Hops, u32)>)>) {
        let mut done = Vec::new();
        for (prefix, new) in changes {
            let previous = self.wanted.get(&prefix).map(|(hops, _)| hops.clone());
            let metric = new
                .as_ref()
                .or(self.wanted.get(&prefix))
                .map_or(0, |(_, m)| *m);
            let hop = new.as_ref().map(|(hops, _)| hops.clone());
            match new {
                Some(new) => drop(self.wanted.insert(prefix, new)),
                None => drop(self.wanted.remove(&prefix)),
            }
            let change = Change {
                prefix,
                hop,
                previous,
            };
            self.fib.set_with_metric(change, metric, &mut done);
        }
        self.report(&done, "routes changed");
    }

    /// Change the mode; what is to be installed goes in at once.
    fn set_mode(&mut self, new: FibMode) {
        if self.fib.mode() == mode(new) {
            return;
        }
        self.fib.set_mode(mode(new));
        bgpfc_log::info!("fib: mode changed", mode = name(new));
        if new == FibMode::Install {
            let mut done = Vec::new();
            self.fib.reconcile_end(Merge::default(), &mut done);
            self.report(&done, "stale routes");
            let wanted = std::mem::take(&mut self.wanted);
            self.set(wanted.into_iter().map(|(p, r)| (p, Some(r))).collect());
        }
    }

    fn report(&mut self, done: &[Applied], what: &'static str) {
        let failed: Vec<&Applied> = done.iter().filter(|a| a.result.is_err()).collect();
        self.failed += failed.len() as u64;
        for a in failed.iter().take(SHOWN) {
            let Err(e) = &a.result else { continue };
            let (Op::Set { prefix, .. } | Op::Delete { prefix, .. }) = &a.op;
            bgpfc_log::error!("fib: change failed", prefix = prefix, error = e);
        }
        for a in done {
            bgpfc_log::debug!(
                "fib: route",
                op = format!("{:?}", a.op),
                dry_run = a.dry_run
            );
        }
        if let Some(first) = done.first() {
            bgpfc_log::info!(
                "fib: changes",
                what = what,
                done = done.len() - failed.len(),
                failed = failed.len(),
                mode = if first.dry_run { "dry-run" } else { "install" }
            );
        }
    }
}

pub(crate) const fn name(mode: FibMode) -> &'static str {
    match mode {
        FibMode::DryRun => "dry-run",
        FibMode::Install => "install",
    }
}

/// Remove every route, waiting for that no longer than a moment.
pub(crate) fn clear(tx: &Sender<FibMsg>) {
    let (done, wait) = channel();
    if tx.send(FibMsg::Clear(done)).is_ok() {
        let _ = wait.recv_timeout(Duration::from_secs(10));
    }
}
