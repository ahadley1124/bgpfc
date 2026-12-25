//! The thread that changes the kernel's routes. The kernel takes its time over many of
//! them, and Hellos cannot wait for it.

use std::collections::BTreeMap;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use bgpfc_config::ast::FibMode;
use bgpfc_config::igp;
use bgpfc_fib::{Applied, Change, Fib, Hops, Merge, Mode, Op};
use bgpfc_wire::prefix::Prefix;

use crate::kernel::{RTPROT_ISIS, RTPROT_OSPF, spawn};

/// Failures that are logged by themselves, of those that come together.
const SHOWN: usize = 3;

/// What the thread is told.
#[derive(Debug)]
pub(crate) enum FibMsg {
    /// The routes to these are now these.
    Set(Vec<(Prefix, Option<Wanted>)>),
    /// The kernel may have removed some by itself.
    Verify,
    /// Install, or only say what would be done.
    Mode(FibMode),
    /// How it stands.
    Report(Sender<FibReport>),
    /// Remove all, and say when that is done.
    Clear(Sender<()>),
}

/// A route that is to be there.
#[derive(Clone, Debug)]
pub(crate) struct Wanted {
    pub(crate) hops: Hops,
    pub(crate) metric: u32,
    /// Its `rtm_protocol`.
    pub(crate) protocol: u8,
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
    /// One for each protocol that routes are installed under.
    fibs: [(u8, Fib); 2],
    mode: FibMode,
    wanted: BTreeMap<Prefix, Wanted>,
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
    let mut fibs = [RTPROT_OSPF, RTPROT_ISIS].map(|protocol| {
        let fib = Fib::new(mode(config.mode), config.table, protocol);
        (protocol, fib.with_metric(config.metric))
    });
    for (_, fib) in &mut fibs {
        fib.open()
            .map_err(|e| format!("cannot open a netlink socket: {e}"))?;
    }
    let (tx, rx) = channel();
    let mut writer = Writer {
        fibs,
        mode: config.mode,
        wanted: BTreeMap::new(),
        failed: 0,
    };
    writer.sync();
    spawn("fib", move || writer.run(&rx))?;
    Ok(tx)
}

impl Writer {
    /// Learn what is installed under our numbers and remove it: twice, as a prefix may
    /// have one route for each metric.
    fn sync(&mut self) {
        for n in [0, 0, 1, 1] {
            match self.fibs[n].1.sync() {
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
                    for (_, fib) in &mut self.fibs {
                        if let Err(e) = fib.verify(&mut done) {
                            bgpfc_log::error!("cannot read the routes of the kernel", error = e);
                        }
                    }
                    self.report(&done, "routes put back");
                }
                FibMsg::Mode(new) => self.set_mode(new),
                FibMsg::Report(to) => {
                    let _ = to.send(FibReport {
                        mode: self.mode,
                        wanted: self.wanted.len(),
                        failed: self.failed,
                    });
                }
                FibMsg::Clear(to) => {
                    let done: Vec<_> = (self.fibs.iter_mut())
                        .flat_map(|(_, fib)| fib.clear())
                        .collect();
                    self.report(&done, "routes removed");
                    let _ = to.send(());
                }
            }
        }
    }

    fn set(&mut self, changes: Vec<(Prefix, Option<Wanted>)>) {
        let mut done = Vec::new();
        for (prefix, new) in changes {
            let old = match &new {
                Some(new) => self.wanted.insert(prefix, new.clone()),
                None => self.wanted.remove(&prefix),
            };
            // A route that another protocol has now goes first: the kernel has one of each
            // metric.
            let moved = |old: &&Wanted| new.as_ref().is_none_or(|n| n.protocol != old.protocol);
            if let Some(old) = old.as_ref().filter(moved) {
                self.change(prefix, None, Some(old), &mut done);
            }
            if let Some(new) = &new {
                let same = old.as_ref().filter(|old| old.protocol == new.protocol);
                self.change(prefix, Some(new), same, &mut done);
            }
        }
        self.report(&done, "routes changed");
    }

    /// Have `new` in place of `old`, of one protocol.
    fn change(
        &mut self,
        prefix: Prefix,
        new: Option<&Wanted>,
        old: Option<&Wanted>,
        done: &mut Vec<Applied>,
    ) {
        let Some(either) = new.or(old) else { return };
        let fib = self.fibs.iter_mut().find(|(p, _)| *p == either.protocol);
        let change = Change {
            prefix,
            hop: new.map(|w| w.hops.clone()),
            previous: old.map(|w| w.hops.clone()),
        };
        if let Some((_, fib)) = fib {
            fib.set_with_metric(change, either.metric, done);
        }
    }

    /// Change the mode; what is to be installed goes in at once.
    fn set_mode(&mut self, new: FibMode) {
        if self.mode == new {
            return;
        }
        self.mode = new;
        for (_, fib) in &mut self.fibs {
            fib.set_mode(mode(new));
        }
        bgpfc_log::info!("fib: mode changed", mode = name(new));
        if new == FibMode::Install {
            let mut done = Vec::new();
            for (_, fib) in &mut self.fibs {
                fib.reconcile_end(Merge::default(), &mut done);
            }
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
