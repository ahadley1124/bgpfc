//! What the kernel has: its interfaces, and the routes of others that we may tell of.

use std::sync::mpsc::SyncSender;
use std::thread;
use std::time::Duration;

use bgpfc_fib::FibError;
use bgpfc_fib::interfaces::{Interfaces, Watch};
use bgpfc_fib::kernel::{Event, Of};
use bgpfc_fib::monitor::Monitor;
use bgpfc_wire::prefix::Prefix;

use crate::daemon::Msg;

/// `RTPROT_OSPF`, `RTPROT_ISIS` and `RTPROT_RIP`, `<linux/rtnetlink.h>`: the routes that are ours.
pub(crate) const RTPROT_OSPF: u8 = 188;
pub(crate) const RTPROT_ISIS: u8 = 187;
pub(crate) const RTPROT_RIP: u8 = 189;

/// How long to wait before the table is read again after something went wrong.
const PAUSE: Duration = Duration::from_secs(1);

/// The kernel's route to a prefix with one metric: who installed it, or that it is
/// gone.
pub(crate) type KernelRoute = ((Prefix, u32), Option<u8>);

/// Read the interfaces, and follow them on a thread of its own.
///
/// # Errors
/// The socket's.
pub(crate) fn watch_interfaces(tx: SyncSender<Msg>) -> Result<Interfaces, String> {
    let fail = |e: FibError| format!("cannot read the interfaces: {e}");
    let mut watch = Watch::open().map_err(fail)?;
    let first = watch.next(Duration::ZERO).map_err(fail)?;
    let follow = move || {
        loop {
            match watch.next(Duration::from_secs(3600)) {
                Ok(None) => {}
                Ok(Some(all)) => {
                    if tx.send(Msg::Interfaces(all)).is_err() {
                        return;
                    }
                }
                Err(e) => {
                    bgpfc_log::error!("cannot follow the interfaces", error = e);
                    thread::sleep(PAUSE);
                }
            }
        }
    };
    spawn("interfaces", follow)?;
    Ok(first.unwrap_or_default())
}

/// Follow the kernel's main table on a thread of its own.
///
/// # Errors
/// The socket's.
pub(crate) fn watch_routes(tx: SyncSender<Msg>) -> Result<(), String> {
    // Ours too, as one protocol may tell of what the other has; no route is of
    // `RTPROT_UNSPEC`.
    let mut monitor =
        Monitor::open(Of::main(0)).map_err(|e| format!("cannot follow the routes: {e}"))?;
    let follow = move || {
        while let Err(e) = follow_routes(&mut monitor, &tx) {
            bgpfc_log::warn!("reading the kernel's routes again", why = e);
            thread::sleep(PAUSE);
        }
    };
    spawn("routes", follow)
}

/// Tell of the table, and then of what changes, until it cannot be followed; `Ok` when
/// nobody listens any more.
fn follow_routes(monitor: &mut Monitor, tx: &SyncSender<Msg>) -> Result<(), String> {
    let snapshot = monitor.snapshot().map_err(|e| e.to_string())?;
    let mut mirror = snapshot.mirror;
    let all = mirror
        .routes()
        .filter(|(p, ..)| p.prefix_len() > 0)
        .map(|(p, metric, used)| ((p, metric), used.protocol));
    if tx.send(Msg::Table(all.collect())).is_err() {
        return Ok(());
    }
    loop {
        let mut changed: Vec<KernelRoute> = Vec::new();
        for event in monitor.next_events().map_err(|e| e.to_string())? {
            // IPv4 drops the routes of an interface that goes without a word.
            if matches!(&event, Event::Link(l) if !l.up)
                || matches!(event, Event::LinkGone(_) | Event::AddressGone(_))
            {
                return Err("an interface or address went".to_owned());
            }
            match mirror.apply(&event) {
                // Whether a default route goes to the others is said apart.
                Ok(Some((prefix, _))) if prefix.prefix_len() == 0 => {}
                Ok(Some(key)) => {
                    changed.push((key, mirror.used(&key).map(|u| u.protocol)));
                }
                Ok(None) => {}
                Err(_) => return Err("a change that cannot be placed".to_owned()),
            }
        }
        if !changed.is_empty() && tx.send(Msg::Routes(changed)).is_err() {
            return Ok(());
        }
    }
}

/// Start a thread.
///
/// # Errors
/// There is no room for one.
pub(crate) fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> Result<(), String> {
    let started = thread::Builder::new().name(name.to_owned()).spawn(f);
    started
        .map(drop)
        .map_err(|e| format!("cannot start a thread: {e}"))
}
