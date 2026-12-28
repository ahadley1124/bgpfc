//! The kernel FIB: rtnetlink message codec (pure, Miri-tested) and the
//! reconciliation of the routes the RIB wants against the routes the
//! kernel has (AGENTS.md §3, "FIB"; README, "FIB dry-run").
//!
//! Routes carry our protocol number in one table; nothing else is ever
//! touched. Each goes through [`Hops`]: a gateway, and the interface when
//! the caller knows it, or several of these that share the traffic. In dry-run mode every operation is computed
//! and reported but not sent. The socket comes from `bgpfc-sys`;
//! everything else here is `#![forbid(unsafe_code)]`.
//!
//! Implements: `rtnetlink(7)` `RTM_NEWROUTE` / `RTM_DELROUTE` /
//! `RTM_GETROUTE`; RFC 8950 §3 (IPv6 next hop for IPv4 routes via
//! `RTA_VIA`).
//!
//! It also reads, without writing, what the kernel's main table holds
//! and how it changes ([`kernel`]: route, interface and address
//! notifications, decoded and filtered; `monitor`: the subscribed socket,
//! a snapshot and the changes after it), for the RIB to resolve next hops
//! against (RFC 4271 §9.1.2, §9.1.2.1).
//!
//! And it has the kernel filter traffic as flow specifications say
//! ([`filter`], RFC 8955), through nftables ([`nft`]), in tables of its own.
#![forbid(unsafe_code)]

pub mod arrivals;
mod blocks;
pub mod filter;
pub mod hops;
#[cfg(not(miri))]
pub mod interfaces;
pub mod kernel;
pub mod mirror;
#[cfg(not(miri))]
pub mod monitor;
pub mod netlink;
pub mod nft;
pub mod reconcile;
pub mod route;

use std::collections::HashSet;
use std::fmt;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

#[cfg(not(miri))]
use arrivals::{Arrival, Way};
pub use hops::{Hop, Hops, Weighted};
pub use reconcile::{Check, Found, Merge, Op, Routes, Table};
pub use route::RouteMsg;

/// Whether operations are sent to the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Compute and report, send nothing.
    DryRun,
    /// Send.
    Install,
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Mode::DryRun => "dry-run",
            Mode::Install => "install",
        })
    }
}

/// Why an operation failed.
#[derive(Debug)]
pub enum FibError {
    /// The socket could not be used.
    Io(std::io::Error),
    /// The kernel refused with this errno (positive).
    Kernel(i32),
    /// The kernel's reply was malformed.
    Protocol(netlink::NetlinkError),
    /// The kernel has another route with this destination and metric, in
    /// this table (`EEXIST`, `<asm-generic/errno-base.h>`): another
    /// program's, which bgpfcd leaves in place rather than replace it.
    Occupied,
}

impl fmt::Display for FibError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FibError::Io(e) => write!(f, "netlink socket: {e}"),
            FibError::Kernel(errno) => {
                write!(
                    f,
                    "kernel refused: {}",
                    std::io::Error::from_raw_os_error(*errno)
                )
            }
            FibError::Protocol(e) => write!(f, "netlink reply: {e}"),
            FibError::Occupied => f.write_str(
                "another route has this destination and metric (File exists): \
                 left in place, as bgpfcd replaces no route of another program",
            ),
        }
    }
}

impl std::error::Error for FibError {}

impl From<std::io::Error> for FibError {
    fn from(e: std::io::Error) -> Self {
        FibError::Io(e)
    }
}

impl From<netlink::NetlinkError> for FibError {
    fn from(e: netlink::NetlinkError) -> Self {
        FibError::Protocol(e)
    }
}

/// What happened to one operation.
#[derive(Debug)]
pub struct Applied {
    /// The operation.
    pub op: Op,
    /// `Ok` when sent and acknowledged (or when dry-run skipped it), or
    /// when the kernel no longer had a route it was to delete.
    pub result: Result<(), FibError>,
    /// Whether it was only reported (dry-run).
    pub dry_run: bool,
    /// A delete the kernel answered `ESRCH` (`<asm-generic/errno-base.h>`,
    /// 3): it had removed the route already, as it does with the routes
    /// through an interface that goes down. Done all the same: the route
    /// is gone, as the delete wanted.
    pub already_gone: bool,
}

/// A change of the RIB's route for one prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// The destination.
    pub prefix: Prefix,
    /// The hop now, or `None` when the RIB has no route.
    pub hop: Option<Hops>,
    /// The hop before, or `None` when the RIB had no route.
    pub previous: Option<Hops>,
}

/// `ESRCH`, `<asm-generic/errno-base.h>`: what the kernel answers a delete
/// of a route it does not have.
const ESRCH: i32 = 3;

/// `EEXIST`, `<asm-generic/errno-base.h>`: what the kernel answers a route
/// added with `NLM_F_EXCL` where one has its destination and metric.
const EEXIST: i32 = 17;

/// What the kernel's answer `errno` (0 for success) to `op` means: the
/// result and whether the route was already gone. A delete answered
/// `ESRCH` is done: the kernel removed the route itself, as IPv4 does
/// with the routes through an interface that goes down. A route added
/// answered `EEXIST` found another program's route at its destination
/// and metric, which stays ([`FibError::Occupied`]).
fn outcome(op: &Op, errno: i32) -> (Result<(), FibError>, bool) {
    match (op, errno) {
        (_, 0) => (Ok(()), false),
        (Op::Delete { .. }, ESRCH) => (Ok(()), true),
        (Op::Set { .. }, EEXIST) => (Err(FibError::Occupied), false),
        (_, e) => (Err(FibError::Kernel(e)), false),
    }
}

/// Operations sent to the kernel in one netlink message at most.
pub const BATCH: usize = 256;

/// Room for a datagram of acknowledgements: errors carry the request
/// they answer, so a batch with many failures fills several.
#[cfg(not(miri))]
const ACK_BUF: usize = 8192;

/// The desired and installed tables and the socket between them.
pub struct Fib {
    mode: Mode,
    table: u32,
    protocol: u8,
    /// The metric of its routes (`RTA_PRIORITY`).
    metric: u32,
    /// The families it has nothing to do with there ([`Fib::leaving`]).
    left: Vec<Afi>,
    /// What is done with packets that come with a label or to a SID of ours.
    #[cfg(not(miri))]
    arrivals: arrivals::Arrivals,
    /// The desired and the installed routes.
    routes: Routes,
    seq: u32,
    #[cfg(not(miri))]
    socket: Option<bgpfc_sys::NetlinkSocket>,
    /// Operations chosen and not yet carried out.
    pending: Vec<Op>,
    /// The prefixes `pending` changes.
    touched: HashSet<Prefix>,
    /// The batch being sent, then the acknowledgements read. Like the two
    /// above, kept between batches: the FIB thread allocates nothing per
    /// batch once they have grown.
    #[cfg(not(miri))]
    buf: Vec<u8>,
}

impl Fib {
    /// What packets come with that are led somewhere ([`arrivals::Arrivals::iter`]).
    #[cfg(not(miri))]
    pub fn led(&self) -> impl Iterator<Item = Arrival> + '_ {
        self.arrivals.iter().map(|(arrival, _)| arrival)
    }

    /// A FIB manager for `table` and `protocol`, with no socket yet.
    #[must_use]
    pub fn new(mode: Mode, table: u32, protocol: u8) -> Fib {
        Fib {
            mode,
            table,
            protocol,
            metric: route::METRIC,
            left: Vec::new(),
            #[cfg(not(miri))]
            arrivals: arrivals::Arrivals::default(),
            routes: Routes::new(),
            seq: 1,
            #[cfg(not(miri))]
            socket: None,
            pending: Vec::new(),
            touched: HashSet::new(),
            #[cfg(not(miri))]
            buf: Vec::new(),
        }
    }

    /// Give the routes `metric` instead of bgpfcd's ([`route::METRIC`]): the kernel
    /// uses the route with the lowest, and those of an IGP come after BGP's.
    #[must_use]
    pub fn with_metric(self, metric: u32) -> Fib {
        Fib { metric, ..self }
    }

    /// Leave the routes of the families `left` alone: another FIB manager has those of the same
    /// table with the same protocol number.
    #[must_use]
    pub fn leaving(self, left: Vec<Afi>) -> Fib {
        Fib { left, ..self }
    }

    /// The families whose routes are this one's.
    fn families(&self) -> impl Iterator<Item = Afi> + use<> {
        let left = self.left.clone();
        let all = [Afi::Ipv4, Afi::Ipv6].into_iter();
        all.filter(move |a| !left.contains(a))
    }

    /// The mode.
    #[must_use]
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Routes believed to be in the kernel with our protocol number, as a
    /// table built for the caller.
    #[must_use]
    pub fn installed(&self) -> Table {
        self.routes.installed_table()
    }

    /// At most `limit` of the routes believed installed, after `from`, in
    /// prefix order.
    #[must_use]
    pub fn installed_after(&self, from: Option<Prefix>, limit: usize) -> Vec<(Prefix, Hops)> {
        self.routes.installed_after(from).take(limit).collect()
    }

    /// Open the netlink socket. Needs no privilege; install mode needs
    /// `CAP_NET_ADMIN` on top. Call before dropping privileges only if
    /// the socket should keep them (it does: netlink checks the opener).
    ///
    /// # Errors
    /// The socket error.
    #[cfg(not(miri))]
    pub fn open(&mut self) -> Result<(), FibError> {
        self.socket = Some(bgpfc_sys::NetlinkSocket::open()?);
        Ok(())
    }

    /// Learn what the kernel has with our protocol number in our table and
    /// remove it all: at startup the RIB wants nothing yet, so every such
    /// route is stale. The operations are applied in install mode,
    /// reported in dry-run.
    ///
    /// # Errors
    /// A dump failure; nothing is changed then.
    #[cfg(not(miri))]
    pub fn sync(&mut self) -> Result<Vec<Applied>, FibError> {
        self.sync_keeping(&[])
    }

    /// [`Fib::sync`], except that the routes of the families in `keep` stay
    /// where they are: the forwarding state a restarted daemon preserved
    /// (RFC 4724 §4.1). They are believed installed, so that the first
    /// change for a prefix replaces or deletes the route, and
    /// [`Fib::installed_count`] says how many there are. They are removed
    /// when the family is reconciled with the RIB's routes, which removes
    /// "only the routes not learned again" ([`Merge::of`]).
    ///
    /// # Errors
    /// A dump failure; nothing is changed then.
    #[cfg(not(miri))]
    pub fn sync_keeping(&mut self, keep: &[Afi]) -> Result<Vec<Applied>, FibError> {
        let there = self.ours()?;
        Ok(self.adopt(&there, keep))
    }

    /// What the kernel has with our protocol number in our table.
    #[cfg(not(miri))]
    fn ours(&mut self) -> Result<Table, FibError> {
        let mut installed = Table::new();
        for afi in self.families() {
            for r in self.dump(afi)? {
                // A kernel without IPv6 answers with the routes of every family.
                if r.protocol == self.protocol
                    && r.table == self.table
                    && r.dst.afi() == afi
                    && let Some(hops) = r.hops_but(self.metric)
                {
                    // The kernel reports the interface, which a delete
                    // may name.
                    installed.insert(r.dst, hops);
                }
            }
        }
        Ok(installed)
    }

    /// Take `kernel` as what is installed, and remove the routes of the
    /// families `keep` does not name.
    fn adopt(&mut self, kernel: &Table, keep: &[Afi]) -> Vec<Applied> {
        self.routes.set_installed(kernel);
        let ops = self.routes.delete_except(keep);
        self.run(&ops)
    }

    /// How many routes of `afi` are believed installed.
    #[must_use]
    pub fn installed_count(&self, afi: Afi) -> usize {
        self.routes.count(afi)
    }

    /// Apply one change of the RIB's route for a prefix; the last operation that took.
    pub fn set(&mut self, change: Change) -> Option<Applied> {
        let mut out = Vec::new();
        self.set_all([change], &mut out);
        out.pop()
    }

    /// [`Fib::set_all`] for one change, whose route is to have `metric` instead of the
    /// others'.
    pub fn set_with_metric(&mut self, mut change: Change, metric: u32, out: &mut Vec<Applied>) {
        let metric = Some(metric).filter(|m| *m != self.metric);
        change.hop = change.hop.map(|h| h.with_metric(metric));
        self.set_all([change], out);
    }

    /// The kernel tells routes apart by their metrics, so one whose metric changes with
    /// `op` is removed first, with this.
    fn before(&self, op: &Op) -> Option<Op> {
        let Op::Set { prefix, hop: new } = op else {
            return None;
        };
        let hop = (self.routes.installed(prefix)).filter(|old| old.metric() != new.metric())?;
        Some(Op::Delete {
            prefix: *prefix,
            hop,
        })
    }

    /// `ops`, with what has to come before them ([`Fib::before`]).
    fn in_order(&self, ops: &mut Vec<Op>) {
        if ops.iter().any(|op| self.before(op).is_some()) {
            let all = std::mem::take(ops);
            *ops = (all.into_iter())
                .flat_map(|op| self.before(&op).into_iter().chain([op]))
                .collect();
        }
    }

    /// The route to `prefix` through `hops`, as the kernel is told of it.
    #[cfg(not(miri))]
    fn message(&self, prefix: Prefix, hops: &Hops) -> RouteMsg {
        RouteMsg {
            priority: Some(hops.metric().unwrap_or(self.metric)),
            ..RouteMsg::through(prefix, hops, self.table, self.protocol)
        }
    }

    /// Apply changes of the RIB's routes, in order, adding what was done
    /// to `out`. In install mode the operations go to the kernel together,
    /// up to [`BATCH`] in one netlink message, rather than one round trip
    /// each.
    pub fn set_all(&mut self, changes: impl IntoIterator<Item = Change>, out: &mut Vec<Applied>) {
        for change in changes {
            // An operation is chosen from what is installed, which the
            // pending ones are about to change: a prefix changed twice
            // waits for the operations before it to be carried out.
            if self.mode == Mode::Install && !self.touched.insert(change.prefix) {
                self.flush(out);
                self.touched.insert(change.prefix);
            }
            if let Some(op) = self.plan_one(change) {
                self.pending.extend(self.before(&op));
                self.pending.push(op);
            }
            if self.pending.len() >= BATCH {
                self.flush(out);
            }
        }
        self.flush(out);
    }

    /// Carry out the pending operations.
    fn flush(&mut self, out: &mut Vec<Applied>) {
        let ops = std::mem::take(&mut self.pending);
        self.run_into(&ops, out);
        self.pending = ops;
        self.pending.clear();
        self.touched.clear();
    }

    /// The operation a change asks for, if any.
    fn plan_one(&self, change: Change) -> Option<Op> {
        let Change {
            prefix,
            hop,
            previous,
        } = change;
        // Dry-run installs nothing, so what it reports is the change of the
        // RIB's route itself: what install mode would have done.
        let reference = if self.mode == Mode::DryRun {
            previous
        } else {
            self.routes.installed(&prefix)
        };
        match (hop, reference) {
            (Some(d), i) if i.as_ref() != Some(&d) => Some(Op::Set { prefix, hop: d }),
            (None, Some(i)) => Some(Op::Delete { prefix, hop: i }),
            _ => None,
        }
    }

    /// Switch modes. Going to dry-run leaves the kernel as it is; going to
    /// install needs a full reconcile against the RIB's routes (README,
    /// "FIB dry-run"), which the caller runs with [`Fib::reconcile`].
    pub fn set_mode(&mut self, mode: Mode) {
        self.mode = mode;
    }

    /// Reconcile part of the RIB's routes, which continue, in prefix
    /// order, those given since `merge` was made (`Merge::default()`):
    /// install what is missing or different and remove installed routes
    /// they skip. End with [`Fib::reconcile_end`].
    pub fn reconcile(
        &mut self,
        merge: &mut Merge,
        routes: &[(Prefix, Hops)],
        out: &mut Vec<Applied>,
    ) {
        let mut ops = std::mem::take(&mut self.pending);
        self.routes.merge(merge, routes, &mut ops);
        self.in_order(&mut ops);
        self.run_into(&ops, out);
        ops.clear();
        self.pending = ops;
    }

    /// End a reconcile: remove what is installed past the RIB's last route.
    pub fn reconcile_end(&mut self, merge: Merge, out: &mut Vec<Applied>) {
        let mut ops = std::mem::take(&mut self.pending);
        self.routes.merge_end(merge, &mut ops);
        self.run_into(&ops, out);
        ops.clear();
        self.pending = ops;
    }

    /// Have packets that come with `arrival` go on `way` from now on, or nowhere.
    ///
    /// # Errors
    /// As [`arrivals::Arrivals::set`].
    #[cfg(not(miri))]
    pub fn set_arrival(&mut self, arrival: Arrival, way: Option<Way>) -> Result<(), FibError> {
        let how = (self.mode, self.protocol);
        self.arrivals.set(how, arrival, way)
    }

    /// Remove the routes with our protocol number for labels of `range`, in install mode.
    ///
    /// # Errors
    /// The kernel's, which it is without MPLS, and the socket's.
    #[cfg(not(miri))]
    pub fn forget_labels(
        &mut self,
        range: &std::ops::RangeInclusive<bgpfc_wire::vpn::Label>,
    ) -> Result<(), FibError> {
        match self.mode {
            Mode::DryRun => Ok(()),
            Mode::Install => self.arrivals.forget(self.protocol, range),
        }
    }

    /// Tell the kernel of all that [`Fib::set_arrival`] was told, in install mode, or that
    /// they are no more: what went wrong.
    #[cfg(not(miri))]
    pub fn arrivals(&mut self, on: bool) -> Vec<(Arrival, FibError)> {
        match self.mode {
            Mode::DryRun => Vec::new(),
            Mode::Install => self.arrivals.all(self.protocol, on),
        }
    }

    /// Go by `table` and `metric` from now on, after [`Fib::clear`], leaving the families `left`
    /// alone ([`Fib::leaving`]). What is there with our
    /// protocol number is taken for ours. Nothing changes in the kernel before a reconcile.
    ///
    /// # Errors
    /// The new table cannot be read.
    #[cfg(not(miri))]
    pub fn move_to(&mut self, table: u32, metric: u32, left: Vec<Afi>) -> Result<(), FibError> {
        (self.table, self.metric, self.left) = (table, metric, left);
        let there = self.ours()?;
        self.routes.set_installed(&there);
        Ok(())
    }

    /// Remove every route installed (shutdown).
    pub fn clear(&mut self) -> Vec<Applied> {
        let ops = self.routes.delete_all();
        self.run(&ops)
    }

    /// Carry out `ops`, in order.
    fn run(&mut self, ops: &[Op]) -> Vec<Applied> {
        let mut out = Vec::with_capacity(ops.len());
        self.run_into(ops, &mut out);
        out
    }

    /// Carry out `ops`, in order, adding the outcomes to `out`: report
    /// them in dry-run, send them in batches in install mode and record
    /// those that succeeded.
    fn run_into(&mut self, ops: &[Op], out: &mut Vec<Applied>) {
        let dry_run = self.mode == Mode::DryRun;
        for chunk in ops.chunks(BATCH) {
            let first = out.len();
            out.extend(chunk.iter().map(|op| Applied {
                op: op.clone(),
                result: Ok(()),
                dry_run,
                already_gone: false,
            }));
            if dry_run {
                continue;
            }
            self.send_batch(chunk, &mut out[first..]);
            for a in &out[first..] {
                if a.result.is_ok() {
                    self.routes.apply(&a.op);
                }
            }
        }
    }

    #[cfg(not(miri))]
    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1).max(1);
        self.seq
    }

    /// `n` consecutive sequence numbers, none of them 0; the first.
    fn reserve_seqs(&mut self, n: usize) -> u32 {
        // invariant: n is at most BATCH.
        let n = u32::try_from(n).unwrap();
        if self.seq > u32::MAX - n {
            self.seq = 0;
        }
        let first = self.seq + 1;
        self.seq += n;
        first
    }

    /// Send `ops` as one netlink message and set the result of each in
    /// `out`, which holds them as successes. Only the last asks for an
    /// acknowledgement: the kernel handles requests in order and reports
    /// a failed one whether asked or not, so when the last is
    /// acknowledged, every failure has been reported and any other
    /// request succeeded.
    #[cfg(not(miri))]
    fn send_batch(&mut self, ops: &[Op], out: &mut [Applied]) {
        let n = ops.len();
        if n == 0 {
            return;
        }
        let first = self.reserve_seqs(n);
        // invariant: n is at most BATCH.
        let last = first + u32::try_from(n - 1).unwrap();
        self.buf.clear();
        for (seq, op) in (first..).zip(ops) {
            let ack = seq == last;
            self.buf.extend_from_slice(&match op {
                // A route of ours whose hop changes replaces itself, with
                // no moment without a route; one not installed yet goes in
                // only where no route has its destination and metric, so
                // that another program's is never replaced (AGENTS.md §3).
                // A batch changes a prefix once at most, so what is
                // installed is what the operation finds.
                Op::Set { prefix, hop } if self.routes.installed(prefix).is_some() => {
                    self.message(*prefix, hop).encode_set_with(seq, ack)
                }
                Op::Set { prefix, hop } => self.message(*prefix, hop).encode_add_with(seq, ack),
                Op::Delete { prefix, hop } => {
                    self.message(*prefix, hop).encode_delete_with(seq, ack)
                }
            });
        }
        let fail_all = |out: &mut [Applied], e: &std::io::Error| {
            for a in out {
                a.result = Err(FibError::Io(std::io::Error::new(e.kind(), e.to_string())));
            }
        };
        let Some(socket) = self.socket.as_ref() else {
            let e =
                std::io::Error::new(std::io::ErrorKind::NotConnected, "netlink socket not open");
            return fail_all(out, &e);
        };
        if let Err(e) = socket.send(&self.buf) {
            return fail_all(out, &e);
        }
        self.buf.resize(ACK_BUF, 0);
        loop {
            let k = match socket.recv(&mut self.buf) {
                Ok(k) => k,
                Err(e) => return fail_all(out, &e),
            };
            let messages = match netlink::parse(&self.buf[..k]) {
                Ok(m) => m,
                Err(e) => {
                    for a in out {
                        a.result = Err(FibError::Protocol(e.clone()));
                    }
                    return;
                }
            };
            let mut done = false;
            for m in messages {
                if m.header.ty != netlink::NLMSG_ERROR {
                    continue;
                }
                // An answer to an earlier request is not ours.
                let Some(a) = usize::try_from(m.header.seq.wrapping_sub(first))
                    .ok()
                    .and_then(|i| out.get_mut(i))
                else {
                    continue;
                };
                match netlink::parse_error(m.payload) {
                    Ok(code) => (a.result, a.already_gone) = outcome(&a.op, -code),
                    Err(e) => a.result = Err(FibError::Protocol(e)),
                }
                done |= m.header.seq == last;
            }
            if done {
                return;
            }
        }
    }

    #[cfg(miri)]
    fn send_batch(&mut self, ops: &[Op], _: &mut [Applied]) {
        let _ = self.reserve_seqs(ops.len());
    }

    /// Every unicast route of `afi` the kernel reports.
    #[cfg(not(miri))]
    fn dump(&mut self, afi: Afi) -> Result<Vec<RouteMsg>, FibError> {
        let seq = self.next_seq();
        let mut routes = Vec::new();
        dump_each(self.socket.as_ref(), afi, seq, |r| routes.push(r))?;
        Ok(routes)
    }

    /// Make the kernel hold the routes this FIB believes installed, as
    /// after a read of the kernel's table that followed something which
    /// may have removed some behind its back: IPv4 removes the routes
    /// through an interface that goes down, or loses its address, without
    /// a notification each, and the interface may be back before anything
    /// reads the table. Dumps the routes with our protocol number in our
    /// table ([`Routes::check`]), adds again each route believed installed
    /// that the kernel lost (where no route of another program has its
    /// place, as any route added), sets again one the kernel has through
    /// another hop, and removes one of ours the kernel has and this FIB
    /// does not know; what it did goes to `out`. Dry-run installs nothing
    /// and checks nothing.
    ///
    /// # Errors
    /// A dump failure; nothing is changed then.
    #[cfg(not(miri))]
    pub fn verify(&mut self, out: &mut Vec<Applied>) -> Result<Found, FibError> {
        if self.mode == Mode::DryRun {
            return Ok(Found::default());
        }
        let (table, protocol, metric) = (self.table, self.protocol, self.metric);
        let mut check = self.routes.check();
        for afi in self.families() {
            self.seq = self.seq.wrapping_add(1).max(1);
            dump_each(self.socket.as_ref(), afi, self.seq, |r| {
                // A kernel without IPv6 answers the IPv6 dump with the
                // routes of every family.
                if r.protocol == protocol
                    && r.table == table
                    && r.dst.afi() == afi
                    && let Some(hops) = r.hops_but(metric)
                {
                    check.kernel_has(r.dst, hops);
                }
            })?;
        }
        let found = check.finish();
        let mut ops = self.routes.repair(found.clone());
        self.in_order(&mut ops);
        self.run_into(&ops, out);
        Ok(found)
    }
}

/// Dump the unicast routes of `afi` on `socket` with sequence number
/// `seq`, handing each to `each`.
///
/// # Errors
/// The socket's, no socket, or [`dump_reply`]'s.
#[cfg(not(miri))]
fn dump_each(
    socket: Option<&bgpfc_sys::NetlinkSocket>,
    afi: Afi,
    seq: u32,
    mut each: impl FnMut(RouteMsg),
) -> Result<(), FibError> {
    let socket = socket.ok_or_else(|| {
        FibError::Io(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "netlink socket not open",
        ))
    })?;
    socket.send(&RouteMsg::encode_dump(afi, seq))?;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = socket.recv(&mut buf)?;
        for m in netlink::parse(&buf[..n])? {
            if dump_reply(&m, seq, &mut each)? {
                return Ok(());
            }
        }
    }
}

/// Take one message of the reply to the dump `seq`, a route to `each`:
/// whether it ended the dump.
///
/// # Errors
/// A dump the kernel refuses, or ends with an error
/// ([`netlink::parse_done`]), which is not the whole table; a malformed
/// message.
fn dump_reply(
    m: &netlink::Message<'_>,
    seq: u32,
    each: &mut impl FnMut(RouteMsg),
) -> Result<bool, FibError> {
    if m.header.seq != seq {
        return Ok(false);
    }
    match m.header.ty {
        netlink::NLMSG_DONE => match netlink::parse_done(m.payload) {
            code if code < 0 => Err(FibError::Kernel(-code)),
            _ => Ok(true),
        },
        netlink::NLMSG_ERROR => {
            let code = netlink::parse_error(m.payload)?;
            Err(FibError::Kernel(-code))
        }
        route::RTM_NEWROUTE => {
            if let Some(r) = RouteMsg::decode(m.payload)? {
                each(r);
            }
            Ok(false)
        }
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::IpAddr;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// A hop through `gateway`, with no interface.
    fn hop(gateway: &str) -> Hop {
        Hop {
            gateway: ip(gateway),
            oif: None,
            onlink: false,
            encap: bgpfc_wire::encap::Encap::None,
            source: None,
            metric: None,
        }
    }

    /// [`hop`] as what a route goes through.
    fn h(gateway: &str) -> Hops {
        hop(gateway).into()
    }

    fn ch(prefix: &str, hop: Option<&str>, previous: Option<&str>) -> Change {
        Change {
            prefix: p(prefix),
            hop: hop.map(h),
            previous: previous.map(h),
        }
    }

    #[test]
    fn dry_run_reports_the_change_and_keeps_nothing() {
        let mut fib = Fib::new(Mode::DryRun, route::RT_TABLE_MAIN, route::RTPROT_BGP);
        let out = fib.set(ch("192.0.2.0/24", Some("10.0.0.1"), None)).unwrap();
        assert!(out.dry_run);
        assert!(out.result.is_ok());
        assert_eq!(
            out.op,
            Op::Set {
                prefix: p("192.0.2.0/24"),
                hop: h("10.0.0.1")
            }
        );
        assert_eq!(fib.installed().len(), 0);
        // The same next hop again: no change to report.
        let same = ch("192.0.2.0/24", Some("10.0.0.1"), Some("10.0.0.1"));
        assert!(fib.set(same).is_none());
        // A new gateway, then the delete, are each reported once.
        let moved = ch("192.0.2.0/24", Some("10.0.0.2"), Some("10.0.0.1"));
        assert!(fib.set(moved).is_some());
        let out = fib.set(ch("192.0.2.0/24", None, Some("10.0.0.2"))).unwrap();
        assert_eq!(
            out.op,
            Op::Delete {
                prefix: p("192.0.2.0/24"),
                hop: h("10.0.0.2")
            }
        );
        assert!(fib.set(ch("192.0.2.0/24", None, None)).is_none());
        assert!(fib.routes.is_empty());
        assert_eq!(fib.mode(), Mode::DryRun);
        assert_eq!(Mode::Install.to_string(), "install");
        assert_eq!(fib.clear().len(), 0);
    }

    #[test]
    fn set_all_reports_what_set_would() {
        let changes = [
            ch("192.0.2.0/24", Some("10.0.0.1"), None),
            ch("2001:db8::/32", Some("fe80::1"), None),
            ch("192.0.2.0/24", Some("10.0.0.1"), Some("10.0.0.1")),
            ch("192.0.2.0/24", Some("10.0.0.2"), Some("10.0.0.1")),
            ch("198.51.100.0/24", None, None),
            ch("2001:db8::/32", None, Some("fe80::1")),
        ];
        let mut one = Fib::new(Mode::DryRun, route::RT_TABLE_MAIN, route::RTPROT_BGP);
        let expected: Vec<Op> = changes
            .iter()
            .filter_map(|c| one.set(c.clone()))
            .map(|a| a.op)
            .collect();
        assert_eq!(expected.len(), 4);
        let mut all = Fib::new(Mode::DryRun, route::RT_TABLE_MAIN, route::RTPROT_BGP);
        let mut out = Vec::new();
        all.set_all(changes, &mut out);
        assert_eq!(
            out.iter().map(|a| a.op.clone()).collect::<Vec<_>>(),
            expected
        );
        assert!(out.iter().all(|a| a.dry_run && a.result.is_ok()));
    }

    #[test]
    fn adopting_the_kernels_routes_keeps_the_families_asked_for() {
        let kernel: Table = [
            (p("10.0.0.0/8"), h("192.0.2.1")),
            (p("10.1.0.0/16"), h("192.0.2.1")),
            (p("2001:db8::/32"), h("fe80::1")),
        ]
        .into_iter()
        .collect();
        let delete = |prefix: &str, gateway: &str| Op::Delete {
            prefix: p(prefix),
            hop: h(gateway),
        };
        // Nothing kept: every route of ours goes, as `sync` has it.
        let mut fib = Fib::new(Mode::DryRun, route::RT_TABLE_MAIN, route::RTPROT_BGP);
        let ops: Vec<Op> = fib.adopt(&kernel, &[]).into_iter().map(|a| a.op).collect();
        assert_eq!(ops.len(), 3);
        assert_eq!(fib.installed_count(Afi::Ipv4), 2);
        // IPv4 kept: only IPv6 goes (reported, in dry-run), and the
        // routes kept are believed installed.
        let mut fib = Fib::new(Mode::DryRun, route::RT_TABLE_MAIN, route::RTPROT_BGP);
        let ops: Vec<Op> = fib
            .adopt(&kernel, &[Afi::Ipv4])
            .into_iter()
            .map(|a| a.op)
            .collect();
        assert_eq!(ops, vec![delete("2001:db8::/32", "fe80::1")]);
        assert_eq!(fib.installed_count(Afi::Ipv4), 2);
        assert_eq!(fib.installed_count(Afi::Ipv6), 1);
        assert_eq!(fib.installed_count(Afi::Unknown(7)), 0);
        // Everything kept: nothing to do.
        let mut fib = Fib::new(Mode::DryRun, route::RT_TABLE_MAIN, route::RTPROT_BGP);
        assert!(fib.adopt(&kernel, &[Afi::Ipv4, Afi::Ipv6]).is_empty());
    }

    #[test]
    fn a_family_reconcile_leaves_the_other_family_alone() {
        let mut fib = Fib::new(Mode::DryRun, route::RT_TABLE_MAIN, route::RTPROT_BGP);
        let kernel: Table = [
            (p("10.0.0.0/8"), h("192.0.2.1")),
            (p("10.1.0.0/16"), h("192.0.2.1")),
            (p("2001:db8::/32"), h("fe80::1")),
            (p("2001:db8:1::/48"), h("fe80::1")),
        ]
        .into_iter()
        .collect();
        fib.adopt(&kernel, &[Afi::Ipv4, Afi::Ipv6]);
        // IPv6 first: the RIB wants one route, the other is not learned
        // again. The IPv4 routes are not touched.
        let mut merge = Merge::of(Afi::Ipv6);
        let mut out = Vec::new();
        fib.reconcile(
            &mut merge,
            &[(p("2001:db8:1::/48"), h("fe80::1"))],
            &mut out,
        );
        fib.reconcile_end(merge, &mut out);
        let ops: Vec<Op> = out.into_iter().map(|a| a.op).collect();
        assert_eq!(
            ops,
            vec![Op::Delete {
                prefix: p("2001:db8::/32"),
                hop: h("fe80::1")
            }]
        );
        // IPv4 with nothing wanted: both go, in a family of their own.
        let merge = Merge::of(Afi::Ipv4);
        let mut out = Vec::new();
        fib.reconcile_end(merge, &mut out);
        assert_eq!(out.len(), 2);
        assert!(
            out.iter()
                .all(|a| matches!(a.op, Op::Delete { prefix, .. } if prefix.afi() == Afi::Ipv4))
        );
    }

    #[test]
    fn a_dry_run_reconcile_reports_against_what_is_installed() {
        let mut fib = Fib::new(Mode::DryRun, route::RT_TABLE_MAIN, route::RTPROT_BGP);
        let mut merge = Merge::default();
        let mut out = Vec::new();
        fib.reconcile(&mut merge, &[(p("10.0.0.0/8"), h("192.0.2.1"))], &mut out);
        let ll = Hop {
            gateway: ip("fe80::1"),
            oif: Some(2),
            onlink: false,
            encap: bgpfc_wire::encap::Encap::None,
            source: None,
            metric: None,
        };
        fib.reconcile(&mut merge, &[(p("2001:db8::/32"), ll.into())], &mut out);
        fib.reconcile_end(merge, &mut out);
        assert_eq!(out.len(), 2);
        assert!(
            out.iter()
                .all(|a| a.dry_run && matches!(a.op, Op::Set { .. }))
        );
        assert!(fib.routes.is_empty());
    }

    #[cfg(not(miri))]
    #[test]
    fn install_without_a_socket_fails_every_operation() {
        let mut fib = Fib::new(Mode::Install, route::RT_TABLE_MAIN, route::RTPROT_BGP);
        let changes = (0..=u8::MAX).chain(0..3).map(|i| Change {
            prefix: Prefix::new(IpAddr::from([10, i, 0, 0]), 16).unwrap(),
            hop: Some(h("192.0.2.1")),
            previous: None,
        });
        let mut out = Vec::new();
        fib.set_all(changes, &mut out);
        // Each change of a prefix not installed is retried: none succeeded.
        assert_eq!(out.len(), 259);
        assert!(out.iter().all(|a| matches!(a.result, Err(FibError::Io(_)))));
        assert_eq!(fib.installed().len(), 0);
    }

    /// Run in a network namespace of its own where 192.0.2.0/24 is
    /// connected, for example:
    /// `sudo unshare -n sh -c 'ip link set lo up && ip addr add 192.0.2.10/24 dev lo && cargo test -p bgpfc-fib -- --ignored'`.
    #[cfg(not(miri))]
    #[test]
    #[ignore = "needs CAP_NET_ADMIN and 192.0.2.0/24 connected; changes table 250"]
    fn batches_reach_the_kernel_with_a_result_per_operation() {
        const TABLE: u32 = 250;
        let installed = || {
            let mut f = Fib::new(Mode::DryRun, TABLE, route::RTPROT_BGP);
            f.open().unwrap();
            f.sync().unwrap();
            f.installed()
        };
        let mut fib = Fib::new(Mode::Install, TABLE, route::RTPROT_BGP);
        fib.open().unwrap();
        fib.sync().unwrap();
        let mut changes: Vec<_> = (0..300u16)
            .map(|i| {
                let [a, b] = i.to_be_bytes();
                Change {
                    prefix: Prefix::new(IpAddr::from([10, a, b, 0]), 24).unwrap(),
                    hop: Some(h("192.0.2.1")),
                    previous: None,
                }
            })
            .collect();
        // One request the kernel refuses, in the middle of the first
        // batch: no route to the gateway.
        changes[100].hop = Some(h("203.0.113.1"));
        // The same prefix twice in the second batch: the second change
        // sees the first carried out.
        changes.push(Change {
            hop: Some(h("192.0.2.2")),
            ..changes[260].clone()
        });
        changes.push(Change {
            hop: None,
            ..changes[261].clone()
        });
        let mut out = Vec::new();
        fib.set_all(changes.clone(), &mut out);
        assert_eq!(out.len(), changes.len());
        let failed: Vec<usize> = (0..out.len()).filter(|&i| out[i].result.is_err()).collect();
        assert_eq!(failed, vec![100]);
        assert!(matches!(out[100].result, Err(FibError::Kernel(_))));
        // The kernel reports the interface we let it choose.
        let strip = |t: Table| -> Table {
            let any = |hop| Hop { oif: None, ..hop };
            t.into_iter()
                .map(|(p, hops)| (p, any(hops.iter().next().unwrap().hop).into()))
                .collect()
        };
        let kernel = strip(installed());
        assert_eq!(kernel, fib.installed());
        assert_eq!(kernel.len(), 298);
        assert_eq!(
            kernel.get(&changes[260].prefix).cloned(),
            Some(h("192.0.2.2"))
        );
        // A reconcile in two parts to the first ten routes, one of them
        // with another gateway: the rest are removed.
        let mut want: Table = fib.installed().into_iter().take(10).collect();
        want.insert(changes[3].prefix, h("192.0.2.3"));
        let want: Vec<(Prefix, Hops)> = want.into_iter().collect();
        let mut merge = Merge::default();
        let mut out = Vec::new();
        fib.reconcile(&mut merge, &want[..4], &mut out);
        fib.reconcile(&mut merge, &want[4..], &mut out);
        fib.reconcile_end(merge, &mut out);
        assert!(out.iter().all(|a| a.result.is_ok()));
        assert_eq!(out.len(), 1 + 288);
        let kernel = installed();
        assert_eq!(strip(kernel).into_iter().collect::<Vec<_>>(), want);
        // A manager started over these routes keeps the IPv4 ones when
        // asked to (RFC 4724 §4.1), and removes them when not.
        let mut restarted = Fib::new(Mode::Install, TABLE, route::RTPROT_BGP);
        restarted.open().unwrap();
        assert!(restarted.sync_keeping(&[Afi::Ipv4]).unwrap().is_empty());
        assert_eq!(restarted.installed_count(Afi::Ipv4), want.len());
        assert_eq!(restarted.installed_count(Afi::Ipv6), 0);
        assert_eq!(installed().len(), want.len());
        // One for IPv6 beside it leaves them alone.
        let mut beside = Fib::new(Mode::Install, TABLE, route::RTPROT_BGP).leaving(vec![Afi::Ipv4]);
        beside.open().unwrap();
        assert!(beside.sync().unwrap().is_empty());
        assert!(beside.verify(&mut Vec::new()).is_ok());
        assert_eq!(installed().len(), want.len());
        // A route the kernel removed behind our back: its delete is
        // answered ESRCH, and done.
        let mut other = Fib::new(Mode::Install, TABLE, route::RTPROT_BGP);
        other.open().unwrap();
        other.sync().unwrap();
        assert_eq!(installed().len(), 0);
        let gone = fib.set(Change {
            prefix: want[0].0,
            hop: None,
            previous: Some(want[0].1.clone()),
        });
        let gone = gone.unwrap();
        assert!(gone.result.is_ok() && gone.already_gone, "{gone:?}");
        assert!(fib.clear().iter().all(|a| a.result.is_ok()));
        assert_eq!(installed().len(), 0);
    }

    /// The routes a dump lists are kept until its end, which fails it if
    /// it carries an error: a table the kernel could not finish listing
    /// is not the whole table, and the startup flush must not take it as
    /// one.
    #[test]
    fn a_dump_that_ends_with_an_error_fails() {
        let payload = |code: i32| code.to_ne_bytes();
        let ours = RouteMsg::through(p("192.0.2.0/24"), &h("10.0.0.1"), 254, 186);
        let mut part = ours.encode_set(5);
        // A part of a dump: NLM_F_MULTI, the type of the routes it lists.
        part[6..8].copy_from_slice(&netlink::NLM_F_MULTI.to_ne_bytes());
        let done = netlink::encode(netlink::NLMSG_DONE, netlink::NLM_F_MULTI, 5, &payload(0));
        let failed = netlink::encode(netlink::NLMSG_DONE, netlink::NLM_F_MULTI, 5, &payload(-12));
        let mut routes = Vec::new();
        let take = |bytes: &[u8], routes: &mut Vec<RouteMsg>| {
            let m = netlink::parse(bytes).unwrap();
            dump_reply(&m[0], 5, &mut |r| routes.push(r))
        };
        assert!(matches!(take(&part, &mut routes), Ok(false)));
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].dst, p("192.0.2.0/24"));
        assert!(matches!(take(&done, &mut routes), Ok(true)));
        assert!(matches!(
            take(&failed, &mut routes),
            Err(FibError::Kernel(12))
        ));
        // Another request's messages are not this dump's.
        let other = netlink::encode(netlink::NLMSG_DONE, netlink::NLM_F_MULTI, 6, &payload(-12));
        assert!(matches!(take(&other, &mut routes), Ok(false)));
    }

    #[test]
    fn a_delete_answered_esrch_counts_as_done() {
        let delete = Op::Delete {
            prefix: p("192.0.2.0/24"),
            hop: h("10.0.0.1"),
        };
        let set = Op::Set {
            prefix: p("192.0.2.0/24"),
            hop: h("10.0.0.1"),
        };
        assert!(matches!(outcome(&delete, 0), (Ok(()), false)));
        assert!(matches!(outcome(&set, 0), (Ok(()), false)));
        assert!(matches!(outcome(&delete, ESRCH), (Ok(()), true)));
        // Another program's route at the destination and metric: it stays.
        assert!(matches!(
            outcome(&set, EEXIST),
            (Err(FibError::Occupied), false)
        ));
        assert!(
            FibError::Occupied
                .to_string()
                .starts_with("another route has this destination and metric"),
        );
        assert!(matches!(
            outcome(&delete, EEXIST),
            (Err(FibError::Kernel(EEXIST)), false)
        ));
        // Only a delete: a route that cannot be set is a failure.
        assert!(matches!(
            outcome(&set, ESRCH),
            (Err(FibError::Kernel(ESRCH)), false)
        ));
        // ENETUNREACH (101) on a delete is a failure too.
        assert!(matches!(
            outcome(&delete, 101),
            (Err(FibError::Kernel(101)), false)
        ));
    }

    #[cfg(not(miri))]
    #[test]
    fn install_without_a_socket_fails_cleanly() {
        let mut fib = Fib::new(Mode::Install, route::RT_TABLE_MAIN, route::RTPROT_BGP);
        let out = fib.set(ch("192.0.2.0/24", Some("10.0.0.1"), None)).unwrap();
        assert!(matches!(out.result, Err(FibError::Io(_))));
        assert!(!out.dry_run);
        assert_eq!(fib.installed().len(), 0);
        let e = FibError::Kernel(101).to_string();
        assert!(e.contains("kernel refused"), "{e}");
    }

    /// An unprivileged process may dump the routing table; this reads the
    /// real one and checks that nothing of ours is there.
    #[cfg(not(miri))]
    #[test]
    fn dump_the_real_table() {
        let mut fib = Fib::new(Mode::DryRun, route::RT_TABLE_MAIN, 250);
        fib.open().expect("netlink socket");
        let out = fib.sync().expect("dump");
        assert_eq!(out.len(), 0);
        assert_eq!(fib.installed().len(), 0);
        // Everything the kernel has decodes.
        let all = fib.dump(Afi::Ipv4).expect("dump v4");
        let _ = fib.dump(Afi::Ipv6).expect("dump v6");
        for r in &all {
            assert_eq!(r.dst.afi(), Afi::Ipv4);
        }
    }
}
