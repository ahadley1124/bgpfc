//! The control plane (AGENTS.md §3, "Control thread(s)"): the Unix socket
//! `bgpfcctl` talks to and the loopback HTTP/JSON API. Both answer the
//! same commands; the data comes from the other threads over
//! request/response channels, never from shared state.
//!
//! Implements: `docs/control.md`; RFC 2918 §4 (soft reset asks for a
//! route refresh); RFC 9003 §3 (a shutdown communication of at most 128
//! octets); RFC 4486 §4 (Administrative Reset; whether the restart limit
//! left a neighbor Idle); RFC 4271 §6.7 (routes received per family
//! against the prefix limit); RFC 8210 §10 (the cache list, the cache
//! whose data is in use, marked as to source, and the one the client talks
//! to); RFC 6811 §2 (a route's validation state against the VRPs in use,
//! with the VRPs that Cover and Match it; the routes the Adj-RIBs-In hold
//! for their state, listed and counted), §3 (the state import policy set
//! beside the one looked up), §5 (the `enforcement` that acts on the
//! state); issue #59 (the latest routes whose state changed, with when);
//! issues #70 and #71 (Routinator's supervision with the alarm of one that
//! keeps failing, and whether the routes still wait for the first full
//! set); RFC 8538 §3 (`clear neighbor`
//! can send a Hard Reset); RFC 4724 §3, §4.1, §4.2 (a neighbor's Graceful
//! Restart capability, its stale routes and the timers that end them, the
//! families whose route selection is deferred).

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, BufWriter, Read as _, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::num::NonZeroU8;
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use bgpfc_config::ast::{RpkiCache, RpkiMode};
use bgpfc_control::http;
use bgpfc_control::json::Json;
use bgpfc_control::proto;
use bgpfc_fib::{Hops, Mode};
use bgpfc_rib::nexthop::{Hop, KERNELS, Resolution};
use bgpfc_rib::{AspaState, Counted, Forward, Held, LocalSource, RouteStatus};
use bgpfc_rpki::{RouteOrigin, RovState, Startup, Vrp, VrpSet};
use bgpfc_sidecar::SidecarState;
use bgpfc_wire::bgpsec::SignedFamilies;
use bgpfc_wire::encap::Encap;
use bgpfc_wire::flow;
use bgpfc_wire::link_state;
use bgpfc_wire::mp::NextHop;
use bgpfc_wire::nlri::{Codec, Nlri};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::scope;
use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
use bgpfc_wire::vpn::RouteTarget;

use crate::auth::AuthReport;
use crate::bfd::BfdReport;
use crate::bmp::Bmp;
use crate::convergence::{Awaited, Report as Convergence, Stage};
use crate::coordinator::PeerTable;
use crate::drain::{Action, Drain, Order};
use crate::malformed::MalformedReport;
use crate::memory::{self, Process};
use crate::messages::{
    FibMsg, FibReport, NextHopsReport, PAGE, PeerInput, PeerReport, RestartReport, RibMsg,
    RibQuery, RibReply, RouteReport, RpkiReport, SidecarReport, TransitionsReport, Which,
};
use crate::mrt::Mrt;
use crate::text;

/// How long a request may take to arrive or a reply to be written.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a thread may take to answer a query.
const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the RIB and the FIB thread may take. A question waits behind the updates that
/// were there before it, and whoever asks waits better than hears that nobody is there.
const TABLE_TIMEOUT: Duration = Duration::from_mins(1);
/// Octets of a listing gathered before a write to the client.
const LISTING_BUFFER: usize = 64 << 10;
/// HTTP connections served at once; the rest are refused with 503.
const MAX_HTTP_CONNECTIONS: usize = 16;
/// RFC 9003 §3: a communication longer than this may not reach a peer
/// that does not support the RFC, so the operator is asked to shorten it.
const MAX_SHUTDOWN_COMMUNICATION: usize = 128;

/// What the coordinator (the main thread) is asked.
#[derive(Debug)]
pub(crate) enum CoordMsg {
    /// A signal arrived.
    Signal(bgpfc_sys::Signal),
    /// Reload the configuration; the reply is a summary or an error.
    Reload(SyncSender<Result<String, String>>),
    /// `graceful-shutdown`; the reply says what was done, or why nothing.
    GracefulShutdown(Order, SyncSender<Result<String, String>>),
    /// A connection from an address no peer thread is for, in the range of
    /// a `dynamic-neighbors`.
    Incoming(TcpStream, IpAddr),
    /// BGP has converged since the start.
    Converged(crate::convergence::Report),
    /// The program run before a stop has ended.
    HookEnded,
    /// Report the `rpki` block and its RTR client.
    Rpki(SyncSender<RpkiReport>),
    /// For one of BIRD's commands.
    Bird(crate::bird::coordinator::Ask),
}

/// Everything a command needs.
#[derive(Clone)]
pub(crate) struct Ctx {
    pub(crate) peers: PeerTable,
    pub(crate) rib: SyncSender<RibMsg>,
    pub(crate) fib: SyncSender<FibMsg>,
    pub(crate) coord: SyncSender<CoordMsg>,
    pub(crate) mrt: Mrt,
    pub(crate) bmp: Bmp,
    pub(crate) flows: crate::flowspec::Flows,
    pub(crate) igpd: crate::igpd::Igpd,
    /// What runs, for BIRD's commands.
    pub(crate) latest: crate::bird::coordinator::Latest,
    /// The FIB threads of the planes.
    pub(crate) fibs: crate::planes::Fibs,
    /// Which table's routes are asked for: 0 for the main ones, or the number of a plane.
    pub(crate) plane: usize,
    pub(crate) local_as: Asn,
    pub(crate) router_id: RouterId,
    /// `writes yes;` for the HTTP API.
    pub(crate) writes: bool,
    /// The bearer token every HTTP request must carry, if configured.
    pub(crate) token: Option<String>,
}

/// Which reset `clear neighbor` asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Clear {
    /// Cease / Administrative Reset, then start again (RFC 4486 §4). Where
    /// the neighbor exchanged the Graceful Notification bit this is a
    /// graceful reset: both sides keep the other's routes as stale ones
    /// (RFC 8538 §4).
    Session,
    /// ROUTE-REFRESH for every family and a full resend (RFC 2918 §4).
    Soft,
    /// Cease / Hard Reset (RFC 8538 §3) with the Administrative Reset in
    /// its data: the neighbor deletes our routes at once, and so do we its.
    Hard,
}

/// A parsed command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Command {
    ShowNeighbors,
    ShowNeighbor(IpAddr),
    ShowRoutes {
        family: AddressFamily,
        prefix: Option<Prefix>,
        /// Which of them.
        which: Which,
    },
    ShowFib,
    /// Every next hop the routes use and what it resolves to in the
    /// kernel's routing table (RFC 4271 §9.1.2).
    ShowNextHops,
    ShowStatus,
    /// Whether BGP has converged since the start.
    ShowConvergence,
    ShowDamping(Option<IpAddr>),
    /// What the memory goes to.
    ShowMemory,
    ClearDamping(Option<IpAddr>),
    ShowRpki,
    /// The latest routes whose RFC 6811 state changed (issue #59).
    ShowRpkiTransitions,
    ValidateRpki {
        prefix: Prefix,
        origin: Asn,
    },
    /// The ASPA record of a customer AS, if the cache sent one.
    ShowAspa(Asn),
    /// The files of the `mrt` block.
    ShowMrt,
    /// The monitoring stations.
    ShowBmp,
    /// The flow specifications in force, and what matched them.
    ShowFlowspec,
    /// Write the Adj-RIBs-In to a file (RFC 6396 §4.3); only over the Unix
    /// socket.
    DumpMrt(PathBuf),
    ClearNeighbor {
        addr: IpAddr,
        clear: Clear,
        message: Option<String>,
    },
    /// Drain neighbors and close their sessions, or take that back (RFC
    /// 8326 §4.2).
    GracefulShutdown(Order),
    Reload,
    FibMode(Mode),
    /// The profiling report line (`docs/PROFILING.md`); profiling builds
    /// only, and only over the Unix socket.
    #[cfg(feature = "profiling")]
    Stats,
}

impl Command {
    /// Whether the command changes anything (HTTP: needs `writes yes;`).
    pub(crate) const fn is_write(&self) -> bool {
        matches!(
            self,
            Command::ClearNeighbor { .. }
                | Command::ClearDamping(_)
                | Command::DumpMrt(_)
                | Command::GracefulShutdown(_)
                | Command::Reload
                | Command::FibMode(_)
        )
    }

    /// From the words of a `bgpfcctl` request.
    pub(crate) fn parse(words: &[String]) -> Result<Command, String> {
        let w: Vec<&str> = words.iter().map(String::as_str).collect();
        match w.as_slice() {
            ["show", "neighbors"] => Ok(Command::ShowNeighbors),
            ["show", "neighbor", a] => Ok(Command::ShowNeighbor(parse_addr(a)?)),
            ["show", "routes", rest @ ..] => {
                let mut family = AddressFamily::IPV4_UNICAST;
                let mut prefix = None;
                let mut which = Which::Used;
                let mut words = rest.iter();
                while let Some(r) = words.next() {
                    match *r {
                        "ipv4" => family = AddressFamily::IPV4_UNICAST,
                        "ipv6" => family = AddressFamily::IPV6_UNICAST,
                        "held" => which = Which::Held,
                        "refused-to" => {
                            let addr = words.next().ok_or("`refused-to` needs a neighbor")?;
                            which = Which::Refused(parse_addr(addr)?);
                        }
                        p => {
                            if let Ok(named) = p.parse() {
                                family = named;
                                continue;
                            }
                            let parsed: Prefix = p.parse().map_err(|_| {
                                format!("`{p}` is not a family, held, refused-to or a prefix")
                            })?;
                            family = parsed.family();
                            prefix = Some(parsed);
                        }
                    }
                }
                if prefix.is_some() && matches!(which, Which::Refused(_)) {
                    return Err("`refused-to` lists a family, not one prefix".to_owned());
                }
                Ok(Command::ShowRoutes {
                    family,
                    prefix,
                    which,
                })
            }
            ["show", "fib"] => Ok(Command::ShowFib),
            ["show", "nexthops"] => Ok(Command::ShowNextHops),
            ["show", "status"] => Ok(Command::ShowStatus),
            ["show", "convergence"] => Ok(Command::ShowConvergence),
            ["show", "memory"] => Ok(Command::ShowMemory),
            ["show", "damping"] => Ok(Command::ShowDamping(None)),
            ["show", "damping", a] => Ok(Command::ShowDamping(Some(parse_addr(a)?))),
            ["clear", "damping"] => Ok(Command::ClearDamping(None)),
            ["clear", "damping", a] => Ok(Command::ClearDamping(Some(parse_addr(a)?))),
            ["show", "rpki"] => Ok(Command::ShowRpki),
            ["show", "rpki", "transitions"] => Ok(Command::ShowRpkiTransitions),
            ["show", "rpki", "validate", p, a] => Ok(Command::ValidateRpki {
                prefix: p.parse().map_err(|_| format!("`{p}` is not a prefix"))?,
                origin: parse_asn(a)?,
            }),
            ["show", "rpki", "aspa", a] => Ok(Command::ShowAspa(parse_asn(a)?)),
            ["show", "mrt"] => Ok(Command::ShowMrt),
            ["show", "bmp"] => Ok(Command::ShowBmp),
            ["show", "flowspec"] => Ok(Command::ShowFlowspec),
            ["dump", "mrt", path] if path.starts_with('/') => {
                Ok(Command::DumpMrt(PathBuf::from(path)))
            }
            // bgpfcd's directory is not the caller's.
            ["dump", "mrt", path] => Err(format!("`{path}` is not an absolute path")),
            ["clear", "neighbor", a, rest @ ..] => {
                let addr = parse_addr(a)?;
                let (clear, rest) = match rest {
                    ["soft", r @ ..] => (Clear::Soft, r),
                    ["hard-reset", r @ ..] => (Clear::Hard, r),
                    r => (Clear::Session, r),
                };
                let message = match rest {
                    [] => None,
                    [m] => Some(check_communication(m)?),
                    _ => return Err("too many arguments".to_owned()),
                };
                if clear == Clear::Soft && message.is_some() {
                    return Err("a soft reset sends no message".to_owned());
                }
                Ok(Command::ClearNeighbor {
                    addr,
                    clear,
                    message,
                })
            }
            ["graceful-shutdown", target, rest @ ..] => {
                parse_shutdown(target, rest).map(Command::GracefulShutdown)
            }
            ["reload"] => Ok(Command::Reload),
            ["fib", "mode", "dry-run"] => Ok(Command::FibMode(Mode::DryRun)),
            ["fib", "mode", "install"] => Ok(Command::FibMode(Mode::Install)),
            #[cfg(feature = "profiling")]
            ["stats"] => Ok(Command::Stats),
            _ => Err(format!(
                "unknown command `{}`; see bgpfcctl --help",
                w.join(" ")
            )),
        }
    }

    /// From an HTTP request (`docs/control.md`, "HTTP API"); the error
    /// carries the status code.
    pub(crate) fn from_http(r: &http::Request) -> Result<Command, (u16, String)> {
        let segments: Vec<&str> = r.path.trim_matches('/').split('/').collect();
        let method = r.method.as_str();
        let not_found = || (404, format!("no such resource {}", r.path));
        match (method, segments.as_slice()) {
            ("GET", ["v1", "status"]) => Ok(Command::ShowStatus),
            ("GET", ["v1", "convergence"]) => Ok(Command::ShowConvergence),
            ("GET", ["v1", "memory"]) => Ok(Command::ShowMemory),
            ("GET", ["v1", "damping"]) => Ok(Command::ShowDamping(None)),
            ("POST", ["v1", "damping", "clear"]) => Ok(Command::ClearDamping(None)),
            ("GET", ["v1", "neighbors"]) => Ok(Command::ShowNeighbors),
            ("GET", ["v1", "neighbors", a]) => parse_addr(a)
                .map(Command::ShowNeighbor)
                .map_err(|e| (400, e)),
            ("GET", ["v1", "routes"]) => {
                let family = match r.param("family") {
                    None | Some("ipv4") => AddressFamily::IPV4_UNICAST,
                    Some("ipv6") => AddressFamily::IPV6_UNICAST,
                    Some(f) => (f.parse()).map_err(|()| (400, format!("unknown family {f}")))?,
                };
                let prefix = r
                    .param("prefix")
                    .map(|p| {
                        p.parse::<Prefix>()
                            .map_err(|_| (400, format!("bad prefix {p}")))
                    })
                    .transpose()?;
                let which = if let Some(addr) = r.param("refused_to") {
                    if prefix.is_some() {
                        let error = "refused_to lists a family, not one prefix";
                        return Err((400, error.to_owned()));
                    }
                    Which::Refused(parse_addr(addr).map_err(|e| (400, e))?)
                } else if matches!(r.param("held"), Some("1" | "true" | "yes")) {
                    Which::Held
                } else {
                    Which::Used
                };
                Ok(Command::ShowRoutes {
                    family,
                    prefix,
                    which,
                })
            }
            ("GET", ["v1", "fib"]) => Ok(Command::ShowFib),
            ("GET", ["v1", "nexthops"]) => Ok(Command::ShowNextHops),
            ("GET", ["v1", "mrt"]) => Ok(Command::ShowMrt),
            ("GET", ["v1", "bmp"]) => Ok(Command::ShowBmp),
            ("GET", ["v1", "flowspec"]) => Ok(Command::ShowFlowspec),
            ("GET", ["v1", "rpki"]) => Ok(Command::ShowRpki),
            ("GET", ["v1", "rpki", "transitions"]) => Ok(Command::ShowRpkiTransitions),
            ("GET", ["v1", "rpki", "validate"]) => {
                let (Some(p), Some(a)) = (r.param("prefix"), r.param("origin")) else {
                    return Err((400, "needs prefix and origin".to_owned()));
                };
                let prefix = p
                    .parse::<Prefix>()
                    .map_err(|_| (400, format!("bad prefix {p}")))?;
                let origin = parse_asn(a).map_err(|e| (400, e))?;
                Ok(Command::ValidateRpki { prefix, origin })
            }
            ("GET", ["v1", "rpki", "aspa"]) => {
                let Some(a) = r.param("asn") else {
                    return Err((400, "needs asn".to_owned()));
                };
                Ok(Command::ShowAspa(parse_asn(a).map_err(|e| (400, e))?))
            }
            ("POST", ["v1", "reload"]) => Ok(Command::Reload),
            ("POST", ["v1", "neighbors", a, "clear"]) => {
                let addr = parse_addr(a).map_err(|e| (400, e))?;
                let flag = |name| matches!(r.param(name), Some("1" | "true" | "yes"));
                let clear = match (flag("soft"), flag("hard")) {
                    (false, false) => Clear::Session,
                    (true, false) => Clear::Soft,
                    (false, true) => Clear::Hard,
                    (true, true) => {
                        return Err((400, "soft and hard exclude each other".to_owned()));
                    }
                };
                let message = r
                    .param("message")
                    .map(|m| check_communication(m).map_err(|e| (400, e)))
                    .transpose()?;
                if clear == Clear::Soft && message.is_some() {
                    return Err((400, "a soft reset sends no message".to_owned()));
                }
                Ok(Command::ClearNeighbor {
                    addr,
                    clear,
                    message,
                })
            }
            ("POST", ["v1", "neighbors", a, "graceful-shutdown"]) => http_shutdown(a, r)
                .map(Command::GracefulShutdown)
                .map_err(|e| (400, e)),
            ("POST", ["v1", "fib", "mode", "install"]) => Ok(Command::FibMode(Mode::Install)),
            ("POST", ["v1", "fib", "mode", "dry-run"]) => Ok(Command::FibMode(Mode::DryRun)),
            ("GET" | "POST", _) => Err(not_found()),
            _ => Err((405, "only GET and POST".to_owned())),
        }
    }
}

/// The neighbor `graceful-shutdown` names: `None` for `all`.
fn parse_target(target: &str) -> Result<Option<IpAddr>, String> {
    if target == "all" {
        Ok(None)
    } else {
        parse_addr(target).map(Some)
    }
}

fn parse_wait(secs: &str) -> Result<Duration, String> {
    secs.parse::<u32>()
        .map(|s| Duration::from_secs(s.into()))
        .map_err(|_| format!("`{secs}` is not a number of seconds"))
}

/// `graceful-shutdown TARGET cancel`, or `[wait SECONDS] [message TEXT]`.
fn parse_shutdown(target: &str, options: &[&str]) -> Result<Order, String> {
    let neighbor = parse_target(target)?;
    if options == ["cancel"] {
        return Ok(Order {
            neighbor,
            action: Action::Cancel,
        });
    }
    let (wait, rest) = match options {
        ["wait", secs, rest @ ..] => (parse_wait(secs)?, rest),
        rest => (crate::drain::DEFAULT_WAIT, rest),
    };
    let message = match rest {
        [] => None,
        ["message", m] => Some(check_communication(m)?),
        _ => {
            return Err(
                "graceful-shutdown takes `cancel`, or `[wait SECONDS] [message TEXT]`".to_owned(),
            );
        }
    };
    let action = Action::Begin { wait, message };
    Ok(Order { neighbor, action })
}

/// The same from `POST /v1/neighbors/{addr|all}/graceful-shutdown`.
fn http_shutdown(target: &str, r: &http::Request) -> Result<Order, String> {
    let neighbor = parse_target(target)?;
    let action = if matches!(r.param("cancel"), Some("1" | "true" | "yes")) {
        if r.param("wait").is_some() || r.param("message").is_some() {
            return Err("cancel takes no wait and no message".to_owned());
        }
        Action::Cancel
    } else {
        Action::Begin {
            wait: r
                .param("wait")
                .map_or(Ok(crate::drain::DEFAULT_WAIT), parse_wait)?,
            message: r.param("message").map(check_communication).transpose()?,
        }
    };
    Ok(Order { neighbor, action })
}

fn parse_addr(a: &str) -> Result<IpAddr, String> {
    scope::parse(a).ok_or_else(|| format!("`{a}` is not an IP address"))
}

/// An origin AS: `64496` or `AS64496`.
fn parse_asn(a: &str) -> Result<Asn, String> {
    let digits = a
        .strip_prefix("AS")
        .or_else(|| a.strip_prefix("as"))
        .unwrap_or(a);
    digits
        .parse()
        .map(Asn)
        .map_err(|_| format!("`{a}` is not an AS number"))
}

fn check_communication(m: &str) -> Result<String, String> {
    if m.len() > MAX_SHUTDOWN_COMMUNICATION {
        return Err(format!(
            "shutdown communication longer than {MAX_SHUTDOWN_COMMUNICATION} octets (RFC 9003 §3)"
        ));
    }
    Ok(m.to_owned())
}

/// A command's result in both renderings.
pub(crate) struct Reply {
    pub(crate) lines: Vec<String>,
    pub(crate) json: String,
}

/// What a command answers.
pub(crate) enum Answer<'a> {
    /// Everything at once.
    Reply(Reply),
    /// A long listing, taken and written a page at a time.
    Listing(Listing<'a>),
}

/// Run a command. The error is a message for the operator.
pub(crate) fn execute<'a>(ctx: &'a Ctx, cmd: &Command) -> Result<Answer<'a>, String> {
    match cmd {
        Command::ShowRoutes {
            family,
            prefix: None,
            which,
        } => Listing::routes(ctx, *family, *which).map(Answer::Listing),
        Command::ShowFib => Listing::fib(ctx).map(Answer::Listing),
        _ => reply(ctx, cmd).map(Answer::Reply),
    }
}

fn reply(ctx: &Ctx, cmd: &Command) -> Result<Reply, String> {
    match cmd {
        Command::ShowNeighbors => {
            let (stats, restart) = (rib_peers(ctx, None), rib_restart(ctx, None));
            let reports = peer_reports(ctx, None)?;
            let (stats, restart) = (stats.get()?, restart.get()?);
            Ok(render_neighbors(&reports, &stats, &restart))
        }
        Command::ShowNeighbor(addr) => {
            let (stats, restart) = (rib_peers(ctx, Some(*addr)), rib_restart(ctx, Some(*addr)));
            let reports = peer_reports(ctx, Some(*addr))?;
            let Some(report) = reports.all.first() else {
                let why = if reports.silent.is_empty() {
                    format!("no neighbor {addr}")
                } else {
                    format!("neighbor {addr} is busy and did not answer")
                };
                return Err(why);
            };
            Ok(render_neighbor(report, &stats.get()?, &restart.get()?))
        }
        // One destination and every route the Adj-RIBs-In hold for it.
        // Without one, execute answers with a listing.
        Command::ShowRoutes {
            family,
            prefix,
            which,
        } => Ok(render_routes(
            &rib_routes(ctx, *family, *prefix, None, *which).get()?,
        )),
        // invariant: execute answers it with a listing.
        Command::ShowFib => unreachable!("show fib is a listing"),
        Command::ShowNextHops => Ok(render_next_hops(&rib_next_hops(ctx).get()?)),
        Command::ShowStatus => status(ctx),
        Command::ShowConvergence => rib_convergence(ctx).get().map(|r| render_convergence(&r)),
        Command::ShowDamping(peer) => rib_damped(ctx, *peer).get().map(|d| render_damped(&d)),
        Command::ShowMemory => {
            let rib = rib_memory(ctx);
            // Without a coordinator that answers they are among the rest.
            let rpki = rpki_report(ctx).ok().and_then(|r| r.status);
            let vrps = rpki.as_ref().and_then(|s| s.vrps.as_deref());
            let process = Process::now().map_err(|e| format!("/proc/self/status: {e}"))?;
            Ok(memory::render(&rib.get()?, vrps, process))
        }
        Command::ClearDamping(peer) => clear_damping(ctx, *peer),
        Command::ShowRpki => Ok(render_rpki(&rpki_report(ctx)?, Instant::now())),
        Command::ShowRpkiTransitions => Ok(render_transitions(
            &rib_transitions(ctx).get()?,
            Instant::now(),
        )),
        Command::ValidateRpki { prefix, origin } => {
            Ok(render_validation(&rpki_report(ctx)?, *prefix, *origin))
        }
        Command::ShowAspa(customer) => Ok(render_aspa(&rpki_report(ctx)?, *customer)),
        Command::ClearNeighbor {
            addr,
            clear,
            message,
        } => clear_neighbor(ctx, *addr, *clear, message.as_deref()),
        Command::ShowMrt => Ok(render_mrt(&ctx.mrt.report())),
        Command::ShowBmp => Ok(render_bmp(&ctx.bmp.report())),
        Command::ShowFlowspec => ctx.flows.report().map(|r| render_flowspec(&r)),
        Command::DumpMrt(path) => {
            let written = ctx.mrt.dump(path)?;
            Ok(ok_reply(&format!("wrote {written}")))
        }
        Command::GracefulShutdown(order) => {
            let (tx, rx) = sync_channel(1);
            ctx.coord
                .send(CoordMsg::GracefulShutdown(order.clone(), tx))
                .map_err(|_| "coordinator gone".to_owned())?;
            let done = rx
                .recv_timeout(Duration::from_secs(60))
                .map_err(|_| "the coordinator did not answer".to_owned())??;
            Ok(ok_reply(&done))
        }
        Command::Reload => {
            let (tx, rx) = sync_channel(1);
            ctx.coord
                .send(CoordMsg::Reload(tx))
                .map_err(|_| "coordinator gone".to_owned())?;
            let summary = rx
                .recv_timeout(Duration::from_secs(60))
                .map_err(|_| "reload did not finish".to_owned())??;
            Ok(ok_reply(&summary))
        }
        Command::FibMode(mode) => {
            let (tx, rx) = sync_channel(1);
            ctx.rib
                .send(RibMsg::FibMode(*mode, tx))
                .map_err(|_| "rib thread gone".to_owned())?;
            let ops = rx
                .recv_timeout(QUERY_TIMEOUT)
                .map_err(|_| "fib did not answer".to_owned())?;
            Ok(ok_reply(&format!("fib mode {mode}; {ops} operations")))
        }
        // The HTTP API never maps a request here: metrics are not exported
        // over the network (docs/PROFILING.md), so there is no JSON form.
        #[cfg(feature = "profiling")]
        Command::Stats => Ok(Reply {
            lines: vec![crate::profiling::report("stats", |_| {}).to_string()],
            json: String::new(),
        }),
    }
}

/// What `show status` reports, as the threads answered.
struct StatusReport {
    local_as: Asn,
    router_id: RouterId,
    neighbors: usize,
    established: usize,
    /// `None` if the FIB thread did not answer in time.
    fib_mode: Option<Mode>,
    /// `None` if the RIB thread did not answer in time.
    restart: Option<RestartReport>,
    /// So here.
    convergence: Option<Convergence>,
    /// `None` if the coordinator did not answer in time, as while it
    /// applies a reload that stops a slow Routinator.
    rpki: Option<RpkiReport>,
}

fn status(ctx: &Ctx) -> Result<Reply, String> {
    // All are asked before the first answer is waited for.
    let (tx, fib_mode) = sync_channel(1);
    // Not known, rather than waited for, if a slow kernel has its queue full.
    let fib = ctx.fib.try_send(FibMsg::Mode(tx));
    let (restart, convergence) = (rib_restart(ctx, None), rib_convergence(ctx));
    // Over CoordMsg::Rpki, as `show rpki` asks: the control threads
    // read no shared state (AGENTS.md §3).
    let rpki = ask_rpki(ctx);
    let neighbors = briefs(ctx)?;
    let established = (neighbors.iter())
        .filter(|(_, b)| b.state == bgpfc_fsm::State::Established)
        .count();
    Ok(render_status(
        &StatusReport {
            local_as: ctx.local_as,
            router_id: ctx.router_id,
            neighbors: neighbors.len(),
            established,
            fib_mode: (fib.ok()).and_then(|()| fib_mode.recv_timeout(QUERY_TIMEOUT).ok()),
            restart: restart.get().ok(),
            convergence: convergence.get().ok(),
            rpki: rpki.and_then(|rx| rpki_answer(&rx)).ok(),
        },
        Instant::now(),
    ))
}

/// The alarms `show status` raises, as `GET /v1/status` names them: what
/// needs an operator now. A Routinator that has failed `failure-threshold`
/// times in a row may leave the speaker enforcing RPKI with a validator
/// that is not running, which issue #70 wants surfaced "as an operational
/// error, not just a log line"; the line gives its failures in a row.
///
/// So does a block whose mode validates with nothing running, after a
/// reload that could not start Routinator or the RTR client: every route
/// is `disabled` while enforcement is expected, which issue #71 forbids
/// to happen silently. The next reload starts it again
/// (`Rpki::in_effect`).
///
/// Issue #73: data that is not refreshed any more, or that a validator
/// which runs but no longer validates keeps serving, is an alarm while it
/// still lasts, as validation ends with it (RFC 8210 §6); and so is data
/// that has expired.
///
/// And so does an `aspa` that verifies nothing, as the cache speaks no
/// version of RTR that carries ASPA records ([`aspa_without_records`]).
fn alarms(r: &RpkiReport, now: Instant) -> Vec<(&'static str, String)> {
    let mut alarms = Vec::new();
    if r.status.is_none() {
        match (r.config.mode, &r.sidecar) {
            (RpkiMode::Disabled, _) => {}
            (RpkiMode::Sidecar, None) => alarms.push((
                "rpki-sidecar-not-running",
                "rpki sidecar not running: validation is off".to_owned(),
            )),
            (RpkiMode::External | RpkiMode::Sidecar, _) => alarms.push((
                "rpki-client-not-running",
                "rpki client not running: validation is off".to_owned(),
            )),
        }
    }
    if let Some(s) = &r.sidecar
        && let SidecarState::Failed { failures: n, .. } = s.status.state
    {
        alarms.push((
            "rpki-sidecar-failed",
            format!("rpki sidecar failed: {} in a row", failures(n)),
        ));
    }
    if let Some(s) = &r.sidecar
        && let Some(age) = s.status.validation.overdue(r.config.sidecar.refresh, now)
    {
        alarms.push((
            "rpki-sidecar-not-validating",
            format!(
                "rpki sidecar not validating: no validation run has ended for {}s",
                age.as_secs()
            ),
        ));
    }
    if let Some((late, left)) = r.status.as_ref().and_then(|s| s.overdue(now)) {
        alarms.push((
            "rpki-data-stale",
            format!(
                "rpki data stale: no refresh, due {}s ago, and it expires in {}s",
                late.as_secs(),
                left.as_secs()
            ),
        ));
    }
    if r.status
        .as_ref()
        .is_some_and(bgpfc_rtr::client::Status::expired)
    {
        alarms.push((
            "rpki-data-expired",
            "rpki data expired: every route is not-found".to_owned(),
        ));
    }
    if aspa_without_records(r) {
        alarms.push((
            "rpki-aspa-no-records",
            "rpki aspa has no records: no path is verified".to_owned(),
        ));
    }
    alarms
}

/// Whether paths are to be verified and cannot be: the data in use came
/// over an RTR version without ASPA records (draft-ietf-sidrops-8210bis-32
/// §5.12), to which the client fell back. Not the wait for the first data,
/// which `validation` shows, nor a cache that serves version 2 with no
/// record at all, which is an answer.
fn aspa_without_records(r: &RpkiReport) -> bool {
    r.config.aspa.verifies()
        && r.status
            .as_ref()
            .is_some_and(|s| s.vrps.is_some() && s.aspas.is_none())
}

/// The `graceful_restart` member of the status: the families whose routes
/// are not selected, and so not installed or advertised, until the
/// End-of-RIB markers are in (RFC 4724 §4.1); `null` if that is not known.
fn write_deferred(j: &mut Json, restart: Option<&RestartReport>) {
    j.key("graceful_restart");
    let Some(restart) = restart else {
        j.null();
        return;
    };
    j.begin_object().key("deferred").begin_array();
    for (family, waiting, left) in &restart.deferred {
        j.begin_object()
            .field_display("family", family)
            .field_num("waiting_for", u64::try_from(*waiting).unwrap_or(u64::MAX))
            .field_num("seconds_left", left.as_secs())
            .end_object();
    }
    j.end_array().end_object();
}

/// The lines of `show status` that say the same.
fn deferred_lines(restart: Option<&RestartReport>) -> Vec<String> {
    let Some(restart) = restart else {
        return vec!["graceful restart unknown".to_owned()];
    };
    let mut lines = Vec::new();
    for (family, waiting, left) in &restart.deferred {
        lines.push(format!(
            "graceful restart: route selection for {family} waits for {waiting} neighbor{} \
             to send End-of-RIB, at most {}s more",
            if *waiting == 1 { "" } else { "s" },
            left.as_secs()
        ));
    }
    lines
}

/// `show status`: the daemon, its neighbors, the FIB mode, where route
/// origin validation stands, and the alarms: the one reply a monitoring
/// system needs to poll (m14 design §4.6).
/// A thread that did not answer is reported as unknown: `null` in the
/// JSON, the alarms included, since none can be ruled out.
fn render_status(s: &StatusReport, now: Instant) -> Reply {
    let alarms = s.rpki.as_ref().map(|r| alarms(r, now));
    let mut j = Json::new();
    j.begin_object()
        .field_str("version", env!("CARGO_PKG_VERSION"))
        .field_num("local_as", s.local_as.0)
        .field_display("router_id", s.router_id)
        .field_num("neighbors", num(s.neighbors))
        .field_num("established", num(s.established))
        .field_opt("fib_mode", s.fib_mode);
    write_deferred(&mut j, s.restart.as_ref());
    j.key("convergence");
    if let Some(c) = &s.convergence {
        write_convergence(&mut j, c);
    } else {
        j.null();
    }
    j.key("rpki");
    if let Some(r) = &s.rpki {
        j.begin_object()
            .field_display("mode", r.config.mode)
            .field_str("validation", Validation::of(r).as_str())
            .end_object();
    } else {
        j.null();
    }
    j.key("alarms");
    if let Some(alarms) = &alarms {
        j.begin_array();
        for (name, _) in alarms {
            j.string(name);
        }
        j.end_array();
    } else {
        j.null();
    }
    j.end_object();
    let mut lines = vec![
        format!("bgpfcd {}", env!("CARGO_PKG_VERSION")),
        format!("local-as {} router-id {}", s.local_as, s.router_id),
        format!("neighbors {} established {}", s.neighbors, s.established),
        format!(
            "fib mode {}",
            s.fib_mode.map_or("unknown".to_owned(), |m| m.to_string())
        ),
        s.rpki.as_ref().map_or_else(
            || "rpki unknown".to_owned(),
            |r| {
                format!(
                    "rpki {}, validation {}",
                    r.config.mode,
                    Validation::of(r).as_str()
                )
            },
        ),
    ];
    lines.extend(deferred_lines(s.restart.as_ref()));
    lines.extend(s.convergence.as_ref().map(convergence_line));
    lines.extend(
        alarms
            .into_iter()
            .flatten()
            .map(|(_, text)| format!("alarm {text}")),
    );
    Reply {
        lines,
        json: j.finish(),
    }
}

fn clear_neighbor(
    ctx: &Ctx,
    addr: IpAddr,
    clear: Clear,
    message: Option<&str>,
) -> Result<Reply, String> {
    let handle = ctx
        .peers
        .read()
        .map_err(|_| "peer table poisoned".to_owned())?
        .get(&addr)
        .cloned()
        .ok_or_else(|| format!("no neighbor {addr}"))?;
    let (tx, rx) = sync_channel(1);
    let down = handle.tx.try_send(PeerInput::Report(tx)).is_ok()
        && rx
            .recv_timeout(QUERY_TIMEOUT)
            .is_ok_and(|r| r.drain == Drain::Down);
    if down {
        return Err(format!(
            "neighbor {addr} is shut down: `graceful-shutdown {addr} cancel` brings it back"
        ));
    }
    let input = match clear {
        Clear::Soft => PeerInput::SoftReset,
        Clear::Session | Clear::Hard => PeerInput::Reset {
            message: message.map(str::to_owned),
            hard: clear == Clear::Hard,
        },
    };
    handle
        .tx
        .try_send(input)
        .map_err(|_| format!("neighbor {addr} is busy"))?;
    Ok(ok_reply(&format!(
        "{} of {addr} requested",
        match clear {
            Clear::Soft => "soft reset",
            Clear::Session => "reset",
            Clear::Hard => "hard reset",
        }
    )))
}

fn ok_reply(message: &str) -> Reply {
    let mut j = Json::new();
    j.begin_object()
        .field_bool("ok", true)
        .field_str("message", message)
        .end_object();
    Reply {
        lines: vec![message.to_owned()],
        json: j.finish(),
    }
}

/// Ask the coordinator about the `rpki` block.
///
/// The coordinator also applies reloads, and one that stops a slow
/// Routinator holds it for up to `stop-timeout`. The question waits up to
/// [`QUERY_TIMEOUT`] for the answer, but never for room on the
/// coordinator's queue: a question that timed out stays queued until the
/// coordinator gets to it, so a monitoring system that polls `show status`
/// through such a reload would fill the queue, and every request after
/// that would wait, holding one of the HTTP server's few connections. A
/// full queue is answered at once instead, as a coordinator that did not
/// answer is.
pub(crate) fn rpki_report(ctx: &Ctx) -> Result<RpkiReport, String> {
    rpki_answer(&ask_rpki(ctx)?)
}

fn ask_rpki(ctx: &Ctx) -> Result<Receiver<RpkiReport>, String> {
    let (tx, rx) = sync_channel(1);
    let sent = ctx.coord.try_send(CoordMsg::Rpki(tx));
    sent.map(|()| rx).map_err(|e| match e {
        TrySendError::Full(_) => "coordinator busy".to_owned(),
        TrySendError::Disconnected(_) => "coordinator gone".to_owned(),
    })
}

fn rpki_answer(from: &Receiver<RpkiReport>) -> Result<RpkiReport, String> {
    let answer = from.recv_timeout(QUERY_TIMEOUT);
    answer.map_err(|_| "coordinator did not answer".to_owned())
}

/// Whole seconds from `earlier` to `later`; 0 if `later` is not later.
fn seconds_between(earlier: Instant, later: Instant) -> u64 {
    later.saturating_duration_since(earlier).as_secs()
}

/// `show rpki`: the block's mode, its enforcement (RFC 6811 §5), where
/// validation stands, Routinator with `mode sidecar`, the cache list, and
/// where the client stands with the cache it uses (RFC 8210 §10).
fn render_rpki(r: &RpkiReport, now: Instant) -> Reply {
    let mut j = Json::new();
    write_rpki(&mut j, r, now);
    Reply {
        lines: rpki_lines(r, now),
        json: j.finish(),
    }
}

/// Whether the RIB validates with VRPs from `cache`: RFC 8210 §10, the
/// data of one cache of the list at a time, "marked as to source".
fn in_use(status: Option<&bgpfc_rtr::client::Status>, cache: &RpkiCache) -> bool {
    status
        .and_then(|s| s.source.as_ref())
        .is_some_and(|source| cache.is_at(&source.host, source.port))
}

/// Whether the client talks to `cache`: is connected to it, or tries it
/// next. The `state` line is about that session. After a move it is
/// another cache than the one [`in_use`] marks, until that cache has sent
/// a full set (RFC 8210 §10).
fn current(status: Option<&bgpfc_rtr::client::Status>, cache: &RpkiCache) -> bool {
    status.is_some_and(|s| s.running && cache.is_at(&s.cache.host, s.cache.port))
}

/// Where route origin validation stands (issue #71: the startup window is
/// not silent; m14 design §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Validation {
    /// No client runs, so every route is `disabled`: `mode disabled`, or
    /// a reload that could not start the client or Routinator.
    Off,
    /// The client runs and has published no full set yet: every route has
    /// been `disabled` since then, and used as received.
    Waiting(Instant),
    /// The RIB validates with VRPs a cache sent, or with those held from
    /// one, which expire as RFC 8210 §6 has it.
    Active,
}

impl Validation {
    fn of(r: &RpkiReport) -> Validation {
        match (&r.status, r.waiting_since) {
            (None, _) => Validation::Off,
            (Some(_), Some(since)) => Validation::Waiting(since),
            (Some(_), None) => Validation::Active,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Validation::Off => "off",
            Validation::Waiting(_) => "waiting",
            Validation::Active => "active",
        }
    }
}

/// What becomes of the routes while validation waits for the first full
/// set, under the block's `startup` (RFC 6811 §2). A client runs while
/// validation waits, so the block's mode validates and its setting is the
/// one in effect (`rpki::startup`).
const fn waiting_routes(startup: Startup) -> &'static str {
    match startup {
        Startup::Accept => "every route is disabled and used unvalidated",
        Startup::Hold => "every route is disabled and held (startup hold)",
    }
}

/// `n failures`, or `1 failure`.
fn failures(n: u32) -> String {
    if n == 1 {
        "1 failure".to_owned()
    } else {
        format!("{n} failures")
    }
}

/// The cache the client has with a sidecar: Routinator's address, at
/// preference 0, written as the client writes it (`rpki::client_config`),
/// so that [`in_use`] and [`current`] find it as they find a configured
/// one.
fn sidecar_cache(s: &SidecarReport) -> RpkiCache {
    RpkiCache {
        host: s.status.rtr.ip().to_string(),
        port: s.status.rtr.port(),
        preference: 0,
        local: None,
        password: None,
    }
}

/// The caches `show rpki` lists: the block's, and the sidecar's, marked
/// `true`. A block with `mode sidecar` has no `cache`, so the client's
/// one cache is listed like any other.
fn listed_caches(r: &RpkiReport) -> Vec<(RpkiCache, bool)> {
    let mut caches: Vec<_> = r.config.caches.iter().map(|c| (c.clone(), false)).collect();
    caches.extend(r.sidecar.as_ref().map(|s| (sidecar_cache(s), true)));
    caches
}

/// The two lines on Routinator: where supervision stands, with the alarm
/// in upper case, and its RTR address and history.
fn sidecar_lines(s: &SidecarReport, now: Instant) -> Vec<String> {
    let st = &s.status;
    let state = match st.state {
        SidecarState::Running { pid, since } => {
            format!("running pid {pid} for {}s", seconds_between(since, now))
        }
        SidecarState::BackingOff { until, failures: n } => format!(
            "backing-off after {}, next attempt in {}s",
            failures(n),
            seconds_between(now, until)
        ),
        SidecarState::Failed { until, failures: n } => format!(
            "FAILED after {} in a row, next attempt in {}s",
            failures(n),
            seconds_between(now, until)
        ),
        SidecarState::ShuttingDown { pid: Some(pid) } => format!("shutting-down pid {pid}"),
        other => other.name().to_owned(),
    };
    let mut lines = vec![
        format!(
            "sidecar {state}, routinator {} ({})",
            s.version,
            one_line(&s.binary.to_string_lossy())
        ),
        format!(
            "sidecar rtr {}, restarts {}, failures {}{}",
            st.rtr,
            st.restarts,
            st.consecutive_failures,
            st.last_exit.as_ref().map_or(String::new(), |e| format!(
                ", last exit: {}",
                one_line(&e.to_string())
            ))
        ),
    ];
    let runs = st.validation;
    let parts: Vec<_> = [
        runs.completed
            .map(|at| format!("last validation {}s ago", seconds_between(at, now))),
        runs.started
            .map(|at| format!("validating for {}s", seconds_between(at, now))),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !parts.is_empty() {
        lines.push(format!("sidecar {}", parts.join(", ")));
    }
    lines
}

fn rpki_lines(r: &RpkiReport, now: Instant) -> Vec<String> {
    let status = r.status.as_ref();
    let mut lines = vec![
        format!("mode {}", r.config.mode),
        format!("enforcement {}", r.config.enforcement),
        format!("startup {}", r.config.startup),
        format!("aspa {}", r.config.aspa),
        match Validation::of(r) {
            Validation::Waiting(since) => format!(
                "validation waiting {}s for the first full set: {}; enforcement acts once \
                 it arrives",
                seconds_between(since, now),
                waiting_routes(r.config.startup)
            ),
            v => format!("validation {}", v.as_str()),
        },
    ];
    if let Some(s) = &r.sidecar {
        lines.extend(sidecar_lines(s, now));
    } else if r.config.mode == RpkiMode::Sidecar {
        // A reload could not start it, and turned validation off.
        lines.push("sidecar not running".to_owned());
    }
    for (c, sidecar) in listed_caches(r) {
        lines.push(format!(
            "cache {c}{} preference {}{}{}",
            if sidecar { " (sidecar)" } else { "" },
            c.preference,
            if in_use(status, &c) { ", in use" } else { "" },
            if current(status, &c) { ", current" } else { "" }
        ));
    }
    let Some(s) = status else {
        return lines;
    };
    let dash = |v: Option<String>| v.unwrap_or_else(|| "-".to_owned());
    lines.push(format!(
        "state {}{}, version {}",
        if s.running {
            s.state.as_str()
        } else {
            "stopped"
        },
        if s.connected { ", connected" } else { "" },
        s.version
    ));
    lines.push(format!(
        "session-id {} serial {}",
        dash(s.session_id.map(|v| v.to_string())),
        dash(s.serial.map(|v| v.to_string()))
    ));
    lines.push(s.synced_at.map_or_else(
        || "last sync never".to_owned(),
        |at| format!("last sync {}s ago", seconds_between(at, now)),
    ));
    lines.push(if s.vrps.is_some() {
        format!(
            "vrps ipv4 {} ipv6 {}{}{}",
            s.vrps_ipv4,
            s.vrps_ipv6,
            s.source
                .as_ref()
                .map_or(String::new(), |source| format!(" from {source}")),
            s.expires_at.map_or(String::new(), |at| format!(
                ", expire in {}s",
                seconds_between(now, at)
            ))
        )
    } else {
        "vrps none yet: every route is disabled".to_owned()
    });
    if let Some(aspas) = &s.aspas {
        lines.push(format!("aspas {}", aspas.len()));
    } else if aspa_without_records(r) {
        lines.push(
            "aspas none: the cache's RTR version carries no records, and every path is disabled"
                .to_owned(),
        );
    }
    if !s.keys.is_empty() {
        lines.push(format!("router-keys {}", s.keys.len()));
    }
    lines.push(format!("failures {}", s.failures));
    if let (Some(e), Some(at)) = (&s.last_error, s.last_error_at) {
        lines.push(format!(
            "last error {}s ago: {}",
            seconds_between(at, now),
            one_line(e)
        ));
    }
    lines
}

/// `text` with its control characters escaped (`\n`, `\r`, `\t`,
/// `\u{001b}`), for a line of a reply. The line protocol of
/// `docs/control.md` ends a line at a newline and a reply at a line of a
/// lone `.`, so text from outside the daemon, such as an Error Report a
/// cache sent (RFC 8210 §5.11: any UTF-8), must neither end its line nor
/// reach the operator's terminal as an escape sequence.
pub(crate) fn one_line(text: &str) -> std::borrow::Cow<'_, str> {
    use std::fmt::Write as _;

    if !text.chars().any(char::is_control) {
        return text.into();
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:04x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.into()
}

/// The `sidecar` member of `GET /v1/rpki`.
fn write_sidecar(j: &mut Json, s: &SidecarReport, now: Instant) {
    let st = &s.status;
    let (running, retry) = match st.state {
        SidecarState::Running { since, .. } => (Some(seconds_between(since, now)), None),
        SidecarState::BackingOff { until, .. } | SidecarState::Failed { until, .. } => {
            (None, Some(seconds_between(now, until)))
        }
        _ => (None, None),
    };
    j.begin_object()
        .field_str("state", st.state.name())
        .field_bool("alarm", matches!(st.state, SidecarState::Failed { .. }))
        .field_opt_num("pid", st.pid)
        .field_opt_num("running_seconds", running)
        .field_opt_num("retry_in_seconds", retry)
        .field_num("restarts", st.restarts)
        .field_num("consecutive_failures", st.consecutive_failures)
        .field_opt("last_exit", st.last_exit.as_ref())
        .field_opt_num(
            "last_validation_seconds_ago",
            st.validation.completed.map(|at| seconds_between(at, now)),
        )
        .field_opt_num(
            "validating_seconds",
            st.validation.started.map(|at| seconds_between(at, now)),
        )
        .field_display("rtr", st.rtr)
        .field_display("binary", s.binary.display())
        .field_display("version", &s.version)
        .end_object();
}

fn write_rpki(j: &mut Json, r: &RpkiReport, now: Instant) {
    let status = r.status.as_ref();
    let validation = Validation::of(r);
    j.begin_object()
        .field_display("mode", r.config.mode)
        .field_display("enforcement", r.config.enforcement)
        .field_display("startup", r.config.startup)
        .field_display("aspa", r.config.aspa)
        .field_str("validation", validation.as_str())
        .field_opt_num(
            "waiting_seconds",
            match validation {
                Validation::Waiting(since) => Some(seconds_between(since, now)),
                Validation::Off | Validation::Active => None,
            },
        )
        .key("sidecar");
    if let Some(s) = &r.sidecar {
        write_sidecar(j, s, now);
    } else {
        j.null();
    }
    j.key("caches").begin_array();
    for (c, _) in listed_caches(r) {
        j.begin_object()
            .field_str("host", &c.host)
            .field_num("port", c.port)
            .field_num("preference", c.preference)
            .field_bool("in_use", in_use(status, &c))
            .field_bool("current", current(status, &c))
            .end_object();
    }
    j.end_array();
    let Some(s) = status else {
        // The same members without a client, so that a reader needs no
        // second shape.
        j.field_bool("running", false)
            .field_opt("state", None::<&str>)
            .field_bool("connected", false);
        for key in [
            "version",
            "session_id",
            "serial",
            "synced_seconds_ago",
            "expires_in_seconds",
            "vrps",
            "aspas",
            "router_keys",
        ] {
            j.key(key).null();
        }
        j.field_num("failures", 0)
            .field_opt("last_error", None::<&str>)
            .field_opt_num("last_error_seconds_ago", None::<u64>)
            .end_object();
        return;
    };
    j.field_bool("running", s.running)
        .field_str("state", s.state.as_str())
        .field_bool("connected", s.connected)
        .field_num("version", s.version.to_u8())
        .field_opt_num("session_id", s.session_id)
        .field_opt_num("serial", s.serial)
        .field_opt_num(
            "synced_seconds_ago",
            s.synced_at.map(|at| seconds_between(at, now)),
        )
        .field_opt_num(
            "expires_in_seconds",
            s.expires_at.map(|at| seconds_between(now, at)),
        )
        .key("vrps");
    if s.vrps.is_some() {
        j.begin_object()
            .field_num("ipv4", u64::try_from(s.vrps_ipv4).unwrap_or(u64::MAX))
            .field_num("ipv6", u64::try_from(s.vrps_ipv6).unwrap_or(u64::MAX))
            .key("from");
        if let Some(source) = &s.source {
            j.begin_object()
                .field_str("host", &source.host)
                .field_num("port", source.port)
                .end_object();
        } else {
            j.null();
        }
        j.end_object();
    } else {
        j.null();
    }
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    j.field_opt_num("aspas", s.aspas.as_ref().map(|a| count(a.len())))
        .field_num("router_keys", count(s.keys.len()))
        .field_num("failures", s.failures)
        .field_opt("last_error", s.last_error.as_deref())
        .field_opt_num(
            "last_error_seconds_ago",
            s.last_error_at.map(|at| seconds_between(at, now)),
        )
        .end_object();
}

/// Ask the RIB thread for the routes whose state changed last.
fn rib_transitions(ctx: &Ctx) -> Later<TransitionsReport> {
    Later::ask(ctx, RibQuery::Transitions, |r| match r {
        RibReply::Transitions(r) => Some(r),
        _ => None,
    })
}

/// `show rpki transitions` (issue #59: "An operator needs to see that a
/// prefix went Valid → Invalid at a specific time"): the latest routes a
/// change of the validation source moved among valid, invalid and
/// not-found, oldest first, each at the time its log line has, and what
/// became of it; then how many are kept and how many the RIB thread was
/// never given. `now` is the moment of the report.
fn render_transitions(r: &TransitionsReport, now: Instant) -> Reply {
    let mut lines = Vec::with_capacity(r.entries.len() + 1);
    let mut j = Json::new();
    j.begin_object()
        .field_num("capacity", num(r.capacity))
        .field_num("unrecorded", r.unrecorded)
        .key("transitions")
        .begin_array();
    for e in &r.entries {
        let t = &e.transition;
        let mut time = String::with_capacity(24);
        bgpfc_log::push_timestamp(&mut time, e.at);
        let held_by = match t.route {
            RouteStatus::Held(by) => Some(by),
            RouteStatus::Best | RouteStatus::Candidate => None,
        };
        lines.push(format!(
            "{time} {} peer {} origin {} {}->{} {}{}",
            t.prefix,
            t.peer,
            t.origin,
            t.from,
            t.to,
            crate::rib::status_name(t.route),
            held_by.map_or(String::new(), |by| format!(" by {by}"))
        ));
        j.begin_object()
            .field_str("time", &time)
            .field_num("seconds_ago", seconds_between(e.when, now))
            .field_display("family", t.family)
            .field_display("prefix", t.prefix)
            .field_display("peer", peer_text(t.peer))
            .field_opt_num(
                "origin",
                match t.origin {
                    RouteOrigin::As(asn) => Some(asn.0),
                    RouteOrigin::None => None,
                },
            )
            .field_str("from", t.from.as_str())
            .field_str("to", t.to.as_str())
            .field_str("route", crate::rib::status_name(t.route))
            .field_opt("held_by", held_by.map(Held::as_str))
            .end_object();
    }
    j.end_array().end_object();
    lines.push(format!(
        "{} kept (most recent {}); {} not recorded",
        r.entries.len(),
        r.capacity,
        r.unrecorded
    ));
    Reply {
        lines,
        json: j.finish(),
    }
}

/// `show rpki validate`: the RFC 6811 §2 state of a route to `prefix`
/// from `origin` against the VRPs the RIB validates with, and the VRPs
/// that Cover it, marked where they Match.
fn render_validation(r: &RpkiReport, prefix: Prefix, origin: Asn) -> Reply {
    let route = RouteOrigin::As(origin);
    let vrps = r.status.as_ref().and_then(|s| s.vrps.as_deref());
    let rov = vrps.map_or(RovState::Disabled, |v| v.validate(prefix, route));
    let mut covering: Vec<(Vrp, bool)> = vrps
        .into_iter()
        .flat_map(|v| v.covering(prefix))
        .map(|vrp| {
            // Matched as VrpSet::validate has it, one VRP at a time.
            let one: VrpSet = [vrp].into_iter().collect();
            (vrp, one.validate(prefix, route) == RovState::Valid)
        })
        .collect();
    covering.sort_unstable();
    let mut lines = vec![format!("{prefix} origin {origin}: {rov}")];
    if vrps.is_none() {
        lines.push("  no VRPs: validation is disabled or has no data yet".to_owned());
    }
    let mut j = Json::new();
    j.begin_object()
        .field_display("prefix", prefix)
        .field_num("origin", origin.0)
        .field_str("rov", rov.as_str())
        .key("vrps")
        .begin_array();
    for (vrp, matches) in &covering {
        lines.push(format!("  {vrp}{}", if *matches { " matches" } else { "" }));
        j.begin_object()
            .field_display("prefix", vrp.prefix())
            .field_num("max_length", vrp.max_len())
            .field_num("asn", vrp.asn().0)
            .field_bool("matches", *matches)
            .end_object();
    }
    j.end_array().end_object();
    Reply {
        lines,
        json: j.finish(),
    }
}

/// `show rpki aspa`: the providers `customer` attests in the ASPA records
/// the RIB verifies paths with. That it attests none is not a denial
/// (draft-ietf-sidrops-aspa-verification-29 §4: "No Attestation"), and
/// having no records at all is a third answer.
fn render_aspa(r: &RpkiReport, customer: Asn) -> Reply {
    let aspas = r.status.as_ref().and_then(|s| s.aspas.as_deref());
    let providers = aspas.and_then(|a| a.providers(customer));
    let line = match (aspas, providers) {
        (None, _) => format!("{customer}: no ASPA records in use"),
        (Some(_), None) => format!("{customer}: no ASPA"),
        (Some(_), Some(p)) => {
            let p: Vec<_> = p.iter().map(ToString::to_string).collect();
            format!("{customer}: providers {}", p.join(" "))
        }
    };
    let mut j = Json::new();
    j.begin_object()
        .field_num("customer", customer.0)
        .field_bool("records", aspas.is_some())
        .key("providers");
    if let Some(providers) = providers {
        j.begin_array();
        for p in providers {
            j.number(p.0);
        }
        j.end_array();
    } else {
        j.null();
    }
    j.end_object();
    Reply {
        lines: vec![line],
        json: j.finish(),
    }
}

/// How the neighbors do, as their threads say.
#[derive(Default)]
pub(crate) struct Reports {
    pub(crate) all: Vec<PeerReport>,
    /// Those whose threads did not answer in time.
    pub(crate) silent: Vec<IpAddr>,
}

/// An answer of the RIB thread that is on its way. What needs several asks for all of them
/// before it waits for one: the thread then answers them in a row, and is woken once.
pub(crate) struct Later<T> {
    /// `None` without a RIB thread.
    from: Option<Receiver<RibReply>>,
    take: fn(RibReply) -> Option<T>,
}

/// Have `rib` get `msg` without waiting for room. Whether it will, as far as is known.
fn send_in_line(rib: &SyncSender<RibMsg>, msg: RibMsg) -> bool {
    match rib.try_send(msg) {
        Ok(()) => true,
        // Whoever wants the answer waits for it no longer than for any other. This one stands in
        // line for room as the peer threads do, or it would never have any.
        Err(TrySendError::Full(msg)) => {
            let rib = rib.clone();
            let line = thread::Builder::new().name("control-ask".to_owned());
            line.spawn(move || drop(rib.send(msg))).is_ok()
        }
        Err(TrySendError::Disconnected(_)) => false,
    }
}

impl<T> Later<T> {
    fn ask(ctx: &Ctx, query: RibQuery, take: fn(RibReply) -> Option<T>) -> Later<T> {
        let (tx, rx) = sync_channel(1);
        let mut msg = RibMsg::Query(Box::new(query), tx);
        if ctx.plane > 0 {
            msg = RibMsg::Plane(ctx.plane, Box::new(msg));
        }
        let there = send_in_line(&ctx.rib, msg);
        Later {
            from: there.then_some(rx),
            take,
        }
    }

    /// Wait for it.
    ///
    /// # Errors
    /// It does not come, or bgpfcd is still starting.
    pub(crate) fn get(self) -> Result<T, String> {
        let from = self.from.ok_or("rib thread gone")?;
        let reply = from.recv_timeout(TABLE_TIMEOUT);
        let reply = reply.map_err(|_| "rib did not answer".to_owned())?;
        (self.take)(reply).ok_or_else(|| "bgpfcd is starting".to_owned())
    }
}

/// How each neighbor does, in the order of their addresses, without asking their threads.
pub(crate) fn briefs(ctx: &Ctx) -> Result<Vec<(IpAddr, crate::peer::Brief)>, String> {
    let table = ctx.peers.read();
    let table = table.map_err(|_| "peer table poisoned".to_owned())?;
    let mut all: Vec<_> = table.values().map(|h| (h.addr, h.brief())).collect();
    all.sort_by_key(|(addr, _)| *addr);
    Ok(all)
}

/// `show neighbors` in lines.
fn neighbor_lines(ctx: &Ctx, now: Instant) -> Result<Vec<String>, String> {
    let stats = rib_peers(ctx, None).get()?;
    let mut lines = vec![neighbor_line(
        ["neighbor", "as", "state", "since", "received"],
        "advertised",
    )];
    let stats: HashMap<IpAddr, Counts> = (stats.iter())
        .map(|(info, stats)| (info.addr, sums(stats)))
        .collect();
    for (addr, b) in briefs(ctx)? {
        let c = stats.get(&addr).copied().unwrap_or_default();
        let since = now.saturating_duration_since(b.since).as_secs();
        let of = [
            addr.to_string(),
            b.remote_as.0.to_string(),
            b.state.to_string(),
            format!("{since}s"),
            c.received.to_string(),
        ];
        lines.push(neighbor_line(
            of.each_ref().map(String::as_str),
            &c.advertised.to_string(),
        ));
    }
    Ok(lines)
}

/// A line of it.
fn neighbor_line([addr, asn, state, since, received]: [&str; 5], advertised: &str) -> String {
    format!("{addr:<40} {asn:>10} {state:<12} {since:>9} {received:>9} {advertised:>9}")
}

/// Ask every peer thread (or one) for its state: all at once, so that one that is busy keeps
/// nobody waiting for longer than [`QUERY_TIMEOUT`].
pub(crate) fn peer_reports(ctx: &Ctx, only: Option<IpAddr>) -> Result<Reports, String> {
    let mut handles: Vec<_> = {
        let table = ctx
            .peers
            .read()
            .map_err(|_| "peer table poisoned".to_owned())?;
        match only {
            Some(addr) => table.get(&addr).cloned().into_iter().collect(),
            None => table.values().cloned().collect(),
        }
    };
    handles.sort_by_key(|h| h.addr);
    let ask = |h: crate::peer::PeerHandle| {
        let (tx, rx) = sync_channel(1);
        h.ask(tx);
        (h, rx)
    };
    let asked: Vec<_> = handles.into_iter().map(ask).collect();
    let until = Instant::now() + QUERY_TIMEOUT;
    let mut reports = Reports::default();
    for (h, rx) in asked {
        let left = until.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(mut r) => {
                r.range = h.range;
                reports.all.push(r);
            }
            Err(_) => reports.silent.push(h.addr),
        }
    }
    Ok(reports)
}

/// The neighbors that the RIB has, or `only` one, with their counts.
pub(crate) fn rib_peers(
    ctx: &Ctx,
    only: Option<IpAddr>,
) -> Later<Vec<(bgpfc_rib::PeerInfo, bgpfc_rib::PeerStats)>> {
    Later::ask(ctx, RibQuery::Peers(only), |r| match r {
        RibReply::Peers(p) => Some(p),
        _ => None,
    })
}

/// A neighbor's routes, in all or in one family: received (what the RFC
/// 4271 §6.7 limit counts), how many of those the Adj-RIB-In holds for
/// their validation state and are no candidates (RFC 6811 §2), and
/// advertised.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    received: usize,
    held: usize,
    advertised: usize,
}

/// `n` for JSON.
fn num(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Graceful Restart as the RIB has it: the deferred families and the
/// peers with stale routes.
fn rib_convergence(ctx: &Ctx) -> Later<Convergence> {
    // `None` while bgpfcd is starting.
    Later::ask(ctx, RibQuery::Convergence, |r| match r {
        RibReply::Convergence(r) => r,
        _ => None,
    })
}

/// The routes that flapped lately (RFC 2439).
fn rib_damped(ctx: &Ctx, peer: Option<IpAddr>) -> Later<Vec<(String, bgpfc_rib::Damped)>> {
    Later::ask(ctx, RibQuery::Damped(peer), |r| match r {
        RibReply::Damped(all) => Some(all),
        _ => None,
    })
}

fn rib_memory(ctx: &Ctx) -> Later<bgpfc_rib::memory::MemoryUse> {
    Later::ask(ctx, RibQuery::Memory, |r| match r {
        RibReply::Memory(all) => Some(all),
        _ => None,
    })
}

fn clear_damping(ctx: &Ctx, peer: Option<IpAddr>) -> Result<Reply, String> {
    let (tx, rx) = sync_channel(1);
    ctx.rib
        .send(RibMsg::ClearDamping(peer, tx))
        .map_err(|_| "rib thread gone".to_owned())?;
    rx.recv_timeout(TABLE_TIMEOUT)
        .map(|n| ok_reply(&format!("{n} routes in use again")))
        .map_err(|_| "rib did not answer".to_owned())
}

fn render_damped(all: &[(String, bgpfc_rib::Damped)]) -> Reply {
    let mut lines = vec![format!(
        "{:<44} {:<32} {:>8} {:>10}",
        "prefix", "neighbor", "penalty", "reuse in"
    )];
    let mut j = Json::new();
    j.begin_array();
    for (destination, d) in all {
        let prefix = match d.path_id {
            0 => destination.clone(),
            id => format!("{destination}#{id}"),
        };
        lines.push(format!(
            "{prefix:<44} {:<32} {:>8} {:>10}",
            d.peer.to_string(),
            d.penalty,
            d.reuse_in.map_or("in use".to_owned(), |s| format!("{s}s"))
        ));
        j.begin_object()
            .field_str("prefix", destination)
            .field_display("peer", d.peer);
        if d.path_id != 0 {
            j.field_num("path_id", d.path_id);
        }
        j.field_num("penalty", d.penalty)
            .field_opt_num("reuse_in_seconds", d.reuse_in)
            .end_object();
    }
    j.end_array();
    Reply {
        lines,
        json: j.finish(),
    }
}

/// The first line of `show convergence`, and the one of `show status`.
fn convergence_line(c: &Convergence) -> String {
    match c.stage {
        Stage::Learning => format!(
            "converging for {}s, for {}s more at the most",
            c.running.as_secs(),
            c.left.as_secs()
        ),
        Stage::Installing => format!("installing routes after {}s", c.running.as_secs()),
        Stage::Converged(took) => format!("converged after {}s", took.as_secs()),
    }
}

fn render_convergence(c: &Convergence) -> Reply {
    let late = match c.stage {
        Stage::Learning => "",
        Stage::Installing | Stage::Converged(_) => " in vain",
    };
    let mut lines = vec![convergence_line(c)];
    lines.extend(c.waiting.iter().map(|(addr, what)| {
        let what = match what {
            Awaited::Session => "its session",
            Awaited::Routes => "the rest of its routes",
        };
        format!("  waited{late} for {what}: {addr}")
    }));
    let mut j = Json::new();
    write_convergence(&mut j, c);
    Reply {
        lines,
        json: j.finish(),
    }
}

fn write_convergence(j: &mut Json, c: &Convergence) {
    let (stage, took) = match c.stage {
        Stage::Learning => ("learning", None),
        Stage::Installing => ("installing", None),
        Stage::Converged(took) => ("converged", Some(took.as_secs())),
    };
    j.begin_object()
        .field_str("stage", stage)
        .field_opt_num("after_seconds", took)
        .field_num("running_seconds", c.running.as_secs())
        .key("waiting_for")
        .begin_array();
    for (addr, what) in &c.waiting {
        let what = match what {
            Awaited::Session => "session",
            Awaited::Routes => "routes",
        };
        j.begin_object()
            .field_display("neighbor", addr)
            .field_str("what", what)
            .end_object();
    }
    j.end_array().end_object();
}

pub(crate) fn rib_restart(ctx: &Ctx, only: Option<IpAddr>) -> Later<RestartReport> {
    Later::ask(ctx, RibQuery::Restart(only), |r| match r {
        RibReply::Restart(r) => Some(r),
        _ => None,
    })
}

fn counts(stats: &[(bgpfc_rib::PeerInfo, bgpfc_rib::PeerStats)], addr: IpAddr) -> Counts {
    let its = stats.iter().find(|(i, _)| i.addr == addr);
    its.map_or(Counts::default(), |(_, s)| sums(s))
}

/// The counts of one neighbor in all families together.
fn sums(s: &bgpfc_rib::PeerStats) -> Counts {
    let sum = |v: &[(AddressFamily, usize)]| v.iter().map(|(_, n)| n).sum();
    Counts {
        received: sum(&s.received),
        held: sum(&s.held),
        advertised: sum(&s.advertised),
    }
}

/// The limits on the routes of one family of a neighbor.
struct FamilyLimits {
    /// On those accepted, received and sent, in this order.
    max: [Option<u32>; 3],
    /// Which of them are reached.
    over: Vec<Counted>,
}

impl FamilyLimits {
    /// The limits, by the statements that set them, and what becomes of the
    /// routes past those reached.
    fn describe(&self) -> String {
        let names = [
            "maximum-prefix",
            "maximum-prefix-received",
            "maximum-prefix-out",
        ];
        let mut out = String::new();
        for (name, max) in names.iter().zip(self.max) {
            if let Some(max) = max {
                let _ = write!(out, " {name} {max}");
            }
        }
        if self.over.contains(&Counted::Accepted) {
            out.push_str(" (over)");
        }
        if self.over.contains(&Counted::Sent) {
            out.push_str(" (more not sent)");
        }
        out
    }
}

/// Per family of an Established neighbor: its routes, and the limits.
fn per_family(
    stats: &[(bgpfc_rib::PeerInfo, bgpfc_rib::PeerStats)],
    addr: IpAddr,
) -> Vec<(AddressFamily, Counts, FamilyLimits)> {
    let Some((info, s)) = stats.iter().find(|(i, _)| i.addr == addr) else {
        return Vec::new();
    };
    let of = |v: &[(AddressFamily, usize)], family| {
        v.iter().find(|(f, _)| *f == family).map_or(0, |(_, n)| *n)
    };
    s.received
        .iter()
        .map(|&(family, received)| {
            let counts = Counts {
                received,
                held: of(&s.held, family),
                advertised: of(&s.advertised, family),
            };
            let max = [Counted::Accepted, Counted::Received, Counted::Sent];
            let limits = FamilyLimits {
                max: max.map(|c| info.limit(c, family).map(|l| l.max)),
                over: (s.over.iter())
                    .filter(|(f, _)| *f == family)
                    .map(|(_, counted)| *counted)
                    .collect(),
            };
            (family, counts, limits)
        })
        .collect()
}

/// The paths per prefix `info` sends, per family (RFC 7911 §5): `all`, or
/// how many of the best.
fn send_limit(limit: bgpfc_rib::PathLimit) -> String {
    match limit {
        bgpfc_rib::PathLimit::All => "all".to_owned(),
        bgpfc_rib::PathLimit::Best(n) => n.to_string(),
    }
}

/// `ipv4-unicast=all ipv6-unicast=2` for the families `addr` is sent paths
/// for; empty when it is sent one path per prefix.
fn send_limits(
    stats: &[(bgpfc_rib::PeerInfo, bgpfc_rib::PeerStats)],
    addr: IpAddr,
) -> Vec<(AddressFamily, bgpfc_rib::PathLimit)> {
    stats
        .iter()
        .find(|(i, _)| i.addr == addr)
        .map_or_default(|(i, _)| i.add_path_send.clone())
}

/// The `malformed` member of a neighbor (`docs/control.md`, "Malformed
/// UPDATEs").
fn write_malformed(j: &mut Json, m: &MalformedReport) {
    j.key("malformed")
        .begin_object()
        .field_num("count", m.count);
    j.key("last");
    if let Some((u, ago)) = &m.last {
        j.begin_object()
            .field_num("seconds_ago", ago.as_secs())
            .field_display("action", u.approach)
            .field_str("error", &u.error);
        j.key("nlri").begin_array();
        for p in &u.nlri {
            j.display(p);
        }
        j.end_array().field_str("update", &u.hex()).end_object();
    } else {
        j.null();
    }
    j.end_object();
}

/// Where the neighbor's graceful shutdown stands (RFC 8326 §4.2).
fn drain_line(drain: Drain, now: Instant) -> Option<String> {
    match drain {
        Drain::Off => None,
        Drain::Draining(None) => Some("  graceful shutdown: draining".to_owned()),
        Drain::Draining(Some(at)) => Some(format!(
            "  graceful shutdown: draining, closing in {}s",
            at.saturating_duration_since(now).as_secs()
        )),
        Drain::Down => Some(
            "  graceful shutdown: down until `bgpfcctl graceful-shutdown ... cancel`".to_owned(),
        ),
    }
}

/// The TTL a neighbor is sent, and with `ttl-security` the lowest one
/// taken from it (RFC 5082 §3).
fn ttl_line(r: &PeerReport) -> String {
    let sent = crate::peer::ttl_text(r.ttl);
    match r.min_ttl {
        Some(min) => format!("  ttl {sent}, ttl-security takes {min} or more"),
        None => format!("  ttl {sent}"),
    }
}

/// The same for `show neighbor`: nothing while no UPDATE was malformed.
fn malformed_lines(m: &MalformedReport) -> Vec<String> {
    let Some((u, ago)) = &m.last else {
        return Vec::new();
    };
    vec![
        format!(
            "  malformed updates {}, the last {}s ago: {} ({})",
            m.count,
            ago.as_secs(),
            u.approach,
            u.error
        ),
        format!("    nlri {}", u.nlri_text()),
        format!("    update {}", u.hex()),
    ]
}

/// How a neighbor's sessions are signed (RFC 2385, RFC 5925); nothing if
/// they are not.
fn auth_line(auth: Option<&AuthReport>) -> Option<String> {
    let Some(chain) = &auth?.chain else {
        return Some("  authentication tcp-md5".to_owned());
    };
    let id = |id: Option<u8>| id.map_or_else(|| "-".to_owned(), |n| n.to_string());
    let state = auth?.state.map_or_else(String::new, |s| {
        format!(
            ", send-id {} in use, recv-id {} asked for, segments good {} bad {}",
            id(s.current),
            id(s.next),
            s.good,
            s.bad
        )
    });
    Some(format!("  authentication tcp-ao {chain}{state}"))
}

fn write_auth(j: &mut Json, auth: Option<&AuthReport>) {
    j.key("authentication");
    let Some(auth) = auth else {
        j.null();
        return;
    };
    let Some(chain) = &auth.chain else {
        j.begin_object().field_str("type", "tcp-md5").end_object();
        return;
    };
    let state = auth.state;
    j.begin_object()
        .field_str("type", "tcp-ao")
        .field_str("chain", chain)
        .field_opt_num("send_id", state.and_then(|s| s.current))
        .field_opt_num("asked_recv_id", state.and_then(|s| s.next))
        .field_opt_num("segments_good", state.map(|s| s.good))
        .field_opt_num("segments_bad", state.map(|s| s.bad))
        .end_object();
}

/// How a neighbor's BFD session does (RFC 5880); nothing without one.
fn bfd_lines(bfd: Option<&BfdReport>) -> Vec<String> {
    let Some(b) = bfd else { return Vec::new() };
    let kind = format!(
        "{}{}",
        if b.multihop { "multihop" } else { "single-hop" },
        if b.authenticated {
            ", authenticated"
        } else {
            ""
        }
    );
    let mut lines = match &b.session {
        None => vec![format!("  bfd {kind}, starts with the first session")],
        Some((s, held)) => {
            let detection = s
                .detection_time
                .map_or_else(|| "-".to_owned(), |d| format!("{}ms", d.as_millis()));
            vec![
                format!("  bfd {} for {}s, {kind}", s.state, held.as_secs()),
                format!(
                    "    every {}ms, fails after {detection}, failed {} times",
                    s.tx_interval.as_millis(),
                    s.failures
                ),
                format!("    last change: {}", s.diag),
                format!("    neighbor {}, last change: {}", s.remote, s.remote_diag),
            ]
        }
    };
    lines.extend(b.error.as_ref().map(|e| format!("    error {e}")));
    lines
}

fn write_bfd(j: &mut Json, bfd: Option<&BfdReport>) {
    j.key("bfd");
    let Some(b) = bfd else {
        j.null();
        return;
    };
    let s = b.session.as_ref();
    let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
    j.begin_object()
        .field_bool("multihop", b.multihop)
        .field_bool("authenticated", b.authenticated)
        .field_opt("state", s.map(|(s, _)| s.state))
        .field_opt_num("since_seconds", s.map(|(_, held)| held.as_secs()))
        .field_opt("diagnostic", s.map(|(s, _)| s.diag))
        .field_opt("neighbor_state", s.map(|(s, _)| s.remote))
        .field_opt("neighbor_diagnostic", s.map(|(s, _)| s.remote_diag))
        .field_opt_num("interval_ms", s.map(|(s, _)| ms(s.tx_interval)))
        .field_opt_num(
            "detection_time_ms",
            s.and_then(|(s, _)| s.detection_time).map(ms),
        )
        .field_opt_num("failures", s.map(|(s, _)| s.failures))
        .field_opt("error", b.error.as_ref())
        .end_object();
}

/// What a neighbor is to us as a route reflector (RFC 4456 §6).
fn reflector_text(r: bgpfc_rib::Reflector) -> &'static str {
    if r.client { "client" } else { "non-client" }
}

fn write_neighbor(
    j: &mut Json,
    r: &PeerReport,
    stats: &[(bgpfc_rib::PeerInfo, bgpfc_rib::PeerStats)],
    restart: &RestartReport,
) {
    let all = counts(stats, r.addr);
    j.begin_object()
        .field_display("address", r.addr)
        .field_num("remote_as", r.remote_as.0)
        .field_num("local_as", r.local_as.0)
        .field_display("state", r.state)
        .field_num("since_seconds", r.since.as_secs())
        .field_opt("local_address", r.local_addr)
        .field_opt_num("ttl", r.ttl.map(NonZeroU8::get))
        .field_opt_num("min_ttl", r.min_ttl.map(NonZeroU8::get))
        .field_opt("dynamic", r.range)
        .field_opt("route_reflector", r.reflector.map(reflector_text));
    write_auth(j, r.auth.as_ref());
    write_bfd(j, r.bfd.as_ref());
    write_drain(j, r.drain);
    j.field_opt("last_error", r.last_error.as_ref().map(|(e, _)| e))
        .field_opt_num(
            "last_error_seconds_ago",
            r.last_error.as_ref().map(|(_, ago)| ago.as_secs()),
        )
        .field_bool("admin_down", r.admin_down)
        .field_bool("restart_limit_reached", r.restart_limit_reached)
        .field_num("updates_in", r.updates_in)
        .field_num("updates_out", r.updates_out);
    write_malformed(j, &r.malformed);
    j.field_num("received", num(all.received))
        .field_num("held", num(all.held))
        .field_num("advertised", num(all.advertised));
    j.key("prefixes").begin_array();
    for (family, c, limits) in per_family(stats, r.addr) {
        let [accepted, received, sent] = limits.max;
        j.begin_object()
            .field_display("family", family)
            .field_num("received", num(c.received))
            .field_num("held", num(c.held))
            .field_num("advertised", num(c.advertised))
            .field_opt_num("limit", accepted)
            .field_opt_num("limit_received", received)
            .field_opt_num("limit_out", sent)
            .field_bool("over_limit", limits.over.contains(&Counted::Accepted))
            .field_bool("over_limit_out", limits.over.contains(&Counted::Sent))
            .end_object();
    }
    j.end_array();
    j.key("session");
    match &r.session {
        Some(s) => {
            j.begin_object()
                .field_display("router_id", s.peer_router_id)
                .field_num("hold_time", s.hold_time.secs())
                .field_num("keepalive_time", s.keepalive_time.as_secs())
                .field_bool("four_octet_as", s.four_octet_as)
                .field_bool("extended_messages", s.extended_messages)
                .field_bool("route_refresh", s.route_refresh.peer_advertised())
                .field_bool("enhanced_route_refresh", s.route_refresh.enhanced());
            write_role(j, s);
            j.key("families").begin_array();
            for f in &s.families {
                j.display(f);
            }
            // RFC 8950 §4: families that may carry an IPv6 next hop, from
            // the peer and to it.
            j.end_array()
                .key("extended_next_hop")
                .begin_object()
                .key("receive")
                .begin_array();
            for f in &s.extended_next_hop_receive {
                j.display(f);
            }
            j.end_array().key("send").begin_array();
            for f in &s.extended_next_hop_send {
                j.display(f);
            }
            j.end_array().end_object();
            // RFC 7911 §5: the families whose routes come with Path
            // Identifiers from the peer, and those sent to it with them,
            // each with how many paths of a prefix.
            j.key("add_path")
                .begin_object()
                .key("receive")
                .begin_array();
            for f in &s.add_path_receive {
                j.display(f);
            }
            j.end_array().key("send").begin_array();
            for (family, limit) in send_limits(stats, r.addr) {
                j.begin_object().field_display("family", family);
                match limit {
                    bgpfc_rib::PathLimit::All => j.field_str("paths", "all"),
                    bgpfc_rib::PathLimit::Best(n) => j.field_num("paths", n),
                };
                j.end_object();
            }
            j.end_array().end_object().end_object();
        }
        None => {
            j.null();
        }
    }
    write_graceful_restart(j, r, restart);
    write_refreshing(j, r, restart);
    write_filters(j, r, stats);
    j.end_object();
}

/// Where a neighbor's graceful shutdown stands (RFC 8326 §4.2).
fn write_drain(j: &mut Json, drain: Drain) {
    j.field_opt(
        "graceful_shutdown",
        match drain {
            Drain::Off => None,
            Drain::Draining(_) => Some("draining"),
            Drain::Down => Some("down"),
        },
    )
    .field_opt_num(
        "closes_in_seconds",
        match drain {
            Drain::Draining(Some(at)) => {
                Some(at.saturating_duration_since(Instant::now()).as_secs())
            }
            _ => None,
        },
    );
}

/// The `refreshing` member of a neighbor: the route refreshes it has begun
/// and not ended, each with how many routes of the family are still stale
/// and the time left before they go without an `EoRR` (RFC 7313 §4).
fn write_refreshing(j: &mut Json, r: &PeerReport, restart: &RestartReport) {
    j.key("refreshing").begin_array();
    for s in restart
        .refreshing
        .iter()
        .filter(|s| s.refresh.addr == r.addr)
    {
        j.begin_object()
            .field_display("family", s.refresh.family)
            .field_num("stale_routes", u64::try_from(s.routes).unwrap_or(u64::MAX))
            .field_opt_num(
                "stale_timer_seconds",
                s.refresh.stale_in.map(|d| d.as_secs()),
            )
            .end_object();
    }
    j.end_array();
}

/// The `filters` member of a neighbor, which it has where there are any (RFC
/// 5291): the families it is asked for less of, with our entries, and those it
/// asks us for less of, with its own.
fn write_filters(
    j: &mut Json,
    r: &PeerReport,
    stats: &[(bgpfc_rib::PeerInfo, bgpfc_rib::PeerStats)],
) {
    let [sent, received] = filters(r, stats);
    if sent.is_empty() && received.is_empty() {
        return;
    }
    j.key("filters").begin_object();
    for (which, families) in [("sent", sent), ("received", received)] {
        j.key(which).begin_array();
        for family in families {
            j.begin_object().field_display("family", family.0);
            if let Some(entries) = family.1 {
                j.field_num("entries", u64::try_from(entries).unwrap_or(u64::MAX));
            }
            j.end_object();
        }
        j.end_array();
    }
    j.end_object();
}

/// The families filters go to the neighbor for, and those they come from it
/// for with how many entries it has.
fn filters(
    r: &PeerReport,
    stats: &[(bgpfc_rib::PeerInfo, bgpfc_rib::PeerStats)],
) -> [Vec<(AddressFamily, Option<usize>)>; 2] {
    let sent = r.session.iter().flat_map(|s| &s.filters_send);
    let received = (stats.iter())
        .filter(|(i, _)| i.addr == r.addr)
        .flat_map(|(_, s)| &s.filters);
    [
        sent.map(|f| (*f, None)).collect(),
        received.map(|(f, n)| (*f, Some(*n))).collect(),
    ]
}

/// The lines of `show neighbor` about them.
fn filter_lines(
    r: &PeerReport,
    stats: &[(bgpfc_rib::PeerInfo, bgpfc_rib::PeerStats)],
) -> Vec<String> {
    let [sent, received] = filters(r, stats);
    let line = |what, (family, entries): (AddressFamily, Option<usize>)| {
        let entries = entries.map_or(String::new(), |n| format!(", {n} entries"));
        format!("  outbound route filter {what} for {family}{entries}")
    };
    (sent.into_iter().map(|f| line("sent", f)))
        .chain(received.into_iter().map(|f| line("received", f)))
        .collect()
}

/// The lines of `show neighbor` about the route refreshes the neighbor has
/// begun and not ended (RFC 7313 §4).
fn refreshing_lines(r: &PeerReport, restart: &RestartReport) -> Vec<String> {
    restart
        .refreshing
        .iter()
        .filter(|s| s.refresh.addr == r.addr)
        .map(|s| {
            let timer = s
                .refresh
                .stale_in
                .map_or(String::new(), |d| format!(", stale timer {}s", d.as_secs()));
            format!(
                "  route refresh under way for {}: {} stale routes{timer}",
                s.refresh.family, s.routes
            )
        })
        .collect()
}

/// The `graceful_restart` member of a neighbor: `null` without
/// `graceful-restart yes`; otherwise the Restart Time we advertise, what
/// the neighbor's capability said if the session is up, and the stale
/// routes kept, if any (RFC 4724 §3, §4.2).
fn write_graceful_restart(j: &mut Json, r: &PeerReport, restart: &RestartReport) {
    j.key("graceful_restart");
    let Some(ours) = r.restart_time else {
        j.null();
        return;
    };
    j.begin_object()
        .field_num("restart_time", ours.secs())
        .key("neighbor");
    match r
        .session
        .as_ref()
        .and_then(bgpfc_fsm::Session::peer_restart)
    {
        Some(p) => {
            j.begin_object()
                .field_num("restart_time", p.restart_time.secs())
                .field_bool("restarting", p.restarting)
                .field_bool("notification", p.notification)
                .key("families")
                .begin_array();
            for (family, forwarding) in &p.families {
                j.begin_object()
                    .field_display("family", family)
                    .field_bool("forwarding", *forwarding)
                    .end_object();
            }
            j.end_array().end_object();
        }
        None => {
            j.null();
        }
    }
    j.key("stale");
    match restart.stale.iter().find(|s| s.peer.addr == r.addr) {
        Some(s) => {
            j.begin_object()
                .field_bool("session_down", s.peer.down)
                .field_opt_num(
                    "restart_timer_seconds",
                    s.peer.restart_in.map(|d| d.as_secs()),
                )
                .field_opt_num("stale_timer_seconds", s.peer.stale_in.map(|d| d.as_secs()))
                .key("long_lived")
                .begin_array();
            for (family, left) in &s.peer.long_lived {
                j.begin_object()
                    .field_display("family", family)
                    .field_num("seconds", left.as_secs())
                    .end_object();
            }
            j.end_array().key("awaiting_end_of_rib").begin_array();
            for family in &s.peer.pending {
                j.display(family);
            }
            j.end_array().key("routes").begin_array();
            for (family, routes) in &s.routes {
                j.begin_object()
                    .field_display("family", family)
                    .field_num("routes", u64::try_from(*routes).unwrap_or(u64::MAX))
                    .end_object();
            }
            j.end_array().end_object();
        }
        None => {
            j.null();
        }
    }
    j.end_object();
}

/// `ipv4-unicast,ipv6-unicast` for a line; `none` if empty.
fn family_list(families: impl IntoIterator<Item = AddressFamily>) -> String {
    let list: Vec<String> = families.into_iter().map(|f| f.to_string()).collect();
    if list.is_empty() {
        "none".to_owned()
    } else {
        list.join(",")
    }
}

/// The lines of `show neighbor` about Graceful Restart.
fn graceful_restart_lines(r: &PeerReport, restart: &RestartReport) -> Vec<String> {
    let Some(ours) = r.restart_time else {
        return Vec::new();
    };
    let mut lines = vec![format!(
        "  graceful-restart restart-time {}s, advertised with the Graceful Notification bit",
        ours.secs()
    )];
    if let Some(p) = r
        .session
        .as_ref()
        .and_then(bgpfc_fsm::Session::peer_restart)
    {
        lines.push(format!(
            "  graceful-restart neighbor restart-time {}s notification {} restarting {} forwarding {} without {}",
            p.restart_time.secs(),
            if p.notification { "yes" } else { "no" },
            if p.restarting { "yes" } else { "no" },
            family_list(p.families.iter().filter(|(_, f)| *f).map(|(f, _)| *f)),
            family_list(p.families.iter().filter(|(_, f)| !*f).map(|(f, _)| *f)),
        ));
        if p.takes_long_lived {
            let times: Vec<String> = (p.long_lived.iter())
                .map(|(family, _, secs)| format!("{family} {secs}s"))
                .collect();
            lines.push(format!(
                "  graceful-restart long-lived {}",
                if times.is_empty() {
                    "none".to_owned()
                } else {
                    times.join(", ")
                }
            ));
        }
    }
    if let Some(s) = restart.stale.iter().find(|s| s.peer.addr == r.addr) {
        let routes: Vec<String> = s
            .routes
            .iter()
            .map(|(family, n)| format!("{family}={n}"))
            .collect();
        let mut parts = vec![
            format!(
                "stale routes {}",
                if routes.is_empty() {
                    "none".to_owned()
                } else {
                    routes.join(",")
                }
            ),
            format!(
                "awaiting end-of-rib {}",
                family_list(s.peer.pending.iter().copied())
            ),
        ];
        if let Some(left) = s.peer.restart_in {
            parts.push(format!("session due back in {}s", left.as_secs()));
        }
        if let Some(left) = s.peer.stale_in {
            parts.push(format!("stale timer {}s", left.as_secs()));
        }
        for (family, left) in &s.peer.long_lived {
            parts.push(format!("{family} long-lived for {}s", left.as_secs()));
        }
        lines.push(format!("  {}", parts.join("; ")));
    }
    lines
}

/// The families of signed paths, or `none`.
fn signed_text(families: SignedFamilies) -> String {
    let all = [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST];
    let all = all.into_iter().filter(|f| families.contains(*f));
    let all: Vec<String> = all.map(|f| f.to_string()).collect();
    if all.is_empty() {
        "none".to_owned()
    } else {
        all.join(",")
    }
}

/// The `role` member of a session: our BGP Role and the one the neighbor
/// sent (RFC 9234 §4.1), `null` without a Role of ours.
fn write_role(j: &mut Json, s: &bgpfc_fsm::Session) {
    j.key("role");
    let Some(local) = s.role else {
        j.null();
        return;
    };
    j.begin_object().field_display("local", local).key("remote");
    match peer_role(s) {
        Some(r) => j.display(r),
        None => j.null(),
    };
    j.end_object();
}

/// The Role the neighbor advertised, if it did (RFC 9234 §4.1). Several,
/// which the session would not have come up with unless they agree, are
/// the first.
fn peer_role(s: &bgpfc_fsm::Session) -> Option<bgpfc_wire::role::Role> {
    bgpfc_wire::capability::roles(&s.peer_capabilities).next()
}

fn render_neighbors(
    reports: &Reports,
    stats: &[(bgpfc_rib::PeerInfo, bgpfc_rib::PeerStats)],
    restart: &RestartReport,
) -> Reply {
    let mut j = Json::new();
    j.begin_array();
    for addr in &reports.silent {
        j.begin_object()
            .field_display("address", addr)
            .field_str("state", "busy")
            .end_object();
    }
    let by_address: HashMap<IpAddr, _> = stats.iter().map(|s| (s.0.addr, s)).collect();
    for r in &reports.all {
        let its = by_address.get(&r.addr).copied();
        write_neighbor(&mut j, r, its.map_or(&[], std::slice::from_ref), restart);
    }
    j.end_array();
    Reply {
        lines: Vec::new(),
        json: j.finish(),
    }
}

/// The lines of `show neighbor ADDR` for a session that is up; `limits` are
/// the paths of a prefix it is sent, per ADD-PATH family.
fn session_lines(
    lines: &mut Vec<String>,
    s: &bgpfc_fsm::Session,
    limits: &[(AddressFamily, bgpfc_rib::PathLimit)],
) {
    lines.push(format!("  router-id {}", s.peer_router_id));
    lines.push(format!(
        "  hold-time {}s keepalive {}s",
        s.hold_time.secs(),
        s.keepalive_time.as_secs()
    ));
    lines.push(format!(
        "  capabilities four-octet-as={} extended-messages={} route-refresh={} enhanced-route-refresh={}",
        s.four_octet_as,
        s.extended_messages,
        s.route_refresh.peer_advertised(),
        s.route_refresh.enhanced()
    ));
    if let Some(local) = s.role {
        lines.push(format!(
            "  role {local} (neighbor sent {})",
            peer_role(s).map_or("none".to_owned(), |r| r.to_string())
        ));
    }
    if !s.extended_next_hop_receive.is_empty() || !s.extended_next_hop_send.is_empty() {
        let list = |families: &[AddressFamily]| {
            if families.is_empty() {
                "none".to_owned()
            } else {
                families
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            }
        };
        lines.push(format!(
            "  extended-next-hop receive {} send {}",
            list(&s.extended_next_hop_receive),
            list(&s.extended_next_hop_send)
        ));
    }
    if !s.add_path_receive.is_empty() || !s.add_path_send.is_empty() {
        let receive: Vec<String> = s.add_path_receive.iter().map(ToString::to_string).collect();
        let send: Vec<String> = limits
            .iter()
            .map(|(f, l)| format!("{f}={}", send_limit(*l)))
            .collect();
        let list = |v: Vec<String>| {
            if v.is_empty() {
                "none".to_owned()
            } else {
                v.join(",")
            }
        };
        lines.push(format!(
            "  add-path receive {} send {}",
            list(receive),
            list(send)
        ));
    }
    if s.signed_receive.any() || s.signed_send.any() {
        // RFC 8205 §2.2.
        lines.push(format!(
            "  bgpsec receive {} send {}",
            signed_text(s.signed_receive),
            signed_text(s.signed_send)
        ));
    }
    lines.push(format!(
        "  families {}",
        s.families
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    ));
}

fn render_neighbor(
    r: &PeerReport,
    stats: &[(bgpfc_rib::PeerInfo, bgpfc_rib::PeerStats)],
    restart: &RestartReport,
) -> Reply {
    let all = counts(stats, r.addr);
    let mut lines = vec![
        format!("neighbor {}", r.addr),
        format!("  remote-as {} local-as {}", r.remote_as, r.local_as),
        format!("  state {} for {}s", r.state, r.since.as_secs()),
        format!(
            "  local address {}",
            r.local_addr
                .map_or_else(|| "-".to_owned(), |a| a.to_string())
        ),
        ttl_line(r),
    ];
    lines.extend(r.range.map(|range| format!("  dynamic, from {range}")));
    lines.extend(
        r.reflector
            .map(|r| format!("  route-reflector {}", reflector_text(r))),
    );
    lines.extend(auth_line(r.auth.as_ref()));
    lines.extend(bfd_lines(r.bfd.as_ref()));
    lines.extend(drain_line(r.drain, Instant::now()));
    // docs/config.md, "Neighbors": why the session does not come up.
    if let Some((error, ago)) = &r.last_error {
        lines.push(format!("  last error {error} ({}s ago)", ago.as_secs()));
    }
    lines.extend([
        format!("  updates in {} out {}", r.updates_in, r.updates_out),
        format!(
            "  routes received {} held {} advertised {}",
            all.received, all.held, all.advertised
        ),
    ]);
    for (family, c, limits) in per_family(stats, r.addr) {
        lines.push(format!(
            "    {family} received {} held {} advertised {}{}",
            c.received,
            c.held,
            c.advertised,
            limits.describe()
        ));
    }
    lines.extend(malformed_lines(&r.malformed));
    if r.admin_down {
        lines.push("  administratively down".to_owned());
    }
    if r.restart_limit_reached {
        // RFC 4486 §4: no more automatic retries until the operator acts.
        lines.push("  restart limit reached: idle until `bgpfcctl clear neighbor`".to_owned());
    }
    if let Some(s) = &r.session {
        session_lines(&mut lines, s, &send_limits(stats, r.addr));
    }
    lines.extend(graceful_restart_lines(r, restart));
    lines.extend(refreshing_lines(r, restart));
    lines.extend(filter_lines(r, stats));
    let mut j = Json::new();
    write_neighbor(&mut j, r, stats, restart);
    Reply {
        lines,
        json: j.finish(),
    }
}

/// A gateway as the listings write it: ` onlink` after one on the
/// interface's link that no route covers (`RTNH_F_ONLINK`).
fn gateway_text(gateway: std::net::IpAddr, onlink: bool) -> String {
    if gateway == KERNELS {
        return "-".to_owned();
    }
    if let Some(name) = Hop::drops(gateway) {
        name.to_owned()
    } else if onlink {
        format!("{gateway} onlink")
    } else {
        gateway.to_string()
    }
}

/// `show mrt`: where the updates and the tables go, what was written and
/// lost, and what became of the last table.
fn render_mrt(r: &crate::mrt::Report) -> Reply {
    let mut lines = Vec::new();
    let mut j = Json::new();
    j.begin_object();
    j.key("updates");
    if let Some(f) = &r.config.updates {
        let file = r.updates.as_ref().map(|p| p.display().to_string());
        lines.push(format!("updates {} every {} s", f.name, f.period));
        lines.push(format!("  file {}", file.as_deref().unwrap_or("-")));
        j.begin_object()
            .field_str("name", &f.name)
            .field_num("rotate", u64::from(f.period))
            .field_opt("file", file)
            .end_object();
    } else {
        lines.push("updates none".to_owned());
        j.null();
    }
    lines.push(format!(
        "  records written {}, lost {}",
        r.written, r.dropped
    ));
    j.field_num("records_written", r.written)
        .field_num("records_lost", r.dropped)
        .field_opt("error", r.error.as_deref());
    if let Some(e) = &r.error {
        lines.push(format!("  error {e}"));
    }
    j.key("table");
    if let Some(f) = &r.config.table {
        lines.push(format!("table {} every {} s", f.name, f.period));
        j.begin_object()
            .field_str("name", &f.name)
            .field_num("interval", u64::from(f.period))
            .end_object();
    } else {
        lines.push("table none".to_owned());
        j.null();
    }
    j.key("last_table");
    if let Some((at, done)) = &r.table {
        let mut time = String::new();
        bgpfc_log::push_timestamp(&mut time, *at);
        j.begin_object().field_str("time", &time);
        match done {
            Ok(w) => {
                lines.push(format!("  last {time} {w}"));
                j.field_display("file", w.path.display())
                    .field_num("neighbors", num(w.peers))
                    .field_num("prefixes", num(w.prefixes))
                    .field_num("routes", num(w.routes));
            }
            Err(e) => {
                lines.push(format!("  last {time} failed: {e}"));
                j.field_str("error", e);
            }
        }
        j.end_object();
    } else {
        j.null();
    }
    j.end_object();
    Reply {
        lines,
        json: j.finish(),
    }
}

/// `show flowspec`: the rules in the order in which packets are matched with
/// them, with what matched, or why one is not in force.
fn render_flowspec(r: &crate::flowspec::Report) -> Reply {
    let mode = if r.install { "install" } else { "dry-run" };
    let mut lines = vec![format!("mode {mode}")];
    if let Some(e) = &r.error {
        lines.push(format!("error {e}"));
    }
    let mut j = Json::new();
    j.begin_object()
        .field_str("mode", mode)
        .field_opt("error", r.error.as_deref())
        .key("rules")
        .begin_array();
    for e in &r.entries {
        let rule = Codec::Flow { v6: e.rule.v6 };
        let rule = rule.show(&e.rule.octets).to_string();
        let actions: Vec<String> = e.rule.actions.iter().map(ToString::to_string).collect();
        let state = match (&e.count, &e.refused) {
            (_, Some(why)) => format!("not enforced: {why}"),
            (Some(c), _) => format!("{} packets, {} octets", c.packets, c.octets),
            (None, None) => "not installed".to_owned(),
        };
        let actions_text = match &actions[..] {
            [] => "accept".to_owned(),
            all => all.join(" "),
        };
        lines.push(format!("{rule} {actions_text}; {state}"));
        j.begin_object()
            .field_str("family", if e.rule.v6 { "ipv6" } else { "ipv4" })
            .field_str("rule", &rule)
            .key("actions")
            .begin_array();
        for a in &actions {
            j.string(a);
        }
        j.end_array()
            .field_bool("installed", e.count.is_some())
            .field_opt_num("packets", e.count.map(|c| c.packets))
            .field_opt_num("octets", e.count.map(|c| c.octets))
            .field_opt("refused", e.refused.as_deref())
            .end_object();
    }
    j.end_array().end_object();
    Reply {
        lines,
        json: j.finish(),
    }
}

/// `show bmp`: each station, whether it is connected, what it was sent and
/// what keeps it from being sent more.
fn render_bmp(stations: &[crate::bmp::Report]) -> Reply {
    let mut lines = Vec::new();
    let mut j = Json::new();
    j.begin_object().key("stations").begin_array();
    for s in stations {
        let since = s.connected.map(|at| {
            let mut time = String::new();
            bgpfc_log::push_timestamp(&mut time, at);
            time
        });
        let state = if since.is_some() { "up" } else { "down" };
        lines.push(format!("{} {} {state}", s.config.name, s.config.address));
        lines.push(format!("  since {}", since.as_deref().unwrap_or("-")));
        let views: Vec<String> = s.config.monitor.iter().map(ToString::to_string).collect();
        lines.push(format!("  monitor {}", views.join(" ")));
        lines.push(format!(
            "  sent {} messages, {} octets; {} octets wait",
            s.messages, s.octets, s.queued
        ));
        lines.push(format!("  sessions lost for being too slow {}", s.overruns));
        if let Some(e) = &s.error {
            lines.push(format!("  error {e}"));
        }
        j.begin_object()
            .field_str("name", &s.config.name)
            .field_display("address", s.config.address)
            .field_str("state", state)
            .field_opt("since", since)
            .key("monitor")
            .begin_array();
        for v in views {
            j.string(&v);
        }
        j.end_array()
            .field_num("messages", s.messages)
            .field_num("octets", s.octets)
            .field_num("octets_waiting", s.queued)
            .field_num("overruns", s.overruns)
            .field_opt("error", s.error.as_deref())
            .end_object();
    }
    if lines.is_empty() {
        lines.push("no bmp-station".to_owned());
    }
    j.end_array().end_object();
    Reply {
        lines,
        json: j.finish(),
    }
}

/// `show nexthops`: each next hop the routes use, whether it resolves,
/// the gateway and interface the routes through it are installed with,
/// the kernel route it resolves through and how many routes use it; then
/// how many routes the RIB's copy of the kernel's table holds. In JSON an
/// object with the same, `null` where the text has `-`.
fn render_next_hops(r: &NextHopsReport) -> Reply {
    let mut lines = vec![format!(
        "{:<39} {:<10} {:<39} {:<15} {:<43} {:>8}",
        "next-hop", "state", "gateway", "interface", "through", "routes"
    )];
    let mut j = Json::new();
    j.begin_object()
        .field_opt_num("kernel_routes", r.kernel_routes.map(num))
        .key("next_hops")
        .begin_array();
    for n in &r.next_hops {
        let hop = n.resolution.hop();
        let through = match n.resolution {
            Resolution::Resolved { through, .. } => through,
            Resolution::Unresolved | Resolution::Ours | Resolution::Kernel => None,
        };
        // The interface's name, else its index, as the kernel numbers it.
        let interface = n
            .interface
            .clone()
            .or_else(|| hop.and_then(|h| h.oif).map(|i| i.to_string()));
        let dash = |s: Option<String>| s.unwrap_or_else(|| "-".to_owned());
        let onlink = hop.is_some_and(|h| h.onlink);
        let mut wanted = gateway_text(n.to.addr, false);
        if !n.to.encap.is_nothing() {
            wanted = format!("{wanted} {}", n.to.encap);
        }
        let label = (n.label).map_or_else(String::new, |l| format!("  our label {l}"));
        lines.push(format!(
            "{:<39} {:<10} {:<39} {:<15} {:<43} {:>8}{label}",
            wanted,
            match n.resolution {
                Resolution::Resolved { .. } => "resolved",
                Resolution::Unresolved => "unresolved",
                Resolution::Ours => "ours",
                // Never listed.
                Resolution::Kernel => "-",
            },
            dash(hop.map(|h| gateway_text(h.gateway, h.onlink))),
            dash(interface),
            dash(through.map(|p| p.to_string())),
            n.routes
        ));
        j.begin_object()
            .field_display("next_hop", gateway_text(n.to.addr, false))
            .field_bool("resolved", hop.is_some())
            .field_opt("gateway", hop.map(|h| gateway_text(h.gateway, false)))
            .field_opt_num("oif", hop.and_then(|h| h.oif))
            .field_opt("interface", n.interface.as_deref())
            .field_opt("through", through)
            .field_num("cost", u64::from(n.resolution.cost()))
            .field_num("routes", num(n.routes));
        if n.resolution == Resolution::Ours {
            j.field_bool("ours", true);
        }
        // Only where packets are put into something, all of it.
        if let Some(encap) = hop.map(|h| h.encap).filter(|e| !e.is_nothing()) {
            j.field_display("encap", encap);
        }
        // Only with `mpls`.
        if let Some(label) = n.label {
            j.field_num("our_label", u64::from(label.to_u32()));
        }
        // Only where the gateway is on the interface's link though no
        // route covers it, as `stale` in `show fib`.
        if onlink {
            j.field_bool("onlink", true);
        }
        j.end_object();
    }
    j.end_array().end_object();
    lines.push(match r.kernel_routes {
        Some(n) => format!("kernel routes {n}"),
        None => "no kernel table: every next hop resolves to itself".to_owned(),
    });
    Reply {
        lines,
        json: j.finish(),
    }
}

const ROUTES_HEADER: &str = "prefix                                       next-hop                                 origin   lpref     med rov       path";

/// Routes few enough to answer whole.
fn render_routes(routes: &[RouteReport]) -> Reply {
    let mut lines = vec![ROUTES_HEADER.to_owned()];
    lines.extend(routes.iter().map(route_line));
    let mut j = Json::new();
    j.begin_array();
    for r in routes {
        route_json(&mut j, r);
    }
    j.end_array();
    Reply {
        lines,
        json: j.finish(),
    }
}

/// The neighbor `peer`, or for a route of our own what it comes from.
fn peer_text(peer: std::net::IpAddr) -> String {
    LocalSource::of(peer).map_or_else(|| peer.to_string(), |s| s.as_str().to_owned())
}

/// The Member-ASes of our confederation that the route came through (RFC 5065
/// §3), the last one first.
fn member_asns(a: &bgpfc_rib::AttrSet) -> Vec<Asn> {
    let path = a.as_path();
    (path.segments().filter(|s| s.kind.is_confed()))
        .flat_map(bgpfc_wire::Segment::asns)
        .collect()
}

/// The same as `(65001 65002)`, as other daemons write them.
fn member_path(a: &bgpfc_rib::AttrSet) -> Option<String> {
    let asns: Vec<String> = member_asns(a).iter().map(|asn| asn.0.to_string()).collect();
    (!asns.is_empty()).then(|| format!("({})", asns.join(" ")))
}

/// One route of `show routes`: `*` marks the best, `!` a held route. A
/// Path Identifier the neighbor sent (RFC 7911 §3) follows the peer, then
/// the AS of the Only to Customer attribute (RFC 9234 §5), then what route
/// reflection says of the route (RFC 4456 §8), and then the
/// ASPA verdict on a path that was verified, and then the
/// reason a route is held: `held by` the RPKI rule that holds it,
/// or `next hop unresolvable` (RFC 4271 §9.1.2). The `rov` column
/// has the state the lookup gave the route (RFC 6811 §2) and, after `>`,
/// the one import policy set (RFC 6811 §3), which the route is used with;
/// it outgrows its column then.
fn route_line(r: &RouteReport) -> String {
    let mut line = String::new();
    write_route(&mut line, r);
    line
}

/// Write the line of `r` to `out`. A listing has a million of them: what most routes have is
/// written without a string of its own.
fn write_route(out: &mut String, r: &RouteReport) {
    let a = &*r.attrs;
    out.push_str(match (r.best, r.held) {
        (true, _) => "*",
        (false, Some(_)) => "!",
        (false, None) => " ",
    });
    let column = |out: &mut String, width: usize, write: &dyn Fn(&mut String)| {
        let from = out.len();
        write(out);
        text::left(out, from, width);
        out.push(' ');
    };
    column(out, 43, &|out| write_destination(out, r));
    column(out, 40, &|out| match a.marks().forward {
        Forward::NextHop => text::address(out, a.next_hop_addr()),
        _ => out.push_str(&next_hop_text(a)),
    });
    column(out, 8, &|out| out.push_str(a.origin().as_str()));
    text::right(out, a.local_pref(), 5);
    out.push(' ');
    text::right(out, a.med(), 7);
    out.push(' ');
    column(out, 9, &|out| {
        out.push_str(r.rov.as_str());
        if let Some(set) = r.rov_set {
            out.push('>');
            out.push_str(set.as_str());
        }
    });
    write_path(out, a);
    out.push_str(" via ");
    match LocalSource::of(r.peer) {
        Some(own) => out.push_str(own.as_str()),
        None => text::address(out, r.peer),
    }
    for (name, n) in [
        (" id ", r.path_id.map(|id| id.0)),
        (" otc ", a.otc().map(|asn| asn.0)),
    ] {
        if let Some(n) = n {
            out.push_str(name);
            text::number(out, n);
        }
    }
    write_extras(out, r);
}

fn write_path(out: &mut String, a: &bgpfc_rib::AttrSet) {
    let from = out.len();
    if let Some(members) = member_path(a) {
        out.push_str(&members);
    }
    for asn in a.as_path().outside_asns() {
        if out.len() > from {
            out.push(' ');
        }
        text::number(out, asn.0);
    }
    if out.len() == from {
        out.push('-');
    }
}

/// What few routes have.
fn write_extras(out: &mut String, r: &RouteReport) {
    let a = &*r.attrs;
    if let Some(m) = a.aigp().and_then(bgpfc_wire::aigp::Aigp::metric) {
        let _ = write!(out, " aigp {m}");
    }
    if let Some(reflection) = a.reflection() {
        out.push_str(&reflection_text(reflection));
    }
    if r.aspa != AspaState::Disabled {
        let _ = write!(out, " aspa {}", r.aspa);
    }
    match r.held {
        None => {}
        Some(Held::NextHop) => out.push_str(" next hop unresolvable"),
        Some(Held::OffLink) => out.push_str(" next hop not on a shared network"),
        Some(Held::Damped) => out.push_str(" damped"),
        Some(Held::Flow) => out.push_str(" not the neighbor's traffic"),
        // What came of checking it is said below.
        Some(Held::Bgpsec) => out.push_str(" held"),
        Some(by) => {
            let _ = write!(out, " held by {by}");
        }
    }
    // RFC 4724 §4.2: its peer's session ended, and the route is kept
    // until the peer sends it again.
    if r.stale {
        out.push_str(" stale");
    }
    if r.multipath {
        out.push_str(" multipath");
    }
    if let Some(s) = a.signed() {
        let _ = write!(out, " bgpsec {}", s.verdict);
    }
    out.push_str(&purpose(r));
}

/// The next hop of a route: where its traffic goes, or for one that no traffic
/// goes by, what it came with.
fn next_hop_text(a: &bgpfc_rib::AttrSet) -> String {
    match (a.marks().forward, a.next_hop()) {
        (Forward::Nowhere, NextHop::Ipv4(addr)) => addr.to_string(),
        (Forward::Nowhere, NextHop::Ipv6 { global, .. }) => global.to_string(),
        _ => gateway_text(a.next_hop_addr(), false),
    }
}

/// Where the route goes: a prefix, or what else its family names.
pub(crate) fn destination(r: &RouteReport) -> String {
    let mut text = String::new();
    write_destination(&mut text, r);
    text
}

/// Write [`destination`] to `out`.
pub(crate) fn write_destination(out: &mut String, r: &RouteReport) {
    let named = r.name.as_ref();
    match named.and_then(|(family, key)| Some((Codec::of(*family)?, key))) {
        Some((codec, key)) => out.push_str(&codec.show(key).to_string()),
        None => text::prefix(out, r.prefix),
    }
}

/// What the BGP-LS Attribute of the route says (RFC 9552 §5.3).
fn link_state_fields(a: &bgpfc_rib::AttrSet) -> Vec<link_state::Field> {
    (a.unknown().iter())
        .filter(|u| u.code == link_state::ATTRIBUTE)
        .flat_map(|u| link_state::attribute(&u.value))
        .collect()
}

/// What is done with the packets that a flow specification is about (RFC 8955
/// §7); nothing for any other route.
fn flow_actions(r: &RouteReport) -> Vec<String> {
    let family = r.name.as_ref().map(|(family, _)| *family);
    if !matches!(family.and_then(Codec::of), Some(Codec::Flow { .. })) {
        return Vec::new();
    }
    let communities = r.attrs.ext_communities();
    communities
        .filter_map(flow::Action::of)
        .map(|a| a.to_string())
        .collect()
}

/// What the NLRI of a route says besides its destination, and which VPNs it is
/// for.
fn labels(r: &RouteReport) -> Vec<String> {
    let Some((family, key)) = &r.name else {
        // To an IP prefix, by the label or SID it came with.
        let encap = r.attrs.target().encap;
        return (encap != Encap::None)
            .then(|| encap.to_string())
            .into_iter()
            .collect();
    };
    let codec = Codec::of(*family);
    let nlri = Nlri {
        key: key[..].into(),
        rest: r.attrs.nlri_rest().into(),
    };
    let rest = codec.map(|c| c.details(&nlri));
    let targets = r.attrs.ext_communities().filter_map(RouteTarget::of);
    let vpn = matches!(
        codec,
        Some(Codec::Labeled { vpn: true, .. } | Codec::Evpn | Codec::SrPolicy { .. })
    );
    (rest.into_iter().filter(|t| !t.is_empty()))
        .chain(targets.filter(|_| vpn).map(|t| format!("target {t}")))
        .collect()
}

/// What a route is for, for a line of text.
fn purpose(r: &RouteReport) -> String {
    let fields = link_state_fields(&r.attrs);
    let fields = fields.iter().map(|(name, value)| {
        // A node says itself what it is called (RFC 9552 §5.3.1.3).
        format!("{name} {}", one_line(&value.to_string()))
    });
    fields
        .chain(labels(r))
        .chain(flow_actions(r))
        .fold(String::new(), |text, each| format!("{text} {each}"))
}

/// `name` as an array of what `fields` say, each with its name: a node has
/// several addresses.
fn fields_json(j: &mut Json, name: &str, fields: &[link_state::Field]) {
    use link_state::Value;
    j.key(name).begin_array();
    for (name, value) in fields {
        j.begin_object().field_str("name", name).key("value");
        match value {
            Value::Number(n) => {
                j.number(*n);
            }
            Value::Numbers(all) => {
                j.begin_array();
                for n in all {
                    j.number(*n);
                }
                j.end_array();
            }
            Value::Text(t) => {
                j.string(t);
            }
        }
        j.end_object();
    }
    j.end_array();
}

/// What a Link-State NLRI is about, and what its attribute says of it.
fn link_state_json(j: &mut Json, o: &link_state::Object, a: &bgpfc_rib::AttrSet) {
    j.key("link_state")
        .begin_object()
        .field_str("type", &o.kind)
        .field_opt("protocol", o.protocol.as_deref())
        .field_num("instance", o.instance);
    fields_json(j, "local_node", &o.local);
    fields_json(j, "remote_node", &o.remote);
    fields_json(j, "descriptors", &o.descriptors);
    fields_json(j, "attributes", &link_state_fields(a));
    j.end_object();
}

/// `originator ID` and `clusters ID,ID`, the last cluster first, each only
/// if there (RFC 4456 §8).
fn reflection_text(r: &bgpfc_rib::Reflection) -> String {
    let mut text = r
        .originator
        .map_or(String::new(), |id| format!(" originator {id}"));
    if !r.clusters.is_empty() {
        let clusters: Vec<_> = r.clusters.iter().map(ToString::to_string).collect();
        text.push_str(" clusters ");
        text.push_str(&clusters.join(","));
    }
    text
}

/// ` label 17/100` or ` sid 2001:db8::1` for packets that are put into something.
fn encap_text(encap: Encap) -> String {
    if encap.is_nothing() {
        String::new()
    } else {
        format!(" {encap}")
    }
}

/// The `gateway`, `oif` and, if set, `onlink` and `encap` fields of a hop.
fn hop_json(j: &mut Json, hop: &bgpfc_fib::Hop) {
    j.field_display("gateway", gateway_text(hop.gateway, false))
        .field_opt_num("oif", hop.oif);
    if hop.onlink {
        j.field_bool("onlink", true);
    }
    if !hop.encap.is_nothing() {
        j.field_display("encap", hop.encap);
    }
}

fn route_json(j: &mut Json, r: &RouteReport) {
    let a = &r.attrs;
    j.begin_object()
        .field_str("prefix", &destination(r))
        .field_str("next_hop", &next_hop_text(a))
        .field_display("origin", a.origin())
        .field_opt_num("local_pref", a.local_pref())
        .field_opt_num("med", a.med())
        .field_opt_num("otc", a.otc().map(|asn| asn.0))
        .field_opt_num("aigp", a.aigp().and_then(bgpfc_wire::aigp::Aigp::metric))
        .field_display("peer", peer_text(r.peer));
    // RFC 7911 §3: the identifier its peer sent it with, for the families
    // the peer sends them for.
    if let Some(id) = r.path_id {
        j.field_num("path_id", id.0);
    }
    if let Some(s) = a.signed() {
        j.field_display("bgpsec", s.verdict);
    }
    j.field_bool("best", r.best)
        .field_bool("multipath", r.multipath)
        .field_str("rov", r.rov.as_str())
        .field_opt("rov_set", r.rov_set.map(RovState::as_str))
        .field_str("aspa", r.aspa.as_str())
        .field_opt("held", r.held.map(Held::as_str))
        .field_bool("stale", r.stale)
        .key("as_path")
        .begin_array();
    for asn in a.as_path().outside_asns() {
        j.number(asn.0);
    }
    j.end_array();
    // Only where there is one: most networks have no confederation.
    if a.as_path().contains_confed() {
        j.key("member_path").begin_array();
        for asn in member_asns(a) {
            j.number(asn.0);
        }
        j.end_array();
    }
    j.key("communities").begin_array();
    for c in a.communities() {
        j.display(c);
    }
    j.end_array().key("ext_communities").begin_array();
    for c in a.ext_communities() {
        j.display(c);
    }
    j.end_array().key("large_communities").begin_array();
    for c in a.large_communities() {
        j.display(c);
    }
    j.end_array();
    // RFC 4456 §8.
    let (originator, clusters) = a
        .reflection()
        .as_ref()
        .map_or((None, &[][..]), |r| (r.originator, &r.clusters[..]));
    j.field_opt("originator_id", originator)
        .key("cluster_list")
        .begin_array();
    for c in clusters {
        j.display(c);
    }
    j.end_array();
    if let Some((AddressFamily::LINK_STATE, key)) = &r.name
        && let Some(o) = link_state::object(key)
    {
        link_state_json(j, &o, a);
    }
    if !a.nlri_rest().is_empty() {
        j.field_str("label", labels(r).first().map_or("", String::as_str));
    }
    if let Some(Codec::Flow { .. }) = r.name.as_ref().and_then(|(f, _)| Codec::of(*f)) {
        j.key("actions").begin_array();
        for action in flow_actions(r) {
            j.string(&action);
        }
        j.end_array();
    }
    j.end_object();
}

/// A page of the Loc-RIB of `family` after `after`, or every route the
/// Adj-RIBs-In hold for `prefix`; with `held`, only those held for their
/// validation state.
pub(crate) fn rib_routes(
    ctx: &Ctx,
    family: AddressFamily,
    prefix: Option<Prefix>,
    after: Option<Prefix>,
    which: Which,
) -> Later<Vec<RouteReport>> {
    let q = RibQuery::Routes {
        family,
        prefix,
        after,
        which,
    };
    Later::ask(ctx, q, |r| match r {
        RibReply::Routes(routes) => Some(routes),
        _ => None,
    })
}

/// How many routes of IPv4 and of IPv6 each of `igps` protocols of `bgpfc-igpd` tells others of.
pub(crate) fn rib_told(ctx: &Ctx, igps: usize) -> Later<Vec<[usize; 2]>> {
    Later::ask(ctx, RibQuery::Told(igps), |r| match r {
        RibReply::Told(all) => Some(all),
        _ => None,
    })
}

/// The routes of our own.
pub(crate) fn rib_own(ctx: &Ctx) -> Later<Vec<RouteReport>> {
    Later::ask(ctx, RibQuery::Own, |r| match r {
        RibReply::Own(all) => Some(all),
        _ => None,
    })
}

/// How many of them there are of each kind.
pub(crate) fn rib_own_counts(ctx: &Ctx) -> Later<Vec<crate::messages::OwnCount>> {
    Later::ask(ctx, RibQuery::OwnCounts, |r| match r {
        RibReply::OwnCounts(all) => Some(all),
        _ => None,
    })
}

/// How many routes of a family there are.
pub(crate) fn rib_totals(ctx: &Ctx, family: AddressFamily) -> Later<bgpfc_rib::Totals> {
    Later::ask(ctx, RibQuery::Totals(family), |r| match r {
        RibReply::Totals(t) => Some(t),
        _ => None,
    })
}

/// The protocol, the family and how many routes.
pub(crate) type CrossedCount = (u16, AddressFamily, usize);

/// How many routes go to other tables, by the protocol and the family, and how many to labels in
/// the kernel's.
pub(crate) fn rib_crossed(ctx: &Ctx) -> Later<(Vec<CrossedCount>, usize)> {
    Later::ask(ctx, RibQuery::Crossed, |r| match r {
        RibReply::Crossed(all, labels) => Some((all, labels)),
        _ => None,
    })
}

/// The number of the destination that `key` names in `family`, or of the longest one with it in
/// it.
pub(crate) fn rib_find(
    ctx: &Ctx,
    (family, key): (AddressFamily, Box<[u8]>),
    longest: bool,
) -> Later<Option<Prefix>> {
    Later::ask(ctx, RibQuery::Find(family, key, longest), |r| match r {
        RibReply::Found(found) => Some(found),
        _ => None,
    })
}

/// How many labels there are of each of `ranges`, and the last one.
pub(crate) fn rib_labels_given(
    ctx: &Ctx,
    ranges: Vec<(u32, u32)>,
) -> Later<Vec<(usize, Option<u32>)>> {
    Later::ask(ctx, RibQuery::LabelsGiven(ranges), |r| match r {
        RibReply::LabelsGiven(all) => Some(all),
        _ => None,
    })
}

/// The next hops the RIB's routes use.
pub(crate) fn rib_next_hops(ctx: &Ctx) -> Later<NextHopsReport> {
    Later::ask(ctx, RibQuery::NextHops, |r| match r {
        RibReply::NextHops(r) => Some(r),
        _ => None,
    })
}

/// A page of the routes the RIB wants in the FIB.
fn rib_fib_routes(ctx: &Ctx, after: Option<Prefix>) -> Later<Vec<(Prefix, Hops)>> {
    Later::ask(ctx, RibQuery::FibRoutes { after }, |r| match r {
        RibReply::FibRoutes(r) => Some(r),
        _ => None,
    })
}

/// The FIB's mode and a page of its installed routes.
pub(crate) fn fib_report(ctx: &Ctx, after: Option<Prefix>) -> Result<FibReport, String> {
    fib_answer(&ask_fib(ctx, after)?)
}

fn ask_fib(ctx: &Ctx, after: Option<Prefix>) -> Result<Receiver<FibReport>, String> {
    let (tx, rx) = sync_channel(1);
    let sent = ctx.fib.send(FibMsg::Query { after, reply: tx });
    sent.map(|()| rx).map_err(|_| "fib thread gone".to_owned())
}

fn fib_answer(from: &Receiver<FibReport>) -> Result<FibReport, String> {
    let answer = from.recv_timeout(TABLE_TIMEOUT);
    answer.map_err(|_| "fib did not answer".to_owned())
}

/// Waits for a page that was asked for.
type Coming<'a, T> = Box<dyn FnOnce() -> Result<Vec<T>, String> + 'a>;
/// Asks for the page of a listing after an item (from the start for `None`).
type Ask<'a, T> = dyn FnMut(Option<Prefix>) -> Coming<'a, T> + 'a;

/// A listing's items, fetched a page ([`PAGE`]) at a time, in prefix
/// order: each page continues after the last item of the one before, and is asked for as that
/// comes, to be there once it is written.
/// Pages are taken at different times, so a listing is not a snapshot.
pub(crate) struct Pages<'a, T> {
    ask: Box<Ask<'a, T>>,
    key: fn(&T) -> Prefix,
    page: VecDeque<T>,
    /// The next one, if there is more.
    next: Option<Coming<'a, T>>,
}

impl<'a, T: 'a> Pages<'a, T> {
    fn starting(
        first: Vec<T>,
        ask: impl FnMut(Option<Prefix>) -> Coming<'a, T> + 'a,
        key: fn(&T) -> Prefix,
    ) -> Pages<'a, T> {
        let mut pages = Pages {
            ask: Box::new(ask),
            key,
            page: VecDeque::new(),
            next: None,
        };
        pages.hold(first);
        pages
    }

    fn open(
        mut ask: impl FnMut(Option<Prefix>) -> Coming<'a, T> + 'a,
        key: fn(&T) -> Prefix,
    ) -> Result<Pages<'a, T>, String> {
        let first = ask(None)()?;
        Ok(Pages::starting(first, ask, key))
    }

    /// Go on with `page`, and ask for the one after it.
    fn hold(&mut self, page: Vec<T>) {
        let last = page.last().filter(|_| page.len() >= PAGE);
        self.next = last.map(|l| (self.ask)(Some((self.key)(l))));
        self.page = page.into();
    }

    /// The next item, left in place.
    fn peek(&mut self) -> Result<Option<&T>, String> {
        if self.page.is_empty()
            && let Some(next) = self.next.take()
        {
            let page = next()?;
            self.hold(page);
        }
        Ok(self.page.front())
    }

    fn take(&mut self) -> Result<Option<T>, String> {
        self.peek()?;
        Ok(self.page.pop_front())
    }
}

/// A long listing: `show routes` of a whole family, of its Loc-RIB or of
/// the routes held for their validation state, and `show fib`. A full
/// table has a million routes or more, so it is taken from the RIB and the
/// FIB a page at a time and written as it comes, rather than copied,
/// rendered in both forms and written whole (which took several hundred
/// megabytes for a million routes).
pub(crate) enum Listing<'a> {
    Routes(Pages<'a, RouteReport>),
    /// The routes the RIB wants merged with those installed, in prefix
    /// order: each wanted route is installed, through the hop wanted, or
    /// pending, and an installed route not wanted is stale.
    Fib {
        mode: Mode,
        desired: Pages<'a, (Prefix, Hops)>,
        installed: Pages<'a, (Prefix, Hops)>,
    },
}

/// One `show fib` row.
struct FibRow {
    prefix: Prefix,
    hop: Hops,
    installed: bool,
    stale: bool,
}

impl<'a> Listing<'a> {
    fn routes(ctx: &'a Ctx, family: AddressFamily, which: Which) -> Result<Listing<'a>, String> {
        let pages = Pages::open(
            move |after| {
                let page = rib_routes(ctx, family, None, after, which);
                Box::new(move || page.get())
            },
            |r: &RouteReport| r.prefix,
        )?;
        Ok(Listing::Routes(pages))
    }

    fn fib(ctx: &'a Ctx) -> Result<Listing<'a>, String> {
        // What is installed first: a route the RIB adds meanwhile shows as
        // pending rather than as stale.
        let first = fib_report(ctx, None)?;
        let installed = Pages::starting(
            first.installed,
            move |after| {
                let page = ask_fib(ctx, after);
                Box::new(move || Ok(fib_answer(&page?)?.installed))
            },
            |r: &(Prefix, Hops)| r.0,
        );
        let desired = Pages::open(
            move |after| {
                let page = rib_fib_routes(ctx, after);
                Box::new(move || page.get())
            },
            |r: &(Prefix, Hops)| r.0,
        )?;
        Ok(Listing::Fib {
            mode: first.mode,
            desired,
            installed,
        })
    }

    /// The next `show fib` row.
    fn next_fib_row(
        desired: &mut Pages<'_, (Prefix, Hops)>,
        installed: &mut Pages<'_, (Prefix, Hops)>,
    ) -> Result<Option<FibRow>, String> {
        let d = desired.peek()?.cloned();
        let i = installed.peek()?.cloned();
        let wanted = |(prefix, hop): (Prefix, Hops), installed| FibRow {
            prefix,
            hop,
            installed,
            stale: false,
        };
        Ok(match (d, i) {
            (None, None) => None,
            (Some(d), i) if i.as_ref().is_none_or(|i| d.0 < i.0) => {
                desired.take()?;
                Some(wanted(d, false))
            }
            (Some(d), Some(i)) if d.0 == i.0 => {
                desired.take()?;
                installed.take()?;
                let same = d.1 == i.1;
                Some(wanted(d, same))
            }
            (_, Some(i)) => {
                installed.take()?;
                Some(FibRow {
                    prefix: i.0,
                    hop: i.1,
                    installed: true,
                    stale: true,
                })
            }
            // invariant: the first arm takes (Some, None).
            (Some(_), None) => unreachable!(),
        })
    }

    /// Write as protocol lines. Stops at the first error, leaving the
    /// response unterminated.
    fn write_lines(self, out: &mut proto::Lines<'_, impl Write>) -> Result<(), String> {
        let io = |e: std::io::Error| e.to_string();
        match self {
            Listing::Routes(mut pages) => {
                out.line(ROUTES_HEADER).map_err(io)?;
                let mut line = String::new();
                while let Some(r) = pages.take()? {
                    line.clear();
                    write_route(&mut line, &r);
                    out.line(&scope::show(&line)).map_err(io)?;
                }
            }
            Listing::Fib {
                mode,
                mut desired,
                mut installed,
            } => {
                out.line(&format!("mode {mode}")).map_err(io)?;
                while let Some(r) = Listing::next_fib_row(&mut desired, &mut installed)? {
                    let state = match (r.stale, r.installed) {
                        (true, _) => "stale",
                        (false, true) => "installed",
                        (false, false) => "pending",
                    };
                    // `Prefix` writes itself without the padding a width
                    // asks for.
                    let prefix = r.prefix.to_string();
                    // A line per hop, with its weight if there are several.
                    let several = r.hop.several();
                    for w in r.hop.iter() {
                        let oif = w.hop.oif.map_or("-".to_owned(), |i| i.to_string());
                        let weight = if several {
                            format!(" weight {}", w.weight)
                        } else {
                            String::new()
                        };
                        out.line(&format!(
                            "{prefix:<44} via {:<40} oif {oif:<10} {state}{weight}{}",
                            gateway_text(w.hop.gateway, w.hop.onlink),
                            encap_text(w.hop.encap)
                        ))
                        .map_err(io)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Write as a JSON document. Stops at the first error, leaving the
    /// document incomplete.
    fn write_json(self, out: &mut impl Write) -> Result<(), String> {
        let io = |e: std::io::Error| e.to_string();
        let mut first = true;
        let mut item = |out: &mut dyn Write, j: Json| -> Result<(), String> {
            if !std::mem::take(&mut first) {
                out.write_all(b",").map_err(io)?;
            }
            out.write_all(scope::show(&j.finish()).as_bytes())
                .map_err(io)
        };
        match self {
            Listing::Routes(mut pages) => {
                out.write_all(b"[").map_err(io)?;
                while let Some(r) = pages.take()? {
                    let mut j = Json::new();
                    route_json(&mut j, &r);
                    item(out, j)?;
                }
                out.write_all(b"]").map_err(io)?;
            }
            Listing::Fib {
                mode,
                mut desired,
                mut installed,
            } => {
                let mut j = Json::new();
                j.begin_object().field_display("mode", mode).key("routes");
                out.write_all(j.finish().as_bytes()).map_err(io)?;
                out.write_all(b"[").map_err(io)?;
                while let Some(r) = Listing::next_fib_row(&mut desired, &mut installed)? {
                    let mut j = Json::new();
                    j.begin_object().field_display("prefix", r.prefix);
                    match &r.hop {
                        Hops::One(hop) => hop_json(&mut j, hop),
                        Hops::Several(hops) => {
                            j.key("hops").begin_array();
                            for w in hops.iter() {
                                j.begin_object();
                                hop_json(&mut j, &w.hop);
                                j.field_num("weight", w.weight).end_object();
                            }
                            j.end_array();
                        }
                    }
                    j.field_bool("installed", r.installed);
                    if r.stale {
                        j.field_bool("stale", true);
                    }
                    j.end_object();
                    item(out, j)?;
                }
                out.write_all(b"]}").map_err(io)?;
            }
        }
        out.flush().map_err(io)
    }
}

/// Listen on the Unix socket; one thread per connection.
pub(crate) fn serve_unix(path: &Path, ctx: Ctx) -> std::io::Result<()> {
    if path.exists() {
        // A stale socket from a previous run; nobody can be listening on
        // it if we got this far (the daemon is single-instance per path).
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    bgpfc_log::info!("control socket", path = path.display());
    Clerks::start("control-unix", listener, move |stream| {
        unix_connection(stream, &ctx);
    })
}

/// The threads that answer the clients of a Unix socket. Each waits for one itself, and
/// answers it: a thread that is there already does so in half the time of one that has to be
/// made and woken first. As one takes a client, another is made if none waits any more, so
/// that no client waits for another's answer; and it ends afterwards if enough wait.
pub(crate) struct Clerks<F> {
    name: &'static str,
    listener: UnixListener,
    answer: F,
    waiting: AtomicUsize,
    /// All there are, and how many there may be.
    all: AtomicUsize,
    most: usize,
}

/// How many of them wait when there is nothing to do.
const WAITING_CLERKS: usize = 2;
/// How many there are at the most for one socket: more than anybody has clients that stay, as
/// `birdc` does while nothing is typed.
const MOST_CLERKS: usize = 512;

impl<F: Fn(&UnixStream) + Send + Sync + 'static> Clerks<F> {
    /// Have the clients of `listener` answered by `answer`.
    ///
    /// # Errors
    /// There is no thread to be had.
    pub(crate) fn start(
        name: &'static str,
        listener: UnixListener,
        answer: F,
    ) -> std::io::Result<()> {
        Clerks::start_up_to(MOST_CLERKS, name, listener, answer)
    }

    fn start_up_to(
        most: usize,
        name: &'static str,
        listener: UnixListener,
        answer: F,
    ) -> std::io::Result<()> {
        let clerks = Arc::new(Clerks {
            name,
            listener,
            answer,
            waiting: AtomicUsize::new(0),
            all: AtomicUsize::new(0),
            most,
        });
        for _ in 0..WAITING_CLERKS {
            clerks.one_more()?;
        }
        Ok(())
    }

    fn one_more(self: &Arc<Self>) -> std::io::Result<()> {
        self.waiting.fetch_add(1, Ordering::AcqRel);
        self.all.fetch_add(1, Ordering::AcqRel);
        let this = Arc::clone(self);
        let made = thread::Builder::new()
            .name(self.name.to_owned())
            // An expression to evaluate may be long, and is taken apart by functions that call
            // themselves.
            .stack_size(16 << 20)
            .spawn(move || this.serve());
        if made.is_err() {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            self.all.fetch_sub(1, Ordering::AcqRel);
        }
        made.map(drop)
    }

    fn serve(self: &Arc<Self>) {
        let mut refuses = false;
        loop {
            // It fails as long as there are no more file descriptors.
            let Ok((stream, _)) = self.listener.accept() else {
                thread::sleep(Duration::from_millis(100));
                continue;
            };
            if self.waiting.fetch_sub(1, Ordering::AcqRel) == 1 {
                // The last one there may be turns clients away, so that none waits without a word.
                if self.all.load(Ordering::Acquire) >= self.most {
                    self.waiting.fetch_add(1, Ordering::AcqRel);
                    if !std::mem::replace(&mut refuses, true) {
                        bgpfc_log::warn!(
                            "too many clients, closing more",
                            socket = self.name,
                            limit = self.most - 1
                        );
                    }
                    continue;
                }
                // Without another one, clients wait until this one is done.
                let _ = self.one_more();
            }
            refuses = false;
            // A bug that ends an answer is not to end the socket.
            let answered = catch_unwind(AssertUnwindSafe(|| (self.answer)(&stream)));
            if answered.is_err() {
                bgpfc_log::error!("bug: answering a command panicked", socket = self.name);
            }
            drop(stream);
            if self.waiting.fetch_add(1, Ordering::AcqRel) >= WAITING_CLERKS {
                self.waiting.fetch_sub(1, Ordering::AcqRel);
                self.all.fetch_sub(1, Ordering::AcqRel);
                return;
            }
        }
    }
}

fn unix_connection(stream: &UnixStream, ctx: &Ctx) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    // One that is longer is refused below, and what is left of it is not read.
    let most = u64::try_from(proto::MAX_REQUEST_LEN + 2).unwrap_or(u64::MAX);
    if reader.by_ref().take(most).read_line(&mut line).is_err() {
        return;
    }
    if line.trim() == bgpfc_birdc::reply::SWITCH {
        crate::bird::client(&mut reader, stream, ctx, None);
        return;
    }
    let mut w = stream;
    let answer = proto::Request::parse(line.trim_end_matches(['\r', '\n']))
        .map_err(|e| e.to_string())
        .and_then(|req| Command::parse(&req.words))
        .and_then(|c| match c {
            // The JSON has far more of each, for which its thread is asked.
            Command::ShowNeighbors => Ok(Answer::Reply(Reply {
                lines: neighbor_lines(ctx, Instant::now())?,
                json: String::new(),
            })),
            c => execute(ctx, &c),
        });
    let _ = match answer {
        Ok(Answer::Reply(reply)) => {
            let lines = reply.lines.iter().map(|l| scope::show(l).into_owned());
            proto::Response::ok(lines.collect()).write_to(&mut w)
        }
        Ok(Answer::Listing(listing)) => {
            // A write per line would be several million system calls.
            let mut b = BufWriter::with_capacity(LISTING_BUFFER, &mut w);
            proto::Lines::begin(&mut b).and_then(|mut lines| {
                match listing.write_lines(&mut lines) {
                    Ok(()) => lines.end(),
                    // The client sees the response cut short.
                    Err(e) => {
                        bgpfc_log::warn!("control: listing cut short", error = e);
                        Ok(())
                    }
                }
            })
        }
        Err(e) => proto::Response::error(scope::show(&e)).write_to(&mut w),
    };
}

/// Listen for HTTP on a loopback address (config validation guarantees
/// loopback); a bounded number of connections at once.
pub(crate) fn serve_http(addr: SocketAddr, ctx: Ctx) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr)?;
    bgpfc_log::info!(
        "http api",
        address = addr,
        writes = ctx.writes,
        token = ctx.token.is_some()
    );
    let active = Arc::new(AtomicUsize::new(0));
    thread::Builder::new()
        .name("control-http".to_owned())
        .spawn(move || {
            for conn in listener.incoming() {
                let Ok(stream) = conn else { continue };
                if active.load(Ordering::Relaxed) >= MAX_HTTP_CONNECTIONS {
                    let mut s = &stream;
                    let _ = http::Response::error(503, "too many connections").write_to(&mut s);
                    continue;
                }
                active.fetch_add(1, Ordering::Relaxed);
                let ctx = ctx.clone();
                let active = Arc::clone(&active);
                let place = Arc::clone(&active);
                let made = thread::Builder::new()
                    .name("http-conn".to_owned())
                    .spawn(move || {
                        // A bug that ends an answer is not to keep the place.
                        let answer = || http_connection(&stream, &ctx);
                        if catch_unwind(AssertUnwindSafe(answer)).is_err() {
                            bgpfc_log::error!("bug: answering a request panicked");
                        }
                        active.fetch_sub(1, Ordering::Relaxed);
                    });
                if made.is_err() {
                    place.fetch_sub(1, Ordering::Relaxed);
                }
            }
        })?;
    Ok(())
}

fn http_connection(stream: &TcpStream, ctx: &Ctx) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let mut reader = BufReader::new(stream);
    let mut w = stream;
    let response = match http::Request::read_from(&mut reader) {
        Err(http::HttpError::TooLarge) => http::Response::error(413, "request too large"),
        Err(e) => http::Response::error(400, &e.to_string()),
        Ok(req) => match http_respond(ctx, &req) {
            HttpAnswer::Response(response) => response,
            HttpAnswer::Listing(listing) => {
                // The body runs until the connection closes, as it is
                // produced.
                let head = http::Response::json(200, String::new());
                let mut b = BufWriter::with_capacity(LISTING_BUFFER, &mut w);
                if head.write_head_until_close(&mut b).is_ok()
                    && let Err(e) = listing.write_json(&mut b)
                {
                    bgpfc_log::warn!("control: listing cut short", error = e);
                }
                return;
            }
        },
    };
    let _ = response.write_to(&mut w);
}

/// What an HTTP request is answered with.
enum HttpAnswer<'a> {
    Response(http::Response),
    /// A listing, the body of a 200 response.
    Listing(Listing<'a>),
}

fn http_respond<'a>(ctx: &'a Ctx, req: &http::Request) -> HttpAnswer<'a> {
    // RFC 6750 §2.1: the token, when configured, is required on every
    // request, before the resource is even looked at.
    if let Some(token) = &ctx.token
        && req.bearer_token() != Some(token.as_str())
    {
        let mut r = http::Response::error(401, "bearer token required");
        r.extra
            .push(("WWW-Authenticate".to_owned(), "Bearer".to_owned()));
        return HttpAnswer::Response(r);
    }
    let cmd = match Command::from_http(req) {
        Ok(c) => c,
        Err((status, m)) => return HttpAnswer::Response(http::Response::error(status, &m)),
    };
    if cmd.is_write() && !ctx.writes {
        return HttpAnswer::Response(http::Response::error(
            403,
            "write endpoints are disabled (control { http { writes yes; } })",
        ));
    }
    match execute(ctx, &cmd) {
        Ok(Answer::Reply(reply)) => {
            let json = scope::show(&reply.json).into_owned();
            HttpAnswer::Response(http::Response::json(200, json))
        }
        Ok(Answer::Listing(listing)) => HttpAnswer::Listing(listing),
        Err(e) => HttpAnswer::Response(http::Response::error(
            if e.starts_with("no neighbor") {
                404
            } else {
                500
            },
            &e,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bgpfc_fib::Hop;
    use bgpfc_rib::RovState;
    use std::assert_matches;

    /// A RIB thread that is behind keeps nobody who asks it something from giving up.
    #[test]
    fn a_question_does_not_wait_for_room() {
        let (tx, rx) = sync_channel(1);
        let refresh = |last| RibMsg::Resend {
            peer: IpAddr::from([192, 0, 2, last]),
        };
        for last in 1..=3 {
            assert!(send_in_line(&tx, refresh(last)));
        }
        let mut there: Vec<IpAddr> = (0..3)
            .map(
                |_| match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                    RibMsg::Resend { peer } => peer,
                    other => panic!("{other:?}"),
                },
            )
            .collect();
        there.sort();
        assert_eq!(there, [1, 2, 3].map(|n| IpAddr::from([192, 0, 2, n])));
        drop(rx);
        assert!(!send_in_line(&tx, refresh(4)));
    }

    /// Clients that stay have a thread each up to a limit, and one goes once another has.
    #[test]
    fn a_socket_has_no_more_clients_than_it_may() {
        use std::io::Read as _;

        let path = std::env::temp_dir().join(format!("bgpfcd-clerks-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        // Each says that it is there, and stays as long as its client.
        let answer = |mut stream: &UnixStream| {
            let _ = stream.write_all(b"x");
            let _ = stream.read(&mut [0]);
        };
        Clerks::start_up_to(4, "test", listener, answer).unwrap();
        let client = || {
            let mut stream = UnixStream::connect(&path).unwrap();
            let is_answered = stream.read(&mut [0]).unwrap() == 1;
            (stream, is_answered)
        };
        let mut all: Vec<_> = (0..3).map(|_| client()).collect();
        assert!(all.iter().all(|(_, is_answered)| *is_answered));
        assert!(!client().1 && !client().1);
        all.pop();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !client().1 {
            assert!(Instant::now() < deadline);
        }
        std::fs::remove_file(&path).unwrap();
    }

    fn words(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    /// A route to `prefix` through `gateway`, on no interface known.
    fn fib_route(prefix: &str, gateway: &str) -> (Prefix, Hops) {
        fib_route_on(prefix, gateway, None)
    }

    /// A route to `prefix` through `gateway` on interface `oif`.
    fn fib_route_on(prefix: &str, gateway: &str, oif: Option<u32>) -> (Prefix, Hops) {
        let hop = Hop {
            gateway: gateway.parse().unwrap(),
            oif,
            onlink: false,
            encap: bgpfc_wire::encap::Encap::None,
            source: None,
            metric: None,
        };
        (prefix.parse().unwrap(), hop.into())
    }

    /// A wanted route is installed when the FIB has it through the hop
    /// wanted, gateway and interface; pending otherwise. One the FIB has
    /// and the RIB does not want is stale.
    /// No page after the first.
    fn no_more<T>(_: Option<Prefix>) -> Coming<'static, T> {
        Box::new(|| Ok(Vec::new()))
    }

    #[test]
    fn fib_rows_merge_wanted_and_installed_in_prefix_order() {
        let mut desired = Pages::starting(
            vec![
                fib_route_on("10.0.0.0/8", "192.0.2.1", Some(2)),
                fib_route("10.2.0.0/16", "192.0.2.2"),
                fib_route_on("10.3.0.0/16", "192.0.2.1", Some(3)),
                fib_route("2001:db8::/32", "fe80::1"),
            ],
            no_more,
            |r| r.0,
        );
        let mut installed = Pages::starting(
            vec![
                fib_route_on("10.0.0.0/8", "192.0.2.1", Some(2)),
                fib_route("10.1.0.0/16", "192.0.2.9"),
                fib_route("10.2.0.0/16", "192.0.2.3"),
                // The gateway wanted, on another interface: the next hop
                // came back through it.
                fib_route_on("10.3.0.0/16", "192.0.2.1", Some(2)),
            ],
            no_more,
            |r| r.0,
        );
        let mut rows = Vec::new();
        while let Some(r) = Listing::next_fib_row(&mut desired, &mut installed).unwrap() {
            rows.push((r.prefix.to_string(), r.installed, r.stale));
        }
        let row = |p: &str, installed, stale| (p.to_owned(), installed, stale);
        assert_eq!(
            rows,
            vec![
                row("10.0.0.0/8", true, false),
                row("10.1.0.0/16", true, true),
                row("10.2.0.0/16", false, false),
                row("10.3.0.0/16", false, false),
                row("2001:db8::/32", false, false),
            ]
        );
    }

    #[test]
    fn pages_continue_after_the_last_item_of_a_full_page() {
        let all: Vec<(Prefix, IpAddr)> = (0..=PAGE)
            .map(|i| {
                let [a, b] = u16::try_from(i).unwrap().to_be_bytes();
                let p = Prefix::new(IpAddr::from([10, a, b, 0]), 24).unwrap();
                (p, "192.0.2.1".parse().unwrap())
            })
            .collect();
        let mut fetches = Vec::new();
        let mut pages = Pages::open(
            |after| {
                fetches.push(after);
                let from = after.map_or(0, |a| all.iter().position(|r| r.0 == a).unwrap() + 1);
                let page: Vec<_> = all[from..].iter().take(PAGE).copied().collect();
                Box::new(|| Ok(page))
            },
            |r| r.0,
        )
        .unwrap();
        let mut n = 0;
        while pages.take().unwrap().is_some() {
            n += 1;
        }
        drop(pages);
        assert_eq!(n, PAGE + 1);
        assert_eq!(fetches, vec![None, Some(all[PAGE - 1].0)]);
    }

    #[test]
    fn neighbor_detail_shows_the_extended_next_hop_families() {
        use bgpfc_wire::types::{AddressFamily, Asn, HoldTime, RouterId};
        let mut session = bgpfc_fsm::Session {
            signed_send: bgpfc_wire::bgpsec::SignedFamilies::NONE,
            signed_receive: bgpfc_wire::bgpsec::SignedFamilies::NONE,
            filters_send: Vec::new(),
            filters_receive: Vec::new(),
            peer_as: Asn(65_001),
            peer_router_id: RouterId::new(2).unwrap(),
            peer: bgpfc_wire::update::PeerKind::External,
            hold_time: HoldTime::new(90).unwrap(),
            keepalive_time: Duration::from_secs(30),
            four_octet_as: true,
            extended_messages: true,
            route_refresh: bgpfc_fsm::RouteRefresh::Supported,
            families: vec![AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST],
            receive_families: vec![AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST],
            extended_next_hop_receive: vec![AddressFamily::IPV4_UNICAST],
            extended_next_hop_send: vec![AddressFamily::IPV4_UNICAST],
            add_path_receive: Vec::new(),
            add_path_send: Vec::new(),
            role: None,
            restart: None,
            peer_capabilities: Vec::new(),
        };
        let mut report = PeerReport {
            timers: [None; 4],
            send_hold_time: None,
            unsent: 0,
            opens: None,
            local_as: Asn(65_000),
            addr: "2001:db8::2".parse().unwrap(),
            remote_as: Asn(65_001),
            state: bgpfc_fsm::State::Established,
            since: Duration::from_secs(5),
            local_addr: None,
            ttl: None,
            min_ttl: None,
            auth: None,
            bfd: None,
            drain: crate::drain::Drain::Off,
            last_error: None,
            ended: None,
            message: None,
            session: Some(session.clone()),
            updates_in: 0,
            malformed: crate::malformed::MalformedReport::default(),
            updates_out: 0,
            admin_down: false,
            restart_limit_reached: false,
            restart_time: None,
            reflector: None,
            range: None,
        };
        let r = render_neighbor(&report, &[], &RestartReport::default());
        assert!(
            r.lines
                .contains(&"  extended-next-hop receive ipv4-unicast send ipv4-unicast".to_owned()),
            "{:?}",
            r.lines
        );
        assert!(
            r.json.contains(
                r#""extended_next_hop":{"receive":["ipv4-unicast"],"send":["ipv4-unicast"]}"#
            ),
            "{}",
            r.json
        );
        // RFC 8950 §4 advertised by us alone: taken, not sent.
        session.extended_next_hop_send.clear();
        report.session = Some(session.clone());
        let r = render_neighbor(&report, &[], &RestartReport::default());
        assert!(
            r.lines
                .contains(&"  extended-next-hop receive ipv4-unicast send none".to_owned()),
            "{:?}",
            r.lines
        );
        assert!(
            r.json
                .contains(r#""extended_next_hop":{"receive":["ipv4-unicast"],"send":[]}"#),
            "{}",
            r.json
        );
        // Not at all: no line, empty lists.
        session.extended_next_hop_receive.clear();
        report.session = Some(session);
        let r = render_neighbor(&report, &[], &RestartReport::default());
        assert!(!r.lines.iter().any(|l| l.contains("extended-next-hop")));
        assert!(
            r.json
                .contains(r#""extended_next_hop":{"receive":[],"send":[]}"#),
            "{}",
            r.json
        );
    }

    #[test]
    fn routes_show_the_path_identifier_their_peer_sent_where_it_sent_one() {
        // RFC 7911 §3: two paths of one peer to one prefix are told apart
        // by the identifier alone.
        let plain = route("192.0.2.0/24", "198.51.100.1", &[65_001], None, None);
        let mut with = route("192.0.2.0/24", "198.51.100.2", &[65_002], None, None);
        with.path_id = Some(bgpfc_wire::types::PathId(7));
        let zero = RouteReport {
            path_id: Some(bgpfc_wire::types::PathId(0)),
            ..with.clone()
        };
        assert!(
            !route_line(&plain).contains(" id "),
            "{}",
            route_line(&plain)
        );
        assert!(
            route_line(&with).ends_with("via 198.51.100.2 id 7"),
            "{}",
            route_line(&with)
        );
        // Zero is an identifier like another (RFC 7911 §3).
        assert!(
            route_line(&zero).ends_with("via 198.51.100.2 id 0"),
            "{}",
            route_line(&zero)
        );
        let json = |r: &RouteReport| {
            let mut j = Json::new();
            route_json(&mut j, r);
            j.finish()
        };
        assert!(!json(&plain).contains("path_id"), "{}", json(&plain));
        assert!(
            json(&with).contains(r#""peer":"198.51.100.2","path_id":7,"best":false"#),
            "{}",
            json(&with)
        );
        assert!(json(&zero).contains(r#""path_id":0"#), "{}", json(&zero));
    }

    #[test]
    fn neighbor_detail_shows_the_add_path_families_and_how_many_paths_go() {
        use bgpfc_wire::types::{AddressFamily, Asn, RouterId};
        let v4 = AddressFamily::IPV4_UNICAST;
        let v6 = AddressFamily::IPV6_UNICAST;
        let addr: IpAddr = "192.0.2.2".parse().unwrap();
        let mut report = enhanced_neighbor(bgpfc_fsm::RouteRefresh::Supported, addr);
        if let Some(s) = &mut report.session {
            s.add_path_receive = vec![v4];
            s.add_path_send = vec![v4, v6];
        }
        let info = bgpfc_rib::PeerInfo {
            damping: None,
            filters: Vec::new(),
            options: bgpfc_rib::SessionOptions::default(),
            addr,
            local_addr: "192.0.2.1".parse().unwrap(),
            remote_as: Asn(65_001),
            router_id: RouterId::new(2).unwrap(),
            kind: bgpfc_wire::update::PeerKind::External,
            families: vec![v4, v6],
            receive_families: vec![v4, v6],
            four_octet_as: true,
            extended_messages: true,
            route_refresh: true,
            extended_next_hop: Vec::new(),
            advertisement_interval: Duration::ZERO,
            prefix_limits: Vec::new(),
            add_path_receive: vec![v4],
            add_path_send: vec![
                (v4, bgpfc_rib::PathLimit::All),
                (v6, bgpfc_rib::PathLimit::Best(2)),
            ],
            role: None,
            restart: None,
            enhanced_refresh: None,
            reflector: None,
        };
        let stats = bgpfc_rib::PeerStats {
            filters: Vec::new(),
            received: vec![(v4, 2), (v6, 0)],
            chosen: Vec::new(),
            held: Vec::new(),
            advertised: vec![(v4, 5), (v6, 3)],
            input: bgpfc_rib::InputCounters::default(),
            over: Vec::new(),
        };
        let r = render_neighbor(&report, &[(info, stats)], &RestartReport::default());
        assert!(
            r.lines.contains(
                &"  add-path receive ipv4-unicast send ipv4-unicast=all,ipv6-unicast=2".to_owned()
            ),
            "{:?}",
            r.lines
        );
        assert!(
            r.json.contains(
                r#""add_path":{"receive":["ipv4-unicast"],"send":[{"family":"ipv4-unicast","paths":"all"},{"family":"ipv6-unicast","paths":2}]}"#
            ),
            "{}",
            r.json
        );
        // Not negotiated: no line, empty lists.
        let mut plain = report.clone();
        if let Some(s) = &mut plain.session {
            s.add_path_receive.clear();
            s.add_path_send.clear();
        }
        let r = render_neighbor(&plain, &[], &RestartReport::default());
        assert!(
            !r.lines.iter().any(|l| l.contains("add-path")),
            "{:?}",
            r.lines
        );
        assert!(
            r.json.contains(r#""add_path":{"receive":[],"send":[]}"#),
            "{}",
            r.json
        );
    }

    fn prefix_limit(
        family: AddressFamily,
        counted: bgpfc_rib::Counted,
        max: u32,
    ) -> bgpfc_rib::PrefixLimit {
        bgpfc_rib::PrefixLimit {
            family,
            counted,
            max,
            warn_at: None,
            over: bgpfc_rib::Over::Discard,
        }
    }

    /// A session with AS 65001 that agreed on `families` and nothing else.
    fn plain_session(families: &[AddressFamily]) -> bgpfc_fsm::Session {
        bgpfc_fsm::Session {
            signed_send: bgpfc_wire::bgpsec::SignedFamilies::NONE,
            signed_receive: bgpfc_wire::bgpsec::SignedFamilies::NONE,
            filters_send: Vec::new(),
            filters_receive: Vec::new(),
            peer_as: Asn(65_001),
            peer_router_id: RouterId::new(2).unwrap(),
            peer: bgpfc_wire::update::PeerKind::External,
            hold_time: bgpfc_wire::types::HoldTime::new(90).unwrap(),
            keepalive_time: Duration::from_secs(30),
            four_octet_as: true,
            extended_messages: false,
            route_refresh: bgpfc_fsm::RouteRefresh::Supported,
            families: families.to_vec(),
            receive_families: families.to_vec(),
            extended_next_hop_receive: Vec::new(),
            extended_next_hop_send: Vec::new(),
            add_path_receive: Vec::new(),
            add_path_send: Vec::new(),
            role: None,
            restart: None,
            peer_capabilities: Vec::new(),
        }
    }

    #[test]
    fn neighbor_detail_counts_routes_per_family_against_the_limit() {
        let addr: IpAddr = "192.0.2.2".parse().unwrap();
        let v4 = AddressFamily::IPV4_UNICAST;
        let v6 = AddressFamily::IPV6_UNICAST;
        let info = bgpfc_rib::PeerInfo {
            damping: None,
            filters: Vec::new(),
            options: bgpfc_rib::SessionOptions::default(),
            addr,
            local_addr: "192.0.2.1".parse().unwrap(),
            remote_as: Asn(65_001),
            router_id: RouterId::new(2).unwrap(),
            kind: bgpfc_wire::update::PeerKind::External,
            families: vec![v4, v6],
            receive_families: vec![v4, v6],
            four_octet_as: true,
            extended_messages: false,
            route_refresh: true,
            extended_next_hop: Vec::new(),
            advertisement_interval: Duration::ZERO,
            prefix_limits: vec![
                prefix_limit(v4, bgpfc_rib::Counted::Accepted, 1000),
                prefix_limit(v4, bgpfc_rib::Counted::Sent, 4),
            ],
            add_path_receive: Vec::new(),
            add_path_send: Vec::new(),
            role: None,
            restart: None,
            enhanced_refresh: None,
            reflector: None,
        };
        let stats = bgpfc_rib::PeerStats {
            received: vec![(v4, 12), (v6, 3)],
            held: vec![(v4, 2), (v6, 0)],
            advertised: vec![(v4, 4), (v6, 0)],
            over: vec![(v4, bgpfc_rib::Counted::Sent)],
            ..bgpfc_rib::PeerStats::default()
        };
        let report = PeerReport {
            timers: [None; 4],
            send_hold_time: None,
            unsent: 0,
            opens: None,
            local_as: Asn(65_000),
            addr,
            remote_as: Asn(65_001),
            state: bgpfc_fsm::State::Established,
            since: Duration::from_secs(5),
            local_addr: None,
            ttl: None,
            min_ttl: None,
            auth: None,
            bfd: None,
            drain: crate::drain::Drain::Off,
            last_error: None,
            ended: None,
            message: None,
            session: Some(plain_session(&[v4, v6])),
            updates_in: 7,
            malformed: crate::malformed::MalformedReport::default(),
            updates_out: 1,
            admin_down: false,
            restart_limit_reached: false,
            restart_time: None,
            reflector: None,
            range: None,
        };
        let r = render_neighbor(&report, &[(info, stats)], &RestartReport::default());
        // RFC 4271 §6.7: what the limit counts, next to the limit, with
        // the routes held for their validation state among them.
        for line in [
            "  routes received 15 held 2 advertised 4",
            "    ipv4-unicast received 12 held 2 advertised 4 maximum-prefix 1000 \
             maximum-prefix-out 4 (more not sent)",
            "    ipv6-unicast received 3 held 0 advertised 0",
        ] {
            assert!(r.lines.contains(&line.to_owned()), "{line}: {:?}", r.lines);
        }
        assert!(
            r.json.contains(concat!(
                r#""received":15,"held":2,"advertised":4,"prefixes":["#,
                r#"{"family":"ipv4-unicast","received":12,"held":2,"advertised":4,"limit":1000,"#,
                r#""limit_received":null,"limit_out":4,"over_limit":false,"over_limit_out":true},"#,
                r#"{"family":"ipv6-unicast","received":3,"held":0,"advertised":0,"limit":null,"#,
                r#""limit_received":null,"limit_out":null,"over_limit":false,"over_limit_out":false}]"#
            )),
            "{}",
            r.json
        );
        // Not up in the RIB: no families.
        let r = render_neighbor(&report, &[], &RestartReport::default());
        assert!(r.json.contains(r#""prefixes":[]"#), "{}", r.json);
    }

    #[test]
    fn graceful_shutdown_reads_the_same_on_the_socket_and_over_http() {
        let begin = |neighbor: Option<&str>, secs, message: Option<&str>| {
            Command::GracefulShutdown(Order {
                neighbor: neighbor.map(|a| a.parse().unwrap()),
                action: Action::Begin {
                    wait: Duration::from_secs(secs),
                    message: message.map(str::to_owned),
                },
            })
        };
        let cancel = Command::GracefulShutdown(Order {
            neighbor: None,
            action: Action::Cancel,
        });
        let post = |path: &str| {
            let request = format!(
                "POST {path} HTTP/1.1

"
            );
            Command::from_http(&http::Request::read_from(&mut request.as_bytes()).unwrap())
        };
        for (words, path, want) in [
            (
                &["10.0.0.1"][..],
                "10.0.0.1/graceful-shutdown",
                begin(Some("10.0.0.1"), 300, None),
            ),
            (
                &["all", "wait", "0", "message", "fibre works"],
                "all/graceful-shutdown?wait=0&message=fibre%20works",
                begin(None, 0, Some("fibre works")),
            ),
            (&["all", "cancel"], "all/graceful-shutdown?cancel=1", cancel),
        ] {
            let line: Vec<String> = std::iter::once("graceful-shutdown")
                .chain(words.iter().copied())
                .map(str::to_owned)
                .collect();
            assert!(want.is_write());
            assert_eq!(post(&format!("/v1/neighbors/{path}")), Ok(want.clone()));
            assert_eq!(Command::parse(&line), Ok(want));
        }
        for bad in [
            "x",
            "all wait",
            "all wait x",
            "all cancel now",
            "all message a b",
            "all 5",
        ] {
            assert!(Command::parse(&words(&format!("graceful-shutdown {bad}"))).is_err());
        }
        for bad in [
            "x/graceful-shutdown",
            "all/graceful-shutdown?cancel=1&wait=3",
        ] {
            assert_eq!(post(&format!("/v1/neighbors/{bad}")).unwrap_err().0, 400);
        }
    }

    #[test]
    fn neighbor_detail_shows_the_graceful_shutdown() {
        let now = Instant::now();
        let at = now + Duration::from_secs(90);
        assert_eq!(drain_line(Drain::Off, now), None);
        assert_eq!(
            drain_line(Drain::Draining(Some(at)), now).unwrap(),
            "  graceful shutdown: draining, closing in 90s"
        );
        assert!(
            drain_line(Drain::Down, now)
                .unwrap()
                .contains(" down until ")
        );
    }

    #[test]
    fn neighbor_detail_shows_the_bfd_session() {
        use bgpfc_bfd::{Diag, Report, State};
        let json = |bfd: Option<&BfdReport>| {
            let mut j = Json::new();
            j.begin_object();
            write_bfd(&mut j, bfd);
            j.end_object();
            j.finish()
        };
        assert_eq!(bfd_lines(None), Vec::<String>::new());
        assert_eq!(json(None), r#"{"bfd":null}"#);
        let mut b = BfdReport {
            multihop: true,
            authenticated: true,
            session: None,
            error: None,
        };
        assert_eq!(
            bfd_lines(Some(&b)),
            ["  bfd multihop, authenticated, starts with the first session"]
        );
        assert_eq!(
            json(Some(&b)),
            r#"{"bfd":{"multihop":true,"authenticated":true,"state":null,"since_seconds":null,"diagnostic":null,"neighbor_state":null,"neighbor_diagnostic":null,"interval_ms":null,"detection_time_ms":null,"failures":null,"error":null}}"#
        );
        let end = bgpfc_bfd::End {
            discr: 0,
            min_tx: 0,
            min_rx: 0,
            demand: false,
            multiplier: 0,
        };
        b.multihop = false;
        b.authenticated = false;
        b.error = Some("Address already in use".to_owned());
        b.session = Some((
            Report {
                state: State::Down,
                since: Instant::now(),
                diag: Diag::DetectionTimeExpired,
                remote: State::Up,
                remote_diag: Diag::None,
                tx_interval: Duration::from_secs(1),
                detection_time: Some(Duration::from_millis(900)),
                failures: 2,
                sends_at: None,
                fails_at: None,
                ours: end,
                theirs: end,
            },
            Duration::from_secs(7),
        ));
        assert_eq!(
            bfd_lines(Some(&b)),
            [
                "  bfd Down for 7s, single-hop",
                "    every 1000ms, fails after 900ms, failed 2 times",
                "    last change: control detection time expired",
                "    neighbor Up, last change: none",
                "    error Address already in use",
            ]
        );
        assert_eq!(
            json(Some(&b)),
            r#"{"bfd":{"multihop":false,"authenticated":false,"state":"Down","since_seconds":7,"diagnostic":"control detection time expired","neighbor_state":"Up","neighbor_diagnostic":"none","interval_ms":1000,"detection_time_ms":900,"failures":2,"error":"Address already in use"}}"#
        );
    }

    /// docs/config.md, "Neighbors": the address the session runs from, its
    /// TTL, and why it does not come up.
    #[test]
    fn neighbor_detail_shows_how_the_session_is_signed() {
        let json = |auth: Option<&AuthReport>| {
            let mut j = Json::new();
            j.begin_object();
            write_auth(&mut j, auth);
            j.end_object();
            j.finish()
        };
        assert_eq!(auth_line(None), None);
        assert_eq!(json(None), r#"{"authentication":null}"#);
        let md5 = AuthReport {
            chain: None,
            state: None,
        };
        assert_eq!(auth_line(Some(&md5)).unwrap(), "  authentication tcp-md5");
        assert_eq!(json(Some(&md5)), r#"{"authentication":{"type":"tcp-md5"}}"#);
        let mut ao = AuthReport {
            chain: Some("CORE".to_owned()),
            state: None,
        };
        assert_eq!(
            auth_line(Some(&ao)).unwrap(),
            "  authentication tcp-ao CORE"
        );
        assert_eq!(
            json(Some(&ao)),
            r#"{"authentication":{"type":"tcp-ao","chain":"CORE","send_id":null,"asked_recv_id":null,"segments_good":null,"segments_bad":null}}"#
        );
        ao.state = Some(bgpfc_sys::AoState {
            current: Some(1),
            next: Some(2),
            good: 30,
            bad: 4,
        });
        assert_eq!(
            auth_line(Some(&ao)).unwrap(),
            "  authentication tcp-ao CORE, send-id 1 in use, recv-id 2 asked for, \
             segments good 30 bad 4"
        );
        assert_eq!(
            json(Some(&ao)),
            r#"{"authentication":{"type":"tcp-ao","chain":"CORE","send_id":1,"asked_recv_id":2,"segments_good":30,"segments_bad":4}}"#
        );
    }

    #[test]
    fn neighbor_detail_shows_the_local_address_ttl_and_last_error() {
        let mut report = PeerReport {
            timers: [None; 4],
            send_hold_time: None,
            unsent: 0,
            opens: None,
            local_as: Asn(65_000),
            addr: "10.255.7.3".parse().unwrap(),
            remote_as: Asn(65_003),
            state: bgpfc_fsm::State::Active,
            since: Duration::from_secs(5),
            local_addr: None,
            ttl: None,
            min_ttl: None,
            auth: None,
            bfd: None,
            drain: crate::drain::Drain::Off,
            last_error: None,
            ended: None,
            message: None,
            session: None,
            updates_in: 0,
            malformed: crate::malformed::MalformedReport::default(),
            updates_out: 0,
            admin_down: false,
            restart_limit_reached: false,
            restart_time: None,
            reflector: None,
            range: None,
        };
        let r = render_neighbor(&report, &[], &RestartReport::default());
        assert!(
            r.lines.contains(&"  local address -".to_owned()),
            "{:?}",
            r.lines
        );
        assert!(
            r.lines.contains(&"  ttl system default".to_owned()),
            "{:?}",
            r.lines
        );
        assert!(
            !r.lines.iter().any(|l| l.contains("last error")),
            "{:?}",
            r.lines
        );
        assert!(
            r.json.contains(
                r#""local_address":null,"ttl":null,"min_ttl":null,"dynamic":null,"route_reflector":null,"authentication":null,"bfd":null,"graceful_shutdown":null,"closes_in_seconds":null,"last_error":null,"last_error_seconds_ago":null"#
            ),
            "{}",
            r.json
        );
        report.local_addr = Some("10.255.7.2".parse().unwrap());
        report.ttl = NonZeroU8::new(1);
        report.last_error = Some((
            "No route to host (os error 113)".to_owned(),
            Duration::from_secs(12),
        ));
        let r = render_neighbor(&report, &[], &RestartReport::default());
        assert_eq!(
            r.lines[3..6],
            [
                "  local address 10.255.7.2".to_owned(),
                "  ttl 1".to_owned(),
                "  last error No route to host (os error 113) (12s ago)".to_owned(),
            ],
            "{:?}",
            r.lines
        );
        assert!(
            r.json.contains(
                r#""local_address":"10.255.7.2","ttl":1,"min_ttl":null,"dynamic":null,"route_reflector":null,"authentication":null,"bfd":null,"graceful_shutdown":null,"closes_in_seconds":null,"last_error":"No route to host (os error 113)","last_error_seconds_ago":12"#
            ),
            "{}",
            r.json
        );
        // The list of neighbors has it too.
        let r = render_neighbors(&only(&report), &[], &RestartReport::default());
        assert!(r.json.contains(r#""ttl":1"#), "{}", r.json);
    }

    #[test]
    fn neighbor_detail_says_when_the_restart_limit_stopped_it() {
        let mut report = PeerReport {
            timers: [None; 4],
            send_hold_time: None,
            unsent: 0,
            opens: None,
            local_as: Asn(65_000),
            addr: "192.0.2.2".parse().unwrap(),
            remote_as: Asn(65_001),
            state: bgpfc_fsm::State::Idle,
            since: Duration::from_secs(5),
            local_addr: None,
            ttl: None,
            min_ttl: None,
            auth: None,
            bfd: None,
            drain: crate::drain::Drain::Off,
            last_error: None,
            ended: None,
            message: None,
            session: None,
            updates_in: 0,
            malformed: crate::malformed::MalformedReport::default(),
            updates_out: 0,
            admin_down: false,
            restart_limit_reached: false,
            restart_time: None,
            reflector: None,
            range: None,
        };
        let r = render_neighbor(&report, &[], &RestartReport::default());
        assert!(!r.lines.iter().any(|l| l.contains("restart limit")));
        assert!(
            r.json.contains(r#""restart_limit_reached":false"#),
            "{}",
            r.json
        );
        // RFC 4486 §4: the operator must act, and is told how.
        report.restart_limit_reached = true;
        let r = render_neighbor(&report, &[], &RestartReport::default());
        assert!(
            r.lines.contains(
                &"  restart limit reached: idle until `bgpfcctl clear neighbor`".to_owned()
            ),
            "{:?}",
            r.lines
        );
        assert!(
            r.json.contains(r#""restart_limit_reached":true"#),
            "{}",
            r.json
        );
    }

    #[test]
    fn neighbors_and_fib_render_in_columns() {
        assert_eq!(
            neighbor_line(["192.0.2.2", "65001", "Idle", "5s", "7"], "1"),
            format!(
                "{:<40} {:>10} {:<12} {:>8}s {:>9} {:>9}",
                "192.0.2.2", "65001", "Idle", "5", "7", "1"
            )
        );
        let gw = "198.51.100.1";
        let listing = Listing::Fib {
            mode: Mode::Install,
            desired: Pages::starting(
                vec![
                    fib_route("192.0.2.0/24", gw),
                    fib_route("198.51.100.0/24", gw),
                ],
                no_more,
                |r| r.0,
            ),
            installed: Pages::starting(
                vec![
                    fib_route("192.0.2.0/24", gw),
                    fib_route("203.0.113.0/24", gw),
                ],
                no_more,
                |r| r.0,
            ),
        };
        let mut text = Vec::new();
        let mut lines = proto::Lines::begin(&mut text).unwrap();
        listing.write_lines(&mut lines).unwrap();
        let text = String::from_utf8(text).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[2..],
            [
                format!(
                    "{:<44} via {:<40} oif {:<10} installed",
                    "192.0.2.0/24", "198.51.100.1", "-"
                ),
                format!(
                    "{:<44} via {:<40} oif {:<10} pending",
                    "198.51.100.0/24", "198.51.100.1", "-"
                ),
                format!(
                    "{:<44} via {:<40} oif {:<10} stale",
                    "203.0.113.0/24", "198.51.100.1", "-"
                ),
            ]
        );
    }

    /// `show fib` names the interface each route goes out of, desired and
    /// installed alike, in text and JSON, and says `onlink` of a gateway
    /// on its interface's link that no route covers.
    #[test]
    fn fib_rows_show_the_interface() {
        let onlink = || {
            let hop = Hop {
                gateway: "192.168.77.1".parse().unwrap(),
                oif: Some(3),
                onlink: true,
                encap: bgpfc_wire::encap::Encap::None,
                source: None,
                metric: None,
            };
            ("198.51.100.0/24".parse().unwrap(), Hops::One(hop))
        };
        let listing = || Listing::Fib {
            mode: Mode::Install,
            desired: Pages::starting(
                vec![fib_route_on("192.0.2.0/24", "10.99.7.1", Some(4)), onlink()],
                no_more,
                |r| r.0,
            ),
            installed: Pages::starting(
                vec![
                    fib_route_on("192.0.2.0/24", "10.99.7.1", Some(4)),
                    onlink(),
                    fib_route("203.0.113.0/24", "10.99.7.1"),
                ],
                no_more,
                |r| r.0,
            ),
        };
        let mut text = Vec::new();
        let mut lines = proto::Lines::begin(&mut text).unwrap();
        listing().write_lines(&mut lines).unwrap();
        let text = String::from_utf8(text).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[2..5],
            [
                format!(
                    "{:<44} via {:<40} oif {:<10} installed",
                    "192.0.2.0/24", "10.99.7.1", "4"
                ),
                format!(
                    "{:<44} via {:<40} oif {:<10} installed",
                    "198.51.100.0/24", "192.168.77.1 onlink", "3"
                ),
                format!(
                    "{:<44} via {:<40} oif {:<10} stale",
                    "203.0.113.0/24", "10.99.7.1", "-"
                ),
            ]
        );
        let mut json = Vec::new();
        listing().write_json(&mut json).unwrap();
        assert_eq!(
            String::from_utf8(json).unwrap(),
            concat!(
                r#"{"mode":"install","routes":["#,
                r#"{"prefix":"192.0.2.0/24","gateway":"10.99.7.1","oif":4,"installed":true},"#,
                r#"{"prefix":"198.51.100.0/24","gateway":"192.168.77.1","oif":3,"#,
                r#""onlink":true,"installed":true},"#,
                r#"{"prefix":"203.0.113.0/24","gateway":"10.99.7.1","oif":null,"#,
                r#""installed":true,"stale":true}]}"#
            )
        );
    }

    /// `show fib` of a route shared among several gateways: a line for
    /// each with its weight, and one JSON object with all of them. It is
    /// installed when all are.
    #[test]
    fn fib_rows_show_every_hop_of_a_multipath_route() {
        let weighted = |last: u8, weight| bgpfc_fib::Weighted {
            hop: Hop {
                gateway: IpAddr::from([10, 0, 0, last]),
                oif: Some(2),
                onlink: last == 9,
                encap: bgpfc_wire::encap::Encap::None,
                source: None,
                metric: None,
            },
            weight,
        };
        let through = |hops| {
            let prefix: Prefix = "192.0.2.0/24".parse().unwrap();
            vec![(prefix, Hops::new(hops).unwrap())]
        };
        let listing = |installed| Listing::Fib {
            mode: Mode::Install,
            desired: Pages::starting(
                through(vec![weighted(9, 3), weighted(1, 1)]),
                no_more,
                |r| r.0,
            ),
            installed: Pages::starting(through(installed), no_more, |r| r.0),
        };
        for (installed, state) in [
            (vec![weighted(1, 1), weighted(9, 3)], "installed"),
            (vec![weighted(1, 1), weighted(9, 1)], "pending"),
            (vec![weighted(1, 1)], "pending"),
        ] {
            let mut text = Vec::new();
            let mut lines = proto::Lines::begin(&mut text).unwrap();
            listing(installed.clone()).write_lines(&mut lines).unwrap();
            let text = String::from_utf8(text).unwrap();
            let line = |gateway: &str, weight| {
                format!(
                    "{:<44} via {gateway:<40} oif {:<10} {state} weight {weight}",
                    "192.0.2.0/24", "2"
                )
            };
            assert_eq!(
                text.lines().skip(2).take(2).collect::<Vec<_>>(),
                [line("10.0.0.1", 1), line("10.0.0.9 onlink", 3)]
            );
            let mut json = Vec::new();
            listing(installed).write_json(&mut json).unwrap();
            assert_eq!(
                String::from_utf8(json).unwrap(),
                format!(
                    concat!(
                        r#"{{"mode":"install","routes":[{{"prefix":"192.0.2.0/24","hops":["#,
                        r#"{{"gateway":"10.0.0.1","oif":2,"weight":1}},"#,
                        r#"{{"gateway":"10.0.0.9","oif":2,"onlink":true,"weight":3}}],"#,
                        r#""installed":{}}}]}}"#
                    ),
                    state == "installed"
                )
            );
        }
    }

    #[test]
    fn parses_mrt_commands() {
        assert_eq!(Command::parse(&words("show mrt")), Ok(Command::ShowMrt));
        assert!(!Command::ShowMrt.is_write());
        let dump = Command::DumpMrt(PathBuf::from("/tmp/rib"));
        assert!(dump.is_write());
        assert_eq!(Command::parse(&words("dump mrt /tmp/rib")), Ok(dump));
        assert_eq!(
            Command::parse(&words("dump mrt rib")),
            Err("`rib` is not an absolute path".to_owned())
        );
        let request = |line: &str| {
            http::Request::read_from(&mut format!("{line} HTTP/1.1\r\n\r\n").as_bytes()).unwrap()
        };
        assert_eq!(
            Command::from_http(&request("GET /v1/mrt")),
            Ok(Command::ShowMrt)
        );
        // Files are written only at the word of who has the socket.
        assert!(Command::from_http(&request("POST /v1/mrt/dump?file=/tmp/rib")).is_err());
    }

    #[test]
    fn flowspec_shows_what_is_enforced_and_what_is_not() {
        use crate::flowspec::{Entry, Report};
        use bgpfc_fib::{filter::Rule, nft::Count};
        use bgpfc_wire::flow::Action;
        let request = |line: &str| {
            http::Request::read_from(&mut format!("{line} HTTP/1.1\r\n\r\n").as_bytes()).unwrap()
        };
        for command in [
            Command::parse(&words("show flowspec")).unwrap(),
            Command::from_http(&request("GET /v1/flowspec")).unwrap(),
        ] {
            assert_eq!(command, Command::ShowFlowspec);
        }
        let none = render_flowspec(&Report::default());
        assert_eq!(none.lines, ["mode dry-run"]);
        assert_eq!(none.json, r#"{"mode":"dry-run","error":null,"rules":[]}"#);
        let entry = |port, actions: &[Action], count, refused: Option<&str>| Entry {
            rule: Rule {
                v6: false,
                octets: std::sync::Arc::new([5, 0x81, port]),
                actions: actions.to_vec(),
            },
            count,
            refused: refused.map(ToOwned::to_owned),
        };
        let count = Count {
            packets: 3,
            octets: 300,
        };
        let r = render_flowspec(&Report {
            install: true,
            entries: vec![
                entry(80, &[Action::RateBytes(0)], Some(count), None),
                entry(81, &[], None, None),
                entry(82, &[Action::Mark(8)], None, Some("over maximum-rules 2")),
            ],
            error: Some("no room".to_owned()),
        });
        assert_eq!(
            r.lines,
            [
                "mode install",
                "error no room",
                "dport 80 discard; 3 packets, 300 octets",
                "dport 81 accept; not installed",
                "dport 82 mark 8; not enforced: over maximum-rules 2",
            ]
        );
        assert!(r.json.contains(
            r#"{"family":"ipv4","rule":"dport 80","actions":["discard"],"installed":true,"packets":3,"octets":300,"refused":null}"#
        ));
        assert!(r.json.contains(r#""refused":"over maximum-rules 2""#));
    }

    #[test]
    fn monitoring_stations_are_shown() {
        use bgpfc_config::ast::{BmpStation, BmpView};
        let request = |line: &str| {
            http::Request::read_from(&mut format!("{line} HTTP/1.1\r\n\r\n").as_bytes()).unwrap()
        };
        assert_eq!(Command::parse(&words("show bmp")), Ok(Command::ShowBmp));
        assert!(!Command::ShowBmp.is_write());
        assert_eq!(
            Command::from_http(&request("GET /v1/bmp")),
            Ok(Command::ShowBmp)
        );
        assert_eq!(render_bmp(&[]).lines, ["no bmp-station"]);
        assert_eq!(render_bmp(&[]).json, r#"{"stations":[]}"#);
        let up = crate::bmp::Report {
            config: BmpStation {
                name: "noc".to_owned(),
                address: "192.0.2.9:11019".parse().unwrap(),
                monitor: vec![BmpView::PostPolicy, BmpView::LocRib],
                statistics_interval: 300,
            },
            connected: Some(std::time::SystemTime::UNIX_EPOCH),
            messages: 3,
            octets: 200,
            queued: 7,
            overruns: 1,
            error: None,
        };
        let down = crate::bmp::Report {
            connected: None,
            error: Some("connection refused".to_owned()),
            ..up.clone()
        };
        let r = render_bmp(&[up, down]);
        assert_eq!(
            r.lines,
            [
                "noc 192.0.2.9:11019 up",
                "  since 1970-01-01T00:00:00.000Z",
                "  monitor post-policy loc-rib",
                "  sent 3 messages, 200 octets; 7 octets wait",
                "  sessions lost for being too slow 1",
                "noc 192.0.2.9:11019 down",
                "  since -",
                "  monitor post-policy loc-rib",
                "  sent 3 messages, 200 octets; 7 octets wait",
                "  sessions lost for being too slow 1",
                "  error connection refused",
            ]
        );
        assert_eq!(
            r.json,
            concat!(
                r#"{"stations":[{"name":"noc","address":"192.0.2.9:11019","state":"up","#,
                r#""since":"1970-01-01T00:00:00.000Z","monitor":["post-policy","loc-rib"],"#,
                r#""messages":3,"octets":200,"octets_waiting":7,"overruns":1,"error":null},"#,
                r#"{"name":"noc","address":"192.0.2.9:11019","state":"down","since":null,"#,
                r#""monitor":["post-policy","loc-rib"],"messages":3,"octets":200,"#,
                r#""octets_waiting":7,"overruns":1,"error":"connection refused"}]}"#
            )
        );
    }

    #[test]
    fn mrt_files_are_shown() {
        use crate::mrt::{Report, Written};
        use bgpfc_config::ast::MrtFile;
        let r = render_mrt(&Report::default());
        assert_eq!(
            r.lines,
            ["updates none", "  records written 0, lost 0", "table none"]
        );
        assert_eq!(
            r.json,
            r#"{"updates":null,"records_written":0,"records_lost":0,"error":null,"table":null,"last_table":null}"#
        );
        let file = |name: &str, period| {
            Some(MrtFile {
                name: name.to_owned(),
                period,
            })
        };
        let mut report = Report {
            config: bgpfc_config::ast::Mrt {
                table: file("/x/rib.%H", 3600),
                updates: file("/x/up.%H", 900),
                only: Vec::new(),
                whole_seconds: false,
            },
            updates: Some(PathBuf::from("/x/up.12")),
            written: 7,
            dropped: 1,
            table: Some((
                std::time::UNIX_EPOCH,
                Ok(Written {
                    path: PathBuf::from("/x/rib.12"),
                    peers: 2,
                    prefixes: 3,
                    routes: 4,
                    took: Duration::from_millis(1500),
                }),
            )),
            error: None,
        };
        let r = render_mrt(&report);
        assert_eq!(
            r.lines,
            [
                "updates /x/up.%H every 900 s",
                "  file /x/up.12",
                "  records written 7, lost 1",
                "table /x/rib.%H every 3600 s",
                "  last 1970-01-01T00:00:00.000Z /x/rib.12: 4 routes to 3 prefixes from 2 \
                 neighbors in 1.5 s",
            ]
        );
        assert_eq!(
            r.json,
            concat!(
                r#"{"updates":{"name":"/x/up.%H","rotate":900,"file":"/x/up.12"},"#,
                r#""records_written":7,"records_lost":1,"error":null,"#,
                r#""table":{"name":"/x/rib.%H","interval":3600},"#,
                r#""last_table":{"time":"1970-01-01T00:00:00.000Z","file":"/x/rib.12","#,
                r#""neighbors":2,"prefixes":3,"routes":4}}"#
            )
        );
        report.updates = None;
        report.error = Some("/x/up.12: full".to_owned());
        report.table = Some((std::time::UNIX_EPOCH, Err("no".to_owned())));
        let r = render_mrt(&report);
        assert_eq!(r.lines[1], "  file -");
        assert_eq!(r.lines[3], "  error /x/up.12: full");
        assert_eq!(r.lines[5], "  last 1970-01-01T00:00:00.000Z failed: no");
        assert!(r.json.contains(r#""error":"/x/up.12: full""#));
        assert!(r.json.ends_with(r#""error":"no"}}"#));
    }

    /// `show nexthops`: each next hop in use, resolved through a gateway
    /// on a named interface, on a connected network whose interface has
    /// no name known, or unresolved; then the kernel routes.
    #[test]
    fn next_hops_render_as_lines_and_json() {
        use bgpfc_rib::nexthop::{Hop, NextHopReport};
        let report = NextHopsReport {
            next_hops: vec![
                NextHopReport {
                    to: "10.255.7.30".parse::<std::net::IpAddr>().unwrap().into(),
                    resolution: Resolution::Resolved {
                        cost: 0,
                        hop: Hop {
                            gateway: "10.99.7.1".parse().unwrap(),
                            oif: Some(3),
                            onlink: false,
                            encap: bgpfc_wire::encap::Encap::None,
                            source: None,
                            metric: None,
                        },
                        through: Some("10.255.7.30/32".parse().unwrap()),
                    },
                    interface: Some("v12b".to_owned()),
                    routes: 1,
                    label: None,
                },
                NextHopReport {
                    to: "10.99.7.1".parse::<std::net::IpAddr>().unwrap().into(),
                    resolution: Resolution::Resolved {
                        cost: 0,
                        hop: Hop {
                            gateway: "10.99.7.1".parse().unwrap(),
                            oif: Some(5),
                            onlink: false,
                            encap: bgpfc_wire::encap::Encap::None,
                            source: None,
                            metric: None,
                        },
                        through: Some("10.99.7.0/24".parse().unwrap()),
                    },
                    interface: None,
                    routes: 2,
                    label: None,
                },
                NextHopReport {
                    to: "198.51.100.9".parse::<std::net::IpAddr>().unwrap().into(),
                    resolution: Resolution::Unresolved,
                    interface: None,
                    routes: 3,
                    label: None,
                },
            ],
            kernel_routes: Some(12),
        };
        let r = render_next_hops(&report);
        let row = |a: &str, s: &str, g: &str, i: &str, t: &str, n: usize| {
            format!("{a:<39} {s:<10} {g:<39} {i:<15} {t:<43} {n:>8}")
        };
        assert_eq!(
            r.lines,
            [
                format!(
                    "{:<39} {:<10} {:<39} {:<15} {:<43} {:>8}",
                    "next-hop", "state", "gateway", "interface", "through", "routes"
                ),
                row(
                    "10.255.7.30",
                    "resolved",
                    "10.99.7.1",
                    "v12b",
                    "10.255.7.30/32",
                    1
                ),
                row("10.99.7.1", "resolved", "10.99.7.1", "5", "10.99.7.0/24", 2),
                row("198.51.100.9", "unresolved", "-", "-", "-", 3),
                "kernel routes 12".to_owned(),
            ]
        );
        assert_eq!(
            r.json,
            concat!(
                r#"{"kernel_routes":12,"next_hops":["#,
                r#"{"next_hop":"10.255.7.30","resolved":true,"gateway":"10.99.7.1","oif":3,"#,
                r#""interface":"v12b","through":"10.255.7.30/32","cost":0,"routes":1},"#,
                r#"{"next_hop":"10.99.7.1","resolved":true,"gateway":"10.99.7.1","oif":5,"#,
                r#""interface":null,"through":"10.99.7.0/24","cost":0,"routes":2},"#,
                r#"{"next_hop":"198.51.100.9","resolved":false,"gateway":null,"oif":null,"#,
                r#""interface":null,"through":null,"cost":0,"routes":3}]}"#
            )
        );
        // Without a kernel table, which bgpfcd always has, nothing to list
        // but that.
        let r = render_next_hops(&NextHopsReport {
            next_hops: Vec::new(),
            kernel_routes: None,
        });
        assert_eq!(
            r.lines[1..],
            ["no kernel table: every next hop resolves to itself"]
        );
        assert_eq!(r.json, r#"{"kernel_routes":null,"next_hops":[]}"#);
    }

    /// `show nexthops` says `onlink` of a gateway on its interface's link
    /// that no route covers, in text and JSON.
    #[test]
    fn an_onlink_gateway_says_so() {
        use bgpfc_rib::nexthop::{Hop, NextHopReport};
        let report = NextHopsReport {
            next_hops: vec![NextHopReport {
                to: "10.255.0.30".parse::<std::net::IpAddr>().unwrap().into(),
                resolution: Resolution::Resolved {
                    cost: 0,
                    hop: Hop {
                        gateway: "192.168.77.1".parse().unwrap(),
                        oif: Some(3),
                        onlink: true,
                        encap: bgpfc_wire::encap::Encap::None,
                        source: None,
                        metric: None,
                    },
                    through: Some("10.255.0.30/32".parse().unwrap()),
                },
                interface: Some("v12b".to_owned()),
                routes: 4,
                label: None,
            }],
            kernel_routes: Some(1),
        };
        let r = render_next_hops(&report);
        assert_eq!(
            r.lines[1],
            format!(
                "{:<39} {:<10} {:<39} {:<15} {:<43} {:>8}",
                "10.255.0.30", "resolved", "192.168.77.1 onlink", "v12b", "10.255.0.30/32", 4
            )
        );
        assert_eq!(
            r.json,
            concat!(
                r#"{"kernel_routes":1,"next_hops":["#,
                r#"{"next_hop":"10.255.0.30","resolved":true,"gateway":"192.168.77.1","oif":3,"#,
                r#""interface":"v12b","through":"10.255.0.30/32","cost":0,"routes":4,"onlink":true}]}"#
            )
        );
    }

    /// RFC 4271 §6.3 a): a next hop that is this host's own.
    #[test]
    fn an_address_of_ours_says_so() {
        use bgpfc_rib::nexthop::NextHopReport;
        let r = render_next_hops(&NextHopsReport {
            next_hops: vec![NextHopReport {
                to: "10.0.7.7".parse::<std::net::IpAddr>().unwrap().into(),
                resolution: Resolution::Ours,
                interface: None,
                routes: 2,
                label: None,
            }],
            kernel_routes: Some(1),
        });
        let columns: Vec<&str> = r.lines[1].split_whitespace().collect();
        assert_eq!(columns, ["10.0.7.7", "ours", "-", "-", "-", "2"]);
        let json = r#""resolved":false,"gateway":null,"oif":null,"interface":null,"through":null,"cost":0,"routes":2,"ours":true}"#;
        assert!(r.json.contains(json), "{}", r.json);
    }

    /// RFC 4271 §9.1.2: a route whose next hop does not resolve is listed
    /// held, marked `!`, and says so; the JSON names the reason
    /// `next-hop`.
    #[test]
    fn routes_held_for_their_next_hop_say_it_is_unresolvable() {
        let mut held = route("192.0.2.0/24", "198.51.100.9", &[64_496], None, None);
        held.held = Some(Held::NextHop);
        let r = render_routes(&[held]);
        assert_eq!(
            r.lines[1],
            format!(
                "{:<44} {:<40} {:<8} {:>5} {:>7} {:<9} 64496 via 198.51.100.9 \
                 next hop unresolvable",
                "!192.0.2.0/24", "198.51.100.9", "igp", "-", "-", "disabled"
            )
        );
        assert!(r.json.contains(r#""best":false,"#), "{}", r.json);
        assert!(r.json.contains(r#""held":"next-hop","#), "{}", r.json);
    }

    #[test]
    fn parses_next_hops_commands() {
        assert_eq!(
            Command::parse(&words("show memory")),
            Ok(Command::ShowMemory)
        );
        assert_eq!(
            Command::parse(&words("show nexthops")),
            Ok(Command::ShowNextHops)
        );
        assert!(Command::parse(&words("show nexthops all")).is_err());
        assert!(!Command::ShowNextHops.is_write());
        let get = |path: &str| {
            http::Request::read_from(&mut format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes())
                .unwrap()
        };
        assert_eq!(
            Command::from_http(&get("/v1/memory")),
            Ok(Command::ShowMemory)
        );
        assert_eq!(
            Command::from_http(&get("/v1/nexthops")),
            Ok(Command::ShowNextHops)
        );
    }

    /// A route to `prefix` from `peer` along `path`, not the best, and
    /// not validated.
    fn route(
        prefix: &str,
        peer: &str,
        path: &[u32],
        local_pref: Option<u32>,
        med: Option<u32>,
    ) -> RouteReport {
        use bgpfc_wire::as_path::AsPath;
        use bgpfc_wire::attribute::Origin;
        use bgpfc_wire::community::Community;
        use bgpfc_wire::mp::NextHop;
        let peer: std::net::Ipv4Addr = peer.parse().unwrap();
        let path: Vec<Asn> = path.iter().map(|&a| Asn(a)).collect();
        let attrs: Arc<bgpfc_rib::AttrSet> = Arc::from(bgpfc_rib::PathAttrs {
            signed: None,
            partial: bgpfc_wire::attribute::Partial::NONE,
            extra: None,
            nlri_rest: Box::default(),
            aigp: None,
            marks: bgpfc_rib::Marks::default(),
            origin: Origin::Igp,
            as_path: AsPath::sequence(&path),
            next_hop: NextHop::Ipv4(peer),
            med,
            local_pref,
            atomic_aggregate: false,
            aggregator: None,
            communities: vec![Community(0xFBFF_0064)].into(),
            ext_communities: Box::default(),
            large_communities: Box::default(),
            unknown: Box::default(),
            otc: None,
            reflection: None,
        });
        RouteReport {
            name: None,
            prefix: prefix.parse().unwrap(),
            peer: IpAddr::V4(peer),
            used: Arc::clone(&attrs),
            attrs,
            path_id: None,
            kernel: None,
            changed: None,
            best: false,
            multipath: false,
            stale: false,
            rov: RovState::Disabled,
            rov_set: None,
            aspa: AspaState::Disabled,
            held: None,
        }
    }

    /// The report of one neighbor alone.
    fn only(report: &PeerReport) -> Reports {
        Reports {
            all: vec![report.clone()],
            silent: Vec::new(),
        }
    }

    #[test]
    fn a_neighbor_that_does_not_answer_is_listed() {
        let addr = "192.0.2.9".parse().unwrap();
        let reports = Reports {
            all: Vec::new(),
            silent: vec![addr],
        };
        let r = render_neighbors(&reports, &[], &RestartReport::default());
        assert_eq!(r.json, r#"[{"address":"192.0.2.9","state":"busy"}]"#);
    }

    /// A neighbor up with Enhanced Route Refresh negotiated, and its report.
    fn enhanced_neighbor(route_refresh: bgpfc_fsm::RouteRefresh, addr: IpAddr) -> PeerReport {
        use bgpfc_wire::types::{AddressFamily, Asn, HoldTime, RouterId};
        let v4 = AddressFamily::IPV4_UNICAST;
        PeerReport {
            timers: [None; 4],
            send_hold_time: None,
            unsent: 0,
            opens: None,
            local_as: Asn(65_000),
            addr,
            remote_as: Asn(65_001),
            state: bgpfc_fsm::State::Established,
            since: Duration::from_secs(5),
            session: Some(bgpfc_fsm::Session {
                signed_send: bgpfc_wire::bgpsec::SignedFamilies::NONE,
                signed_receive: bgpfc_wire::bgpsec::SignedFamilies::NONE,
                filters_send: Vec::new(),
                filters_receive: Vec::new(),
                peer_as: Asn(65_001),
                peer_router_id: RouterId::new(2).unwrap(),
                peer: bgpfc_wire::update::PeerKind::External,
                hold_time: HoldTime::new(90).unwrap(),
                keepalive_time: Duration::from_secs(30),
                four_octet_as: true,
                extended_messages: false,
                route_refresh,
                families: vec![v4],
                receive_families: vec![v4],
                extended_next_hop_receive: Vec::new(),
                extended_next_hop_send: Vec::new(),
                add_path_receive: Vec::new(),
                add_path_send: Vec::new(),
                role: None,
                restart: None,
                peer_capabilities: Vec::new(),
            }),
            updates_in: 0,
            malformed: crate::malformed::MalformedReport::default(),
            updates_out: 0,
            admin_down: false,
            restart_limit_reached: false,
            restart_time: None,
            reflector: None,
            range: None,
            ttl: None,
            min_ttl: None,
            auth: None,
            bfd: None,
            drain: crate::drain::Drain::Off,
            local_addr: None,
            last_error: None,
            ended: None,
            message: None,
        }
    }

    #[test]
    fn neighbor_detail_shows_whether_enhanced_route_refresh_is_in_use() {
        let addr: IpAddr = "192.0.2.2".parse().unwrap();
        // RFC 7313 §3.1: both sides advertised the capability.
        let report = enhanced_neighbor(bgpfc_fsm::RouteRefresh::Enhanced, addr);
        let r = render_neighbor(&report, &[], &RestartReport::default());
        assert!(
            r.lines
                .iter()
                .any(|l| l.contains("route-refresh=true enhanced-route-refresh=true")),
            "{:?}",
            r.lines
        );
        assert!(
            r.json
                .contains(r#""route_refresh":true,"enhanced_route_refresh":true"#),
            "{}",
            r.json
        );
        // No refresh under way: no line, an empty list.
        assert!(
            !r.lines
                .iter()
                .any(|l| l.contains("route refresh under way"))
        );
        assert!(r.json.contains(r#""refreshing":[]"#), "{}", r.json);
        // Only the neighbor that advertised plain Route Refresh.
        let plain = enhanced_neighbor(bgpfc_fsm::RouteRefresh::Supported, addr);
        let r = render_neighbor(&plain, &[], &RestartReport::default());
        assert!(
            r.json
                .contains(r#""route_refresh":true,"enhanced_route_refresh":false"#)
        );
        assert!(
            r.lines
                .iter()
                .any(|l| l.contains("enhanced-route-refresh=false"))
        );
    }

    #[test]
    fn neighbor_detail_shows_a_refresh_under_way() {
        use crate::messages::RefreshingReport;
        let v4 = bgpfc_wire::types::AddressFamily::IPV4_UNICAST;
        let addr: IpAddr = "192.0.2.2".parse().unwrap();
        let report = enhanced_neighbor(bgpfc_fsm::RouteRefresh::Enhanced, addr);
        // RFC 7313 §4: one begun and not ended, with the routes still stale
        // and the time left for its EoRR; another neighbor's does not show
        // here.
        let refreshing = |addr: IpAddr, left: Option<u64>| RefreshingReport {
            refresh: bgpfc_rib::RefreshReport {
                addr,
                family: v4,
                stale_in: left.map(Duration::from_secs),
            },
            routes: 12,
        };
        let restart = RestartReport {
            refreshing: vec![
                refreshing(addr, Some(340)),
                refreshing("192.0.2.9".parse().unwrap(), Some(1)),
            ],
            ..RestartReport::default()
        };
        let r = render_neighbor(&report, &[], &restart);
        assert!(
            r.lines.contains(
                &"  route refresh under way for ipv4-unicast: 12 stale routes, stale timer 340s"
                    .to_owned()
            ),
            "{:?}",
            r.lines
        );
        assert_eq!(
            r.lines.iter().filter(|l| l.contains("under way")).count(),
            1
        );
        assert!(
            r.json.contains(
                r#""refreshing":[{"family":"ipv4-unicast","stale_routes":12,"stale_timer_seconds":340}]"#
            ),
            "{}",
            r.json
        );
        // A refresh that marked nothing has no timer.
        let idle = RestartReport {
            refreshing: vec![refreshing(addr, None)],
            ..RestartReport::default()
        };
        let r = render_neighbor(&report, &[], &idle);
        assert!(
            r.lines.contains(
                &"  route refresh under way for ipv4-unicast: 12 stale routes".to_owned()
            ),
            "{:?}",
            r.lines
        );
        assert!(
            r.json.contains(r#""stale_timer_seconds":null"#),
            "{}",
            r.json
        );
    }

    #[test]
    fn neighbor_detail_shows_the_roles() {
        use bgpfc_wire::capability::Capability;
        use bgpfc_wire::role::Role;
        use bgpfc_wire::types::{AddressFamily, Asn, HoldTime, RouterId};
        let session = bgpfc_fsm::Session {
            signed_send: bgpfc_wire::bgpsec::SignedFamilies::NONE,
            signed_receive: bgpfc_wire::bgpsec::SignedFamilies::NONE,
            filters_send: Vec::new(),
            filters_receive: Vec::new(),
            peer_as: Asn(65_001),
            peer_router_id: RouterId::new(2).unwrap(),
            peer: bgpfc_wire::update::PeerKind::External,
            hold_time: HoldTime::new(90).unwrap(),
            keepalive_time: Duration::from_secs(30),
            four_octet_as: true,
            extended_messages: false,
            route_refresh: bgpfc_fsm::RouteRefresh::Supported,
            families: vec![AddressFamily::IPV4_UNICAST],
            receive_families: vec![AddressFamily::IPV4_UNICAST],
            extended_next_hop_receive: Vec::new(),
            extended_next_hop_send: Vec::new(),
            add_path_receive: Vec::new(),
            add_path_send: Vec::new(),
            role: Some(Role::Customer),
            restart: None,
            peer_capabilities: vec![Capability::Role(Role::Provider)],
        };
        let mut report = PeerReport {
            timers: [None; 4],
            send_hold_time: None,
            unsent: 0,
            opens: None,
            local_as: Asn(65_000),
            addr: "192.0.2.2".parse().unwrap(),
            remote_as: Asn(65_001),
            state: bgpfc_fsm::State::Established,
            since: Duration::from_secs(5),
            session: Some(session.clone()),
            updates_in: 0,
            malformed: crate::malformed::MalformedReport::default(),
            updates_out: 0,
            admin_down: false,
            restart_limit_reached: false,
            ttl: None,
            min_ttl: None,
            auth: None,
            bfd: None,
            drain: crate::drain::Drain::Off,
            local_addr: None,
            last_error: None,
            ended: None,
            message: None,
            restart_time: None,
            reflector: None,
            range: None,
        };
        // RFC 9234 §4.1: our Role and the one the neighbor sent.
        let r = render_neighbor(&report, &[], &RestartReport::default());
        assert!(
            r.lines
                .contains(&"  role customer (neighbor sent provider)".to_owned()),
            "{:?}",
            r.lines
        );
        assert!(
            r.json
                .contains(r#""role":{"local":"customer","remote":"provider"}"#),
            "{}",
            r.json
        );
        // A neighbor that sent none (RFC 9234 §4.2 lets the session go on).
        report.session = Some(bgpfc_fsm::Session {
            peer_capabilities: Vec::new(),
            ..session.clone()
        });
        let r = render_neighbor(&report, &[], &RestartReport::default());
        assert!(
            r.lines
                .contains(&"  role customer (neighbor sent none)".to_owned()),
            "{:?}",
            r.lines
        );
        assert!(
            r.json
                .contains(r#""role":{"local":"customer","remote":null}"#),
            "{}",
            r.json
        );
        // No Role of ours: no line, and `null`.
        report.session = Some(bgpfc_fsm::Session {
            role: None,
            ..session
        });
        let r = render_neighbor(&report, &[], &RestartReport::default());
        assert!(!r.lines.iter().any(|l| l.contains("role")));
        assert!(r.json.contains(r#""role":null"#), "{}", r.json);
    }

    #[test]
    fn neighbor_detail_shows_graceful_restart_and_the_stale_routes() {
        use crate::messages::StaleReport;
        use bgpfc_wire::types::{AddressFamily, RestartTime};
        let v4 = AddressFamily::IPV4_UNICAST;
        let v6 = AddressFamily::IPV6_UNICAST;
        let addr: IpAddr = "192.0.2.2".parse().unwrap();
        let session = bgpfc_fsm::Session {
            restart: Some(Box::new(bgpfc_fsm::Restart {
                peer: Some(bgpfc_fsm::PeerRestart {
                    long_lived: Vec::new(),
                    takes_long_lived: false,
                    restart_time: RestartTime::new(90).unwrap(),
                    restarting: false,
                    notification: true,
                    families: vec![(v4, true), (v6, false)],
                }),
            })),
            ..plain_session(&[v4, v6])
        };
        let report = PeerReport {
            timers: [None; 4],
            send_hold_time: None,
            unsent: 0,
            opens: None,
            local_as: Asn(65_000),
            addr,
            remote_as: Asn(65_001),
            state: bgpfc_fsm::State::Established,
            since: Duration::from_secs(5),
            session: Some(session),
            updates_in: 0,
            malformed: crate::malformed::MalformedReport::default(),
            updates_out: 0,
            admin_down: false,
            restart_limit_reached: false,
            restart_time: Some(RestartTime::new(120).unwrap()),
            reflector: None,
            range: None,
            ttl: None,
            min_ttl: None,
            auth: None,
            bfd: None,
            drain: crate::drain::Drain::Off,
            local_addr: None,
            last_error: None,
            ended: None,
            message: None,
        };
        let stale = RestartReport {
            refreshing: Vec::new(),
            deferred: Vec::new(),
            stale: vec![StaleReport {
                peer: bgpfc_rib::StalePeer {
                    long_lived: vec![(AddressFamily::IPV4_UNICAST, Duration::from_secs(86_390))],
                    addr,
                    down: false,
                    pending: vec![v4],
                    restart_in: None,
                    stale_in: Some(Duration::from_secs(340)),
                },
                routes: vec![(v4, 12)],
            }],
        };
        // RFC 4724 §3: what we advertise and what the neighbor did, with
        // the Forwarding State bit per family; §4.2: the stale routes, the
        // families still awaiting an End-of-RIB and the timer.
        let r = render_neighbor(&report, &[], &stale);
        for line in [
            "  graceful-restart restart-time 120s, advertised with the Graceful Notification bit",
            "  graceful-restart neighbor restart-time 90s notification yes restarting no forwarding ipv4-unicast without ipv6-unicast",
            "  stale routes ipv4-unicast=12; awaiting end-of-rib ipv4-unicast; stale timer 340s; ipv4-unicast long-lived for 86390s",
        ] {
            assert!(r.lines.contains(&line.to_owned()), "{line}\n{:?}", r.lines);
        }
        assert!(
            r.json.contains(concat!(
                r#""graceful_restart":{"restart_time":120,"neighbor":{"restart_time":90,"#,
                r#""restarting":false,"notification":true,"families":[{"family":"ipv4-unicast","#,
                r#""forwarding":true},{"family":"ipv6-unicast","forwarding":false}]},"#,
                r#""stale":{"session_down":false,"restart_timer_seconds":null,"#,
                r#""stale_timer_seconds":340,"long_lived":[{"family":"ipv4-unicast","seconds":86390}],"awaiting_end_of_rib":["ipv4-unicast"],"#,
                r#""routes":[{"family":"ipv4-unicast","routes":12}]}}"#
            )),
            "{}",
            r.json
        );
    }

    #[test]
    fn neighbor_detail_of_a_neighbor_that_is_down_shows_only_the_stale_routes() {
        use crate::messages::StaleReport;
        use bgpfc_wire::types::{AddressFamily, Asn, RestartTime};
        let v4 = AddressFamily::IPV4_UNICAST;
        let v6 = AddressFamily::IPV6_UNICAST;
        let addr: IpAddr = "192.0.2.2".parse().unwrap();
        let mut report = PeerReport {
            timers: [None; 4],
            send_hold_time: None,
            unsent: 0,
            opens: None,
            local_as: Asn(65_000),
            addr,
            remote_as: Asn(65_001),
            state: bgpfc_fsm::State::Active,
            since: Duration::from_secs(5),
            session: None,
            updates_in: 0,
            malformed: crate::malformed::MalformedReport::default(),
            updates_out: 0,
            admin_down: false,
            restart_limit_reached: false,
            restart_time: Some(RestartTime::new(120).unwrap()),
            reflector: None,
            range: None,
            ttl: None,
            min_ttl: None,
            auth: None,
            bfd: None,
            drain: crate::drain::Drain::Off,
            local_addr: None,
            last_error: None,
            ended: None,
            message: None,
        };
        // A neighbor whose session is down, its routes kept and its timer
        // running; the session is not there to report what it said.
        report.state = bgpfc_fsm::State::Active;
        let down = RestartReport {
            refreshing: Vec::new(),
            deferred: Vec::new(),
            stale: vec![StaleReport {
                peer: bgpfc_rib::StalePeer {
                    long_lived: Vec::new(),
                    addr,
                    down: true,
                    pending: vec![v4, v6],
                    restart_in: Some(Duration::from_secs(98)),
                    stale_in: None,
                },
                routes: vec![(v4, 12), (v6, 3)],
            }],
        };
        let r = render_neighbor(&report, &[], &down);
        assert!(
            r.lines.contains(
                &"  stale routes ipv4-unicast=12,ipv6-unicast=3; awaiting end-of-rib \
                   ipv4-unicast,ipv6-unicast; session due back in 98s"
                    .to_owned()
            ),
            "{:?}",
            r.lines
        );
        assert!(
            !r.lines
                .iter()
                .any(|l| l.contains("graceful-restart neighbor"))
        );
        assert!(
            r.json.contains(
                r#""session_down":true,"restart_timer_seconds":98,"stale_timer_seconds":null"#
            ),
            "{}",
            r.json
        );
        // Without `graceful-restart yes` there is nothing to show.
        report.restart_time = None;
        let r = render_neighbor(&report, &[], &down);
        assert!(
            !r.lines
                .iter()
                .any(|l| l.contains("graceful") || l.contains("stale"))
        );
        assert!(r.json.contains(r#""graceful_restart":null"#), "{}", r.json);
    }

    #[test]
    fn a_reflected_route_shows_its_originator_and_clusters() {
        // RFC 4456 §8; a CLUSTER_LIST can come alone, and an ORIGINATOR_ID
        // is alone on what a reflector's client sent it.
        use bgpfc_wire::types::{ClusterId, RouterId};
        let originator = RouterId::new(0x0a00_0001);
        let clusters: Box<[ClusterId]> = Box::new([ClusterId(0x0a00_0009), ClusterId(8)]);
        for (originator, clusters, line, json) in [
            (
                originator,
                clusters.clone(),
                " originator 10.0.0.1 clusters 10.0.0.9,0.0.0.8",
                r#""originator_id":"10.0.0.1","cluster_list":["10.0.0.9","0.0.0.8"]}"#,
            ),
            (
                originator,
                Box::default(),
                " originator 10.0.0.1",
                r#""originator_id":"10.0.0.1","cluster_list":[]}"#,
            ),
            (
                None,
                clusters,
                " clusters 10.0.0.9,0.0.0.8",
                r#""originator_id":null,"cluster_list":["10.0.0.9","0.0.0.8"]}"#,
            ),
        ] {
            let mut r = route("192.0.2.0/24", "198.51.100.1", &[64_511], None, None);
            let mut a = r.attrs.unpack();
            a.reflection = Some(Box::new(bgpfc_rib::Reflection {
                originator,
                clusters,
                from: None,
            }));
            r.attrs = a.pack();
            let text = route_line(&r);
            assert!(text.ends_with(&format!("198.51.100.1{line}")), "{text}");
            let mut j = Json::new();
            route_json(&mut j, &r);
            let text = j.finish();
            assert!(text.ends_with(json), "{text}");
        }
    }

    #[test]
    fn routes_show_the_only_to_customer_attribute() {
        use bgpfc_wire::types::Asn;
        let mut with = route("192.0.2.0/24", "198.51.100.1", &[64_511], Some(100), None);
        let mut marked = with.attrs.unpack();
        marked.otc = Some(Asn(64_511));
        with.attrs = marked.pack();
        let without = route(
            "198.51.100.0/24",
            "198.51.100.1",
            &[64_511],
            Some(100),
            None,
        );
        let r = render_routes(&[with, without]);
        assert!(
            r.lines[1].ends_with("64511 via 198.51.100.1 otc 64511"),
            "{}",
            r.lines[1]
        );
        assert!(
            r.lines[2].ends_with("64511 via 198.51.100.1"),
            "{}",
            r.lines[2]
        );
        assert!(
            r.json
                .contains(r#""med":null,"otc":64511,"aigp":null,"peer""#),
            "{}",
            r.json
        );
        assert!(
            r.json
                .contains(r#""med":null,"otc":null,"aigp":null,"peer""#),
            "{}",
            r.json
        );
    }

    #[test]
    fn a_path_with_an_identifier_and_the_attribute_shows_both() {
        // RFC 7911 §3 and RFC 9234 §5 together, in the order docs/control.md
        // gives: the identifier after the neighbor, then the attribute.
        use bgpfc_wire::types::{Asn, PathId};
        let mut r = route("192.0.2.0/24", "198.51.100.1", &[64_511], Some(100), None);
        r.path_id = Some(PathId(7));
        let mut marked = r.attrs.unpack();
        marked.otc = Some(Asn(64_511));
        r.attrs = marked.pack();
        assert!(
            route_line(&r).ends_with("64511 via 198.51.100.1 id 7 otc 64511"),
            "{}",
            route_line(&r)
        );
        let mut j = Json::new();
        route_json(&mut j, &r);
        let json = j.finish();
        assert!(
            json.contains(r#""otc":64511,"aigp":null,"peer":"198.51.100.1","path_id":7,"best""#),
            "{json}"
        );
    }

    #[test]
    fn routes_render_as_lines_and_json() {
        // Two routes to one destination, from different origin ASes: a
        // VRP for AS 64496 makes one valid and the other invalid. The
        // invalid one stays a candidate (RFC 6811 §2) where nothing acts
        // on its state, as under `enforcement off`.
        let mut best = route(
            "192.0.2.0/24",
            "198.51.100.1",
            &[64_511, 64_496],
            Some(100),
            None,
        );
        best.best = true;
        best.rov = RovState::Valid;
        let mut other = route("192.0.2.0/24", "198.51.100.2", &[64_497], None, Some(50));
        other.rov = RovState::Invalid;
        // RFC 4724 §4.2: a route kept from a session that ended says so.
        other.stale = true;
        let r = render_routes(&[best, other]);
        // Every column starts where its header does; `*` marks the best.
        assert_eq!(
            r.lines,
            [
                format!(
                    "{:<44} {:<40} {:<8} {:>5} {:>7} {:<9} path",
                    "prefix", "next-hop", "origin", "lpref", "med", "rov"
                ),
                format!(
                    "{:<44} {:<40} {:<8} {:>5} {:>7} {:<9} 64511 64496 via 198.51.100.1",
                    "*192.0.2.0/24", "198.51.100.1", "igp", "100", "-", "valid"
                ),
                format!(
                    "{:<44} {:<40} {:<8} {:>5} {:>7} {:<9} 64497 via 198.51.100.2 stale",
                    " 192.0.2.0/24", "198.51.100.2", "igp", "-", "50", "invalid"
                ),
            ]
        );
        // docs/control.md: `local_pref`, `med` and `otc` are numbers, or
        // null; `rov` is the state's name; nothing set or held.
        assert_eq!(
            r.json,
            concat!(
                r#"[{"prefix":"192.0.2.0/24","next_hop":"198.51.100.1","origin":"igp","#,
                r#""local_pref":100,"med":null,"otc":null,"aigp":null,"peer":"198.51.100.1","best":true,"multipath":false,"#,
                r#""rov":"valid","rov_set":null,"aspa":"disabled","held":null,"stale":false,"as_path":[64511,64496],"#,
                r#""communities":["64511:100"],"ext_communities":[],"large_communities":[],"originator_id":null,"cluster_list":[]},"#,
                r#"{"prefix":"192.0.2.0/24","next_hop":"198.51.100.2","origin":"igp","#,
                r#""local_pref":null,"med":50,"otc":null,"aigp":null,"peer":"198.51.100.2","best":false,"multipath":false,"#,
                r#""rov":"invalid","rov_set":null,"aspa":"disabled","held":null,"stale":true,"as_path":[64497],"#,
                r#""communities":["64511:100"],"ext_communities":[],"large_communities":[],"originator_id":null,"cluster_list":[]}]"#
            )
        );
        // Every state, by its name, both ways.
        for rov in RovState::ALL {
            let mut r = route("2001:db8::/32", "198.51.100.1", &[], None, None);
            r.rov = rov;
            let out = render_routes(&[r]);
            assert!(
                out.lines[1].contains(&format!(" {:<9} - via ", rov.as_str())),
                "{:?}",
                out.lines
            );
            assert!(
                out.json.contains(&format!(r#""rov":"{rov}""#)),
                "{}",
                out.json
            );
        }
    }

    #[test]
    fn routes_render_held_routes_and_overrides() {
        // RFC 6811 §2: the routes the Adj-RIB-In holds for their state are
        // listed after the candidates, marked `!` with the reason; §3: a
        // state import policy set is shown after the looked-up one.
        let mut best = route("192.0.2.0/24", "198.51.100.1", &[64_496], None, None);
        best.best = true;
        best.rov = RovState::Invalid;
        best.rov_set = Some(RovState::Valid);
        let mut dropped = route("192.0.2.0/24", "198.51.100.2", &[64_497], None, None);
        dropped.rov = RovState::Invalid;
        dropped.held = Some(Held::Enforcement);
        let mut rejected = route("192.0.2.0/24", "198.51.100.3", &[64_498], None, None);
        rejected.rov = RovState::NotFound;
        rejected.held = Some(Held::Policy);
        let r = render_routes(&[best, dropped, rejected]);
        assert_eq!(
            r.lines[1..],
            [
                format!(
                    "{:<44} {:<40} {:<8} {:>5} {:>7} {:<9} 64496 via 198.51.100.1",
                    "*192.0.2.0/24", "198.51.100.1", "igp", "-", "-", "invalid>valid"
                ),
                format!(
                    "{:<44} {:<40} {:<8} {:>5} {:>7} {:<9} 64497 via 198.51.100.2 \
                     held by enforcement",
                    "!192.0.2.0/24", "198.51.100.2", "igp", "-", "-", "invalid"
                ),
                format!(
                    "{:<44} {:<40} {:<8} {:>5} {:>7} {:<9} 64498 via 198.51.100.3 \
                     held by policy",
                    "!192.0.2.0/24", "198.51.100.3", "igp", "-", "-", "not-found"
                ),
            ]
        );
        assert_eq!(
            r.json,
            concat!(
                r#"[{"prefix":"192.0.2.0/24","next_hop":"198.51.100.1","origin":"igp","#,
                r#""local_pref":null,"med":null,"otc":null,"aigp":null,"peer":"198.51.100.1","best":true,"multipath":false,"#,
                r#""rov":"invalid","rov_set":"valid","aspa":"disabled","held":null,"stale":false,"as_path":[64496],"#,
                r#""communities":["64511:100"],"ext_communities":[],"large_communities":[],"originator_id":null,"cluster_list":[]},"#,
                r#"{"prefix":"192.0.2.0/24","next_hop":"198.51.100.2","origin":"igp","#,
                r#""local_pref":null,"med":null,"otc":null,"aigp":null,"peer":"198.51.100.2","best":false,"multipath":false,"#,
                r#""rov":"invalid","rov_set":null,"aspa":"disabled","held":"enforcement","stale":false,"as_path":[64497],"#,
                r#""communities":["64511:100"],"ext_communities":[],"large_communities":[],"originator_id":null,"cluster_list":[]},"#,
                r#"{"prefix":"192.0.2.0/24","next_hop":"198.51.100.3","origin":"igp","#,
                r#""local_pref":null,"med":null,"otc":null,"aigp":null,"peer":"198.51.100.3","best":false,"multipath":false,"#,
                r#""rov":"not-found","rov_set":null,"aspa":"disabled","held":"policy","stale":false,"as_path":[64498],"#,
                r#""communities":["64511:100"],"ext_communities":[],"large_communities":[],"originator_id":null,"cluster_list":[]}]"#
            )
        );
        // RFC 4724 §4.2 and RFC 6811 §5 together: a stale route can be held
        // too, and says both, in the order docs/control.md gives.
        let mut both = route("192.0.2.0/24", "198.51.100.2", &[64_497], None, None);
        both.held = Some(Held::NextHop);
        both.stale = true;
        let r = render_routes(&[both]);
        assert!(
            r.lines[1].ends_with("via 198.51.100.2 next hop unresolvable stale"),
            "{}",
            r.lines[1]
        );
        assert!(
            r.json.contains(r#""held":"next-hop","stale":true"#),
            "{}",
            r.json
        );
        // The same lines in a listing of the held routes of a family.
        let mut held = route("2001:db8::/32", "198.51.100.2", &[64_497], None, None);
        held.rov = RovState::Invalid;
        held.held = Some(Held::Enforcement);
        let listing = Listing::Routes(Pages::starting(vec![held.clone()], no_more, |r| r.prefix));
        let mut text = Vec::new();
        let mut lines = proto::Lines::begin(&mut text).unwrap();
        listing.write_lines(&mut lines).unwrap();
        let text = String::from_utf8(text).unwrap();
        assert_eq!(text.lines().nth(2), Some(route_line(&held).as_str()));
        assert!(route_line(&held).starts_with("!2001:db8::/32 "));
    }

    #[test]
    fn neighbor_detail_counts_held_routes() {
        // The summary table keeps its columns; the JSON of every neighbor
        // has the held routes, in all and per family.
        let addr: IpAddr = "192.0.2.2".parse().unwrap();
        let v4 = AddressFamily::IPV4_UNICAST;
        let info = bgpfc_rib::PeerInfo {
            damping: None,
            filters: Vec::new(),
            options: bgpfc_rib::SessionOptions::default(),
            addr,
            local_addr: "192.0.2.1".parse().unwrap(),
            remote_as: Asn(65_001),
            router_id: RouterId::new(2).unwrap(),
            kind: bgpfc_wire::update::PeerKind::External,
            families: vec![v4],
            receive_families: vec![v4],
            four_octet_as: true,
            extended_messages: false,
            route_refresh: true,
            extended_next_hop: Vec::new(),
            advertisement_interval: Duration::ZERO,
            prefix_limits: Vec::new(),
            add_path_receive: Vec::new(),
            add_path_send: Vec::new(),
            role: None,
            restart: None,
            enhanced_refresh: None,
            reflector: None,
        };
        let stats = bgpfc_rib::PeerStats {
            chosen: Vec::new(),
            filters: Vec::new(),
            received: vec![(v4, 7)],
            held: vec![(v4, 3)],
            advertised: vec![(v4, 1)],
            input: bgpfc_rib::InputCounters::default(),
            over: Vec::new(),
        };
        let report = PeerReport {
            timers: [None; 4],
            send_hold_time: None,
            unsent: 0,
            opens: None,
            local_as: Asn(65_000),
            addr,
            remote_as: Asn(65_001),
            state: bgpfc_fsm::State::Established,
            since: Duration::from_secs(5),
            local_addr: None,
            ttl: None,
            min_ttl: None,
            auth: None,
            bfd: None,
            drain: crate::drain::Drain::Off,
            last_error: None,
            ended: None,
            message: None,
            session: None,
            updates_in: 0,
            malformed: crate::malformed::MalformedReport::default(),
            updates_out: 0,
            admin_down: false,
            restart_limit_reached: false,
            restart_time: None,
            reflector: None,
            range: None,
        };
        let all = [(info, stats)];
        let r = render_neighbors(&only(&report), &all, &RestartReport::default());
        assert!(
            r.json.contains(concat!(
                r#""received":7,"held":3,"advertised":1,"prefixes":["#,
                r#"{"family":"ipv4-unicast","received":7,"held":3,"advertised":1,"limit":null,"#,
                r#""limit_received":null,"limit_out":null,"over_limit":false,"over_limit_out":false}]"#
            )),
            "{}",
            r.json
        );
        let r = render_neighbor(&report, &all, &RestartReport::default());
        assert!(
            r.lines
                .contains(&"    ipv4-unicast received 7 held 3 advertised 1".to_owned()),
            "{:?}",
            r.lines
        );
        // Not in the RIB: nothing held.
        let r = render_neighbor(&report, &[], &RestartReport::default());
        assert!(
            r.lines
                .contains(&"  routes received 0 held 0 advertised 0".to_owned()),
            "{:?}",
            r.lines
        );
        assert!(
            r.json.contains(r#""received":0,"held":0,"advertised":0"#),
            "{}",
            r.json
        );
    }

    #[test]
    fn parses_held_and_transitions_commands() {
        let p = |s: &str| -> Prefix { s.parse().unwrap() };
        let routes = |family, prefix: Option<&str>, which| Command::ShowRoutes {
            family,
            prefix: prefix.map(p),
            which,
        };
        let v4 = AddressFamily::IPV4_UNICAST;
        let v6 = AddressFamily::IPV6_UNICAST;
        for (text, expected) in [
            ("show routes held", routes(v4, None, Which::Held)),
            ("show routes ipv6 held", routes(v6, None, Which::Held)),
            ("show routes held ipv6", routes(v6, None, Which::Held)),
            (
                "show routes 192.0.2.0/24 held",
                routes(v4, Some("192.0.2.0/24"), Which::Held),
            ),
            (
                "show routes 2001:db8::/32",
                routes(v6, Some("2001:db8::/32"), Which::Used),
            ),
            (
                "show routes ipv6 refused-to 192.0.2.7",
                routes(v6, None, Which::Refused("192.0.2.7".parse().unwrap())),
            ),
        ] {
            assert_eq!(Command::parse(&words(text)), Ok(expected), "{text}");
        }
        let err = Command::parse(&words("show routes hold")).unwrap_err();
        assert!(
            err.contains("a family, held, refused-to or a prefix"),
            "{err}"
        );
        for bad in [
            "refused-to",
            "refused-to 192.0.2.0/24 x",
            "refused-to 192.0.2.7 10.0.0.0/8",
        ] {
            assert!(Command::parse(&words(&format!("show routes {bad}"))).is_err());
        }
        assert!(!routes(v4, None, Which::Held).is_write());
        let get = |path: &str| {
            http::Request::read_from(&mut format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes())
                .unwrap()
        };
        assert_eq!(
            Command::parse(&words("show rpki transitions")),
            Ok(Command::ShowRpkiTransitions)
        );
        for bad in ["show rpki transitions all", "show rpki transition"] {
            assert!(Command::parse(&words(bad)).is_err(), "{bad}");
        }
        assert!(!Command::ShowRpkiTransitions.is_write());
        for (path, expected) in [
            ("/v1/rpki/transitions", Command::ShowRpkiTransitions),
            ("/v1/routes?held=1", routes(v4, None, Which::Held)),
            (
                "/v1/routes?refused_to=2001:db8::7",
                routes(v4, None, Which::Refused("2001:db8::7".parse().unwrap())),
            ),
            (
                "/v1/routes?family=ipv6&held=yes",
                routes(v6, None, Which::Held),
            ),
            (
                "/v1/routes?family=ipv4&held=0",
                routes(v4, None, Which::Used),
            ),
            (
                "/v1/routes?prefix=192.0.2.0/24&held=true",
                routes(v4, Some("192.0.2.0/24"), Which::Held),
            ),
        ] {
            assert_eq!(Command::from_http(&get(path)), Ok(expected), "{path}");
        }
    }

    #[test]
    fn parses_commands() {
        assert_eq!(
            Command::parse(&words("show neighbors")),
            Ok(Command::ShowNeighbors)
        );
        assert_eq!(
            Command::parse(&words("show neighbor 10.0.0.1")),
            Ok(Command::ShowNeighbor("10.0.0.1".parse().unwrap()))
        );
        assert_eq!(
            Command::parse(&words("show routes ipv6")),
            Ok(Command::ShowRoutes {
                family: AddressFamily::IPV6_UNICAST,
                prefix: None,
                which: Which::Used,
            })
        );
        assert_eq!(
            Command::parse(&words("show routes 2001:db8::/32")),
            Ok(Command::ShowRoutes {
                family: AddressFamily::IPV6_UNICAST,
                prefix: Some("2001:db8::/32".parse().unwrap()),
                which: Which::Used,
            })
        );
        assert_eq!(
            Command::parse(&words("clear neighbor 10.0.0.1 soft")),
            Ok(Command::ClearNeighbor {
                addr: "10.0.0.1".parse().unwrap(),
                clear: Clear::Soft,
                message: None
            })
        );
        // RFC 8538 §3: a Hard Reset, with or without a communication in it.
        assert_eq!(
            Command::parse(&words("clear neighbor 10.0.0.1 hard-reset")),
            Ok(Command::ClearNeighbor {
                addr: "10.0.0.1".parse().unwrap(),
                clear: Clear::Hard,
                message: None
            })
        );
        assert_eq!(
            Command::parse(&[
                "clear".into(),
                "neighbor".into(),
                "10.0.0.1".into(),
                "hard-reset".into(),
                "bye".into()
            ]),
            Ok(Command::ClearNeighbor {
                addr: "10.0.0.1".parse().unwrap(),
                clear: Clear::Hard,
                message: Some("bye".into())
            })
        );
        let m = Command::parse(&[
            "clear".into(),
            "neighbor".into(),
            "10.0.0.1".into(),
            "bye now".into(),
        ])
        .unwrap();
        assert_eq!(
            m,
            Command::ClearNeighbor {
                addr: "10.0.0.1".parse().unwrap(),
                clear: Clear::Session,
                message: Some("bye now".into())
            }
        );
        assert!(m.is_write());
        assert!(!Command::ShowFib.is_write());
        assert_eq!(
            Command::parse(&words("fib mode install")),
            Ok(Command::FibMode(Mode::Install))
        );
        assert_eq!(Command::parse(&words("reload")), Ok(Command::Reload));
        for bad in [
            "show",
            "show neighbor nope",
            "show routes ipv7",
            "clear neighbor 10.0.0.1 soft msg",
            "clear neighbor 10.0.0.1 soft hard-reset",
            "clear neighbor 10.0.0.1 a b",
            "fib mode maybe",
        ] {
            assert!(Command::parse(&words(bad)).is_err(), "{bad}");
        }
        let long = vec![
            "clear".into(),
            "neighbor".into(),
            "10.0.0.1".into(),
            "x".repeat(129),
        ];
        assert!(Command::parse(&long).unwrap_err().contains("RFC 9003"));
    }

    #[test]
    fn stats_exists_only_in_profiling_builds() {
        let parsed = Command::parse(&words("stats"));
        #[cfg(feature = "profiling")]
        assert_eq!(parsed, Ok(Command::Stats));
        #[cfg(not(feature = "profiling"))]
        assert!(parsed.is_err());
        // Never over HTTP (docs/PROFILING.md: no network export).
        let req =
            http::Request::read_from(&mut "GET /v1/stats HTTP/1.1\r\n\r\n".as_bytes()).unwrap();
        assert_eq!(Command::from_http(&req).unwrap_err().0, 404);
    }

    #[test]
    fn maps_http_routes() {
        let get = |path: &str| {
            http::Request::read_from(&mut format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes())
                .unwrap()
        };
        let post = |path: &str| {
            http::Request::read_from(&mut format!("POST {path} HTTP/1.1\r\n\r\n").as_bytes())
                .unwrap()
        };
        assert_eq!(
            Command::from_http(&get("/v1/neighbors")),
            Ok(Command::ShowNeighbors)
        );
        assert_eq!(
            Command::from_http(&get("/v1/routes?family=ipv6&prefix=2001:db8::/32")),
            Ok(Command::ShowRoutes {
                family: AddressFamily::IPV6_UNICAST,
                prefix: Some("2001:db8::/32".parse().unwrap()),
                which: Which::Used,
            })
        );
        assert_eq!(
            Command::from_http(&get("/v1/status")),
            Ok(Command::ShowStatus)
        );
        assert_eq!(
            Command::from_http(&get("/v1/convergence")),
            Ok(Command::ShowConvergence)
        );
        assert_eq!(
            Command::parse(&words("show convergence")),
            Ok(Command::ShowConvergence)
        );
        assert_eq!(
            Command::from_http(&post("/v1/fib/mode/dry-run")),
            Ok(Command::FibMode(Mode::DryRun))
        );
        assert_eq!(
            Command::from_http(&post("/v1/neighbors/10.0.0.1/clear?soft=1")),
            Ok(Command::ClearNeighbor {
                addr: "10.0.0.1".parse().unwrap(),
                clear: Clear::Soft,
                message: None
            })
        );
        // RFC 8538 §3: a Hard Reset, with a message inside it.
        assert_eq!(
            Command::from_http(&post("/v1/neighbors/10.0.0.1/clear?hard=1&message=bye")),
            Ok(Command::ClearNeighbor {
                addr: "10.0.0.1".parse().unwrap(),
                clear: Clear::Hard,
                message: Some("bye".into())
            })
        );
        for bad in [
            "/v1/neighbors/10.0.0.1/clear?soft=1&hard=1",
            "/v1/neighbors/10.0.0.1/clear?soft=1&message=bye",
        ] {
            assert_eq!(Command::from_http(&post(bad)).unwrap_err().0, 400, "{bad}");
        }
        assert_eq!(Command::from_http(&get("/v1/nope")).unwrap_err().0, 404);
        assert_eq!(
            Command::from_http(&get("/v1/routes?family=x"))
                .unwrap_err()
                .0,
            400
        );
        assert_eq!(
            Command::from_http(&post("/v1/neighbors/zz/clear"))
                .unwrap_err()
                .0,
            400
        );
        let put =
            http::Request::read_from(&mut "PUT /v1/reload HTTP/1.1\r\n\r\n".as_bytes()).unwrap();
        assert_eq!(Command::from_http(&put).unwrap_err().0, 405);
    }

    fn rpki_block(text: &str) -> bgpfc_config::ast::Rpki {
        bgpfc_config::parse_str("t", &format!("router-id 192.0.2.1; local-as 65000; {text}"))
            .unwrap()
            .rpki
    }

    fn vrp(prefix: &str, max_len: u8, asn: u32) -> Vrp {
        Vrp::new(prefix.parse().unwrap(), max_len, Asn(asn)).unwrap()
    }

    /// A client in sync with the cache of preference 10, `now` being the
    /// moment of the report.
    fn rpki_report(now: Instant, vrps: &[Vrp]) -> RpkiReport {
        use bgpfc_rtr::client::{Cache, Status};
        let set: VrpSet = vrps.iter().copied().collect();
        RpkiReport {
            config: rpki_block(
                "rpki { mode external; cache 127.0.0.1 port 3323;
                 cache rtr.example.net preference 10; }",
            ),
            status: Some(Status {
                keys: Arc::default(),
                cache: Cache {
                    preference: 10,
                    ..Cache::new("rtr.example.net")
                },
                state: bgpfc_rtr::session::State::Idle,
                connected: true,
                version: bgpfc_rtr::Version::V1,
                session_id: Some(4242),
                serial: Some(17),
                synced_at: now.checked_sub(Duration::from_secs(12)),
                last_commit: now.checked_sub(Duration::from_secs(12)),
                refresh_due: Some(now + Duration::from_secs(3_588)),
                expires_at: Some(now + Duration::from_secs(7_188)),
                vrps: Some(Arc::new(set)),
                aspas: None,
                source: Some(Cache {
                    preference: 10,
                    ..Cache::new("rtr.example.net")
                }),
                vrps_ipv4: 2,
                vrps_ipv6: 1,
                failures: 0,
                last_error: Some("rtr cache connection timed out cache=127.0.0.1:3323".to_owned()),
                last_error_at: now.checked_sub(Duration::from_secs(30)),
                running: true,
            }),
            waiting_since: None,
            sidecar: None,
        }
    }

    #[test]
    fn rpki_status_renders_as_lines_and_json() {
        let now = Instant::now();
        let r = render_rpki(&rpki_report(now, &[]), now);
        // RFC 8210 §10: the cache list, the one cache whose VRPs are in
        // use, and the one the client talks to: the same, in sync.
        assert_eq!(
            r.lines,
            [
                "mode external",
                "enforcement drop-invalid",
                "startup accept",
                "aspa off",
                "validation active",
                "cache 127.0.0.1:3323 preference 0",
                "cache rtr.example.net:323 preference 10, in use, current",
                "state idle, connected, version 1",
                "session-id 4242 serial 17",
                "last sync 12s ago",
                "vrps ipv4 2 ipv6 1 from rtr.example.net:323, expire in 7188s",
                "failures 0",
                "last error 30s ago: rtr cache connection timed out cache=127.0.0.1:3323",
            ]
        );
        assert_eq!(
            r.json,
            concat!(
                r#"{"mode":"external","enforcement":"drop-invalid","startup":"accept","aspa":"off","validation":"active","#,
                r#""waiting_seconds":null,"sidecar":null,"caches":["#,
                r#"{"host":"127.0.0.1","port":3323,"preference":0,"in_use":false,"#,
                r#""current":false},"#,
                r#"{"host":"rtr.example.net","port":323,"preference":10,"in_use":true,"#,
                r#""current":true}],"#,
                r#""running":true,"state":"idle","connected":true,"version":1,"#,
                r#""session_id":4242,"serial":17,"synced_seconds_ago":12,"#,
                r#""expires_in_seconds":7188,"#,
                r#""vrps":{"ipv4":2,"ipv6":1,"from":{"host":"rtr.example.net","port":323}},"aspas":null,"router_keys":0,"#,
                r#""failures":0,"#,
                r#""last_error":"rtr cache connection timed out cache=127.0.0.1:3323","#,
                r#""last_error_seconds_ago":30}"#
            )
        );
    }

    #[test]
    fn rpki_status_before_any_data_and_without_a_client() {
        let now = Instant::now();
        let mut report = rpki_report(now, &[]);
        if let Some(s) = &mut report.status {
            s.connected = false;
            s.state = bgpfc_rtr::session::State::Connecting;
            (s.session_id, s.serial, s.synced_at, s.expires_at) = (None, None, None, None);
            (s.vrps, s.source, s.last_error, s.last_error_at) = (None, None, None, None);
            s.failures = 3;
        }
        report.waiting_since = now.checked_sub(Duration::from_secs(3));
        let r = render_rpki(&report, now);
        assert!(
            r.lines[4].starts_with("validation waiting 3s "),
            "{:?}",
            r.lines
        );
        assert_eq!(
            r.lines[7..],
            [
                "state connecting, version 1",
                "session-id - serial -",
                "last sync never",
                "vrps none yet: every route is disabled",
                "failures 3",
            ]
        );
        assert!(
            r.json.contains(
                r#""session_id":null,"serial":null,"synced_seconds_ago":null,"expires_in_seconds":null,"vrps":null,"aspas":null,"router_keys":0,"failures":3,"last_error":null"#
            ),
            "{}",
            r.json
        );
        // A client that stopped itself.
        if let Some(s) = &mut report.status {
            s.running = false;
        }
        assert_eq!(
            render_rpki(&report, now).lines[7],
            "state stopped, version 1"
        );
        // Disabled: the configured caches, nothing else, every member there.
        let report = RpkiReport {
            config: rpki_block("rpki { mode disabled; cache 192.0.2.10; }"),
            status: None,
            waiting_since: None,
            sidecar: None,
        };
        let r = render_rpki(&report, now);
        assert_eq!(
            r.lines,
            [
                "mode disabled",
                "enforcement drop-invalid",
                "startup accept",
                "aspa off",
                "validation off",
                "cache 192.0.2.10:323 preference 0"
            ]
        );
        assert_eq!(
            r.json,
            concat!(
                r#"{"mode":"disabled","enforcement":"drop-invalid","startup":"accept","aspa":"off","validation":"off","#,
                r#""waiting_seconds":null,"sidecar":null,"#,
                r#""caches":[{"host":"192.0.2.10","port":323,"#,
                r#""preference":0,"in_use":false,"current":false}],"#,
                r#""running":false,"state":null,"#,
                r#""connected":false,"version":null,"session_id":null,"serial":null,"#,
                r#""synced_seconds_ago":null,"expires_in_seconds":null,"vrps":null,"aspas":null,"router_keys":null,"#,
                r#""failures":0,"last_error":null,"last_error_seconds_ago":null}"#
            )
        );
        let none = RpkiReport {
            config: bgpfc_config::ast::Rpki::default(),
            status: None,
            waiting_since: None,
            sidecar: None,
        };
        assert_eq!(
            render_rpki(&none, now).lines,
            [
                "mode disabled",
                "enforcement drop-invalid",
                "startup accept",
                "aspa off",
                "validation off"
            ]
        );
    }

    #[test]
    fn the_cache_in_use_is_the_source_of_the_vrps() {
        use bgpfc_rtr::client::Cache;
        let now = Instant::now();
        // The cache of preference 10 went away; the client tries the
        // other, whose session has nothing yet. Its VRPs stay in use until
        // the other has sent a full set (RFC 8210 §10).
        let mut report = rpki_report(now, &[]);
        if let Some(s) = &mut report.status {
            s.cache = Cache {
                port: 3323,
                ..Cache::new("127.0.0.1")
            };
            s.state = bgpfc_rtr::session::State::Connecting;
            s.connected = false;
            (s.session_id, s.serial, s.synced_at) = (None, None, None);
        }
        let r = render_rpki(&report, now);
        assert_eq!(
            r.lines[5..11],
            [
                "cache 127.0.0.1:3323 preference 0, current",
                "cache rtr.example.net:323 preference 10, in use",
                "state connecting, version 1",
                "session-id - serial -",
                "last sync never",
                "vrps ipv4 2 ipv6 1 from rtr.example.net:323, expire in 7188s",
            ]
        );
        assert!(
            r.json.contains(concat!(
                r#"{"host":"127.0.0.1","port":3323,"preference":0,"in_use":false,"#,
                r#""current":true},{"host":"rtr.example.net","port":323,"#,
                r#""preference":10,"in_use":true,"current":false}]"#
            )),
            "{}",
            r.json
        );
        // A reload replaced the list: the VRPs held come from a cache it
        // no longer has, which the vrps line names.
        if let Some(s) = &mut report.status {
            s.source = Some(Cache::new("192.0.2.99"));
        }
        let r = render_rpki(&report, now);
        assert!(
            r.lines.iter().all(|l| !l.contains("in use")),
            "{:?}",
            r.lines
        );
        assert_eq!(
            r.lines[10],
            "vrps ipv4 2 ipv6 1 from 192.0.2.99:323, expire in 7188s"
        );
        assert!(
            r.json
                .contains(r#""vrps":{"ipv4":2,"ipv6":1,"from":{"host":"192.0.2.99","port":323}}"#),
            "{}",
            r.json
        );
        // The list names the cache in use another way: still that cache.
        let mut respelled = rpki_report(now, &[]);
        respelled.config = rpki_block(
            "rpki { mode external; cache 127.0.0.1 port 3323;
             cache RTR.Example.NET. preference 10; }",
        );
        assert_eq!(
            render_rpki(&respelled, now).lines[6],
            "cache RTR.Example.NET.:323 preference 10, in use, current"
        );
        // Held data that expired is no cache's: every route not-found.
        if let Some(s) = &mut report.status {
            s.source = None;
            s.vrps = Some(Arc::new(VrpSet::new()));
            (s.vrps_ipv4, s.vrps_ipv6, s.expires_at) = (0, 0, None);
        }
        let r = render_rpki(&report, now);
        assert_eq!(r.lines[10], "vrps ipv4 0 ipv6 0");
        assert!(
            r.json.contains(r#""vrps":{"ipv4":0,"ipv6":0,"from":null}"#),
            "{}",
            r.json
        );
    }

    #[test]
    fn rpki_status_shows_the_enforcement() {
        // RFC 6811 §5: what acts on the state, next to the mode that
        // turns validation on (design §D1.3), whether written or the
        // default, with a client or without.
        let now = Instant::now();
        for (statement, mode) in [
            ("", "drop-invalid"),
            ("enforcement drop-invalid;", "drop-invalid"),
            ("enforcement prefer-valid;", "prefer-valid"),
            ("enforcement off;", "off"),
        ] {
            for (block, status) in [
                (
                    "mode external; cache 192.0.2.10;",
                    rpki_report(now, &[]).status,
                ),
                ("mode disabled;", None),
            ] {
                let report = RpkiReport {
                    config: rpki_block(&format!("rpki {{ {block} {statement} }}")),
                    status,
                    waiting_since: None,
                    sidecar: None,
                };
                let r = render_rpki(&report, now);
                assert_eq!(r.lines[1], format!("enforcement {mode}"), "{block}");
                assert!(
                    r.json.contains(&format!(
                        r#""enforcement":"{mode}","startup":"accept","aspa":"off","validation":"#
                    )),
                    "{}",
                    r.json
                );
            }
        }
    }

    /// Routinator in `state`, serving RTR at 127.0.0.1:41234, restarted
    /// once after a `SIGKILL`; the client in sync with it.
    fn sidecar_report(now: Instant, state: SidecarState) -> RpkiReport {
        use bgpfc_rtr::client::Cache;
        let mut r = rpki_report(now, &[]);
        r.config = rpki_block("rpki { mode sidecar; }");
        let rtr = Cache {
            port: 41_234,
            ..Cache::new("127.0.0.1")
        };
        if let Some(s) = &mut r.status {
            s.cache = rtr.clone();
            s.source = Some(rtr);
            (s.last_error, s.last_error_at) = (None, None);
        }
        let pid = match state {
            SidecarState::Running { pid, .. } => Some(pid),
            SidecarState::ShuttingDown { pid } => pid,
            _ => None,
        };
        r.sidecar = Some(SidecarReport {
            status: bgpfc_sidecar::SidecarStatus {
                state,
                pid,
                restarts: 1,
                consecutive_failures: 0,
                last_exit: Some(bgpfc_sidecar::ExitReason::Signal {
                    number: 9,
                    core_dumped: false,
                }),
                rtr: "127.0.0.1:41234".parse().unwrap(),
                validation: bgpfc_sidecar::ValidationRuns::default(),
            },
            version: bgpfc_sidecar::TESTED_VERSION,
            binary: "/usr/bin/routinator".into(),
        });
        r
    }

    /// The names of the members of the JSON object `json`, of its
    /// outermost level only, in order: enough of a reader for what the
    /// writer writes, which has no white space.
    fn members(json: &str) -> Vec<String> {
        let b = json.as_bytes();
        let (mut names, mut depth, mut i) = (Vec::new(), 0, 0);
        while i < b.len() {
            match b[i] {
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth -= 1,
                b'"' => {
                    let start = i + 1;
                    i += 1;
                    while b[i] != b'"' {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                    if depth == 1 && b.get(i + 1) == Some(&b':') {
                        names.push(json[start..i].to_owned());
                    }
                }
                _ => {}
            }
            i += 1;
        }
        names
    }

    #[test]
    fn rpki_status_shows_a_running_sidecar() {
        // Issues #26, #70, #71 (m14 design §4.6): Routinator's state, pid,
        // uptime, version and binary, its RTR address and history, and the
        // client's one cache, at that address, listed like a configured one.
        let now = Instant::now();
        let since = now.checked_sub(Duration::from_secs(312)).unwrap();
        let report = sidecar_report(now, SidecarState::Running { pid: 4242, since });
        let r = render_rpki(&report, now);
        assert_eq!(
            r.lines,
            [
                "mode sidecar",
                "enforcement drop-invalid",
                "startup accept",
                "aspa off",
                "validation active",
                "sidecar running pid 4242 for 312s, routinator 0.15.3 (/usr/bin/routinator)",
                "sidecar rtr 127.0.0.1:41234, restarts 1, failures 0, \
                 last exit: killed by signal 9 (SIGKILL)",
                "cache 127.0.0.1:41234 (sidecar) preference 0, in use, current",
                "state idle, connected, version 1",
                "session-id 4242 serial 17",
                "last sync 12s ago",
                "vrps ipv4 2 ipv6 1 from 127.0.0.1:41234, expire in 7188s",
                "failures 0",
            ]
        );
        assert_eq!(
            r.json,
            concat!(
                r#"{"mode":"sidecar","enforcement":"drop-invalid","startup":"accept","aspa":"off","validation":"active","#,
                r#""waiting_seconds":null,"#,
                r#""sidecar":{"state":"running","alarm":false,"pid":4242,"#,
                r#""running_seconds":312,"retry_in_seconds":null,"restarts":1,"#,
                r#""consecutive_failures":0,"last_exit":"killed by signal 9 (SIGKILL)","#,
                r#""last_validation_seconds_ago":null,"validating_seconds":null,"#,
                r#""rtr":"127.0.0.1:41234","binary":"/usr/bin/routinator","#,
                r#""version":"0.15.3"},"#,
                r#""caches":[{"host":"127.0.0.1","port":41234,"preference":0,"#,
                r#""in_use":true,"current":true}],"#,
                r#""running":true,"state":"idle","connected":true,"version":1,"#,
                r#""session_id":4242,"serial":17,"synced_seconds_ago":12,"#,
                r#""expires_in_seconds":7188,"#,
                r#""vrps":{"ipv4":2,"ipv6":1,"from":{"host":"127.0.0.1","port":41234}},"aspas":null,"router_keys":0,"#,
                r#""failures":0,"last_error":null,"last_error_seconds_ago":null}"#
            )
        );
        // Before its first exit there is none to show; an address on ::1
        // is written as the client writes it.
        let mut fresh = sidecar_report(now, SidecarState::Running { pid: 4242, since });
        if let Some(s) = &mut fresh.sidecar {
            s.status.last_exit = None;
            s.status.restarts = 0;
            s.status.rtr = "[::1]:3323".parse().unwrap();
        }
        let r = render_rpki(&fresh, now);
        assert_eq!(
            r.lines[6..8],
            [
                "sidecar rtr [::1]:3323, restarts 0, failures 0",
                "cache [::1]:3323 (sidecar) preference 0",
            ]
        );
        assert!(
            r.json.contains(concat!(
                r#""last_exit":null,"last_validation_seconds_ago":null,"#,
                r#""validating_seconds":null,"rtr":"[::1]:3323""#
            )) && r.json.contains(r#""caches":[{"host":"::1","port":3323,"#),
            "{}",
            r.json
        );
    }

    #[test]
    fn the_sidecar_line_names_each_state() {
        // m14 design §4.6: one line per state, with when the next attempt
        // starts while Routinator backs off or has failed.
        let now = Instant::now();
        let later = now + Duration::from_secs(3);
        let since = now.checked_sub(Duration::from_secs(5)).unwrap();
        let cases = [
            (SidecarState::Starting, "starting", "null", "null", "null"),
            (
                SidecarState::Running { pid: 7, since },
                "running pid 7 for 5s",
                "7",
                "5",
                "null",
            ),
            (
                SidecarState::BackingOff {
                    until: later,
                    failures: 1,
                },
                "backing-off after 1 failure, next attempt in 3s",
                "null",
                "null",
                "3",
            ),
            (
                SidecarState::BackingOff {
                    until: later,
                    failures: 2,
                },
                "backing-off after 2 failures, next attempt in 3s",
                "null",
                "null",
                "3",
            ),
            (
                SidecarState::Failed {
                    until: later,
                    failures: 1,
                },
                "FAILED after 1 failure in a row, next attempt in 3s",
                "null",
                "null",
                "3",
            ),
            (
                SidecarState::ShuttingDown { pid: Some(7) },
                "shutting-down pid 7",
                "7",
                "null",
                "null",
            ),
            (
                SidecarState::ShuttingDown { pid: None },
                "shutting-down",
                "null",
                "null",
                "null",
            ),
            (SidecarState::Stopped, "stopped", "null", "null", "null"),
        ];
        for (state, line, pid, running, retry) in cases {
            let r = render_rpki(&sidecar_report(now, state), now);
            assert_eq!(
                r.lines[5],
                format!("sidecar {line}, routinator 0.15.3 (/usr/bin/routinator)")
            );
            let alarm = matches!(state, SidecarState::Failed { .. });
            let json = format!(
                r#""sidecar":{{"state":"{}","alarm":{alarm},"pid":{pid},"running_seconds":{running},"retry_in_seconds":{retry},"#,
                state.name()
            );
            assert!(r.json.contains(&json), "{json}\n{}", r.json);
        }
    }

    #[test]
    fn rpki_status_shows_a_failed_sidecar_as_an_alarm() {
        // Issue #70: "Repeated restart failures must surface as an
        // operational error, not just a log line." The state is in upper
        // case, and the JSON says `alarm`.
        let now = Instant::now();
        let until = now + Duration::from_secs(280);
        let mut report = sidecar_report(now, SidecarState::Failed { until, failures: 7 });
        if let Some(s) = &mut report.sidecar {
            s.status.restarts = 6;
            s.status.consecutive_failures = 7;
            s.status.last_exit = Some(bgpfc_sidecar::ExitReason::Code(1));
        }
        let r = render_rpki(&report, now);
        assert_eq!(
            r.lines[5..7],
            [
                "sidecar FAILED after 7 failures in a row, next attempt in 280s, \
                 routinator 0.15.3 (/usr/bin/routinator)",
                "sidecar rtr 127.0.0.1:41234, restarts 6, failures 7, \
                 last exit: exited with status 1",
            ]
        );
        assert!(
            r.json.contains(concat!(
                r#""sidecar":{"state":"failed","alarm":true,"pid":null,"#,
                r#""running_seconds":null,"retry_in_seconds":280,"restarts":6,"#,
                r#""consecutive_failures":7,"last_exit":"exited with status 1","#,
                r#""last_validation_seconds_ago":null,"validating_seconds":null,"#,
                r#""rtr":"127.0.0.1:41234","binary":"/usr/bin/routinator","#,
                r#""version":"0.15.3"},"#
            )),
            "{}",
            r.json
        );
        // A replaced binary that is not of the series fails to start: the
        // reason, from the version check, stays on its line, and so does a
        // binary whose path has a newline.
        if let Some(s) = &mut report.sidecar {
            s.status.last_exit = Some(bgpfc_sidecar::ExitReason::SpawnFailed(
                "Routinator 0.16.0 is not supported:\nneeds 0.15".to_owned(),
            ));
            s.binary = "/opt/rout\ninator".into();
        }
        let r = render_rpki(&report, now);
        assert!(
            r.lines[5].ends_with(r"(/opt/rout\ninator)"),
            "{}",
            r.lines[5]
        );
        assert!(
            r.lines[6].ends_with(
                r"last exit: could not be started: Routinator 0.16.0 is not supported:\nneeds 0.15"
            ),
            "{}",
            r.lines[6]
        );
        assert!(r.lines.iter().all(|l| !l.chars().any(char::is_control)));
        assert!(
            r.json.contains(concat!(
                r#""last_exit":"could not be started: Routinator 0.16.0 is not supported:\nneeds 0.15","#,
                r#""last_validation_seconds_ago":null,"validating_seconds":null,"#,
                r#""rtr":"127.0.0.1:41234","binary":"/opt/rout\ninator""#
            )),
            "{}",
            r.json
        );
    }

    #[test]
    fn rpki_status_while_waiting_for_the_first_set() {
        // Issue #71, m14 design §3.3: until the client's first full set,
        // every route is `disabled` and used; `show rpki` says so, and for
        // how long. Routinator listens only after its first validation run.
        let now = Instant::now();
        let mut report = sidecar_report(
            now,
            SidecarState::Running {
                pid: 4242,
                since: now.checked_sub(Duration::from_secs(95)).unwrap(),
            },
        );
        report.waiting_since = now.checked_sub(Duration::from_secs(95));
        if let Some(s) = &mut report.status {
            s.state = bgpfc_rtr::session::State::Connecting;
            s.connected = false;
            (s.session_id, s.serial, s.synced_at, s.expires_at) = (None, None, None, None);
            (s.vrps, s.source) = (None, None);
            s.failures = 4;
        }
        let r = render_rpki(&report, now);
        assert_eq!(
            r.lines[2..5],
            [
                "startup accept",
                "aspa off",
                "validation waiting 95s for the first full set: every route is disabled \
                 and used unvalidated; enforcement acts once it arrives"
            ]
        );
        assert_eq!(
            r.lines[7..],
            [
                "cache 127.0.0.1:41234 (sidecar) preference 0, current",
                "state connecting, version 1",
                "session-id - serial -",
                "last sync never",
                "vrps none yet: every route is disabled",
                "failures 4",
            ]
        );
        assert!(
            r.json
                .contains(r#""validation":"waiting","waiting_seconds":95,"sidecar":{"#),
            "{}",
            r.json
        );
        // An external cache's window is the same, if normally short.
        let mut external = rpki_report(now, &[]);
        external.waiting_since = Some(now);
        let r = render_rpki(&external, now);
        assert!(
            r.lines[4].starts_with("validation waiting 0s for the first full set: "),
            "{}",
            r.lines[4]
        );
        assert!(
            r.json
                .contains(r#""validation":"waiting","waiting_seconds":0,"sidecar":null,"#),
            "{}",
            r.json
        );
    }

    #[test]
    fn rpki_status_says_the_routes_are_held_under_startup_hold() {
        // RFC 6811 §2: held only as configured, and `show rpki` says that
        // they are, while they wait; with data the setting holds nothing,
        // and it is shown all the same.
        let now = Instant::now();
        let mut report = rpki_report(now, &[]);
        report.config = rpki_block(
            "rpki { mode external; startup hold; cache 127.0.0.1 port 3323;
             cache rtr.example.net preference 10; }",
        );
        report.waiting_since = now.checked_sub(Duration::from_secs(7));
        let r = render_rpki(&report, now);
        assert_eq!(
            r.lines[1..5],
            [
                "enforcement drop-invalid",
                "startup hold",
                "aspa off",
                "validation waiting 7s for the first full set: every route is disabled \
                 and held (startup hold); enforcement acts once it arrives",
            ]
        );
        assert!(
            r.json.contains(
                r#""enforcement":"drop-invalid","startup":"hold","aspa":"off","validation":"waiting","waiting_seconds":7,"#
            ),
            "{}",
            r.json
        );
        report.waiting_since = None;
        let r = render_rpki(&report, now);
        assert_eq!(
            r.lines[2..5],
            ["startup hold", "aspa off", "validation active"]
        );
    }

    #[test]
    fn the_json_has_the_same_members_without_a_sidecar() {
        // One shape in every mode, so that a reader needs no second one:
        // `sidecar` is null and `validation` off without a sidecar or a
        // client.
        let now = Instant::now();
        let disabled = RpkiReport {
            config: bgpfc_config::ast::Rpki::default(),
            status: None,
            waiting_since: None,
            sidecar: None,
        };
        let r = render_rpki(&disabled, now);
        assert_eq!(
            r.json,
            concat!(
                r#"{"mode":"disabled","enforcement":"drop-invalid","startup":"accept","aspa":"off","validation":"off","#,
                r#""waiting_seconds":null,"sidecar":null,"caches":[],"#,
                r#""running":false,"state":null,"#,
                r#""connected":false,"version":null,"session_id":null,"serial":null,"#,
                r#""synced_seconds_ago":null,"expires_in_seconds":null,"vrps":null,"aspas":null,"router_keys":null,"#,
                r#""failures":0,"last_error":null,"last_error_seconds_ago":null}"#
            )
        );
        // `mode sidecar` with none running: a reload could not start it,
        // and validation is off.
        let gone = RpkiReport {
            config: rpki_block("rpki { mode sidecar; }"),
            ..disabled.clone()
        };
        let not_running = render_rpki(&gone, now);
        assert_eq!(
            not_running.lines,
            [
                "mode sidecar",
                "enforcement drop-invalid",
                "startup accept",
                "aspa off",
                "validation off",
                "sidecar not running",
            ]
        );
        let mut waiting = sidecar_report(now, SidecarState::Starting);
        waiting.waiting_since = Some(now);
        let shapes = [
            render_rpki(&rpki_report(now, &[]), now),
            not_running,
            render_rpki(
                &sidecar_report(
                    now,
                    SidecarState::Failed {
                        until: now,
                        failures: 5,
                    },
                ),
                now,
            ),
            render_rpki(&waiting, now),
        ];
        let expected = members(&r.json);
        assert_eq!(expected.len(), 22, "{expected:?}");
        for shape in shapes {
            assert_eq!(members(&shape.json), expected, "{}", shape.json);
        }
    }

    /// The `aspa` mode, the records in use and what they say of a customer
    /// AS; and three answers kept apart: no attestation, no records, and
    /// nothing asked for.
    #[test]
    fn aspa_records_are_shown_and_their_absence_is_an_alarm() {
        use bgpfc_rpki::{Aspa, AspaSet};
        let now = Instant::now();
        let mut report = rpki_report(now, &[]);
        report.config = rpki_block("rpki { mode external; aspa monitor; cache 192.0.2.10; }");
        let set = |r: &mut RpkiReport, aspas| {
            r.status.as_mut().unwrap().aspas = aspas;
        };
        let mut records = AspaSet::new();
        records.insert(Aspa::new(Asn(64_496), vec![Asn(64_500), Asn(64_511)]).unwrap());
        set(&mut report, Some(Arc::new(records)));
        let r = render_rpki(&report, now);
        assert_eq!(r.lines[3], "aspa monitor");
        assert!(r.lines.contains(&"aspas 1".to_owned()), "{:?}", r.lines);
        assert!(r.json.contains(r#""aspa":"monitor","#), "{}", r.json);
        assert!(r.json.contains(r#""aspas":1,"#), "{}", r.json);
        assert_eq!(alarms(&report, now), []);
        let shown = render_aspa(&report, Asn(64_496));
        assert_eq!(shown.lines, ["AS64496: providers AS64500 AS64511"]);
        assert_eq!(
            shown.json,
            r#"{"customer":64496,"records":true,"providers":[64500,64511]}"#
        );
        let none = render_aspa(&report, Asn(64_497));
        assert_eq!(none.lines, ["AS64497: no ASPA"]);
        assert_eq!(
            none.json,
            r#"{"customer":64497,"records":true,"providers":null}"#
        );

        // A cache that answers in version 1 has none to send.
        set(&mut report, None);
        let r = render_rpki(&report, now);
        assert!(
            r.lines.iter().any(|l| l.starts_with("aspas none: ")),
            "{:?}",
            r.lines
        );
        assert_eq!(alarms(&report, now)[0].0, "rpki-aspa-no-records");
        let shown = render_aspa(&report, Asn(64_496));
        assert_eq!(shown.lines, ["AS64496: no ASPA records in use"]);
        assert!(shown.json.contains(r#""records":false"#), "{}", shown.json);
        // Before the first data, or with `aspa off`, that is no alarm.
        report.status.as_mut().unwrap().vrps = None;
        assert_eq!(alarms(&report, now), []);
        let off = rpki_report(now, &[]);
        assert_eq!(alarms(&off, now), []);
        assert!(
            render_rpki(&off, now)
                .lines
                .iter()
                .all(|l| !l.starts_with("aspas"))
        );
    }

    #[test]
    fn aspa_commands_parse() {
        let parsed = Command::parse(&words("show rpki aspa AS64496"));
        assert_eq!(parsed, Ok(Command::ShowAspa(Asn(64_496))));
        assert!(Command::parse(&words("show rpki aspa")).is_err());
        assert!(Command::parse(&words("show rpki aspa x")).is_err());
        let get = |path: &str| {
            let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n");
            Command::from_http(&http::Request::read_from(&mut request.as_bytes()).unwrap())
        };
        assert_eq!(
            get("/v1/rpki/aspa?asn=64496"),
            Ok(Command::ShowAspa(Asn(64_496)))
        );
        assert_matches!(get("/v1/rpki/aspa"), Err((400, _)));
        assert_matches!(get("/v1/rpki/aspa?asn=x"), Err((400, _)));
    }

    /// A verified path shows its verdict after the peer, and what held it.
    #[test]
    fn routes_show_the_verdict_on_a_verified_path() {
        let mut r = route("192.0.2.0/24", "198.51.100.1", &[64_496], None, None);
        r.aspa = AspaState::Invalid;
        let out = render_routes(std::slice::from_ref(&r));
        assert!(
            out.lines[1].ends_with(" via 198.51.100.1 aspa invalid"),
            "{}",
            out.lines[1]
        );
        assert!(out.json.contains(r#""aspa":"invalid""#), "{}", out.json);
        (r.best, r.held) = (false, Some(Held::Aspa));
        let out = render_routes(&[r]);
        assert!(
            out.lines[1].ends_with(" aspa invalid held by aspa"),
            "{}",
            out.lines[1]
        );
        assert!(out.json.contains(r#""held":"aspa""#), "{}", out.json);
    }

    /// Two neighbors, one established, the FIB in dry-run, and `rpki`.
    fn status_report(rpki: Option<RpkiReport>) -> StatusReport {
        StatusReport {
            local_as: Asn(65_000),
            router_id: RouterId::new(0xC000_0201).unwrap(),
            neighbors: 2,
            established: 1,
            fib_mode: Some(Mode::DryRun),
            restart: Some(RestartReport::default()),
            convergence: None,
            rpki,
        }
    }

    #[test]
    fn convergence_is_shown() {
        let at = Duration::from_secs;
        let mut c = Convergence {
            stage: Stage::Learning,
            running: at(20),
            left: at(160),
            waiting: vec![
                ("192.0.2.1".parse().unwrap(), Awaited::Session),
                ("192.0.2.2".parse().unwrap(), Awaited::Routes),
            ],
        };
        assert_eq!(
            render_convergence(&c).lines,
            [
                "converging for 20s, for 160s more at the most",
                "  waited for its session: 192.0.2.1",
                "  waited for the rest of its routes: 192.0.2.2",
            ]
        );
        c.stage = Stage::Converged(at(180));
        c.waiting.pop();
        let r = render_convergence(&c);
        assert_eq!(
            r.lines,
            [
                "converged after 180s",
                "  waited in vain for its session: 192.0.2.1",
            ]
        );
        assert_eq!(
            r.json,
            concat!(
                r#"{"stage":"converged","after_seconds":180,"running_seconds":20,"#,
                r#""waiting_for":[{"neighbor":"192.0.2.1","what":"session"}]}"#
            )
        );
        let mut s = status_report(None);
        s.convergence = Some(c);
        let r = render_status(&s, Instant::now());
        assert!(r.lines.contains(&"converged after 180s".to_owned()));
        assert!(r.json.contains(r#""convergence":{"stage":"converged""#));
    }

    /// Issue #73: data that is not refreshed is an alarm from half way
    /// between the refresh it missed and its end, and once it has expired;
    /// a Routinator that runs without ending a validation run is one too.
    #[test]
    fn data_that_ages_is_an_alarm() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut r = sidecar_report(
            t0,
            SidecarState::Running {
                pid: 4242,
                since: t0,
            },
        );
        // Refresh due at 3588 s, expiry at 7188 s.
        assert_eq!(alarms(&r, at(5_387)), []);
        assert_eq!(
            alarms(&r, at(5_400)),
            [(
                "rpki-data-stale",
                "rpki data stale: no refresh, due 1812s ago, and it expires in 1788s".to_owned()
            )]
        );
        if let Some(s) = &mut r.status {
            s.expires_at = None;
        }
        assert_eq!(
            alarms(&r, at(7_200)),
            [(
                "rpki-data-expired",
                "rpki data expired: every route is not-found".to_owned()
            )]
        );

        let mut r = sidecar_report(
            t0,
            SidecarState::Running {
                pid: 4242,
                since: t0,
            },
        );
        if let Some(s) = &mut r.sidecar {
            s.status.validation.completed = Some(t0);
            s.status.validation.started = Some(at(600));
        }
        assert_eq!(alarms(&r, at(3_000)), []);
        let shown = render_rpki(&r, at(3_600));
        assert!(
            shown
                .lines
                .contains(&"sidecar last validation 3600s ago, validating for 3000s".to_owned()),
            "{:?}",
            shown.lines
        );
        let json = r#""last_validation_seconds_ago":3600,"validating_seconds":3000,"#;
        assert!(shown.json.contains(json), "{}", shown.json);
        assert_eq!(
            alarms(&r, at(3_600)),
            [(
                "rpki-sidecar-not-validating",
                "rpki sidecar not validating: no validation run has ended for 3600s".to_owned()
            )]
        );
    }

    #[test]
    fn status_lists_the_sidecar_alarm() {
        // Issue #70: a Routinator that keeps failing is an operational
        // error, listed where a monitoring system polls (m14 design §4.6).
        let now = Instant::now();
        let version = env!("CARGO_PKG_VERSION");
        let failed = sidecar_report(
            now,
            SidecarState::Failed {
                until: now + Duration::from_secs(280),
                failures: 7,
            },
        );
        let r = render_status(&status_report(Some(failed)), now);
        assert_eq!(
            r.lines,
            [
                format!("bgpfcd {version}"),
                "local-as AS65000 router-id 192.0.2.1".to_owned(),
                "neighbors 2 established 1".to_owned(),
                "fib mode dry-run".to_owned(),
                "rpki sidecar, validation active".to_owned(),
                "alarm rpki sidecar failed: 7 failures in a row".to_owned(),
            ]
        );
        assert_eq!(
            r.json,
            format!(
                "{{\"version\":\"{version}\",{}",
                concat!(
                    r#""local_as":65000,"router_id":"192.0.2.1","neighbors":2,"#,
                    r#""established":1,"fib_mode":"dry-run","#,
                    r#""graceful_restart":{"deferred":[]},"convergence":null,"#,
                    r#""rpki":{"mode":"sidecar","validation":"active"},"#,
                    r#""alarms":["rpki-sidecar-failed"]}"#
                )
            )
        );
        let one = sidecar_report(
            now,
            SidecarState::Failed {
                until: now,
                failures: 1,
            },
        );
        assert_eq!(
            render_status(&status_report(Some(one)), now).lines[5],
            "alarm rpki sidecar failed: 1 failure in a row"
        );
        // Below the threshold, or running again, there is no alarm, and
        // the list is empty.
        for state in [
            SidecarState::BackingOff {
                until: now,
                failures: 4,
            },
            SidecarState::Running { pid: 7, since: now },
            SidecarState::Starting,
        ] {
            let r = render_status(&status_report(Some(sidecar_report(now, state))), now);
            assert_eq!(r.lines.len(), 5, "{:?}", r.lines);
            assert_eq!(r.lines[4], "rpki sidecar, validation active");
            assert!(
                r.json
                    .ends_with(r#""rpki":{"mode":"sidecar","validation":"active"},"alarms":[]}"#),
                "{}",
                r.json
            );
        }
    }

    /// A busy coordinator, as during a reload that waits for a slow
    /// Routinator to stop, with its queue full of questions that timed
    /// out: `show status` still answers at once, with `rpki unknown`, and
    /// `show rpki` with an error, rather than waiting for room on the
    /// queue (docs/control.md, "Alarms").
    #[test]
    fn a_busy_coordinator_leaves_the_rpki_unknown_at_once() {
        let (coord, _queue) = sync_channel(1);
        coord
            .try_send(CoordMsg::Signal(bgpfc_sys::Signal::Hup))
            .unwrap();
        // A FIB and a RIB thread that are gone, so that what they know is
        // unknown at once.
        let (fib, _) = sync_channel(1);
        let (rib, _) = sync_channel(1);
        let id = RouterId::new(0xC000_0201).unwrap();
        let mrt = Mrt::start(id, rib.clone()).unwrap();
        let rib2 = rib.clone();
        let ctx = Ctx {
            peers: PeerTable::default(),
            rib,
            fib,
            coord,
            mrt,
            bmp: Bmp::new(rib2.clone()),
            igpd: crate::igpd::Igpd::new(rib2.clone(), None).unwrap(),
            flows: crate::flowspec::Flows::start(rib2).unwrap(),
            latest: crate::bird::coordinator::Latest::default(),
            fibs: Arc::default(),
            plane: 0,
            local_as: Asn(65_000),
            router_id: RouterId::new(0xC000_0201).unwrap(),
            writes: false,
            token: None,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send((status(&ctx), super::rpki_report(&ctx).err()));
        });
        let (reply, rpki) = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("show status waited for room on the coordinator's queue");
        let reply = reply.unwrap();
        assert_eq!(
            reply.lines[3..],
            [
                "fib mode unknown",
                "rpki unknown",
                "graceful restart unknown"
            ]
        );
        assert!(
            reply.json.ends_with(r#""rpki":null,"alarms":null}"#),
            "{}",
            reply.json
        );
        assert_eq!(rpki.as_deref(), Some("coordinator busy"));
    }

    /// Issue #71: a block whose mode validates, with nothing running
    /// after a reload that could not start it, leaves every route
    /// `disabled` while enforcement is expected: an alarm, not only
    /// `validation off`.
    #[test]
    fn status_lists_an_rpki_block_that_is_not_running() {
        let off = |config: &str| RpkiReport {
            config: rpki_block(config),
            status: None,
            waiting_since: None,
            sidecar: None,
        };
        for (report, mode, name, line) in [
            (
                off("rpki { mode sidecar; }"),
                "sidecar",
                "rpki-sidecar-not-running",
                "alarm rpki sidecar not running: validation is off",
            ),
            (
                off("rpki { mode external; cache 192.0.2.10; }"),
                "external",
                "rpki-client-not-running",
                "alarm rpki client not running: validation is off",
            ),
        ] {
            let r = render_status(&status_report(Some(report)), Instant::now());
            assert_eq!(
                r.lines[4..],
                [format!("rpki {mode}, validation off"), line.to_owned()]
            );
            let json =
                format!(r#""rpki":{{"mode":"{mode}","validation":"off"}},"alarms":["{name}"]}}"#);
            assert!(r.json.ends_with(&json), "{}", r.json);
        }
        // A sidecar with no client, which no reload leaves behind, is said
        // as a client that is not running.
        let mut no_client = sidecar_report(Instant::now(), SidecarState::Starting);
        no_client.status = None;
        let r = render_status(&status_report(Some(no_client)), Instant::now());
        assert_eq!(
            r.lines[5],
            "alarm rpki client not running: validation is off"
        );
        // `mode disabled` wants no validation: no alarm.
        let r = render_status(
            &status_report(Some(off("rpki { mode disabled; }"))),
            Instant::now(),
        );
        assert_eq!(r.lines.len(), 5, "{:?}", r.lines);
        assert!(r.json.ends_with(r#""alarms":[]}"#), "{}", r.json);
    }

    #[test]
    fn status_says_where_validation_stands() {
        // m14 design §3.3: the mode and the validation state, in every
        // mode, as `show rpki` has them.
        let now = Instant::now();
        let mut waiting = sidecar_report(now, SidecarState::Starting);
        waiting.waiting_since = Some(now);
        let disabled = RpkiReport {
            config: bgpfc_config::ast::Rpki::default(),
            status: None,
            waiting_since: None,
            sidecar: None,
        };
        for (report, line, json) in [
            (
                waiting,
                "rpki sidecar, validation waiting",
                r#""rpki":{"mode":"sidecar","validation":"waiting"},"alarms":[]}"#,
            ),
            (
                rpki_report(now, &[]),
                "rpki external, validation active",
                r#""rpki":{"mode":"external","validation":"active"},"alarms":[]}"#,
            ),
            (
                disabled,
                "rpki disabled, validation off",
                r#""rpki":{"mode":"disabled","validation":"off"},"alarms":[]}"#,
            ),
        ] {
            let r = render_status(&status_report(Some(report)), now);
            assert_eq!(r.lines[4..], [line]);
            assert!(r.json.ends_with(json), "{}", r.json);
        }
        // A coordinator busy with a long reload: not known, rather than no
        // alarm; and so for a FIB thread that does not answer.
        let r = render_status(
            &StatusReport {
                fib_mode: None,
                restart: None,
                ..status_report(None)
            },
            Instant::now(),
        );
        assert_eq!(
            r.lines[3..],
            [
                "fib mode unknown",
                "rpki unknown",
                "graceful restart unknown"
            ]
        );
        assert!(
            r.json
                .ends_with(r#""fib_mode":null,"graceful_restart":null,"convergence":null,"rpki":null,"alarms":null}"#),
            "{}",
            r.json
        );
    }

    /// Three routes that changed state, 12 s and 3 s before `now`, and
    /// five changes never recorded.
    fn transitions(now: Instant) -> TransitionsReport {
        use crate::messages::Recorded;
        use bgpfc_rib::Transition;
        // 2026-10-03T12:34:56.789Z, the example in AGENTS.md.
        let base = std::time::UNIX_EPOCH + Duration::from_millis(1_791_030_896_789);
        let p = |s: &str| -> Prefix { s.parse().unwrap() };
        let entry = |ago: u64, t: Transition| Recorded {
            at: base - Duration::from_secs(ago),
            when: now.checked_sub(Duration::from_secs(ago)).unwrap(),
            transition: t,
        };
        let moved = |prefix: &str, origin, from, to, route| Transition {
            family: if prefix.contains(':') {
                AddressFamily::IPV6_UNICAST
            } else {
                AddressFamily::IPV4_UNICAST
            },
            prefix: p(prefix),
            peer: "198.51.100.1".parse().unwrap(),
            origin,
            from,
            to,
            route,
        };
        let as65001 = RouteOrigin::As(Asn(65_001));
        TransitionsReport {
            capacity: 1024,
            unrecorded: 5,
            entries: vec![
                entry(
                    12,
                    moved(
                        "192.0.2.0/24",
                        as65001,
                        RovState::Valid,
                        RovState::Invalid,
                        RouteStatus::Held(Held::Enforcement),
                    ),
                ),
                entry(
                    3,
                    moved(
                        "2001:db8::/32",
                        RouteOrigin::None,
                        RovState::Invalid,
                        RovState::NotFound,
                        RouteStatus::Best,
                    ),
                ),
                entry(
                    3,
                    moved(
                        "203.0.113.0/24",
                        as65001,
                        RovState::NotFound,
                        RovState::Valid,
                        RouteStatus::Candidate,
                    ),
                ),
            ],
        }
    }

    #[test]
    fn transitions_render_as_lines_and_json() {
        // Issue #59: each route that went from one RFC 6811 state to
        // another, at the time its log line has, oldest first.
        let now = Instant::now();
        let report = transitions(now);
        let r = render_transitions(&report, now);
        assert_eq!(
            r.lines,
            [
                "2026-10-03T12:34:44.789Z 192.0.2.0/24 peer 198.51.100.1 origin AS65001 \
                 valid->invalid held by enforcement",
                "2026-10-03T12:34:53.789Z 2001:db8::/32 peer 198.51.100.1 origin none \
                 invalid->not-found best",
                "2026-10-03T12:34:53.789Z 203.0.113.0/24 peer 198.51.100.1 origin AS65001 \
                 not-found->valid candidate",
                "3 kept (most recent 1024); 5 not recorded",
            ]
        );
        assert_eq!(
            r.json,
            concat!(
                r#"{"capacity":1024,"unrecorded":5,"transitions":["#,
                r#"{"time":"2026-10-03T12:34:44.789Z","seconds_ago":12,"#,
                r#""family":"ipv4-unicast","prefix":"192.0.2.0/24","peer":"198.51.100.1","#,
                r#""origin":65001,"from":"valid","to":"invalid","route":"held","#,
                r#""held_by":"enforcement"},"#,
                r#"{"time":"2026-10-03T12:34:53.789Z","seconds_ago":3,"#,
                r#""family":"ipv6-unicast","prefix":"2001:db8::/32","peer":"198.51.100.1","#,
                r#""origin":null,"from":"invalid","to":"not-found","route":"best","#,
                r#""held_by":null},"#,
                r#"{"time":"2026-10-03T12:34:53.789Z","seconds_ago":3,"#,
                r#""family":"ipv4-unicast","prefix":"203.0.113.0/24","peer":"198.51.100.1","#,
                r#""origin":65001,"from":"not-found","to":"valid","route":"candidate","#,
                r#""held_by":null}]}"#
            )
        );
        // Nothing yet.
        let empty = TransitionsReport {
            capacity: 1024,
            unrecorded: 0,
            entries: Vec::new(),
        };
        let r = render_transitions(&empty, now);
        assert_eq!(r.lines, ["0 kept (most recent 1024); 0 not recorded"]);
        assert_eq!(
            r.json,
            r#"{"capacity":1024,"unrecorded":0,"transitions":[]}"#
        );
    }

    #[test]
    fn text_from_a_cache_stays_on_its_line() {
        // RFC 8210 §5.11: an Error Report's text is any UTF-8. A newline, a
        // lone `.` after it or an escape sequence must neither end the reply
        // early, nor add lines to it, nor reach the operator's terminal.
        let now = Instant::now();
        let mut report = rpki_report(now, &[]);
        if let Some(s) = &mut report.status {
            s.last_error = Some("rtr error text=boom\n.\nstate idle\u{1b}[2J\r\t".to_owned());
        }
        let r = render_rpki(&report, now);
        assert_eq!(
            r.lines.last().map(String::as_str),
            Some(r"last error 30s ago: rtr error text=boom\n.\nstate idle\u{001b}[2J\r\t")
        );
        assert!(r.lines.iter().all(|l| !l.chars().any(char::is_control)));
        // Through the line protocol and back: every line, and no other.
        let mut wire = Vec::new();
        proto::Response::ok(r.lines.clone())
            .write_to(&mut wire)
            .unwrap();
        let back = proto::Response::read_from(&mut wire.as_slice()).unwrap();
        assert_eq!(back.lines, r.lines);
        // JSON escapes it as RFC 8259 §7 has it.
        assert!(
            r.json
                .contains(r#""last_error":"rtr error text=boom\n.\nstate idle\u001b[2J\r\t""#),
            "{}",
            r.json
        );
        // Text without control characters is left alone.
        assert_eq!(one_line("a \"quoted\" \\ value"), "a \"quoted\" \\ value");
    }

    #[test]
    fn a_route_is_validated_against_the_vrps_in_use() {
        let now = Instant::now();
        let report = rpki_report(
            now,
            &[
                vrp("192.0.0.0/16", 24, 64_511),
                vrp("192.0.2.0/24", 24, 64_496),
                vrp("192.0.2.0/23", 23, 64_496),
                vrp("198.51.100.0/24", 24, 64_496),
                vrp("2001:db8::/32", 48, 64_496),
            ],
        );
        let p = |s: &str| -> Prefix { s.parse().unwrap() };
        // RFC 6811 §2: Valid when a VRP Matches; the others that Cover the
        // route are listed too. A VRP too short for the route's length
        // Covers it without Matching.
        let r = render_validation(&report, p("192.0.2.0/24"), Asn(64_496));
        assert_eq!(
            r.lines,
            [
                "192.0.2.0/24 origin AS64496: valid",
                "  192.0.0.0/16-24 AS64511",
                "  192.0.2.0/23-23 AS64496",
                "  192.0.2.0/24-24 AS64496 matches",
            ]
        );
        assert_eq!(
            r.json,
            concat!(
                r#"{"prefix":"192.0.2.0/24","origin":64496,"rov":"valid","vrps":["#,
                r#"{"prefix":"192.0.0.0/16","max_length":24,"asn":64511,"matches":false},"#,
                r#"{"prefix":"192.0.2.0/23","max_length":23,"asn":64496,"matches":false},"#,
                r#"{"prefix":"192.0.2.0/24","max_length":24,"asn":64496,"matches":true}]}"#
            )
        );
        // Covered and not Matched: Invalid.
        let r = render_validation(&report, p("192.0.2.0/24"), Asn(64_497));
        assert_eq!(r.lines[0], "192.0.2.0/24 origin AS64497: invalid");
        assert_eq!(r.lines.len(), 4);
        // Not Covered: NotFound, nothing listed.
        let r = render_validation(&report, p("203.0.113.0/24"), Asn(64_496));
        assert_eq!(r.lines, ["203.0.113.0/24 origin AS64496: not-found"]);
        assert!(
            r.json.ends_with(r#""rov":"not-found","vrps":[]}"#),
            "{}",
            r.json
        );
        let r = render_validation(&report, p("2001:db8:1::/48"), Asn(64_496));
        assert_eq!(
            r.lines,
            [
                "2001:db8:1::/48 origin AS64496: valid",
                "  2001:db8::/32-48 AS64496 matches",
            ]
        );
        // No VRPs: what the RIB has, `disabled`.
        let off = RpkiReport {
            config: bgpfc_config::ast::Rpki::default(),
            status: None,
            waiting_since: None,
            sidecar: None,
        };
        let r = render_validation(&off, p("192.0.2.0/24"), Asn(64_496));
        assert_eq!(
            r.lines,
            [
                "192.0.2.0/24 origin AS64496: disabled",
                "  no VRPs: validation is disabled or has no data yet",
            ]
        );
        assert!(
            r.json.contains(r#""rov":"disabled","vrps":[]"#),
            "{}",
            r.json
        );
    }

    #[test]
    fn parses_rpki_commands() {
        let p = |s: &str| -> Prefix { s.parse().unwrap() };
        assert_eq!(Command::parse(&words("show rpki")), Ok(Command::ShowRpki));
        for asn in ["64496", "AS64496", "as64496"] {
            assert_eq!(
                Command::parse(&words(&format!("show rpki validate 192.0.2.0/24 {asn}"))),
                Ok(Command::ValidateRpki {
                    prefix: p("192.0.2.0/24"),
                    origin: Asn(64_496)
                })
            );
        }
        for bad in [
            "show rpki validate",
            "show rpki validate 192.0.2.0/24",
            "show rpki validate 192.0.2.0/33 64496",
            "show rpki validate 192.0.2.0/24 ASX",
            "show rpki validate 192.0.2.0/24 4294967296",
            "show rpki status",
        ] {
            assert!(Command::parse(&words(bad)).is_err(), "{bad}");
        }
        assert!(!Command::ShowRpki.is_write());
        let get = |path: &str| {
            http::Request::read_from(&mut format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes())
                .unwrap()
        };
        assert_eq!(Command::from_http(&get("/v1/rpki")), Ok(Command::ShowRpki));
        assert_eq!(
            Command::from_http(&get(
                "/v1/rpki/validate?prefix=2001:db8::/48&origin=AS64496"
            )),
            Ok(Command::ValidateRpki {
                prefix: p("2001:db8::/48"),
                origin: Asn(64_496)
            })
        );
        for bad in [
            "/v1/rpki/validate",
            "/v1/rpki/validate?prefix=192.0.2.0/24",
            "/v1/rpki/validate?prefix=x&origin=1",
            "/v1/rpki/validate?prefix=192.0.2.0/24&origin=x",
        ] {
            assert_eq!(Command::from_http(&get(bad)).unwrap_err().0, 400, "{bad}");
        }
    }
}
