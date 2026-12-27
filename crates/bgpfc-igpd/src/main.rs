//! `bgpfc-igpd`: the interior routing daemon (`docs/igp.md`). It speaks OSPF, IS-IS and RIP on
//! the interfaces of this host, and puts the routes that follow into the kernel, where
//! bgpfcd and everybody else finds them. It is a process of its own, so that nothing
//! that happens in it can take BGP down.
//!
//! Babel is spoken for bgpfcd alone, of a file in BIRD's language ([`under`]).
//!
//! Threads: the main one runs the protocols, whose engines have no sockets and no
//! clock ([`daemon`]). One reads the packets of each interface ([`speaker`]), one
//! follows the kernel's interfaces and one its routes ([`kernel`]), one changes routes
//! ([`fib`]), and one takes commands ([`control`]). They all send to the first and
//! share nothing.
#![forbid(unsafe_code)]

mod args;
mod babel;
mod bird;
mod bird_radv;
mod bird_rip;
mod control;
mod daemon;
mod fib;
mod isis;
mod kernel;
mod ospf;
mod radv;
mod rip;
mod secrets;
mod show;
mod show_babel;
mod show_isis;
mod speaker;
mod under;

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::time::SystemTime;

use bgpfc_config::ast::FibMode;
use bgpfc_config::igp::{self, Config};
use bgpfc_sys::{Capability, Effective, NetNs};

/// The seconds since 1970.
fn wall() -> u64 {
    let since_1970 = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    since_1970.map_or(0, |d| d.as_secs())
}

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let args = match args::parse(&words) {
        Ok(args) => args,
        Err(e) => {
            if e.is_empty() {
                print!("{}", args::USAGE);
                return ExitCode::SUCCESS;
            }
            eprint!("bgpfc-igpd: {e}\n{}", args::USAGE);
            return ExitCode::from(2);
        }
    };
    let config = match load(&args) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    if args.check {
        return match daemon::check(&config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("bgpfc-igpd: {e}");
                ExitCode::FAILURE
            }
        };
    }
    bgpfc_log::init(config.log_level);
    let ready = prepare(&config).and_then(|()| args.user.as_ref().map_or(Ok(()), leave_root));
    match ready.and_then(|()| daemon::run(config, args.config, args.under.is_some())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            bgpfc_log::error!("cannot go on", error = e);
            ExitCode::FAILURE
        }
    }
}

/// Read the file: in its own language, or what of one in BIRD's is for us.
fn load(args: &args::Args) -> Result<Config, bgpfc_config::LoadError> {
    match args.under {
        None => igp::parse_file(&args.config),
        Some(router_id) => load_bird(&args.config, router_id, &args.only),
    }
}

/// What of the file `path`, which is in BIRD's language, is for us, with the router ID that
/// bgpfcd has found: the protocols called `names`, whether the file has them disabled or not.
pub(crate) fn load_bird(
    path: &std::path::Path,
    router_id: std::net::Ipv4Addr,
    names: &[String],
) -> Result<Config, bgpfc_config::LoadError> {
    let mut config = bgpfc_config::parse_file(path)?;
    if let Some(bird) = &config.bird
        && let Some(source) = &bird.source
    {
        let ours = bird.protocols.iter().filter(|p| p.is_igp());
        let runs = |p: &bgpfc_config::bird::Protocol| names.iter().any(|n| **n == *p.name);
        let switched: BTreeMap<_, _> = ours
            .filter(|p| p.disabled == runs(p))
            .map(|p| (std::sync::Arc::clone(&p.name), !p.disabled))
            .collect();
        if !switched.is_empty() {
            let new = source.switched(&switched, &bird.main, &|_| Vec::new());
            config = new.map_err(bgpfc_config::LoadError::Config)?;
        }
    }
    Ok(Config {
        router_id,
        ..Config::of_bird(&config)
    })
}

/// Join the network namespace, and see that we may do what is asked. Before any socket
/// is opened and any thread started, as `setns(2)` moves the calling thread alone.
fn prepare(config: &Config) -> Result<(), String> {
    let have = Effective::current().map_err(|e| format!("cannot read capabilities: {e}"))?;
    let mut needed = vec![Capability::NetRaw];
    if config.fib.mode == FibMode::Install {
        needed.push(Capability::NetAdmin);
    }
    if !config.rip.is_empty() {
        needed.push(Capability::NetBindService);
    }
    if let Some(path) = &config.netns {
        needed.push(Capability::SysAdmin);
        let target = NetNs::open(path).map_err(|e| e.to_string())?;
        if !have.missing(&[Capability::SysAdmin]).is_empty() {
            return Err("joining a network namespace needs CAP_SYS_ADMIN".to_owned());
        }
        join(&target).map_err(|e| format!("cannot join {}: {e}", path.display()))?;
        bgpfc_log::info!("network namespace joined", path = path.display());
    }
    let missing: Vec<String> = have
        .missing(&needed)
        .iter()
        .map(ToString::to_string)
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "missing capabilities: {} (docs/igp.md)",
            missing.join(", ")
        ))
    }
}

/// Be another user than root, with no right but those to raw sockets and to low ports, which
/// interfaces need as they come. Before any thread is started, as each has its own.
fn leave_root((user, group): &(String, Option<String>)) -> Result<(), String> {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let mut id = bgpfc_sys::lookup_user(&read("/etc/passwd"), user)
        .ok_or_else(|| format!("there is no user {user}"))?;
    if let Some(group) = group {
        id.gid = bgpfc_sys::lookup_group(&read("/etc/group"), group)
            .ok_or_else(|| format!("there is no group {group}"))?;
    }
    let fail = |e: std::io::Error| format!("cannot stop being root: {e}");
    bgpfc_sys::keep_capabilities().map_err(fail)?;
    bgpfc_sys::drop_to(id).map_err(|e| format!("cannot be {user}: {e}"))?;
    bgpfc_sys::keep_only(&[Capability::NetRaw, Capability::NetBindService]).map_err(fail)?;
    bgpfc_log::info!("privileges dropped", uid = id.uid, gid = id.gid);
    Ok(())
}

fn join(target: &NetNs) -> Result<(), String> {
    let fail = |e: &dyn std::fmt::Display| e.to_string();
    if NetNs::current().map_err(|e| fail(&e))? != target.id() {
        target.enter().map_err(|e| fail(&e))?;
    }
    // Nothing after this needs it.
    bgpfc_sys::drop_capability(Capability::SysAdmin).map_err(|e| fail(&e))
}
