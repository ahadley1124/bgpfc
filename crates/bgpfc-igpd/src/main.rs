//! `bgpfc-igpd`: the interior routing daemon (`docs/igp.md`). It speaks OSPF and IS-IS on
//! the interfaces of this host, and puts the routes that follow into the kernel, where
//! bgpfcd and everybody else finds them. It is a process of its own, so that nothing
//! that happens in it can take BGP down.
//!
//! Threads: the main one runs the protocols, whose engines have no sockets and no
//! clock ([`daemon`]). One reads the packets of each interface ([`speaker`]), one
//! follows the kernel's interfaces and one its routes ([`kernel`]), one changes routes
//! ([`fib`]), and one takes commands ([`control`]). They all send to the first and
//! share nothing.
#![forbid(unsafe_code)]

mod args;
mod bird;
mod control;
mod daemon;
mod fib;
mod isis;
mod kernel;
mod ospf;
mod secrets;
mod show;
mod show_isis;
mod speaker;

use std::process::ExitCode;

use bgpfc_config::ast::FibMode;
use bgpfc_config::igp::{self, Config};
use bgpfc_sys::{Capability, Effective, NetNs};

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
    let config = match igp::parse_file(&args.config) {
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
    match prepare(&config).and_then(|()| daemon::run(config, args.config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            bgpfc_log::error!("cannot go on", error = e);
            ExitCode::FAILURE
        }
    }
}

/// Join the network namespace, and see that we may do what is asked. Before any socket
/// is opened and any thread started, as `setns(2)` moves the calling thread alone.
fn prepare(config: &Config) -> Result<(), String> {
    let have = Effective::current().map_err(|e| format!("cannot read capabilities: {e}"))?;
    let mut needed = vec![Capability::NetRaw];
    if config.fib.mode == FibMode::Install {
        needed.push(Capability::NetAdmin);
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

fn join(target: &NetNs) -> Result<(), String> {
    let fail = |e: &dyn std::fmt::Display| e.to_string();
    if NetNs::current().map_err(|e| fail(&e))? != target.id() {
        target.enter().map_err(|e| fail(&e))?;
    }
    // Nothing after this needs it.
    bgpfc_sys::drop_capability(Capability::SysAdmin).map_err(|e| fail(&e))
}
