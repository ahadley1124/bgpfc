//! Command-line arguments: the configuration file and a few overrides
//! (docs/config.md, "Command line").

use std::path::PathBuf;

use bgpfc_config::ast::FibMode;

/// Usage text, also printed on a bad argument.
pub(crate) const USAGE: &str = "\
usage: bgpfcd -c FILE [--check] [--log-level LEVEL] [--fib dry-run|install]
              [--netns NAME|PATH] [--route-times]
              [--user USER [--group GROUP]]

  -c, --config FILE       configuration file (docs/config.md)
  --check                 parse and validate FILE, then exit
  --log-level LEVEL       override log { level }: error | warn | info | debug | trace
  --fib MODE              override fib { mode }: dry-run | install
  --netns NAME|PATH       override netns: join /run/netns/NAME, or the
                          namespace file PATH, at startup (CAP_SYS_ADMIN);
                          with --check, only open it
  --route-times           override route-times: keep when each route last
                          changed, also for a file in BIRD's language
  --user USER             when started as root: drop to this user after
                          opening the listeners and the netlink socket
  --group GROUP           the group to drop to (default: USER's primary group)
";

/// The extra flag of a profiling build (docs/PROFILING.md).
#[cfg(feature = "profiling")]
pub(crate) const PROFILING_USAGE: &str =
    "  --print-sizes           (profiling build) print the size of the route,
                          message and peer structures, then exit
";

/// Parsed arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Args {
    /// The configuration file.
    pub(crate) config: PathBuf,
    /// Validate and exit.
    pub(crate) check: bool,
    /// Log level override.
    pub(crate) log_level: Option<bgpfc_log::Level>,
    /// FIB mode override.
    pub(crate) fib: Option<FibMode>,
    /// `netns` override: the namespace's file, as
    /// [`bgpfc_config::netns_path`] resolves it.
    pub(crate) netns: Option<PathBuf>,
    /// `route-times yes`, whatever the file says.
    pub(crate) route_times: bool,
    /// User to drop to (README, "Option B").
    pub(crate) user: Option<String>,
    /// Group to drop to.
    pub(crate) group: Option<String>,
    /// What only `bird` has.
    pub(crate) bird: Option<AsBird>,
}

/// The arguments of `bird` that `bgpfcd` has none for, where it is started by that name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AsBird {
    /// `-s`: the socket for `birdc`.
    pub(crate) socket: Option<PathBuf>,
    /// `-P`: the file to write the number of the process to.
    pub(crate) pid_file: Option<PathBuf>,
    /// `-f` and `-d`: stay in the foreground.
    pub(crate) foreground: bool,
}

/// Usage text of `bird`.
pub(crate) const BIRD_USAGE: &str = "\
Usage: bird [--version] [--help] [-c <config-file>] [OPTIONS]

Options:
  -c <config-file>     Use given configuration file instead of
                       /etc/bird/bird.conf
  -d                   Enable debug messages and run bird in foreground
  -D <debug-file>      Log debug messages to given file instead of stderr
  -f                   Run bird in foreground
  -g <group>           Use given group ID
  -h, --help           Display this information
  -l                   Look for a configuration file and a control socket
                       in the current working directory
  -p                   Test configuration file and exit without start
  -P <pid-file>        Create a PID file with given filename
  -R                   Apply graceful restart recovery after start
  -s <control-socket>  Use given filename for a control socket
  -u <user>            Drop privileges and use given user ID
  --route-times        Keep when each route last changed (bgpfc)
  --version            Display version of BIRD
";

/// Parse the arguments of `bird`.
///
/// # Errors
/// A message to print, followed by [`BIRD_USAGE`]; an empty message for `--help`.
pub(crate) fn parse_bird(args: &[String]) -> Result<Args, String> {
    let mut out = Args {
        config: "/etc/bird/bird.conf".into(),
        check: false,
        log_level: None,
        fib: None,
        netns: None,
        route_times: false,
        user: None,
        group: None,
        bird: None,
    };
    let mut bird = AsBird::default();
    let mut args = args.iter();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--help" => return Err(String::new()),
            // One of ours.
            "--route-times" => {
                out.route_times = true;
                continue;
            }
            _ => {}
        }
        let flags = a
            .strip_prefix('-')
            .filter(|f| !f.is_empty() && !f.starts_with('-'));
        let mut flags = flags
            .ok_or_else(|| format!("unknown argument {a}"))?
            .chars();
        while let Some(f) = flags.next() {
            match f {
                'h' => return Err(String::new()),
                'd' => (out.log_level, bird.foreground) = (Some(bgpfc_log::Level::Debug), true),
                'f' => bird.foreground = true,
                'l' => {
                    out.config = "bird.conf".into();
                    bird.socket = Some("bird.ctl".into());
                }
                'p' => out.check = true,
                // The neighbors' blocks say what is kept, and it always is.
                'R' => {}
                'c' | 'D' | 'g' | 'P' | 's' | 'u' => {
                    let rest = flags.as_str();
                    let value = if rest.is_empty() {
                        (args.next().cloned()).ok_or_else(|| format!("-{f} needs a value"))?
                    } else {
                        rest.to_owned()
                    };
                    match f {
                        'c' => out.config = value.into(),
                        'g' => out.group = Some(value),
                        'P' => bird.pid_file = Some(value.into()),
                        's' => bird.socket = Some(value.into()),
                        'u' => out.user = Some(value),
                        _ => return Err("bgpfcd has no -D: use `log` in the file".to_owned()),
                    }
                    break;
                }
                _ => return Err(format!("unknown argument -{f}")),
            }
        }
    }
    out.bird = Some(bird);
    Ok(out)
}

/// Parse `argv[1..]`.
///
/// # Errors
/// A message to print, followed by [`USAGE`]; an empty message for
/// `--help`.
pub(crate) fn parse(args: &[String]) -> Result<Args, String> {
    let mut config = None;
    let mut check = false;
    let mut log_level = None;
    let mut fib = None;
    let mut route_times = false;
    let mut netns = None;
    let mut user = None;
    let mut group = None;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = || {
            args.get(i + 1)
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        let mut used_value = true;
        match flag {
            "-c" | "--config" => config = Some(PathBuf::from(value()?)),
            "--check" => {
                check = true;
                used_value = false;
            }
            "--log-level" => {
                log_level = Some(bgpfc_log::Level::parse(&value()?).ok_or("bad --log-level")?);
            }
            "--fib" => {
                fib = Some(match value()?.as_str() {
                    "dry-run" => FibMode::DryRun,
                    "install" => FibMode::Install,
                    _ => return Err("--fib takes dry-run or install".to_owned()),
                });
            }
            "--netns" => {
                netns =
                    Some(bgpfc_config::netns_path(&value()?).map_err(|e| format!("--netns {e}"))?);
            }
            "--route-times" => {
                route_times = true;
                used_value = false;
            }
            "--user" => user = Some(value()?),
            "--group" => group = Some(value()?),
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown argument {other}")),
        }
        i += if used_value { 2 } else { 1 };
    }
    if group.is_some() && user.is_none() {
        return Err("--group needs --user".to_owned());
    }
    Ok(Args {
        config: config.ok_or("-c FILE is required")?,
        check,
        log_level,
        fib,
        netns,
        route_times,
        user,
        group,
        bird: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn takes_the_arguments_of_bird() {
        let a = parse_bird(&argv("-f -u bird -g bird")).unwrap();
        assert_eq!(a.config, PathBuf::from("/etc/bird/bird.conf"));
        assert_eq!(
            (a.user.as_deref(), a.group.as_deref()),
            (Some("bird"), Some("bird"))
        );
        assert!(a.bird.unwrap().foreground && !a.check);
        let a = parse_bird(&argv("-Rpc /x/b.conf -s/x/b.ctl -P /x/pid -d")).unwrap();
        assert!(a.check && a.config == *"/x/b.conf");
        assert_eq!(a.log_level, Some(bgpfc_log::Level::Debug));
        let bird = a.bird.unwrap();
        assert_eq!(
            (bird.socket, bird.pid_file),
            (Some("/x/b.ctl".into()), Some("/x/pid".into()))
        );
        for bad in ["-x", "-c", "--check", "file", "-D /x"] {
            assert!(parse_bird(&argv(bad)).is_err(), "{bad}");
        }
        assert_eq!(parse_bird(&argv("--help")), Err(String::new()));
    }

    #[test]
    fn parses_flags() {
        let a = parse(&argv(
            "-c /etc/bgpfc/bgpfc.conf --check --log-level debug --fib install",
        ))
        .unwrap();
        assert_eq!(
            a,
            Args {
                config: PathBuf::from("/etc/bgpfc/bgpfc.conf"),
                check: true,
                log_level: Some(bgpfc_log::Level::Debug),
                fib: Some(FibMode::Install),
                netns: None,
                route_times: false,
                user: None,
                group: None,
                bird: None,
            }
        );
        let a = parse(&argv("-c x --user bgpfc --group net")).unwrap();
        assert_eq!(a.user.as_deref(), Some("bgpfc"));
        assert_eq!(a.group.as_deref(), Some("net"));
        let a = parse(&argv("--config x.conf")).unwrap();
        assert_eq!(a.config, PathBuf::from("x.conf"));
        assert!(!a.check);
        assert_eq!(a.log_level, None);
        assert_eq!(a.fib, None);
        assert_eq!(a.netns, None);
    }

    /// A name in /run/netns, or a path as it is (docs/config.md,
    /// "Network namespace"); the last one given counts, as for the other
    /// flags.
    #[test]
    fn parses_netns() {
        let a = parse(&argv("-c x --netns blue --check")).unwrap();
        assert_eq!(a.netns, Some(PathBuf::from("/run/netns/blue")));
        assert!(a.check);
        let a = parse(&argv("-c x --netns /proc/1/ns/net")).unwrap();
        assert_eq!(a.netns, Some(PathBuf::from("/proc/1/ns/net")));
        let a = parse(&argv("-c x --netns red --netns /var/run/netns/blue")).unwrap();
        assert_eq!(a.netns, Some(PathBuf::from("/var/run/netns/blue")));
        assert_eq!(
            parse(&argv("-c x --netns a/b")),
            Err(
                "--netns takes a name in /run/netns or an absolute path, not the relative \
                 path `a/b`"
                    .to_owned()
            )
        );
        for bad in ["-c x --netns", "-c x --netns ..", "-c x --netns ./blue"] {
            assert!(parse(&argv(bad)).is_err(), "{bad}");
        }
        let empty = vec![
            "-c".to_owned(),
            "x".to_owned(),
            "--netns".to_owned(),
            String::new(),
        ];
        assert!(parse(&empty).unwrap_err().contains("not an empty string"));
    }

    #[test]
    fn errors() {
        for bad in [
            "",
            "--check",
            "-c",
            "-c x --log-level loud",
            "-c x --fib maybe",
            "-c x --bogus",
            "-c x --group g",
        ] {
            assert!(parse(&argv(bad)).is_err(), "{bad}");
        }
        assert_eq!(parse(&argv("--help")), Err(String::new()));
    }
}
