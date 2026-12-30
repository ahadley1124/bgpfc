//! The command line.

use std::net::Ipv4Addr;
use std::path::PathBuf;

/// Usage text, also printed on a bad argument.
pub(crate) const USAGE: &str = "\
usage: bgpfc-igpd -c FILE [--check]

  -c, --config FILE   configuration file (docs/igp.md)
  --check             read and check FILE and the keys it names, then exit
  --under ROUTER-ID   run the OSPF and RIP of FILE, in BIRD's language, for the bgpfcd that
                      has started this (docs/bird.md)
  --only NAME,...     of these protocols of FILE
  --user USER         be USER, of --group or else of USER's own, once FILE is read, and keep
  --group GROUP       only the right to raw sockets and low ports
";

/// Parsed arguments.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Args {
    /// The configuration file.
    pub(crate) config: PathBuf,
    /// Check it and exit.
    pub(crate) check: bool,
    /// bgpfcd has started us, and says which router ID we have.
    pub(crate) under: Option<Ipv4Addr>,
    /// The protocols that it is to run.
    pub(crate) only: Vec<String>,
    /// Who to be instead of root, and of which group.
    pub(crate) user: Option<(String, Option<String>)>,
}

/// Parse the words after the name of the program.
///
/// # Errors
/// What is wrong with them; nothing for `--help`.
pub(crate) fn parse(words: &[String]) -> Result<Args, String> {
    let (mut config, mut check, mut under) = (None, false, None);
    let (mut user, mut group, mut only) = (None, None, Vec::new());
    let mut words = words.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "-c" | "--config" => {
                let value = words
                    .next()
                    .ok_or_else(|| format!("{word} needs a value"))?;
                config = Some(PathBuf::from(value));
            }
            "--check" => check = true,
            "--user" | "--group" => {
                let value = words.next().ok_or_else(|| format!("{word} needs a name"))?;
                let to = if word == "--user" {
                    &mut user
                } else {
                    &mut group
                };
                *to = Some(value.clone());
            }
            "--under" => {
                let id = words.next().and_then(|id| id.parse().ok());
                under = Some(id.ok_or_else(|| format!("{word} needs a router ID"))?);
            }
            "--only" => {
                let names = words.next().ok_or_else(|| format!("{word} needs names"))?;
                only = names.split(',').map(str::to_owned).collect();
            }
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let config = config.ok_or("-c FILE is required")?;
    if group.is_some() && user.is_none() {
        return Err("--group needs --user".to_owned());
    }
    Ok(Args {
        config,
        check,
        under,
        only,
        user: user.map(|u| (u, group)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_are_read() {
        let parse = |s: &str| {
            let words: Vec<String> = s.split_whitespace().map(str::to_owned).collect();
            parse(&words)
        };
        let args = parse("-c x --check").unwrap();
        assert_eq!((args.config, args.check), (PathBuf::from("x"), true));
        assert_eq!(parse("--help"), Err(String::new()));
        for bad in ["", "-c", "--check", "-c x y", "-c x --group g"] {
            assert!(parse(bad).is_err_and(|e| !e.is_empty()), "{bad}");
        }
    }
}
