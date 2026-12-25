//! The command line.

use std::path::PathBuf;

/// Usage text, also printed on a bad argument.
pub(crate) const USAGE: &str = "\
usage: bgpfc-igpd -c FILE [--check]

  -c, --config FILE   configuration file (docs/igp.md)
  --check             read and check FILE and the keys it names, then exit
";

/// Parsed arguments.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Args {
    /// The configuration file.
    pub(crate) config: PathBuf,
    /// Check it and exit.
    pub(crate) check: bool,
}

/// Parse the words after the name of the program.
///
/// # Errors
/// What is wrong with them; nothing for `--help`.
pub(crate) fn parse(words: &[String]) -> Result<Args, String> {
    let (mut config, mut check) = (None, false);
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
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let config = config.ok_or("-c FILE is required")?;
    Ok(Args { config, check })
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
        for bad in ["", "-c", "--check", "-c x y"] {
            assert!(parse(bad).is_err_and(|e| !e.is_empty()), "{bad}");
        }
    }
}
