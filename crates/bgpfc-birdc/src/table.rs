//! The table of the commands: what a client needs to complete words and to help.

/// A command.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    /// Its words.
    pub words: &'static str,
    /// Its arguments.
    pub args: &'static str,
    /// What it does. Empty for an option, which is only completed.
    pub help: &'static str,
    /// Whether it is itself a command, or only the beginning of some.
    pub is_command: bool,
}

const fn command(words: &'static str, args: &'static str, help: &'static str) -> Entry {
    Entry {
        words,
        args,
        help,
        is_command: true,
    }
}

const fn group(words: &'static str, args: &'static str, help: &'static str) -> Entry {
    Entry {
        words,
        args,
        help,
        is_command: false,
    }
}

/// All of them, as `?` lists them.
pub const TABLE: &[Entry] = &[
    group("configure", "...", "read the configuration again"),
    command(
        "configure",
        "[\"<file>\"] [timeout [<sec>]]",
        "read the configuration again and apply it",
    ),
    command(
        "configure check",
        "[\"<file>\"]",
        "say whether a configuration is right, and change nothing",
    ),
    command(
        "configure confirm",
        "",
        "keep the configuration, and do not go back to the one before",
    ),
    command(
        "configure soft",
        "[\"<file>\"] [timeout [<sec>]]",
        "apply it without looking at the routes again for changed filters",
    ),
    command(
        "configure soft timeout",
        "[<sec>]",
        "the same, and go back unless it is confirmed in time",
    ),
    command(
        "configure status",
        "",
        "whether a configuration is being applied or waits for confirmation",
    ),
    command(
        "configure timeout",
        "[<sec>]",
        "apply it, and go back unless it is confirmed in time",
    ),
    command("configure undo", "", "go back to the configuration before"),
    group("debug", "...", "what is logged of protocols"),
    command(
        "debug",
        "(<protocol> | <channel> | \"<pattern>\" | all) (all | off | { states|routes|filters|interfaces|events|packets [, ...] })",
        "what is logged of protocols",
    ),
    command(
        "disable",
        "(<protocol> | \"<pattern>\" | all) [message]",
        "stop protocols until they are enabled",
    ),
    command("down", "", "stop the daemon"),
    group("dump", "...", "write what the daemon holds to a file"),
    command("dump ao keys", "\"<file>\"", "the keys of TCP-AO"),
    command(
        "dump attribute stats",
        "\"<file>\"",
        "how the attributes are kept",
    ),
    command("dump attributes", "\"<file>\"", "the attributes of routes"),
    command("dump events", "\"<file>\"", "the log of events"),
    command("dump filter all", "\"<file>\"", "the filters"),
    command("dump interfaces", "\"<file>\"", "the interfaces"),
    command("dump neighbors", "\"<file>\"", "the next hops"),
    command("dump protocols", "\"<file>\"", "the protocols"),
    command("dump resources", "\"<file>\"", "what takes memory"),
    command("dump routes", "\"<file>\"", "the routing tables"),
    command("dump sockets", "\"<file>\"", "the sockets"),
    command("dump tables", "\"<file>\"", "the tables"),
    group("echo", "...", "have the log shown here"),
    command(
        "echo",
        "(all | off | { debug|trace|info|remote|warning|error|auth [, ...] }) [<buffer-size>]",
        "have the log shown here",
    ),
    command(
        "enable",
        "(<protocol> | \"<pattern>\" | all) [message]",
        "start protocols that were disabled",
    ),
    command("eval", "<expr>", "work out an expression"),
    command("exit", "", "leave"),
    group(
        "graceful",
        "restart",
        "stop, with the routes kept until the next start",
    ),
    command(
        "graceful restart",
        "",
        "stop, with the routes kept until the next start",
    ),
    command("help", "", "how to use this"),
    group("mrt dump", "...", "write a table to an MRT file"),
    command(
        "mrt dump",
        "[table <name>|\"<pattern>\"] [to \"<file>\"] [filter <filter>|where <where filter>]",
        "write a table to an MRT file",
    ),
    group(
        "mrtdump",
        "...",
        "what is written of protocols to the MRT log",
    ),
    command(
        "mrtdump",
        "(<protocol> | \"<pattern>\" | all) (all | off | { states|messages [, ...] })",
        "what is written of protocols to the MRT log",
    ),
    command("quit", "", "leave"),
    group("reload", "...", "import or export routes again"),
    group("reload bgp", "...", "have routes sent again"),
    command(
        "reload bgp",
        "[<name>]",
        "have the neighbor send its routes, and send ours again",
    ),
    command(
        "reload bgp in",
        "[<name>]",
        "have the neighbor send its routes again",
    ),
    command("reload bgp out", "[<name>]", "send our routes again"),
    group(
        "reload filters",
        "...",
        "put routes through the filters again",
    ),
    command(
        "reload filters",
        "(<protocol> | \"<pattern>\" | all) [partial <prefix>]",
        "import and export the routes again",
    ),
    command(
        "reload filters in",
        "<protocol> | \"<pattern>\" | all",
        "import the routes again",
    ),
    command(
        "reload filters out",
        "<protocol> | \"<pattern>\" | all",
        "export the routes again",
    ),
    command(
        "restart",
        "(<protocol> | \"<pattern>\" | all) [message]",
        "stop protocols and start them again",
    ),
    command(
        "restrict",
        "",
        "allow only what changes nothing from here on",
    ),
    group("show", "...", "look at something"),
    group("show babel", "...", "the Babel protocol"),
    command("show babel entries", "[<name>]", "its destinations"),
    command(
        "show babel interfaces",
        "[<name>] [\"<interface>\"]",
        "its interfaces",
    ),
    command(
        "show babel neighbors",
        "[<name>] [\"<interface>\"]",
        "its neighbors",
    ),
    command("show babel routes", "[<name>]", "its routes"),
    group("show bfd", "...", "the BFD protocol"),
    group("show bfd sessions", "...", "the BFD sessions"),
    command(
        "show bfd sessions",
        "[<name>] [address <ip|prefix>] [(interface|dev) \"<name>\"] [ipv4|ipv6] [direct|multihop] [all]",
        "the BFD sessions",
    ),
    command("show interfaces", "", "the interfaces of the router"),
    command("show interfaces summary", "", "the same, a line for each"),
    command("show memory", "", "the memory in use"),
    command(
        "show mpls ranges",
        "[<MPLS domain> | <MPLS range>]",
        "the ranges of labels",
    ),
    group("show ospf", "...", "the OSPF protocol"),
    command("show ospf", "[<name>]", "the OSPF protocol and its areas"),
    command(
        "show ospf interface",
        "[<name>] [\"<interface>\"]",
        "its interfaces",
    ),
    group("show ospf lsadb", "...", "its database"),
    command(
        "show ospf lsadb",
        "[global | area <id> | link] [type <num>] [lsid <id>] [self | router <id>] [<proto>]",
        "its database",
    ),
    command(
        "show ospf neighbors",
        "[<name>] [\"<interface>\"]",
        "its neighbors",
    ),
    group("show ospf state", "[all] [<name>]", "the network it knows"),
    command("show ospf state", "[<name>]", "the network it reaches"),
    command(
        "show ospf state all",
        "[<name>]",
        "all of the network it knows",
    ),
    group(
        "show ospf topology",
        "[all] [<name>]",
        "the routers and links it knows",
    ),
    command(
        "show ospf topology",
        "[<name>]",
        "the routers and links it reaches",
    ),
    command(
        "show ospf topology all",
        "[<name>]",
        "all routers and links it knows",
    ),
    command(
        "show protocols",
        "[<protocol> | \"<pattern>\"]",
        "the protocols, a line for each",
    ),
    command(
        "show protocols all",
        "[<protocol> | \"<pattern>\"]",
        "the same with all there is to say of them",
    ),
    command(
        "show radv interfaces",
        "[<name>] [\"<interfaces>\"]",
        "the interfaces of router advertisements",
    ),
    group("show rip", "...", "the RIP protocol"),
    command(
        "show rip interfaces",
        "[<name>] [\"<interface>\"]",
        "its interfaces",
    ),
    command(
        "show rip neighbors",
        "[<name>] [\"<interface>\"]",
        "its neighbors",
    ),
    group("show route", "...", "the routes"),
    command(
        "show route",
        "[<prefix>|for <prefix>|for <ip>|in <prefix>] [table <t>] [(import|export) table <p>.<c>] [filter <f>|where <cond>] [all] [primary] [filtered] [(export|preexport|noexport) <p>] [protocol <p>] [stats|count]",
        "the routes",
    ),
    command("show static", "[<name>]", "the routes of our own"),
    command("show status", "", "the router and since when it runs"),
    group("show symbols", "...", "the names in the configuration"),
    command(
        "show symbols",
        "[table|filter|function|protocol|template|<symbol>]",
        "the names in the configuration",
    ),
    command("show threads", "", "the threads"),
    command("show threads all", "", "the threads and what each does"),
    group("timeformat", "...", "how times are shown here"),
    command(
        "timeformat",
        "\"<format1>\" [limit \"format2\"] | iso (short | long) [ ms | us ]",
        "how times are shown here",
    ),
];

/// The commands with options that are words. A client completes those, but sends them as
/// they are typed: only the words of a command have short forms.
const OPTIONS: [(&str, &[&str]); 7] = [
    (
        "debug",
        &[
            "all",
            "off",
            "states",
            "routes",
            "filters",
            "interfaces",
            "events",
            "packets",
        ],
    ),
    ("mrt dump", &["table", "to", "filter", "where"]),
    (
        "show bfd sessions",
        &[
            "address",
            "interface",
            "dev",
            "all",
            "ipv4",
            "ipv6",
            "direct",
            "multihop",
        ],
    ),
    (
        "show ospf lsadb",
        &["global", "area", "link", "type", "lsid", "self", "router"],
    ),
    (
        "show route",
        &[
            "for",
            "in",
            "table",
            "filter",
            "where",
            "all",
            "primary",
            "filtered",
            "import",
            "export",
            "exported",
            "preexport",
            "noexport",
            "protocol",
            "stats",
            "count",
        ],
    ),
    (
        "show symbols",
        &["table", "filter", "function", "protocol", "template"],
    ),
    ("timeformat", &["iso", "short", "long", "ms", "us"]),
];

/// Those that begin with `path`, as words of their own after it, each once.
fn children(path: &str) -> Vec<&'static str> {
    let mut all: Vec<&'static str> = Vec::new();
    for e in TABLE {
        let rest = match path {
            "" => Some(e.words),
            _ => e.words.strip_prefix(path).and_then(|r| r.strip_prefix(' ')),
        };
        if let Some(word) = rest.and_then(|r| r.split(' ').next())
            && !word.is_empty()
            && !all.contains(&word)
        {
            all.push(word);
        }
    }
    all
}

/// The word after `path` that `short` stands for: itself, or the only one that begins with
/// it. `Err` has those that do if there are several.
fn long(path: &str, short: &str) -> Result<Option<&'static str>, Vec<&'static str>> {
    let mut all = children(path);
    if let Some(same) = all.iter().find(|w| **w == short) {
        return Ok(Some(same));
    }
    all.retain(|w| w.starts_with(short));
    // These give way to `route`.
    if all.len() > 1 {
        all.retain(|w| !matches!(*w, "rip" | "radv"));
    }
    match all.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one)),
        _ => Err(all),
    }
}

/// The command that `line` begins with, its words in full, and what follows them.
fn command_of(line: &str) -> Result<(String, &str), String> {
    let mut path = String::new();
    let mut rest = line;
    while !OPTIONS.iter().any(|(of, _)| *of == path) {
        let word = rest.trim_start();
        let word = word.split(char::is_whitespace).next().unwrap_or_default();
        if word.is_empty() {
            break;
        }
        match long(&path, word) {
            Ok(None) => break,
            Ok(Some(w)) => path = join(&path, w),
            Err(several) => {
                let list = several.iter().map(|w| help_line(&join(&path, w)));
                return Err(list.collect::<Vec<_>>().join("\n"));
            }
        }
        rest = (rest.trim_start().get(word.len()..)).unwrap_or_default();
    }
    Ok((path, rest))
}

/// `line` with the words of the command in full: `sh pro all` is `show protocols all`.
///
/// # Errors
/// What to say if it is no command, or may be several.
pub fn expand(line: &str) -> Result<String, String> {
    let (command, rest) = command_of(line)
        .map_err(|several| format!("Ambiguous command, possible expansions are:\n{several}"))?;
    if !TABLE.iter().any(|e| e.is_command && e.words == command) {
        return Err("No such command. Press `?' for help.".to_owned());
    }
    Ok(command + rest)
}

fn join(a: &str, b: &str) -> String {
    match (a, b) {
        ("", b) => b.to_owned(),
        (a, "") => a.to_owned(),
        (a, b) => format!("{a} {b}"),
    }
}

/// The words that may stand where the last one of `line` does, which is not finished.
#[must_use]
pub fn complete(line: &str) -> Vec<&'static str> {
    let last = line.rsplit(char::is_whitespace).next().unwrap_or_default();
    let before = line.strip_suffix(last).unwrap_or_default();
    let Ok((path, rest)) = command_of(before) else {
        return Vec::new();
    };
    let options = OPTIONS.iter().find(|(of, _)| *of == path);
    let mut all = match options {
        Some((_, words)) => words.to_vec(),
        None if rest.trim().is_empty() => children(&path),
        None => Vec::new(),
    };
    all.retain(|w| w.starts_with(last));
    all
}

/// A line for each command that begins with `words`, or one for all of them.
fn help_line(words: &str) -> String {
    let mut entries = TABLE.iter().filter(|e| e.words == words);
    let group = TABLE.iter().find(|e| e.words == words && !e.is_command);
    if let Some(e) = group.or_else(|| entries.next()) {
        return format!("{:<45}  {}", format!("{} {}", e.words, e.args), e.help);
    }
    let below = children(words);
    let lines = below.iter().map(|w| help_line(&join(words, w)));
    lines.collect::<Vec<_>>().join("\n")
}

/// What `?` prints after `line`: the command it is, and those that begin with it.
#[must_use]
pub fn help(line: &str) -> String {
    let path = match command_of(line) {
        Ok((path, _)) => path,
        Err(several) => return several,
    };
    let mut lines = Vec::new();
    if let Some(e) = TABLE.iter().find(|e| e.is_command && e.words == path) {
        lines.push(format!(
            "{:<45}  {}",
            format!("{} {}", e.words, e.args),
            e.help
        ));
    }
    if !OPTIONS.iter().any(|(of, _)| *of == path) {
        lines.extend(children(&path).iter().map(|w| help_line(&join(&path, w))));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_forms_stand_for_the_command() {
        for (short, full) in [
            ("sh pro", Ok("show protocols")),
            ("s p", Ok("show protocols")),
            ("sh proto all up1", Ok("show protocols all up1")),
            ("s r for 192.0.2.1 pri", Ok("show route for 192.0.2.1 pri")),
            ("conf", Ok("configure")),
            ("conf s", Err("Ambiguous")),
            ("conf so timeout 5", Ok("configure soft timeout 5")),
            ("conf \"new.conf\"", Ok("configure \"new.conf\"")),
            ("rel fil in up1", Ok("reload filters in up1")),
            ("res all", Err("Ambiguous")),
            ("rest all", Err("Ambiguous")),
            ("resta all", Ok("restart all")),
            (
                "dis up1 \"for the night\"",
                Ok("disable up1 \"for the night\""),
            ),
            ("show", Err("No such command")),
            ("frobnicate", Err("No such command")),
            ("", Err("No such command")),
        ] {
            match (expand(short), full) {
                (Ok(a), Ok(b)) => assert_eq!(a, b, "{short}"),
                (Err(a), Err(b)) => assert!(a.starts_with(b), "{short}: {a}"),
                (a, b) => panic!("{short}: {a:?}, not {b:?}"),
            }
        }
    }

    #[test]
    fn words_are_completed() {
        assert_eq!(complete("sh"), ["show"]);
        assert_eq!(complete("show pro"), ["protocols"]);
        assert_eq!(complete("show route pri"), ["primary"]);
        assert_eq!(complete("reload "), ["bgp", "filters"]);
        assert_eq!(complete("show route table x al"), ["all"]);
        assert_eq!(complete("show protocols up"), [""; 0]);
    }

    #[test]
    fn help_names_what_there_is() {
        let all = help("");
        for w in [
            "show ...",
            "configure ...",
            "enable (<protocol>",
            "eval <expr>",
        ] {
            assert!(all.contains(w), "{w} in\n{all}");
        }
        assert!(help("show protocols").starts_with("show protocols [<protocol>"));
        assert!(help("show protocols").contains("show protocols all"));
        assert!(help("conf s").contains("configure soft"));
    }
}
