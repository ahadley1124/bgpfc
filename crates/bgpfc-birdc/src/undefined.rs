//! What BIRD 3.4.1 says of a name in a command that its configuration does not have: which
//! kind of word it found, and which it expected, by where the name stands.

use crate::table::TABLE;

/// The name that `error`, one of ours, says is not there: a word that nothing has, unless
/// `is_defined` says that it stands for something else.
///
/// Time: O(n), n the words of all commands.
#[must_use]
pub fn name_of(error: &str, is_defined: impl Fn(&str) -> bool) -> Option<&str> {
    const WRONG: &str = "syntax error, unexpected ";
    let name = match error.strip_prefix(WRONG) {
        Some(rest) => rest.strip_prefix("CF_SYM_UNDEFINED: ").unwrap_or(rest),
        None => error,
    };
    let (name, rest) = name.split_once(": ").unwrap_or((name, ""));
    let is_ours = match error.strip_prefix(WRONG) {
        Some(_) => rest.is_empty() || rest == "no such filter",
        None => rest.starts_with("Not a ") && rest.ends_with(" protocol"),
    };
    let is_name = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    (is_ours && is_name(name) && !is_word(name) && !is_defined(name)).then_some(name)
}

/// Whether some command has the word `w`, or it says that there is no more.
fn is_word(w: &str) -> bool {
    w == "END"
        || TABLE.iter().any(|e| {
            // Without what stands for something: `<file>`.
            let args = (e.args.split('<')).map(|a| a.split_once('>').map_or(a, |(_, rest)| rest));
            let words = std::iter::once(e.words).chain(args);
            let mut words = words.flat_map(|a| a.split(|c: char| !c.is_ascii_alphanumeric()));
            words.any(|k| k.eq_ignore_ascii_case(w))
        })
}

/// What BIRD says of `name` in `line`.
///
/// Time: O(n), n the length of the line.
#[must_use]
pub fn undefined(line: &str, name: &str) -> String {
    let words = line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
    let before: Vec<&str> = words
        .filter(|w| !w.is_empty())
        .take_while(|w| *w != name)
        .collect();
    let mut text = "syntax error, unexpected CF_SYM_UNDEFINED".to_owned();
    if let Some(all) = expected(&before) {
        text.push_str(", expecting ");
        text.push_str(all);
    }
    text
}

/// What may stand after `before`, where BIRD lists it: it does not where there is more than a
/// few.
fn expected(before: &[&str]) -> Option<&'static str> {
    const END_OR_PATTERN: &str = "END or CF_SYM_KNOWN or TEXT";
    const END_PATTERN_OR_ALL: &str = "END or CF_SYM_KNOWN or TEXT or ALL";
    const PATTERN: &str = "CF_SYM_KNOWN or TEXT or ALL";
    Some(match before {
        ["show", "protocols"] | ["show", "ospf", "state" | "topology"] => END_PATTERN_OR_ALL,
        ["show", "protocols", "all"]
        | ["show", "ospf", "interface" | "neighbors"]
        | ["show", "ospf", "state" | "topology", "all"]
        | ["show", "rip" | "babel", _] => END_OR_PATTERN,
        ["show", "static"] => "END or CF_SYM_KNOWN",
        ["show", "interfaces"] => "END or SUMMARY",
        ["show", "status" | "memory" | "threads"]
        | ["down"]
        | ["show", "protocols", _]
        | ["show", "interfaces", "summary"] => "END",
        ["disable" | "enable" | "restart", _] => "END or TEXT",
        ["show", "route", .., "export"] => "CF_SYM_KNOWN or TABLE",
        ["show", "route", .., "import" | "export", "table"]
        | [
            "show",
            "route",
            ..,
            "protocol" | "noexport" | "preexport" | "exported",
        ] => "CF_SYM_KNOWN",
        ["show", "route", .., "table"] => "CF_SYM_KNOWN or ALL",
        ["show", "route", "for"] => "IP4 or IP6 or VPN_RD or CF_SYM_KNOWN",
        ["disable" | "enable" | "restart" | "debug" | "mrtdump"]
        | ["reload", "filters" | "bgp", "in" | "out"] => PATTERN,
        ["timeformat"] => "CF_SYM_KNOWN or TEXT or '(' or ISO",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What BIRD 3.4.1 answered to each.
    const ANSWERS: &str = "\
show protocols nosuch|END or CF_SYM_KNOWN or TEXT or ALL
show protocols all nosuch|END or CF_SYM_KNOWN or TEXT
show route protocol nosuch|CF_SYM_KNOWN
show route table nosuch|CF_SYM_KNOWN or ALL
show route count table nosuch|CF_SYM_KNOWN or ALL
show route import table nosuch.ipv4|CF_SYM_KNOWN
show route export table nosuch.ipv4|CF_SYM_KNOWN
show route export nosuch|CF_SYM_KNOWN or TABLE
show route noexport nosuch|CF_SYM_KNOWN
show route preexport nosuch|CF_SYM_KNOWN
show route exported nosuch|CF_SYM_KNOWN
show route filter nosuch|
show route where nosuch|
show route in nosuch|
show route for nosuch|IP4 or IP6 or VPN_RD or CF_SYM_KNOWN
show route nosuch|
show route table master4 protocol nosuch|CF_SYM_KNOWN
show route table nosuch protocol nosuch|CF_SYM_KNOWN or ALL
disable nosuch|CF_SYM_KNOWN or TEXT or ALL
enable nosuch|CF_SYM_KNOWN or TEXT or ALL
restart nosuch|CF_SYM_KNOWN or TEXT or ALL
reload filters nosuch|
reload filters in nosuch|CF_SYM_KNOWN or TEXT or ALL
reload bgp nosuch|
reload bgp in nosuch|CF_SYM_KNOWN or TEXT or ALL
show ospf nosuch|
show ospf interface nosuch|END or CF_SYM_KNOWN or TEXT
show ospf neighbors nosuch|END or CF_SYM_KNOWN or TEXT
show ospf state nosuch|END or CF_SYM_KNOWN or TEXT or ALL
show ospf state all nosuch|END or CF_SYM_KNOWN or TEXT
show ospf topology nosuch|END or CF_SYM_KNOWN or TEXT or ALL
show ospf lsadb nosuch|
show rip interfaces nosuch|END or CF_SYM_KNOWN or TEXT
show rip neighbors nosuch|END or CF_SYM_KNOWN or TEXT
show babel entries nosuch|END or CF_SYM_KNOWN or TEXT
show static nosuch|END or CF_SYM_KNOWN
show bfd sessions nosuch|
show symbols nosuch|
show symbols table nosuch|
debug nosuch off|CF_SYM_KNOWN or TEXT or ALL
debug nosuch.ipv4 off|CF_SYM_KNOWN or TEXT or ALL
mrtdump nosuch off|CF_SYM_KNOWN or TEXT or ALL
eval nosuch|
show interfaces nosuch|END or SUMMARY
show status nosuch|END
show interfaces summary nosuch|END
show protocols one nosuch|END
disable one nosuch|END or TEXT
configure nosuch|
timeformat nosuch|CF_SYM_KNOWN or TEXT or '(' or ISO
down nosuch|END";

    #[test]
    fn an_undefined_name_is_told_as_bird_does() {
        for line in ANSWERS.lines() {
            let (line, expected) = line.split_once('|').unwrap();
            let said = undefined(line, "nosuch");
            let said = said.strip_prefix("syntax error, unexpected CF_SYM_UNDEFINED");
            let said = said.map(|s| s.strip_prefix(", expecting ").unwrap_or(s));
            assert_eq!(said, Some(expected), "{line}");
        }
    }

    #[test]
    fn only_a_name_that_nothing_has_is_one() {
        let of = |error| name_of(error, |n| n == "there");
        for error in [
            "syntax error, unexpected CF_SYM_UNDEFINED: x_1",
            "syntax error, unexpected x_1",
            "syntax error, unexpected x_1: no such filter",
            "x_1: Not a OSPF protocol",
        ] {
            assert_eq!(of(error), Some("x_1"), "{error}");
        }
        for error in [
            "syntax error, unexpected there",
            "there: Not a RIP protocol",
            "syntax error, unexpected table",
            "syntax error, unexpected END",
            "syntax error, unexpected 7",
            "syntax error, unexpected (",
            "x_1: is not up",
            "There is no RIP protocol running",
            "syntax error, unexpected CF_SYM_UNDEFINED, expecting END",
        ] {
            assert_eq!(of(error), None, "{error}");
        }
    }
}
