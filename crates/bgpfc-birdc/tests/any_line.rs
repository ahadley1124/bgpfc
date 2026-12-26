//! A line from the socket may be anything: it is read or refused, and never a panic.

use bgpfc_birdc::command::Command;
use bgpfc_birdc::table;
use bgpfc_filter::run::{Nothing, evaluate, run};
use proptest::prelude::*;

/// Words of commands and expressions, in no order.
fn words() -> impl Strategy<Value = String> {
    let word = prop::sample::select(vec![
        "show",
        "route",
        "protocols",
        "all",
        "where",
        "filter",
        "{",
        "}",
        "if",
        "then",
        "else",
        "accept",
        "reject",
        ";",
        "net",
        "~",
        "!~",
        "=",
        "!=",
        "<",
        ">",
        "&&",
        "||",
        "!",
        "(",
        ")",
        "[",
        "]",
        "[=",
        "=]",
        "*",
        "?",
        "+",
        "-",
        "/",
        ".",
        "..",
        ",",
        "1",
        "4294967295",
        "0",
        "10.0.0.0/8",
        "10.0.0.1",
        "2001:db8::/32",
        "bgp_path",
        "bgp_community",
        "bgp_med",
        "from",
        "len",
        "last",
        "first",
        "defined",
        "roa_check",
        "r4",
        "rt",
        "\"x*\"",
        "'n'",
        "for",
        "in",
        "table",
        "export",
        "count",
        "eval",
        "configure",
        "timeout",
        "disable",
        "up1",
        "true",
        "RTS_BGP",
        "+empty+",
        "mrt",
        "dump",
        "to",
        "timeformat",
        "iso",
        "long",
        "debug",
        "off",
    ]);
    prop::collection::vec(word, 0..14).prop_map(|w| w.join(" "))
}

fn read(line: &str) {
    match Command::parse(line) {
        Ok(Command::Eval(e)) => {
            let _ = evaluate(&e, &mut Nothing).map(|v| v.to_string());
        }
        Ok(Command::ShowRoute(r)) => {
            if let Some(filter) = &r.filter {
                let _ = run(filter, &mut Nothing).accepts;
            }
        }
        _ => {}
    }
    let _ = (
        table::expand(line),
        table::help(line),
        table::complete(line),
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn of_words(line in words()) {
        read(&line);
        read(&format!("eval {line}"));
        read(&format!("show route where {line}"));
        read(&format!("show route filter {{ {line}"));
    }

    #[test]
    fn of_anything(line in ".*") {
        read(&line);
        read(&format!("show route {line}"));
    }
}
