//! A line from the socket may be anything: it is read or refused, and never a panic.

use std::net::IpAddr;

use bgpfc_birdc::command::{Command, Filter};
use bgpfc_birdc::expr::{Subject, accepts};
use bgpfc_birdc::table;
use bgpfc_birdc::value::{Segment, Value, constant};
use bgpfc_wire::prefix::Prefix;
use proptest::prelude::*;

struct Route;

impl Subject for Route {
    fn attribute(&self, name: &str) -> Option<Value> {
        Some(match name {
            "net" => Value::Net("192.0.2.0/24".parse::<Prefix>().ok()?),
            "bgp_path" => Value::Path(vec![Segment {
                is_set: false,
                is_confederation: false,
                asns: vec![65001, 174],
            }]),
            "bgp_community" => Value::List(vec![Value::Pair(174, 9)]),
            "from" => Value::Ip(IpAddr::from([192, 0, 2, 1])),
            "bgp_med" => Value::Void,
            _ => return None,
        })
    }

    fn roa_check(&self, _: Option<(Prefix, u32)>) -> Option<Value> {
        constant("ROA_VALID")
    }
}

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
            let _ = e.value(&Route).map(|v| v.evaluated());
        }
        Ok(Command::ShowRoute(r)) => match &r.filter {
            Some(Filter::Where(e)) => {
                let _ = e.holds(&Route);
            }
            Some(Filter::Block(b)) => {
                let _ = accepts(b, &Route);
            }
            _ => {}
        },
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
