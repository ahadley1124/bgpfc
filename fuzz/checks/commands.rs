//! A line from one of the sockets, or a request over HTTP, may be anything: it is read or
//! refused, never a panic, and what it has to evaluate comes to an end.

use bgpfc_birdc::command::Command;
use bgpfc_birdc::table;
use bgpfc_control::http;
use bgpfc_control::proto::{Request, Response};
use bgpfc_filter::run::{Nothing, evaluate, run};

/// Check the property above for one input.
pub(crate) fn check(data: &[u8]) {
    if let Ok(r) = http::Request::read_from(&mut &*data) {
        let _ = (r.bearer_token(), r.param("x"), r.header("host"));
    }
    let _ = Response::read_from(&mut &*data);
    let text = String::from_utf8_lossy(data);
    if let Ok(r) = Request::parse(&text) {
        let line = Request::format(&r.words);
        let again = Request::parse(line.trim_end_matches('\n')).expect("a line of ours");
        assert_eq!(again.words.len(), r.words.len());
    }
    let _ = (
        table::expand(&text),
        table::help(&text),
        table::complete(&text),
    );
    match Command::parse(&text) {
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
}
