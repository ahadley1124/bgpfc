//! `show rip interfaces` and `show rip neighbors` as BIRD's `birdc` has them.

use std::time::{Duration, Instant};

use bgpfc_birdc::reply::code;
use bgpfc_filter::value::glob;

use crate::bird::{Lines, not_running, nothing};
use crate::daemon::Daemon;

/// `d` in a column of seven.
fn seconds(d: Duration) -> String {
    format!("{:>7}", format!("{}.{:03}", d.as_secs(), d.subsec_millis()))
}

impl Lines<'_> {
    /// What of RIP `what` is, of the protocol called `name` and of interfaces like `interface`
    /// alone, if they are given.
    pub(crate) fn rip(
        &mut self,
        d: &Daemon,
        what: &str,
        name: Option<&str>,
        interface: Option<&str>,
    ) -> (u16, String) {
        let is_named = |p: &&crate::rip::Process| name.is_none_or(|n| n == p.name);
        let mut all = d.rip.iter().filter(is_named).peekable();
        if all.peek().is_none() {
            let text = match name {
                Some(n) if !d.rip.is_empty() => format!("{n}: Not a RIP protocol"),
                _ => not_running("RIP"),
            };
            return (code::PARSE_ERROR, text);
        }
        let number = code::of_other("RIP", what);
        let now = Instant::now();
        for (i, p) in all.enumerate() {
            if i > 0 {
                self.line(number, "");
            }
            self.line(number, format!("{}:", p.name));
            let interfaces = p.engine.interfaces();
            let interfaces =
                interfaces.filter(|i| interface.is_none_or(|n| glob(n, &i.config.name)));
            if what == "interfaces" {
                let head = "Interface  State  Metric   Nbrs   Timer";
                self.line(number, head);
                for i in interfaces {
                    let c = &i.config;
                    let text = format!(
                        "{:<10} {:<6} {:>6} {:>6} {}",
                        c.name,
                        if c.is_up { "Up" } else { "Down" },
                        c.metric,
                        p.engine.neighbors(c.index).count(),
                        seconds(p.engine.next_update(c.index, now))
                    );
                    self.line(number, text);
                }
                continue;
            }
            let head = "IP address                Interface  Metric Routes    Seen";
            self.line(number, head);
            for i in interfaces {
                let c = &i.config;
                for n in p.engine.neighbors(c.index) {
                    let text = format!(
                        "{:<25} {:<10} {:>6} {:>6} {}",
                        n.address.to_string(),
                        c.name,
                        c.metric,
                        n.routes,
                        seconds(now.saturating_duration_since(n.seen))
                    );
                    self.line(number, text);
                }
            }
        }
        nothing()
    }
}
