//! `show radv interfaces` as BIRD's `birdc` has it.

use std::time::{Instant, SystemTime};

use bgpfc_birdc::command::TimeFormat;
use bgpfc_birdc::reply::code;
use bgpfc_filter::value::glob;

use crate::bird::{Lines, not_running, nothing};
use crate::daemon::Daemon;

impl Lines<'_> {
    /// The interfaces like `interface` of the protocol called `name`, or of all.
    pub(crate) fn radv(
        &mut self,
        d: &Daemon,
        name: Option<&str>,
        interface: Option<&str>,
    ) -> (u16, String) {
        let is_named = |p: &&crate::radv::Process| name.is_none_or(|n| n == p.name);
        let mut all = d.radv.iter().filter(is_named).peekable();
        if all.peek().is_none() {
            let text = match name {
                Some(n) if !d.radv.is_empty() => format!("{n}: Not a RAdv protocol"),
                _ => not_running("RAdv"),
            };
            return (code::PARSE_ERROR, text);
        }
        let number = code::of_other("RAdv", "interfaces");
        let now = Instant::now();
        for (i, p) in all.enumerate() {
            if i > 0 {
                self.line(number, "");
            }
            self.line(number, format!("{}:", p.name));
            let head = "Interface  Lifetime  Last RA       RA timer";
            self.line(number, head);
            for i in p.engine.interfaces() {
                let name = &i.config.name;
                if interface.is_some_and(|n| !glob(n, name)) {
                    continue;
                }
                let (last, lifetime) = i.last();
                let ago = last.map(|at| now.saturating_duration_since(at));
                let last = ago.and_then(|ago| SystemTime::now().checked_sub(ago));
                let last = self.show(last.unwrap_or(p.started), &TimeFormat::SHORT);
                let left = i.next().saturating_duration_since(now);
                let left = format!("{}.{:03}", left.as_secs(), left.subsec_millis());
                let text = format!("{name:<10} {lifetime:>8}  {last:<12}  {left:>8}");
                self.line(number, text);
            }
        }
        nothing()
    }
}
