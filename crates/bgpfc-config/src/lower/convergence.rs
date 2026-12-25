//! The `convergence` block (`docs/config.md`, "Convergence").

use std::path::PathBuf;

use super::{Lowerer, Once};
use crate::ast::Convergence;
use crate::parser::Statement;

/// The bounds of every time in the block, in seconds.
const TIMES: std::ops::RangeInclusive<u32> = 0..=3600;

impl Lowerer {
    pub(super) fn convergence(&mut self, s: &Statement) -> Option<Convergence> {
        let mut startup_wait = Once::new("startup-wait");
        let mut on_converged = Once::new("on-converged");
        let mut ready = Once::new("ready");
        let mut on_stopping = Once::new("on-stopping");
        let mut stop_wait = Once::new("stop-wait");
        let mut drain = Once::new("drain");
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "startup-wait" => startup_wait.read(self, t, Self::wait_time),
                "on-converged" => on_converged.read(self, t, Self::program),
                "ready" => ready.read(self, t, Self::ready),
                "on-stopping" => on_stopping.read(self, t, Self::program),
                "stop-wait" => stop_wait.read(self, t, Self::wait_time),
                "drain" => drain.read(self, t, Self::wait_time),
                _ => self.unknown(t, "`convergence`"),
            }
        }
        if stop_wait.seen && !on_stopping.seen {
            self.err(s.pos, "`stop-wait` needs an `on-stopping`");
        }
        let d = Convergence::default();
        Some(Convergence {
            startup_wait: startup_wait.value.unwrap_or(d.startup_wait),
            on_converged: on_converged.value,
            ready_when_converged: ready.value.unwrap_or(d.ready_when_converged),
            on_stopping: on_stopping.value,
            stop_wait: stop_wait.value.unwrap_or(d.stop_wait),
            drain: drain.value.unwrap_or(d.drain),
        })
    }

    fn wait_time(&mut self, t: &Statement) -> Option<u32> {
        let a = self.arg(t)?;
        let n = a.value.parse().ok().filter(|n| TIMES.contains(n));
        if n.is_none() {
            let text = format!("`{}` is not a number of seconds (0-3600)", a.value);
            self.err(a.pos, text);
        }
        n
    }

    /// `ready started|converged`.
    fn ready(&mut self, t: &Statement) -> Option<bool> {
        let a = self.arg(t)?;
        match a.value.as_str() {
            "started" => Some(false),
            "converged" => Some(true),
            other => {
                self.err(a.pos, format!("`{other}` is not `started` or `converged`"));
                None
            }
        }
    }

    fn program(&mut self, t: &Statement) -> Option<PathBuf> {
        let a = self.arg(t)?;
        if !a.value.starts_with('/') {
            let text = format!("`{}` needs an absolute path", t.keyword);
            self.err(a.pos, text);
            return None;
        }
        Some(PathBuf::from(&a.value))
    }
}
