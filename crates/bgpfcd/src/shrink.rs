//! When to have the memory of routes that are gone returned to the system.
//!
//! The C library keeps what is freed for later, so that bgpfcd would stay as
//! large as it ever was. To return it takes some milliseconds of the RIB
//! thread, so it is done once the table has shrunk to half: a table that
//! comes and goes costs one call each time it goes, however large, and one
//! that changes all the time and keeps its size costs none.

use std::time::{Duration, Instant};

/// How long after the last change, at the least, the routes are counted: a
/// table that is withdrawn is gone by then.
const SETTLE: Duration = Duration::from_secs(1);

/// The routes, as far as they matter here.
#[derive(Debug, Default)]
pub(crate) struct Shrink {
    /// The most there were since memory was returned.
    most: usize,
    /// When to count next, after a change.
    due: Option<Instant>,
}

impl Shrink {
    /// Fewer routes than this are not worth it.
    pub(crate) const WORTH: usize = 50_000;

    /// Something may have changed at `now`.
    pub(crate) fn changed(&mut self, now: Instant) {
        self.due.get_or_insert(now + SETTLE);
    }

    /// When to call [`Shrink::check`] though nothing happens.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.due
    }

    /// Whether memory is to be returned: once the count is due and `routes`
    /// are at most half of what there were.
    pub(crate) fn check(&mut self, routes: impl FnOnce() -> usize, now: Instant) -> bool {
        if self.due.is_none_or(|at| now < at) {
            return false;
        }
        self.due = None;
        let routes = routes();
        self.most = self.most.max(routes);
        if self.most < Shrink::WORTH || routes > self.most / 2 {
            return false;
        }
        self.most = routes;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_memory_when_half_is_gone() {
        let t = Instant::now();
        let mut s = Shrink::default();
        let mut at = 0;
        let mut count = |routes: usize| {
            at += 2;
            let now = t + Duration::from_secs(at);
            s.changed(now);
            assert!(!s.check(|| unreachable!(), now), "too soon");
            let due = s.next_deadline().unwrap();
            let returned = s.check(|| routes, due);
            assert_eq!(s.next_deadline(), None);
            returned
        };
        let steps = [
            (1_000_000, false),
            (600_000, false),
            (900_000, false),
            (500_000, true),
            // Half of what is left now, not of what there was.
            (400_000, false),
            (250_000, true),
            (1_000_000, false),
            (0, true),
            (0, false),
            (40_000, false),
            (0, false),
        ];
        for (routes, returned) in steps {
            assert_eq!(count(routes), returned, "{routes}");
        }
    }
}
