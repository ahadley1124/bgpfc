//! When to have the memory of routes that are gone returned to the system.
//!
//! The C library keeps what is freed for later, so that bgpfcd would stay as
//! large as it ever was. To return it takes some milliseconds of the RIB
//! thread, so it is done once the table has shrunk to half: a table that
//! comes and goes costs one call each time it goes, however large, and one
//! that changes all the time and keeps its size costs none. And once more a
//! little later: what the neighbors were yet to be sent of it goes after it.

use std::time::{Duration, Instant};

use bgpfc_rib::Rib;

/// How long after the last change, at the least, the routes are counted: a
/// table that is withdrawn is gone by then.
const SETTLE: Duration = Duration::from_secs(1);

/// How long after memory was returned it is returned once more.
const AFTERWARDS: Duration = Duration::from_secs(10);

/// The routes, as far as they matter here.
#[derive(Debug, Default)]
pub(crate) struct Shrink {
    /// The most there were since memory was returned.
    most: usize,
    /// When to count next, after a change.
    due: Option<Instant>,
    /// When to return memory once more.
    again: Option<Instant>,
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
        self.due.into_iter().chain(self.again).min()
    }

    /// Give back what is free, if it is time.
    pub(crate) fn go_on(&mut self, rib: &Rib, now: Instant) {
        if self.check(|| rib.routes_held(), now) {
            let begun = Instant::now();
            bgpfc_sys::give_back_free_memory();
            bgpfc_log::debug!(
                "rib: free memory returned",
                milliseconds = begun.elapsed().as_millis()
            );
        }
    }

    /// Whether memory is to be returned: once the count is due and `routes`
    /// are at most half of what there were.
    pub(crate) fn check(&mut self, routes: impl FnOnce() -> usize, now: Instant) -> bool {
        let again = self.again.take_if(|at| *at <= now).is_some();
        if self.due.take_if(|at| *at <= now).is_none() {
            return again;
        }
        let routes = routes();
        self.most = self.most.max(routes);
        if self.most < Shrink::WORTH || routes > self.most / 2 {
            return again;
        }
        self.most = routes;
        self.again = Some(now + AFTERWARDS);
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
            at += 20;
            let now = t + Duration::from_secs(at);
            s.changed(now);
            assert!(!s.check(|| unreachable!(), now), "too soon");
            let due = s.next_deadline().unwrap();
            let returned = s.check(|| routes, due);
            // Once more, and that is all.
            let again = s.next_deadline();
            assert_eq!(again, returned.then_some(due + AFTERWARDS));
            if let Some(again) = again {
                assert!(s.check(|| unreachable!(), again));
                assert_eq!(s.next_deadline(), None);
            }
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
