//! When to have the memory of routes that are gone returned to the system.
//!
//! The C library keeps what is freed for later, so that bgpfcd would stay as
//! large as it ever was. To return it takes some milliseconds of the RIB
//! thread, so it is done once the table has shrunk to half: a table that
//! comes and goes costs one call each time it goes, however large, and one
//! that changes all the time and keeps its size costs none. And once more a
//! little later: what the neighbors were yet to be sent of it goes after it.
//!
//! A table that keeps its size may leave holes all over the heap as well: while it was
//! loaded, and when neighbors went and came back or policies changed. That is returned once
//! things have calmed down, and once a minute at the most. What pacing remembers of the load
//! (RFC 4271 §9.2.1.1) goes only when the longest advertisement interval has ended, with no
//! message to tell of it, so memory is returned once more after that.

use std::time::{Duration, Instant};

use bgpfc_rib::Rib;

/// How long after the last change, at the least, the routes are counted: a
/// table that is withdrawn is gone by then.
const SETTLE: Duration = Duration::from_secs(1);

/// How long after memory was returned it is returned once more; if that was for the sake of
/// holes, how long after the longest advertisement interval that began before it.
const AFTERWARDS: Duration = Duration::from_secs(10);

/// How long little has to happen for things to be calm.
const CALM: Duration = Duration::from_secs(3);

/// How many messages in that time are little: what a few full feeds send all day.
const LITTLE: usize = 1000;

/// How many messages leave enough holes to look for them.
const MUCH: usize = 10_000;

/// The least time between two calls for the sake of those.
const APART: Duration = Duration::from_mins(1);

/// The routes, as far as they matter here.
#[derive(Debug, Default)]
pub(crate) struct Shrink {
    /// The most there were since memory was returned.
    most: usize,
    /// When to count next, after a change.
    due: Option<Instant>,
    /// When to return memory once more.
    again: Option<Instant>,
    /// The messages since memory was returned.
    since: usize,
    /// When to see whether it is calm, and the messages there had been when that was set.
    calm: Option<(Instant, usize)>,
    /// When memory was returned last.
    last: Option<Instant>,
    /// Another thread does all of this.
    idle: bool,
}

impl Shrink {
    /// Fewer routes than this are not worth it.
    pub(crate) const WORTH: usize = 50_000;

    /// For the thread that has `part` of the table: what is free is of all threads, and the
    /// first looks after it, for all.
    pub(crate) fn of(part: bgpfc_rib::Shard) -> Shrink {
        Shrink {
            idle: part.index != 0,
            ..Shrink::default()
        }
    }

    /// Something may have changed at `now`: one message of a neighbor, or, if it is `large`,
    /// the routes of a whole one.
    pub(crate) fn changed(&mut self, now: Instant, large: bool) {
        if self.idle {
            return;
        }
        self.due.get_or_insert(now + SETTLE);
        self.since += if large { MUCH } else { 1 };
        if self.since >= MUCH && self.calm.is_none() {
            let earliest = self.last.map_or(now, |last| last + APART);
            self.calm = Some(((now + CALM).max(earliest), self.since));
        }
    }

    /// When to call [`Shrink::check`] though nothing happens.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let calm = self.calm.map(|(at, _)| at);
        self.due.into_iter().chain(self.again).chain(calm).min()
    }

    /// Give back what is free, if it is time.
    pub(crate) fn go_on(&mut self, rib: &Rib, now: Instant) {
        // The other parts of the table have about as many each.
        let held = || rib.routes_held() * rib.shard().of;
        let paced = || rib.peers().map(|p| p.advertisement_interval).max();
        if self.is_time(held, || paced().unwrap_or_default(), now) {
            let begun = Instant::now();
            bgpfc_sys::give_back_free_memory();
            bgpfc_log::debug!(
                "rib: free memory returned",
                milliseconds = begun.elapsed().as_millis()
            );
        }
    }

    /// Whether memory is to be returned `now`, of which `held` says how many routes there are,
    /// and `paced` what the longest advertisement interval is.
    fn is_time(
        &mut self,
        held: impl Fn() -> usize,
        paced: impl FnOnce() -> Duration,
        now: Instant,
    ) -> bool {
        let holes = self.is_calm(now) && self.most.max(held()) >= Shrink::WORTH;
        if !self.check(held, now) && !holes {
            return false;
        }
        // Only holes ask for another time, and only many messages have them looked for: that
        // time asks for none after it.
        if holes {
            self.again = self.again.max(Some(now + paced() + AFTERWARDS));
        }
        (self.since, self.last) = (0, Some(now));
        if let Some((_, before)) = &mut self.calm {
            *before = 0;
        }
        true
    }

    /// Whether it is time to look for holes, and little has happened lately.
    fn is_calm(&mut self, now: Instant) -> bool {
        let Some((_, before)) = self.calm.take_if(|(at, _)| *at <= now) else {
            return false;
        };
        let calm = self.since - before.min(self.since) < LITTLE;
        if !calm {
            self.calm = Some((now + CALM, self.since));
        }
        calm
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
        // What is to come after an interval stays.
        self.again = self.again.max(Some(now + AFTERWARDS));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_for_holes_once_it_is_calm() {
        let t = Instant::now();
        let mut s = Shrink::default();
        let at = |ms: u64| t + Duration::from_millis(ms);
        // A little does not count, however long it goes on.
        for i in 0..u64::try_from(MUCH).unwrap() - 1 {
            s.changed(at(i), false);
            assert!(!s.is_calm(at(i)));
        }
        // Then a load goes on for ten seconds, two messages each millisecond.
        for i in 10_000..20_000 {
            s.changed(at(i), false);
            s.changed(at(i), false);
            assert!(!s.is_calm(at(i)), "{i}");
        }
        let looked: Vec<u64> = (20_000..60_000).filter(|i| s.is_calm(at(*i))).collect();
        assert!(
            matches!(looked[..], [once] if (22_000..26_000).contains(&once)),
            "{looked:?}"
        );
        // The next time is a minute later at the earliest, and nothing is looked for if
        // nothing has happened.
        (s.since, s.last) = (0, Some(at(23_000)));
        s.changed(at(30_000), true);
        let looked: Vec<u64> = (30_000..200_000).filter(|i| s.is_calm(at(*i))).collect();
        assert_eq!(looked, [83_000]);
    }

    /// The seconds, of `from` to `to`, at which memory is returned while nothing happens.
    fn returned(s: &mut Shrink, t: Instant, (from, to): (u64, u64), interval: u64) -> Vec<u64> {
        let paced = || Duration::from_secs(interval);
        (from..to)
            .filter(|i| s.is_time(|| Shrink::WORTH, paced, t + Duration::from_secs(*i)))
            .collect()
    }

    #[test]
    fn returns_memory_again_once_nothing_is_paced_any_more() {
        let t = Instant::now();
        let at = |s: u64| t + Duration::from_secs(s);
        for interval in [0, 5, 30, 600] {
            let mut s = Shrink::default();
            s.changed(t, true);
            // Once it is calm, once after the interval, and never again.
            let after = 3 + interval + AFTERWARDS.as_secs();
            assert_eq!(returned(&mut s, t, (0, 5000), interval), [3, after]);
            assert_eq!(s.next_deadline(), None);
            // As much again gives the same, and little gives nothing.
            s.changed(at(5000), true);
            let next = returned(&mut s, t, (5000, 9000), interval);
            assert_eq!(next, [5003, 5000 + after]);
            s.changed(at(9000), false);
            assert_eq!(returned(&mut s, t, (9000, 12_000), interval), []);
        }
        // A table that is not worth it.
        let mut s = Shrink::default();
        s.changed(t, true);
        let few = |i| s.is_time(|| 10, || unreachable!(), at(i));
        assert!(!(0..5000).any(few));
    }

    #[test]
    fn a_loss_does_not_bring_the_time_after_the_interval_forward() {
        let t = Instant::now();
        let at = |s: u64| t + Duration::from_secs(s);
        let paced = || Duration::from_secs(30);
        let mut s = Shrink::default();
        s.changed(t, true);
        let full = || 2 * Shrink::WORTH;
        let first: Vec<u64> = (0..10).filter(|i| s.is_time(full, paced, at(*i))).collect();
        assert_eq!(first, [3]);
        // All of it goes: at once for that, and as late as was meant for the rest.
        s.changed(at(10), false);
        let rest: Vec<u64> = (10..500)
            .filter(|i| s.is_time(|| 0, paced, at(*i)))
            .collect();
        assert_eq!(rest, [11, 43]);
        assert_eq!(s.next_deadline(), None);
    }

    /// The time after the interval may come while the next load goes on, which is not calm
    /// for that.
    #[test]
    fn a_load_that_goes_on_is_not_calm_after_memory_was_returned() {
        let t = Instant::now();
        let at = |ms: u64| t + Duration::from_millis(ms);
        let paced = || Duration::from_secs(30);
        let mut s = Shrink::default();
        s.changed(t, true);
        let mut times = Vec::new();
        for ms in 0..200_000 {
            // The next load, from 40 seconds on, ten messages each millisecond for a minute.
            if (40_000..100_000).contains(&ms) {
                (0..10).for_each(|_| s.changed(at(ms), false));
            }
            if s.is_time(|| Shrink::WORTH, paced, at(ms)) {
                times.push(ms / 1000);
            }
        }
        assert!(
            matches!(times[..], [3, 43, calm, after] if calm >= 103 && after >= calm + 40),
            "{times:?}"
        );
    }

    #[test]
    fn returns_memory_when_half_is_gone() {
        let t = Instant::now();
        let mut s = Shrink::default();
        let mut at = 0;
        let mut count = |routes: usize| {
            at += 20;
            let now = t + Duration::from_secs(at);
            s.changed(now, false);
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
