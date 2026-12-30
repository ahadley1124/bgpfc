//! The routes that take the place of the best one when it goes, and when they are looked for.
//!
//! The candidates for a destination stand in their order as far as that is known
//! ([`Ranked`](crate::store::Ranked)): the best one, which is in use, then the one that is the best
//! without it, then the one that is without those two (RFC 4271 §9.1.2.2, run again on what is
//! left). When the peer of the best one goes, the next takes its place with nothing to decide.
//!
//! The second is found with the best one. The third would have each route of each neighbor
//! compared once more while the tables are loaded, when most of what is found does not last. So it
//! is looked for once things are calm: all destinations are gone through, a page at a time, and
//! those that lack a place in the order get it. Nobody is told anything, as the best one stays.
//! From then on each change of a destination puts its three first routes in order at once. Only a
//! peer that goes leaves that for later again: until its routes are gone traffic is lost, and the
//! second of each destination is all that the next one to go needs.
//!
//! A peer that sends several paths (RFC 7911) may lose one of them, or go and take all along. So a
//! destination with Path Identifiers has two such orders ([`Other`](crate::store::Other)): of its
//! paths, whoever they are from, and of the best path of each peer.

use std::time::{Duration, Instant};

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;

use crate::Rib;

/// How long little has to happen for things to be calm.
const CALM: Duration = Duration::from_secs(3);

/// How many inputs in that time are little: what a few full feeds send all day.
const LITTLE: usize = 1000;

/// How long calm is waited for. Then the routes are looked for all the same.
const AT_MOST: Duration = Duration::from_mins(1);

/// How many destinations are gone through at once: some tenths of a millisecond.
const PAGE: usize = 256;

/// How long other inputs are handled between two pages.
const APART: Duration = Duration::from_millis(1);

/// The last destination that was gone through.
type Last = (AddressFamily, Prefix);

/// The destinations that come next: those after the last one, or from the first on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Page {
    after: Option<Last>,
}

/// What is being done.
#[derive(Clone, Copy, Debug, Default)]
enum Stage {
    /// Nothing: no destination lacks anything.
    #[default]
    Done,
    /// Some do. It is seen `at` this time whether things are calm, which is waited for `until`
    /// then.
    Waiting { at: Instant, until: Instant },
    /// They are gone through, and go on `at` this time after the `last` one.
    Walking { at: Instant, last: Option<Last> },
}

/// When the second and the third best routes are looked for that no input has put in their place.
#[derive(Debug, Default)]
pub(crate) struct Backups {
    stage: Stage,
    /// Each input is to find the third with the others: the first load is over.
    are_kept: bool,
    /// A destination was left without since the walk began, maybe behind it.
    lacks: bool,
    /// The inputs since it was last seen whether things are calm.
    inputs: usize,
}

impl Backups {
    /// Whether an input is to find the third best route at once.
    ///
    /// Time: O(1).
    pub(crate) fn are_kept(&self) -> bool {
        self.are_kept
    }

    /// There was an input at `now`, which has left some destination without its order if it
    /// `lacks` that.
    ///
    /// Time: O(1).
    pub(crate) fn input(&mut self, lacks: bool, now: Instant) {
        self.inputs = self.inputs.saturating_add(1);
        self.lacks |= lacks;
        if lacks && matches!(self.stage, Stage::Done) {
            self.wait(now);
        }
    }

    fn wait(&mut self, now: Instant) {
        self.inputs = 0;
        self.stage = Stage::Waiting {
            at: now + CALM,
            until: now + AT_MOST,
        };
    }

    /// When [`Rib::rank_more`] has something to do.
    ///
    /// Time: O(1).
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        match self.stage {
            Stage::Done => None,
            Stage::Waiting { at, .. } | Stage::Walking { at, .. } => Some(at),
        }
    }

    /// The page that is to be gone through `now`, if it is time for one.
    fn begin_page(&mut self, now: Instant) -> Option<Page> {
        match self.stage {
            Stage::Walking { at, last } if at <= now => Some(Page { after: last }),
            Stage::Waiting { at, until } if at <= now => {
                let inputs = std::mem::take(&mut self.inputs);
                if inputs >= LITTLE && now < until {
                    let at = (now + CALM).min(until);
                    self.stage = Stage::Waiting { at, until };
                    return None;
                }
                (self.are_kept, self.lacks) = (true, false);
                Some(Page { after: None })
            }
            _ => None,
        }
    }

    /// A page was gone through `now`, up to the `last` destination, or to the end.
    fn end_page(&mut self, last: Option<Last>, now: Instant) {
        if last.is_some() {
            let at = now + APART;
            self.stage = Stage::Walking { at, last };
        } else if self.lacks {
            self.wait(now);
        } else {
            self.stage = Stage::Done;
        }
    }
}

impl Rib {
    /// Go on with looking for the second and the third best routes, if it is time.
    ///
    /// Time: O([`PAGE`] k), k the routes to a destination.
    pub(crate) fn rank_more(&mut self, now: Instant) {
        if let Some(page) = self.s.backups.begin_page(now) {
            let last = self.rank_page(page.after);
            self.s.backups.end_page(last, now);
        }
    }

    /// Put the second and the third best routes in their place for the destinations of a page,
    /// those after `last`. The last one of them, unless that was all there are.
    ///
    /// Time: as [`Rib::rank_more`].
    fn rank_page(&mut self, last: Option<Last>) -> Option<Last> {
        let mut families: Vec<AddressFamily> = self.tables.iter().map(|(f, _)| f).collect();
        families.sort_unstable();
        families.retain(|f| last.is_none_or(|(family, _)| *f >= family));
        let (decide, nexthops) = self.s.split();
        let mut left = PAGE;
        let mut lacking: Vec<Prefix> = Vec::new();
        for family in families {
            let Some(table) = self.tables.get_mut(family) else {
                continue;
            };
            let from = last.filter(|(f, _)| *f == family).map(|(_, prefix)| prefix);
            let mut end = None;
            for (prefix, dest) in table.after(from).take(left) {
                left -= 1;
                end = Some((family, prefix));
                if dest.lacks_order() {
                    lacking.push(prefix);
                }
            }
            for prefix in lacking.drain(..) {
                if let Some(mut dest) = table.get_mut(prefix) {
                    decide.rank_all(nexthops, &mut dest);
                }
            }
            if left == 0 {
                return end.or(last);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calm_is_waited_for_but_not_for_ever() {
        let start = Instant::now();
        let mut b = Backups::default();
        b.input(false, start);
        assert_eq!(b.next_deadline(), None);
        b.input(true, start);
        assert_eq!(b.next_deadline(), Some(start + CALM));
        assert_eq!(b.begin_page(start), None);
        // A load goes on and on.
        let mut now = start;
        while !b.are_kept() {
            now = b.next_deadline().unwrap();
            (0..LITTLE).for_each(|_| b.input(true, now));
            assert_eq!(b.begin_page(now).is_some(), b.are_kept());
        }
        assert_eq!(now, start + AT_MOST);
        // One that stops.
        let mut b = Backups::default();
        (0..=LITTLE).for_each(|_| b.input(true, start));
        assert_eq!(b.begin_page(start + CALM), None);
        assert_eq!(b.begin_page(start + 2 * CALM), Some(Page { after: None }));
        b.end_page(None, start + 2 * CALM);
        assert_eq!(b.next_deadline(), None);
    }

    #[test]
    fn what_is_left_behind_a_walk_has_another_one_follow() {
        let start = Instant::now();
        let mut b = Backups::default();
        b.input(true, start);
        let now = start + CALM;
        assert_eq!(b.begin_page(now), Some(Page { after: None }));
        let last = Some((
            AddressFamily::IPV4_UNICAST,
            Prefix::new("192.0.2.0".parse().unwrap(), 24).unwrap(),
        ));
        b.end_page(last, now);
        assert_eq!(b.begin_page(now), None, "other inputs have their turn");
        b.input(true, now);
        assert_eq!(b.begin_page(now + APART), Some(Page { after: last }));
        b.end_page(None, now + APART);
        assert_eq!(b.next_deadline(), Some(now + APART + CALM));
    }
}
