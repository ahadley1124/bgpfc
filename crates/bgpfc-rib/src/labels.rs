//! Labels of our own, each for a next hop that routes are used with.
//!
//! Implements: RFC 8277 §3.2.2 (a router that makes itself the next hop of a labeled route
//! gives a label of its own, for which it swaps in the one it was given), and RFC 3031 §3.5
//! (a label is this router's own matter). Routes with the same next hop and the same label
//! from there go the same way, so one label does for all of them.

use std::collections::VecDeque;
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

use bgpfc_wire::vpn::Label;

use crate::nexthop::Hop;

/// How long a label is given to nobody after its last use. A neighbor that has not yet taken
/// in that a route changed goes on sending with the old label, and that must lead nowhere
/// rather than elsewhere.
const REST: Duration = Duration::from_secs(120);

/// The labels there are to give.
#[derive(Debug, Default)]
pub(crate) struct Labels {
    /// Those never given.
    fresh: Option<RangeInclusive<u32>>,
    /// Those given back, and when.
    resting: VecDeque<(Label, Instant)>,
    /// What the FIB is to be told: which label leads where from now on.
    pub(crate) changes: Vec<(Label, Option<Hop>)>,
    /// Whether one was wanted when there was none, since this was last asked.
    pub(crate) wanting: bool,
}

impl Labels {
    pub(crate) fn new(range: RangeInclusive<Label>) -> Labels {
        Labels {
            fresh: Some(range.start().to_u32()..=range.end().to_u32()),
            ..Labels::default()
        }
    }

    /// One that nobody has had for a while; `None` if there is none.
    pub(crate) fn take(&mut self, now: Option<Instant>) -> Option<Label> {
        let fresh = self.fresh.as_mut()?.next().and_then(Label::new);
        let rested = |l: &&(Label, Instant)| now.is_some_and(|now| now >= l.1 + REST);
        let label = fresh.or_else(|| {
            let (label, _) = *self.resting.front().filter(rested)?;
            self.resting.pop_front();
            Some(label)
        });
        self.wanting |= label.is_none();
        label
    }

    /// `label` is no longer used.
    pub(crate) fn give_back(&mut self, label: Label, now: Instant) {
        self.changes.push((label, None));
        self.resting.push_back((label, now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_rests_before_it_is_given_again() {
        let label = |n| Label::new(n).unwrap();
        let mut all = Labels::new(label(16)..=label(17));
        let t = Instant::now();
        assert_eq!(all.take(Some(t)), Some(label(16)));
        all.give_back(label(16), t);
        assert_eq!(all.take(Some(t)), Some(label(17)));
        assert_eq!((all.take(Some(t)), all.wanting), (None, true));
        assert_eq!(all.take(Some(t + REST)), Some(label(16)));
        assert_eq!(all.changes, [(label(16), None)]);
        assert_eq!(Labels::default().take(Some(t)), None);
    }
}
