//! What is kept for each destination that waits for a peer: one that pacing holds back
//! (RFC 4271 §9.2.1.1), or has a wake-up queued for, or both.
//!
//! A peer that is behind with reading may have a whole table waiting, so neither is an
//! `Option`: a value that nothing else has stands for "none". The fields are private, so that
//! no such value is taken for a real one.

use crate::pacing::Tick;
use crate::pool::SetNumber;

/// The peer has nothing for the destination.
const NOTHING: SetNumber = SetNumber::spare(0);
/// The peer has paths of it (RFC 7911), which the RIB keeps itself.
const PATHS: SetNumber = SetNumber::spare(1);
/// It is not held back.
const NOT_HELD: SetNumber = SetNumber::spare(2);

/// Whether `has` is the number of a set, and so of the pool.
fn is_of_a_set(has: &SetNumber) -> bool {
    *has != NOTHING && *has != PATHS && *has != NOT_HELD
}

/// A destination held back, and what the peer has for it meanwhile.
#[derive(Debug)]
pub(crate) struct Held {
    /// When its interval ends.
    pub(crate) due: Tick,
    /// The route it was last sent, or one of the numbers that are of no set.
    has: SetNumber,
}

const _: () = assert!(size_of::<Held>() == 8);

impl Held {
    /// One of which the peer has the route `set`, or nothing.
    pub(crate) fn of_set(due: Tick, set: Option<SetNumber>) -> Held {
        let has = set.unwrap_or(NOTHING);
        Held { due, has }
    }

    /// One of which the peer has paths, or nothing (RFC 7911).
    pub(crate) fn of_paths(due: Tick, has_paths: bool) -> Held {
        let has = if has_paths { PATHS } else { NOTHING };
        Held { due, has }
    }

    /// Whether the peer has anything for the destination meanwhile.
    pub(crate) fn had(&self) -> bool {
        self.has != NOTHING
    }

    /// Whether it is paths that it has.
    pub(crate) fn has_paths(&self) -> bool {
        self.has == PATHS
    }

    /// The peer has paths of it now, or nothing. Only for one of paths: a set's number would
    /// be lost.
    pub(crate) fn set_paths(&mut self, has_paths: bool) {
        debug_assert!(!is_of_a_set(&self.has), "a set's number is given back");
        self.has = if has_paths { PATHS } else { NOTHING };
    }

    /// The route it has, unless it is paths that it has.
    pub(crate) fn set(&self) -> Option<&SetNumber> {
        is_of_a_set(&self.has).then_some(&self.has)
    }

    /// The same, for the caller to give back to the pool
    /// ([`crate::pool::AttrPool::let_go`]).
    pub(crate) fn into_set(self) -> Option<SetNumber> {
        is_of_a_set(&self.has).then_some(self.has)
    }

    /// The peer has nothing for it from now on: what it had is for the caller to give back.
    pub(crate) fn lose(&mut self) -> Option<SetNumber> {
        let had = std::mem::replace(&mut self.has, NOTHING);
        is_of_a_set(&had).then_some(had)
    }
}

/// A destination that is held back, or has a wake-up queued, or both.
#[derive(Debug)]
pub(crate) struct Wait {
    /// When the one wake-up comes that counts for it: it is on that tick's list
    /// (`Pacing::lists`). On another's it is by a wake-up that this one replaced, which is
    /// ignored. It outlives the hold, so that a destination that leaves and is held again is
    /// not put on a list once more. [`Tick::CAUGHT_UP`] if there is none: no wake-up is ever
    /// queued for then, and one that is held until the peer has caught up has none.
    wakes: Tick,
    /// Meaningless, but for saying so, if it is not held.
    held: Held,
}

// With the key of an IPv4 destination 17 octets, and a few for the table: a peer that is
// behind with reading may have a whole table here, and one put off is on no list.
const _: () = assert!(size_of::<Wait>() == 12);

impl Wait {
    /// One that is held back and has no wake-up.
    pub(crate) fn of_hold(held: Held) -> Wait {
        let wakes = Tick::CAUGHT_UP;
        Wait { wakes, held }
    }

    /// One that is not held back and wakes at `at`.
    pub(crate) fn of_wake(at: Tick) -> Wait {
        debug_assert!(at != Tick::CAUGHT_UP, "that is no time to wake at");
        let held = Held {
            due: Tick::default(),
            has: NOT_HELD,
        };
        Wait { wakes: at, held }
    }

    fn is_held(&self) -> bool {
        self.held.has != NOT_HELD
    }

    /// The hold, if it is held back.
    pub(crate) fn held(&self) -> Option<&Held> {
        self.is_held().then_some(&self.held)
    }

    /// The same, to change.
    pub(crate) fn held_mut(&mut self) -> Option<&mut Held> {
        self.is_held().then_some(&mut self.held)
    }

    /// It is held back no longer: the hold, if there was one.
    pub(crate) fn take_held(&mut self) -> Option<Held> {
        if !self.is_held() {
            return None;
        }
        let none = Held {
            due: Tick::default(),
            has: NOT_HELD,
        };
        Some(std::mem::replace(&mut self.held, none))
    }

    /// It is held back as `held` says: the hold it had before, if any.
    pub(crate) fn hold(&mut self, held: Held) -> Option<Held> {
        let before = self.take_held();
        self.held = held;
        before
    }

    /// Whether a wake-up is queued for `at` or earlier.
    pub(crate) fn wakes_by(&self, at: Tick) -> bool {
        self.has_wake() && self.wakes <= at
    }

    /// The wake-up that counts is the one at `at` from now on.
    pub(crate) fn wake_at(&mut self, at: Tick) {
        debug_assert!(at != Tick::CAUGHT_UP, "that is no time to wake at");
        self.wakes = at;
    }

    /// Whether a wake-up is queued.
    pub(crate) fn has_wake(&self) -> bool {
        self.wakes != Tick::CAUGHT_UP
    }

    /// The wake-up at `at` came due: whether it is the one that counts, which is then used up.
    pub(crate) fn fire(&mut self, at: Tick) -> bool {
        let is_it = at != Tick::CAUGHT_UP && self.wakes == at;
        if is_it {
            self.wakes = Tick::CAUGHT_UP;
        }
        is_it
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// The largest number that an entry of a pool may have.
    const LAST: u32 = u32::MAX - 3;

    const DUES: [Tick; 3] = [Tick(0), Tick(30), Tick::CAUGHT_UP];

    /// What a peer has of a destination that is held back, as the model has it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Has {
        Nothing,
        Paths,
        Set(u32),
    }

    fn held_of(due: Tick, has: Has) -> Held {
        match has {
            Has::Nothing => Held::of_set(due, None),
            Has::Paths => Held::of_paths(due, true),
            Has::Set(n) => Held::of_set(due, Some(SetNumber::of(n))),
        }
    }

    fn check(held: &Held, due: Tick, has: Has) {
        assert_eq!(held.due, due);
        assert_eq!(held.had(), has != Has::Nothing);
        assert_eq!(held.has_paths(), has == Has::Paths);
        let set = match has {
            Has::Set(n) => Some(SetNumber::of(n)),
            Has::Nothing | Has::Paths => None,
        };
        assert_eq!(held.set(), set.as_ref());
    }

    #[test]
    fn every_state_comes_back_as_it_was_put_in() {
        for due in DUES {
            for has in [Has::Nothing, Has::Paths, Has::Set(0), Has::Set(LAST)] {
                for wake in [None, Some(Tick(0)), Some(Tick(u32::MAX - 1))] {
                    let mut wait = Wait::of_hold(held_of(due, has));
                    if let Some(at) = wake {
                        wait.wake_at(at);
                    }
                    check(wait.held().unwrap(), due, has);
                    assert_eq!(wait.has_wake(), wake.is_some());
                    let held = wait.take_held().unwrap();
                    check(&held, due, has);
                    assert!(wait.held().is_none() && wait.held_mut().is_none());
                    assert!(wait.take_held().is_none());
                    assert_eq!(wait.has_wake(), wake.is_some());
                    let set = match has {
                        Has::Set(n) => Some(SetNumber::of(n)),
                        Has::Nothing | Has::Paths => None,
                    };
                    assert_eq!(held.into_set(), set);
                    let mut held = held_of(due, has);
                    assert_eq!(held.lose(), set);
                    check(&held, due, Has::Nothing);
                    assert_eq!(held.lose(), None);
                }
            }
        }
    }

    #[test]
    fn none_of_the_spare_numbers_is_given_out_as_a_set() {
        for spare in [NOTHING, PATHS, NOT_HELD] {
            assert!(!is_of_a_set(&spare));
        }
        for k in 0..3 {
            let of = || Held {
                due: Tick(30),
                has: SetNumber::spare(k),
            };
            assert_eq!(of().set(), None);
            assert_eq!(of().into_set(), None);
            assert_eq!(of().lose(), None);
        }
        assert!(is_of_a_set(&SetNumber::of(LAST)));
        assert!(Wait::of_wake(Tick(1)).held().is_none());
    }

    #[test]
    fn a_wake_up_at_the_first_second_is_one_and_none_does_not_fire() {
        let mut wait = Wait::of_wake(Tick(0));
        assert!(wait.has_wake() && wait.wakes_by(Tick(0)));
        assert!(!wait.fire(Tick::CAUGHT_UP));
        assert!(wait.fire(Tick(0)));
        assert!(!wait.has_wake() && !wait.wakes_by(Tick(u32::MAX - 1)));
        assert!(!wait.fire(Tick(0)) && !wait.fire(Tick::CAUGHT_UP));
        let mut held = Wait::of_hold(Held::of_set(Tick::CAUGHT_UP, None));
        assert!(!held.has_wake() && !held.fire(Tick::CAUGHT_UP));
    }

    #[test]
    fn a_hold_over_a_hold_gives_the_one_before() {
        let mut wait = Wait::of_wake(Tick(3));
        assert!(wait.hold(held_of(Tick(3), Has::Set(0))).is_none());
        let before = wait.hold(held_of(Tick(4), Has::Set(LAST))).unwrap();
        check(&before, Tick(3), Has::Set(0));
        check(wait.held().unwrap(), Tick(4), Has::Set(LAST));
    }

    /// What is done to a [`Wait`].
    #[derive(Clone, Copy, Debug)]
    enum Step {
        Hold(Tick, Has),
        Take,
        Lose,
        Paths(bool),
        Due(Tick),
        Wake(Tick),
        Fire(Tick),
    }

    fn tick() -> impl Strategy<Value = Tick> {
        prop_oneof![Just(0), Just(1), Just(30), Just(u32::MAX - 1)].prop_map(Tick)
    }

    fn any_tick() -> impl Strategy<Value = Tick> {
        prop_oneof![4 => tick(), 1 => Just(Tick::CAUGHT_UP)]
    }

    fn has() -> impl Strategy<Value = Has> {
        prop_oneof![
            Just(Has::Nothing),
            Just(Has::Paths),
            prop_oneof![Just(0), Just(1), Just(LAST)].prop_map(Has::Set),
        ]
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            (any_tick(), has()).prop_map(|(due, has)| Step::Hold(due, has)),
            Just(Step::Take),
            Just(Step::Lose),
            any::<bool>().prop_map(Step::Paths),
            any_tick().prop_map(Step::Due),
            tick().prop_map(Step::Wake),
            any_tick().prop_map(Step::Fire),
        ]
    }

    proptest! {
        /// It is two `Option`s, in fewer octets.
        #[test]
        fn a_wait_is_a_wake_up_and_a_hold_that_may_each_be_none(
            steps in proptest::collection::vec(step(), 0..60),
        ) {
            let mut wait = Wait::of_wake(Tick(7));
            let mut wakes = Some(Tick(7));
            let mut held: Option<(Tick, Has)> = None;
            for step in steps {
                match step {
                    Step::Hold(due, has) => {
                        let before = wait.hold(held_of(due, has));
                        prop_assert_eq!(before.is_some(), held.is_some());
                        if let (Some(b), Some((due, has))) = (&before, held) {
                            check(b, due, has);
                        }
                        held = Some((due, has));
                    }
                    Step::Take => {
                        let taken = wait.take_held();
                        prop_assert_eq!(taken.is_some(), held.is_some());
                        if let (Some(t), Some((due, has))) = (&taken, held.take()) {
                            check(t, due, has);
                        }
                    }
                    Step::Lose => {
                        if let Some(h) = wait.held_mut() {
                            let gone = h.lose();
                            let set = match held {
                                Some((_, Has::Set(n))) => Some(SetNumber::of(n)),
                                _ => None,
                            };
                            prop_assert_eq!(gone, set);
                        }
                        held = held.map(|(due, _)| (due, Has::Nothing));
                    }
                    Step::Paths(paths) => {
                        // Never said of one that has a set.
                        if !matches!(held, Some((_, Has::Set(_)))) {
                            if let Some(h) = wait.held_mut() {
                                h.set_paths(paths);
                            }
                            let has = if paths { Has::Paths } else { Has::Nothing };
                            held = held.map(|(due, _)| (due, has));
                        }
                    }
                    Step::Due(due) => {
                        if let Some(h) = wait.held_mut() {
                            h.due = due;
                        }
                        held = held.map(|(_, has)| (due, has));
                    }
                    Step::Wake(at) => {
                        wait.wake_at(at);
                        wakes = Some(at);
                    }
                    Step::Fire(at) => {
                        let is_it = wakes == Some(at);
                        prop_assert_eq!(wait.fire(at), is_it);
                        if is_it {
                            wakes = None;
                        }
                    }
                }
                prop_assert_eq!(wait.has_wake(), wakes.is_some());
                for at in [Tick(0), Tick(1), Tick(30), Tick(u32::MAX - 1)] {
                    prop_assert_eq!(wait.wakes_by(at), wakes.is_some_and(|w| w <= at));
                }
                prop_assert_eq!(wait.held().is_some(), held.is_some());
                if let (Some(h), Some((due, has))) = (wait.held(), held) {
                    check(h, due, has);
                }
            }
        }
    }
}
