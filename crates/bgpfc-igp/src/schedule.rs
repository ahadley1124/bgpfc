//! When to work out the routes again: soon after a change that comes alone, and
//! later when they come one after the other.
//!
//! Implements: RFC 8405 §5 (the states and timers of the back-off).

use std::time::{Duration, Instant};

/// §6.1: "suggested values" for the delays, and how long it takes to learn that
/// more is coming and to be sure that no more is.
const INITIAL: Duration = Duration::from_millis(50);
const SHORT: Duration = Duration::from_millis(200);
const LONG: Duration = Duration::from_secs(5);
const LEARN: Duration = Duration::from_millis(500);
const HOLD_DOWN: Duration = Duration::from_secs(10);

/// When the next calculation is due.
#[derive(Debug, Default)]
pub struct Schedule {
    at: Option<Instant>,
    /// The first change of the present unrest, and the last one.
    first: Option<Instant>,
    last: Option<Instant>,
}

impl Schedule {
    /// Something changed.
    pub fn request(&mut self, now: Instant) {
        if self.last.is_none_or(|last| now >= last + HOLD_DOWN) {
            // QUIET.
            self.first = None;
        }
        self.last = Some(now);
        let delay = match self.first {
            None => INITIAL,
            Some(first) if now < first + LEARN => SHORT,
            Some(_) => LONG,
        };
        self.first.get_or_insert(now);
        self.at.get_or_insert(now + delay);
    }

    /// When it is due.
    #[must_use]
    pub fn at(&self) -> Option<Instant> {
        self.at
    }

    /// It was done.
    pub fn done(&mut self) {
        self.at = None;
    }
}
