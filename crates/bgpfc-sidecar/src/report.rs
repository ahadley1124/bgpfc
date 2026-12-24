//! What Routinator's own log lines say: how serious each is, and when it
//! last validated.
//!
//! Routinator 0.15 writes `[LEVEL] message` to stderr (`src/log.rs`), and
//! with `--verbose` it announces every validation run and its end
//! (`src/operation.rs`). A validator whose runs no longer end still
//! answers RTR, with data that gets older and older, so neither the
//! process nor its End of Data gives it away (issue #73). These lines do.
//!
//! Implements: no RFC.

use std::time::{Duration, Instant};

use bgpfc_log::Level;

/// How Routinator marks the severity of a line, and the level bgpfcd logs
/// it at. What Routinator tells for information is detail to a routing
/// daemon.
const LEVELS: [(&str, Level); 5] = [
    ("[ERROR] ", Level::Error),
    ("[WARN] ", Level::Warn),
    ("[INFO] ", Level::Debug),
    ("[DEBUG] ", Level::Trace),
    ("[TRACE] ", Level::Trace),
];

/// `line` without Routinator's severity mark, and the level to log it at:
/// `fallback` for a line that has none, such as a panic message.
pub(crate) fn severity(line: &str, fallback: Level) -> (Level, &str) {
    LEVELS
        .iter()
        .find_map(|&(mark, level)| Some((level, line.strip_prefix(mark)?)))
        .unwrap_or((fallback, line))
}

/// When Routinator began and ended its validation runs, as far as its log
/// says. Nothing is known while it logs elsewhere, or less than this.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValidationRuns {
    /// Since when a run has been under way, or since when the first one of
    /// this process has not ended.
    pub started: Option<Instant>,
    /// When a run last ended, over every restart of the process.
    pub completed: Option<Instant>,
}

impl ValidationRuns {
    /// The shortest wait for the end of a run that is too long: a first
    /// run, which fetches the whole RPKI, takes minutes.
    const LEAST_OVERDUE: Duration = Duration::from_hours(1);

    /// Take note of `message`, a line of the log without its severity.
    pub(crate) fn note(&mut self, message: &str, now: Instant) {
        if message.starts_with("Starting a validation run") {
            self.started = Some(now);
        } else if message.starts_with("Validation completed") {
            (self.started, self.completed) = (None, Some(now));
        }
    }

    /// The process ended, and the run it was in with it.
    pub(crate) fn process_ended(&mut self) {
        self.started = None;
    }

    /// For how long no run has ended, if that is too long for a Routinator
    /// that starts one every `refresh`: three times that, and an hour at
    /// least. Before any run ended, counted from the start of the first.
    #[must_use]
    pub fn overdue(&self, refresh: Duration, now: Instant) -> Option<Duration> {
        let since = self.completed.or(self.started)?;
        let age = now.saturating_duration_since(since);
        (age >= Self::LEAST_OVERDUE.max(refresh.saturating_mul(3))).then_some(age)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_keep_routinators_severity() {
        for (line, level, message) in [
            ("[ERROR] Fatal: no TAL.", Level::Error, "Fatal: no TAL."),
            ("[WARN] rsync failed", Level::Warn, "rsync failed"),
            ("[INFO] New serial is 3.", Level::Debug, "New serial is 3."),
            ("[DEBUG] x", Level::Trace, "x"),
            ("[TRACE] x", Level::Trace, "x"),
            (
                "thread 'main' panicked",
                Level::Warn,
                "thread 'main' panicked",
            ),
            ("[ERROR]", Level::Warn, "[ERROR]"),
        ] {
            assert_eq!(severity(line, Level::Warn), (level, message), "{line}");
        }
    }

    #[test]
    fn a_validator_whose_runs_do_not_end_is_overdue() {
        let t0 = Instant::now();
        let at = |minutes: u64| t0 + Duration::from_mins(minutes);
        let refresh = Duration::from_mins(10);
        let mut runs = ValidationRuns::default();
        // Nothing known, nothing claimed.
        runs.note("Using config file x.", at(0));
        assert_eq!(runs.overdue(refresh, at(10_000)), None);
        // The first run may take its time, but not for ever.
        runs.note("Starting a validation run.", at(0));
        assert_eq!(runs.overdue(refresh, at(59)), None);
        assert_eq!(runs.overdue(refresh, at(60)), Some(Duration::from_hours(1)));
        runs.note("Validation completed in 312 seconds.", at(65));
        assert_eq!(runs.completed, Some(at(65)));
        assert_eq!(runs.overdue(refresh, at(124)), None);
        // A later one counts from the end of the one before, whatever the
        // process does meanwhile.
        runs.note("Starting a validation run.", at(75));
        runs.process_ended();
        runs.note("Starting a validation run.", at(120));
        assert_eq!(
            runs.overdue(refresh, at(125)),
            Some(Duration::from_hours(1))
        );
        // A slow schedule is given three of its intervals.
        assert_eq!(runs.overdue(Duration::from_mins(100), at(300)), None);
        assert!(runs.overdue(Duration::from_mins(100), at(365)).is_some());
    }
}
