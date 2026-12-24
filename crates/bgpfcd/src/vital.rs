//! The threads bgpfcd cannot do without: the RIB, FIB and kernel threads.
//!
//! A peer thread that panics takes its session with it and starts again
//! (`peer.rs`). Nothing can stand in for these three, whose state is the
//! only copy, and bgpfcd without one would keep its sessions up while it
//! no longer acts on what they say. So it ends, for the service manager to
//! start it again.

use std::panic::{AssertUnwindSafe, catch_unwind};

/// The exit status after a panic of a vital thread, the one Rust ends a
/// program with whose main thread panicked.
const EXIT: i32 = 101;

/// Run the body of the thread `name`, and end bgpfcd if it panics.
pub(crate) fn run(name: &str, body: impl FnOnce()) {
    if panicked(name, body) {
        std::process::exit(EXIT);
    }
}

/// Run `body` and say whether it panicked, logging it if so.
fn panicked(name: &str, body: impl FnOnce()) -> bool {
    // The state `body` may leave half changed is not looked at again.
    let failed = catch_unwind(AssertUnwindSafe(body)).is_err();
    if failed {
        bgpfc_log::error!("bug: a vital thread panicked; ending", thread = name);
    }
    failed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_is_told_from_an_end() {
        assert!(!panicked("rib", || {}));
        assert!(panicked("rib", || panic!("a test")));
    }
}
