//! Ports for the daemons of the tests.

use std::net::TcpListener;
use std::sync::atomic::{AtomicU16, Ordering};

/// A port that nothing listens on, and that no other test of this program has. Not one that the
/// kernel picks: those are what it gives to connections too (`ip_local_port_range`), and to
/// other tests that ask it for one, so that somebody may have it by the time the daemon is there.
pub(crate) fn free() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    // Programs that begin together have numbers next to each other: apart by more than any of
    // them takes.
    // invariant: less than 10000.
    let first = u16::try_from(std::process::id() % 10_000 * 97 % 10_000).unwrap();
    loop {
        let port = 20_000 + (first + NEXT.fetch_add(1, Ordering::Relaxed)) % 10_000;
        // Of every address: some daemons listen on all.
        if TcpListener::bind(("0.0.0.0", port)).is_ok() {
            return port;
        }
    }
}
