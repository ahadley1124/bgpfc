//! Replays the committed seeds of the `rtr_pdu` and `rtr_session` fuzz
//! targets (issue #77): what real caches send, hand-built malformed PDUs,
//! and every input that once broke the client. Each must hold the
//! properties of its fuzz target (`fuzz/seeds/README.md`).
//!
//! Not under Miri, which refuses to read files.
#![cfg(not(miri))]

use std::path::Path;

#[path = "../../../fuzz/checks/rtr_pdu.rs"]
mod pdu;
#[path = "../../../fuzz/checks/rtr_session.rs"]
mod session;

fn replay(target: &str, check: fn(&[u8])) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/seeds")
        .join(target);
    let mut count = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        // Shown if the check panics.
        println!("{}", path.display());
        check(&std::fs::read(&path).unwrap());
        count += 1;
    }
    assert!(count > 0, "no seeds");
}

#[test]
fn the_pdu_seeds_hold_their_properties() {
    replay("rtr_pdu", pdu::check);
}

#[test]
fn the_session_seeds_hold_their_properties() {
    replay("rtr_session", session::check);
}
