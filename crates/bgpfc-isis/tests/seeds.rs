//! Replays the committed seeds of the `isis` fuzz target: each must hold its
//! properties (`fuzz/seeds/README.md`).
//!
//! Not under Miri, which refuses to read files.
#![cfg(not(miri))]

use std::path::Path;

#[path = "../../../fuzz/checks/isis.rs"]
mod isis;

#[test]
fn the_seeds_hold_their_properties() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/isis");
    let mut count = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        // Shown if the check panics.
        println!("{}", path.display());
        isis::check(&std::fs::read(&path).unwrap());
        count += 1;
    }
    assert!(count > 0, "no seeds");
}
