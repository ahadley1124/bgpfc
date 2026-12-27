//! `checks/readers.rs` says what must hold.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../checks/readers.rs"]
mod checks;

fuzz_target!(|data: &[u8]| checks::check(data));
