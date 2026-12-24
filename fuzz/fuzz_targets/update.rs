//! Fuzz UPDATE messages; `checks/update.rs` says what must hold.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../checks/update.rs"]
mod checks;

fuzz_target!(|data: &[u8]| checks::check(data));
