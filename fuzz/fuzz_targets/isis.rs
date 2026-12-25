//! Fuzz the IS-IS PDUs and the engine that takes them; `checks/isis.rs` says what must hold.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../checks/isis.rs"]
mod checks;

fuzz_target!(|data: &[u8]| checks::check(data));
