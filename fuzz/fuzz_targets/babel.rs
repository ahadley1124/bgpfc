//! Fuzz the Babel packets and the engine that takes them; `checks/babel.rs` says what must hold.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../checks/babel.rs"]
mod checks;

fuzz_target!(|data: &[u8]| checks::check(data));
