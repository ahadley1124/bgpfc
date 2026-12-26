//! Fuzz the packets of RIP and the engine that takes them; `checks/rip.rs` says what must hold.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../checks/rip.rs"]
mod checks;

fuzz_target!(|data: &[u8]| checks::check(data));
