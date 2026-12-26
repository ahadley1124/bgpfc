//! Fuzz the packets of router discovery and the engine that takes them;
//! `checks/radv.rs` says what must hold.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../checks/radv.rs"]
mod checks;

fuzz_target!(|data: &[u8]| checks::check(data));
