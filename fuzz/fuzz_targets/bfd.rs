//! Fuzz the BFD packet decoder and sessions; `checks/bfd.rs` says what must hold.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../checks/bfd.rs"]
mod checks;

fuzz_target!(|data: &[u8]| checks::check(data));
