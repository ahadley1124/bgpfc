//! Fuzz the RTR client session; `checks/rtr_session.rs` says what must hold.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../checks/rtr_session.rs"]
mod checks;

fuzz_target!(|data: &[u8]| checks::check(data));
