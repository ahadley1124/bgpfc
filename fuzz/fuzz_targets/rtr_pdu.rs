//! Fuzz the RTR PDU decoder and framer; `checks/rtr_pdu.rs` says what must hold.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../checks/rtr_pdu.rs"]
mod checks;

fuzz_target!(|data: &[u8]| checks::check(data));
