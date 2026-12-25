//! What the engine does with packets, and with networks of itself.

mod packets;

// Thousands of packets each, which would take Miri hours.
#[cfg(not(miri))]
mod levels;
#[cfg(not(miri))]
mod net;
#[cfg(not(miri))]
mod refused;
#[cfg(not(miri))]
mod routes;

use crate::SystemId;

fn system(router: usize) -> SystemId {
    let [hi, lo] = u16::try_from(router).unwrap().to_be_bytes();
    SystemId([0x19, 0x20, 0, 0, hi, lo])
}
