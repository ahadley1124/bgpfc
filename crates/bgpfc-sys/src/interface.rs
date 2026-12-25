//! Interface names and indexes (`if_nametoindex(3)`), in the network
//! namespace of the calling thread.

use std::ffi::{CStr, CString, c_char};
use std::io;

use crate::ffi;

/// The index of the interface called `name`.
///
/// # Errors
/// `if_nametoindex(3)`'s: `ENODEV` if there is none.
#[allow(unsafe_code, reason = "if_nametoindex with a C string")]
pub fn interface_index(name: &str) -> io::Result<u32> {
    let name = CString::new(name)?;
    // SAFETY: `name` is a C string that outlives the call.
    match unsafe { ffi::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        index => Ok(index),
    }
}

/// The name of interface `index`.
///
/// # Errors
/// `if_indextoname(3)`'s: `ENXIO` if there is none.
#[allow(unsafe_code, reason = "if_indextoname with a buffer")]
pub fn interface_name(index: u32) -> io::Result<String> {
    let mut name: [c_char; ffi::IFNAMSIZ] = [0; ffi::IFNAMSIZ];
    // SAFETY: the buffer has the IFNAMSIZ octets that the function may
    // write, a terminating zero among them.
    let done = unsafe { ffi::if_indextoname(index, name.as_mut_ptr()) };
    if done.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the call succeeded, so the buffer holds a C string; it lives
    // until the end of this function, and nothing writes to it.
    let name = unsafe { CStr::from_ptr(name.as_ptr()) };
    Ok(name.to_string_lossy().into_owned())
}

#[cfg(all(test, not(miri)))]
mod tests {
    use super::*;

    #[test]
    fn the_loopback_interface_has_an_index() {
        let index = interface_index("lo").unwrap();
        assert_eq!(interface_name(index).unwrap(), "lo");
        assert!(interface_index("no-such").is_err());
        assert!(interface_name(u32::MAX).is_err());
    }
}
