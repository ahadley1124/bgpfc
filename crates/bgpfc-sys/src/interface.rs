//! Interface names and indexes (`if_nametoindex(3)`), in the network
//! namespace of the calling thread.

use std::ffi::{CStr, CString, c_char};
use std::io;
use std::os::fd::AsRawFd;

use crate::ffi;

/// The index of the interface called `name`.
///
/// # Errors
/// `if_nametoindex(3)`'s: `ENODEV` if there is none.
#[expect(unsafe_code, reason = "if_nametoindex with a C string")]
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
#[expect(unsafe_code, reason = "if_indextoname with a buffer")]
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

/// The speed of the link of interface `name` in Mbit/s, as its driver has it
/// (`SIOCETHTOOL` with `ETHTOOL_GSET`, `<linux/ethtool.h>`); `None` where it has none,
/// as a tunnel, a bridge without ports and a link without a carrier.
///
/// # Errors
/// The `socket(2)` failure.
#[expect(unsafe_code, reason = "ioctl with a request on this frame")]
pub fn link_speed(name: &str) -> io::Result<Option<u32>> {
    let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0))?;
    let mut command = ffi::ethtool_cmd { octets: [0; 44] };
    command.octets[..4].copy_from_slice(&ffi::ETHTOOL_GSET.to_ne_bytes());
    let mut request = ffi::ifreq_data {
        ifr_name: [0; ffi::IFNAMSIZ],
        ifr_data: (&raw mut command).cast(),
        rest: [0; _],
    };
    // The last octet stays zero.
    let room = &mut request.ifr_name[..ffi::IFNAMSIZ - 1];
    for (to, from) in room.iter_mut().zip(name.bytes()) {
        *to = from;
    }
    // SAFETY: the descriptor is open until `socket` is dropped, after the call.
    // `request` and the `command` that it points to live on this frame until the call
    // returns. The kernel reads the first, and writes at most the 44 octets of a
    // `struct ethtool_cmd` to the second, for which any octets are valid.
    let rc = unsafe { ffi::ioctl(socket.as_raw_fd(), ffi::SIOCETHTOOL, &raw mut request) };
    if rc < 0 {
        return Ok(None);
    }
    Ok(speed(&command.octets))
}

/// `ethtool_cmd_speed()`, `<linux/ethtool.h>`: `speed` at 12 and `speed_hi` at 28.
/// `SPEED_UNKNOWN` is -1, and some drivers say 0.
fn speed(command: &[u8; 44]) -> Option<u32> {
    let half = |at: usize| u32::from(u16::from_ne_bytes([command[at], command[at + 1]]));
    let speed = half(28) << 16 | half(12);
    (speed != 0 && speed != u32::MAX && speed != 0xffff).then_some(speed)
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

    #[test]
    fn a_speed_is_read_from_both_halves() {
        let mut command = [0; 44];
        assert_eq!(speed(&command), None);
        command[12..14].copy_from_slice(&1000u16.to_ne_bytes());
        assert_eq!(speed(&command), Some(1000));
        // 100 Gbit/s does not fit the first.
        command[12..14].copy_from_slice(&0x86a0u16.to_ne_bytes());
        command[28..30].copy_from_slice(&1u16.to_ne_bytes());
        assert_eq!(speed(&command), Some(100_000));
        command = [0xff; 44];
        assert_eq!(speed(&command), None);
        // A loopback interface has none.
        assert_eq!(link_speed("lo").unwrap(), None);
    }
}
