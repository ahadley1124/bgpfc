//! Sockets for IS-IS, which goes in the frames of a link without IP: IEEE 802.3 with a
//! header of 802.2 LLC (`packet(7)`; RFC 1142 §8.4 on which addresses; RFC 1195 has the
//! code points in its §1).
//!
//! Opening one takes `CAP_NET_RAW`; what is open stays usable without it.

use std::ffi::{c_int, c_void};
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::time::Duration;

use crate::ffi;
use crate::raw::{set_octets, socket, wait};
use crate::tcp::set_int;

/// The Destination and Source Service Access Points of ISO's network layer, and an
/// Unnumbered Information frame.
const LLC: [u8; 3] = [0xfe, 0xfe, 0x03];

/// Octets of the receive buffer that is asked for, as for [`crate::RawSocket`].
const BUFFER: c_int = 4 << 20;

/// [`ffi::AF_PACKET`] as an address has it.
#[expect(clippy::cast_possible_truncation, reason = "17 fits")]
const FAMILY: u16 = ffi::AF_PACKET as u16;

/// `sizeof(struct sockaddr_ll)`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "20 fits, as the layout test shows"
)]
const ADDRESS_LEN: ffi::socklen_t = size_of::<ffi::sockaddr_ll>() as ffi::socklen_t;

/// A socket for the frames of ISO's protocols on one interface.
#[derive(Debug)]
pub struct LinkSocket {
    fd: OwnedFd,
    interface: c_int,
}

impl LinkSocket {
    /// Open one on the interface with this number, that takes frames for `groups` too.
    ///
    /// # Errors
    /// The `socket(2)`, `bind(2)` or `setsockopt(2)` failure: `EPERM` without
    /// `CAP_NET_RAW`.
    pub fn open(interface: u32, groups: &[[u8; 6]]) -> io::Result<LinkSocket> {
        let interface = c_int::try_from(interface).map_err(|_| io::ErrorKind::InvalidInput)?;
        // Of no protocol until it is bound, that nothing of other interfaces comes in.
        let fd = socket(ffi::AF_PACKET, ffi::SOCK_DGRAM, 0)?;
        let socket = LinkSocket { fd, interface };
        socket.bind()?;
        if set_int(
            socket.fd.as_fd(),
            ffi::SOL_SOCKET,
            ffi::SO_RCVBUFFORCE,
            BUFFER,
        )
        .is_err()
        {
            set_int(socket.fd.as_fd(), ffi::SOL_SOCKET, ffi::SO_RCVBUF, BUFFER)?;
        }
        for group in groups {
            let request = membership(interface, *group);
            let (level, name) = (ffi::SOL_PACKET, ffi::PACKET_ADD_MEMBERSHIP);
            set_octets(&socket.fd, level, name, &request)?;
        }
        Ok(socket)
    }

    fn address(&self, to: [u8; 6]) -> ffi::sockaddr_ll {
        let mut octets = [0; 8];
        octets[..6].copy_from_slice(&to);
        ffi::sockaddr_ll {
            sll_family: FAMILY,
            sll_protocol: ffi::ETH_P_802_2.to_be(),
            sll_ifindex: self.interface,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 6,
            sll_addr: octets,
        }
    }

    #[expect(unsafe_code, reason = "FFI call with a borrowed address")]
    fn bind(&self) -> io::Result<()> {
        let address = self.address([0; 6]);
        // SAFETY: the descriptor is open for the call, as it belongs to `self`.
        // `address` lives on this frame and is a whole `struct sockaddr_ll` of the
        // length given, which the kernel only reads.
        let rc = unsafe {
            ffi::bind(
                self.fd.as_raw_fd(),
                (&raw const address).cast::<ffi::sockaddr>(),
                ADDRESS_LEN,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Send `payload` to `to`.
    ///
    /// # Errors
    /// The `sendmsg(2)` failure.
    #[expect(unsafe_code, reason = "FFI call with borrowed buffers")]
    pub fn send(&self, to: [u8; 6], payload: &[u8]) -> io::Result<()> {
        // With `ETH_P_802_2` the kernel writes the length where others have a type.
        let mut address = self.address(to);
        let parts = [&LLC[..], payload];
        let mut iov = parts.map(|part| ffi::iovec {
            iov_base: part.as_ptr().cast_mut().cast::<c_void>(),
            iov_len: part.len(),
        });
        let msg = ffi::msghdr {
            msg_name: (&raw mut address).cast::<c_void>(),
            msg_namelen: ADDRESS_LEN,
            msg_iov: iov.as_mut_ptr(),
            msg_iovlen: iov.len(),
            msg_control: std::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
        // SAFETY: the descriptor belongs to `self`, so it stays open. `msg` and what it
        // points to, `address`, `iov` and the two parts, live until the call returns,
        // each with the length given. The kernel reads them and writes to none, though
        // the types have mutable pointers.
        let sent = unsafe { ffi::sendmsg(self.fd.as_raw_fd(), &raw const msg, 0) };
        match usize::try_from(sent) {
            Ok(n) if n == LLC.len() + payload.len() => Ok(()),
            Ok(_) => Err(io::ErrorKind::WriteZero.into()),
            Err(_) => Err(io::Error::last_os_error()),
        }
    }

    /// Wait until a frame is there, or until `timeout` passes: whether one is.
    ///
    /// # Errors
    /// The `poll(2)` failure.
    pub fn wait(&self, timeout: Duration) -> io::Result<bool> {
        wait(&self.fd, timeout)
    }

    /// The next frame, read into `buf`: who sent it, and what follows the header of LLC,
    /// with what the link put behind it. `None` for one of our own, one that was cut, or
    /// one that is not ISO's.
    ///
    /// # Errors
    /// The `recvmsg(2)` failure.
    #[expect(unsafe_code, reason = "FFI call with borrowed buffers")]
    pub fn receive<'a>(&self, buf: &'a mut [u8]) -> io::Result<Option<([u8; 6], &'a [u8])>> {
        let mut from = self.address([0; 6]);
        let mut iov = ffi::iovec {
            iov_base: buf.as_mut_ptr().cast::<c_void>(),
            iov_len: buf.len(),
        };
        let mut msg = ffi::msghdr {
            msg_name: (&raw mut from).cast::<c_void>(),
            msg_namelen: ADDRESS_LEN,
            msg_iov: &raw mut iov,
            msg_iovlen: 1,
            msg_control: std::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
        // SAFETY: the descriptor belongs to `self`, so it stays open. `msg` and what it
        // points to, `from`, `iov` and `buf`, live until the call returns and are not
        // used otherwise meanwhile; each has the length given, which bounds what the
        // kernel writes there. All of them are plain integers, for which any octets are
        // valid, and there is no control buffer, as its length of 0 says.
        let n = unsafe { ffi::recvmsg(self.fd.as_raw_fd(), &raw mut msg, 0) };
        let len = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        if msg.msg_flags & ffi::MSG_TRUNC != 0 || from.sll_pkttype == ffi::PACKET_OUTGOING {
            return Ok(None);
        }
        let octets = &buf[..len.min(buf.len())];
        let payload = octets.strip_prefix(&LLC);
        Ok(from.sll_addr.first_chunk().copied().zip(payload))
    }
}

/// `struct packet_mreq`, `<linux/if_packet.h>`: the interface, the type of membership,
/// and the address with its length.
fn membership(interface: c_int, group: [u8; 6]) -> [u8; 16] {
    let mut out = [0; 16];
    out[..4].copy_from_slice(&interface.to_ne_bytes());
    out[4..6].copy_from_slice(&ffi::PACKET_MR_MULTICAST.to_ne_bytes());
    out[6..8].copy_from_slice(&6u16.to_ne_bytes());
    out[8..14].copy_from_slice(&group);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_membership_is_laid_out_as_the_kernel_has_it() {
        let got = membership(3, [9, 0, 0x2b, 0, 0, 5]);
        let mut expected = 3i32.to_ne_bytes().to_vec();
        expected.extend([0, 0]);
        expected.extend(6u16.to_ne_bytes());
        expected.extend([9, 0, 0x2b, 0, 0, 5, 0, 0]);
        assert_eq!(got[..], expected);
    }
}
