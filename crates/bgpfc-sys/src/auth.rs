//! Authenticated TCP sessions: the TCP MD5 signature option (RFC 2385,
//! `TCP_MD5SIG`) and the TCP Authentication Option (TCP-AO, RFC 5925,
//! `TCP_AO_ADD_KEY`, `TCP_AO_DEL_KEY` and `TCP_AO_INFO`, Linux 6.7). The
//! kernel signs what is sent and drops, with no answer, what arrives
//! unsigned or signed wrongly (RFC 2385 §2.0, RFC 5925 §7.5); this module
//! hands it the keys.
//!
//! A key belongs to a neighbor's address and to a socket. A connection we
//! open has it before the SYN ([`TcpConnect::auth`]). One we accept needs it
//! on the *listener*, before the SYN arrives ([`set_listener_auth`]): the
//! listener answers for the connection until it is accepted, and the
//! connection inherits what the listener had then. A listener can have one
//! TCP MD5 key for a whole range of addresses; a neighbor in it with a key
//! of its own keeps to that one.
//!
//! [`TcpConnect::auth`]: crate::TcpConnect::auth

use std::ffi::{c_int, c_void};
use std::fmt;
use std::io;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::sync::Arc;

use crate::ffi;

/// The key of a signed session, from 1 to 80 octets: what Linux takes for
/// either option, and for TCP MD5 the least RFC 2385 §4.5 asks for. Its
/// `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// `octets` as a key; `None` if there are none or more than 80.
    #[must_use]
    pub fn new(octets: Vec<u8>) -> Option<Secret> {
        (1..=ffi::TCP_MAXKEYLEN)
            .contains(&octets.len())
            .then_some(Secret(octets))
    }

    /// The key as the kernel takes it: its octets, then zeros.
    fn padded(&self) -> [u8; ffi::TCP_MAXKEYLEN] {
        let mut out = [0; ffi::TCP_MAXKEYLEN];
        for (to, from) in out.iter_mut().zip(&self.0) {
            *to = *from;
        }
        out
    }

    fn len(&self) -> u8 {
        // invariant: at most 80.
        u8::try_from(self.0.len()).unwrap_or(0)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// The MAC algorithm of a TCP-AO key: the two RFC 5926 §2.1 makes
/// mandatory, each with its key derivation function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AoAlgorithm {
    /// HMAC-SHA-1-96 with `KDF_HMAC_SHA1` (RFC 5926 §3.2.1).
    HmacSha1,
    /// AES-128-CMAC-96 with `KDF_AES_128_CMAC` (RFC 5926 §3.2.2).
    Aes128Cmac,
}

impl AoAlgorithm {
    /// The kernel's name, padded to its field.
    fn kernel_name(self) -> [u8; 64] {
        let name: &[u8] = match self {
            AoAlgorithm::HmacSha1 => b"hmac(sha1)",
            AoAlgorithm::Aes128Cmac => b"cmac(aes128)",
        };
        let mut out = [0; 64];
        for (to, from) in out.iter_mut().zip(name) {
            *to = *from;
        }
        out
    }
}

/// A TCP-AO master key tuple (RFC 5925 §3.1), of which a connection may
/// have several.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AoKey {
    /// `SendID`: the `KeyID` of the segments we sign with it.
    pub send_id: u8,
    /// `RecvID`: the `KeyID` of the segments the neighbor signs with it.
    pub recv_id: u8,
    /// The MAC algorithm.
    pub algorithm: AoAlgorithm,
    /// The TCP option flag (RFC 5925 §3.1): whether the MAC covers the
    /// other TCP options.
    pub include_options: bool,
    /// The master key.
    pub secret: Secret,
}

impl AoKey {
    fn ids(&self) -> (u8, u8) {
        (self.send_id, self.recv_id)
    }
}

/// How the sessions with a neighbor are signed. RFC 5925 §2.2: one way or
/// the other, never both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TcpAuth {
    /// TCP MD5 (RFC 2385), with one key.
    Md5(Secret),
    /// TCP-AO (RFC 5925). The first key is the one to use: a connection we
    /// open signs with it, and every connection asks the neighbor for it
    /// (the `RNextKeyID` of RFC 5925 §2.2). The others are taken from the
    /// neighbor too, and used if it asks for one of them.
    Ao(Arc<[AoKey]>),
}

/// What the kernel says of a TCP-AO connection (`struct
/// tcp_ao_info_opt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AoState {
    /// `SendID` of the key we sign with: RFC 5925 §3.3's `current_key`,
    /// which the neighbor moves by asking for another.
    pub current: Option<u8>,
    /// `RecvID` of the key we ask the neighbor to sign with: `rnext_key`.
    pub next: Option<u8>,
    /// Segments that passed.
    pub good: u64,
    /// Segments dropped: a wrong MAC, an unknown key or none.
    pub bad: u64,
}

/// `<asm-generic/errno-base.h>`, `<asm-generic/errno.h>`.
const ENOENT: i32 = 2;
const EEXIST: i32 = 17;

/// A socket and the address a neighbor has on it.
#[derive(Clone, Copy)]
struct Target<'a> {
    fd: BorrowedFd<'a>,
    addr: ffi::sockaddr_storage,
    prefix: u8,
}

impl<'a> Target<'a> {
    /// `peer` on the socket `fd`, which is an `AF_INET6` one if `v6`: that
    /// takes an IPv4 neighbor's address as an IPv4-mapped one, and still
    /// counts its prefix length in the IPv4 address.
    fn new(fd: BorrowedFd<'a>, v6: bool, peer: IpAddr) -> Target<'a> {
        let peer = peer.to_canonical();
        let mut octets = [0u8; 128];
        let mut put = |at: usize, bytes: &[u8]| {
            for (to, from) in octets.iter_mut().skip(at).zip(bytes) {
                *to = *from;
            }
        };
        // The family, then the address where `sockaddr_in` and
        // `sockaddr_in6` have it (the ffi layout test); the port stays 0,
        // any.
        let (family, prefix) = match peer {
            IpAddr::V4(a) if v6 => {
                put(8, &a.to_ipv6_mapped().octets());
                (ffi::AF_INET6, 32)
            }
            IpAddr::V4(a) => {
                put(4, &a.octets());
                (ffi::AF_INET, 32)
            }
            IpAddr::V6(a) => {
                put(8, &a.octets());
                (ffi::AF_INET6, 128)
            }
        };
        // invariant: AF_INET and AF_INET6 are 2 and 10.
        put(
            0,
            &ffi::sa_family_t::try_from(family)
                .unwrap_or(0)
                .to_ne_bytes(),
        );
        Target {
            fd,
            addr: ffi::sockaddr_storage { octets },
            prefix,
        }
    }

    /// Set the TCP MD5 key, or with `None` take it away.
    fn set_md5(&self, key: Option<&Secret>) -> io::Result<()> {
        // What every kernel has, where it does.
        self.md5(key, None)
    }

    /// The same for a range of addresses, `prefix` long.
    fn md5(&self, key: Option<&Secret>, prefix: Option<u8>) -> io::Result<()> {
        let sig = ffi::tcp_md5sig {
            tcpm_addr: self.addr,
            tcpm_flags: prefix.map_or(0, |_| ffi::TCP_MD5SIG_FLAG_PREFIX),
            tcpm_prefixlen: prefix.unwrap_or(0),
            tcpm_keylen: key.map_or(0, |k| u16::from(k.len())),
            tcpm_ifindex: 0,
            tcpm_key: key.map_or([0; ffi::TCP_MAXKEYLEN], Secret::padded),
        };
        let name = prefix.map_or(ffi::TCP_MD5SIG, |_| ffi::TCP_MD5SIG_EXT);
        match set_struct(self.fd, name, &sig) {
            // Nothing to take away.
            Err(e) if key.is_none() && e.raw_os_error() == Some(ENOENT) => Ok(()),
            done => done,
        }
    }

    /// Add `key`, as the one to sign with and to ask for if `first`; the
    /// kernel takes that on a socket that is not connected yet.
    fn add(&self, key: &AoKey, first: bool) -> io::Result<()> {
        let add = ffi::tcp_ao_add {
            addr: self.addr,
            alg_name: key.algorithm.kernel_name(),
            ifindex: 0,
            flags: if first { CURRENT | NEXT } else { 0 },
            reserved2: 0,
            prefix: self.prefix,
            sndid: key.send_id,
            rcvid: key.recv_id,
            // RFC 5926 §2.2: both MACs are truncated to 96 bits.
            maclen: 12,
            keyflags: flags(key),
            keylen: key.secret.len(),
            key: key.secret.padded(),
        };
        set_struct(self.fd, ffi::TCP_AO_ADD_KEY, &add)
    }

    /// Delete `key`, and with `instead` sign with that one and ask for it
    /// from now on.
    fn delete(&self, key: &AoKey, instead: Option<&AoKey>) -> io::Result<()> {
        let del = ffi::tcp_ao_del {
            addr: self.addr,
            ifindex: 0,
            flags: if instead.is_some() { CURRENT | NEXT } else { 0 },
            reserved2: 0,
            prefix: self.prefix,
            sndid: key.send_id,
            rcvid: key.recv_id,
            current_key: instead.map_or(0, |k| k.send_id),
            rnext: instead.map_or(0, |k| k.recv_id),
            keyflags: 0,
        };
        match set_struct(self.fd, ffi::TCP_AO_DEL_KEY, &del) {
            Err(e) if e.raw_os_error() == Some(ENOENT) => Ok(()),
            done => done,
        }
    }

    /// Add the keys of `keys` the socket has none of the same identifiers
    /// of.
    fn add_missing(&self, keys: &[AoKey]) -> io::Result<()> {
        for key in keys {
            match self.add(key, false) {
                Err(e) if e.raw_os_error() == Some(EEXIST) => {}
                done => done?,
            }
        }
        Ok(())
    }
}

/// `set_current` and `set_rnext`, the first bit fields of each struct.
const CURRENT: u32 = ffi::bit_field(0);
const NEXT: u32 = ffi::bit_field(1);

fn flags(key: &AoKey) -> u8 {
    if key.include_options {
        0
    } else {
        ffi::TCP_AO_KEYF_EXCLUDE_OPT
    }
}

/// Give the socket `fd`, not yet connected, the keys for a connection to
/// `peer`, of its own family.
pub(crate) fn before_connect(fd: BorrowedFd<'_>, peer: IpAddr, auth: &TcpAuth) -> io::Result<()> {
    let target = Target::new(fd, peer.is_ipv6(), peer);
    match auth {
        TcpAuth::Md5(key) => target.set_md5(Some(key)),
        TcpAuth::Ao(keys) => {
            for (i, key) in keys.iter().enumerate() {
                target.add(key, i == 0)?;
            }
            Ok(())
        }
    }
}

/// Have the kernel take connections from `peer` on `listener` only if they
/// are signed as `new` says, or unsigned if it is `None`. `old` is what this
/// was called with last for `peer`, and `None` the first time.
///
/// Connections accepted already keep the keys they have. A listener of the
/// other family, which `peer` cannot reach, is left as it is.
///
/// # Errors
/// The `getsockname(2)` or `setsockopt(2)` failure: `ENOPROTOOPT` from a
/// kernel without the option.
pub fn set_listener_auth(
    listener: &TcpListener,
    peer: IpAddr,
    old: Option<&TcpAuth>,
    new: Option<&TcpAuth>,
) -> io::Result<()> {
    let v6 = listener.local_addr()?.is_ipv6();
    if !v6 && peer.to_canonical().is_ipv6() {
        return Ok(());
    }
    let target = Target::new(listener.as_fd(), v6, peer);
    // What goes first: the kernel refuses a peer both options.
    match (old, new) {
        (Some(TcpAuth::Md5(_)), None | Some(TcpAuth::Ao(_))) => target.set_md5(None)?,
        (Some(TcpAuth::Ao(had)), new) => {
            let keep: &[AoKey] = match new {
                Some(TcpAuth::Ao(keys)) => keys,
                _ => &[],
            };
            for key in had.iter().filter(|k| !keep.contains(k)) {
                target.delete(key, None)?;
            }
        }
        _ => {}
    }
    match new {
        Some(TcpAuth::Md5(key)) => target.set_md5(Some(key)),
        Some(TcpAuth::Ao(keys)) => target.add_missing(keys),
        None => Ok(()),
    }
}

/// The same for every address in the range that `network` and the length
/// `prefix` make, with a TCP MD5 key in place of `old`, or none. A neighbor
/// that has a key of its own, by [`set_listener_auth`], goes by that.
///
/// # Errors
/// As for [`set_listener_auth`], and [`io::ErrorKind::InvalidInput`] for
/// TCP-AO keys: a connection would keep them as the range's, where
/// [`change_ao_keys`] looks for the neighbor's.
pub fn set_listener_range_auth(
    listener: &TcpListener,
    (network, prefix): (IpAddr, u8),
    old: Option<&TcpAuth>,
    new: Option<&TcpAuth>,
) -> io::Result<()> {
    let v6 = listener.local_addr()?.is_ipv6();
    if !v6 && network.is_ipv6() {
        return Ok(());
    }
    let key = match new {
        Some(TcpAuth::Md5(key)) => Some(key),
        Some(TcpAuth::Ao(_)) => return Err(io::ErrorKind::InvalidInput.into()),
        None if old.is_none() => return Ok(()),
        None => None,
    };
    Target::new(listener.as_fd(), v6, network).md5(key, Some(prefix))
}

/// Make sure that `stream`, a connection a listener took, is signed as
/// `auth` says: it may have been made before the listener had its keys, in
/// the moment between `listen(2)` and [`set_listener_auth`].
///
/// With TCP MD5 the key is set again, so that whatever arrives unsigned
/// from here on is dropped. A connection made without TCP-AO cannot be given
/// it; one with it gets the keys it lacks, and asks for the first.
///
/// # Errors
/// [`io::ErrorKind::PermissionDenied`] for a connection without TCP-AO that
/// should have it; the system call's failure.
pub fn set_accepted_auth(stream: &TcpStream, auth: &TcpAuth) -> io::Result<()> {
    match auth {
        TcpAuth::Md5(key) => target_of(stream)?.set_md5(Some(key)),
        TcpAuth::Ao(keys) => {
            if ao_state(stream)?.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the connection is not signed with tcp-ao",
                ));
            }
            target_of(stream)?.add_missing(keys)?;
            ask_for_first(stream, keys)
        }
    }
}

/// Change the TCP-AO keys of a connection in use from `old` to `new`, with
/// the connection staying up (RFC 5925 §4): the keys new to it are added,
/// the neighbor is asked for the first of them, and the ones that are gone
/// are deleted. We go on signing with the key we did until the neighbor
/// asks for another, unless it is deleted; then we sign with the first.
///
/// A key of `new` with the identifiers of one of `old` must be the same key.
///
/// # Errors
/// The system call's failure.
pub fn change_ao_keys(stream: &TcpStream, old: &[AoKey], new: &[AoKey]) -> io::Result<()> {
    let target = target_of(stream)?;
    target.add_missing(new)?;
    ask_for_first(stream, new)?;
    let gone = |k: &&AoKey| !new.iter().any(|n| n.ids() == k.ids());
    for key in old.iter().filter(gone) {
        let signing = ao_state(stream)?.and_then(|s| s.current) == Some(key.send_id);
        target.delete(key, new.first().filter(|_| signing))?;
    }
    Ok(())
}

/// Ask the neighbor to sign with the first of `keys` (RFC 5925 §7.4, 2).
fn ask_for_first(stream: &TcpStream, keys: &[AoKey]) -> io::Result<()> {
    let Some(first) = keys.first() else {
        return Ok(());
    };
    let info = ffi::tcp_ao_info_opt {
        flags: NEXT,
        rnext: first.recv_id,
        ..Default::default()
    };
    set_struct(stream.as_fd(), ffi::TCP_AO_INFO, &info)
}

/// The TCP-AO state of `stream`; `None` if it is not signed with TCP-AO.
///
/// # Errors
/// The `getsockopt(2)` failure.
#[expect(unsafe_code, reason = "FFI call with a borrowed struct")]
pub fn ao_state(stream: &TcpStream) -> io::Result<Option<AoState>> {
    let mut info = ffi::tcp_ao_info_opt::default();
    let mut len = len_of::<ffi::tcp_ao_info_opt>();
    // SAFETY: `stream` is borrowed for the whole call, so its descriptor
    // stays open; `info` and `len` live on this frame until the call
    // returns, and `len` is the size of `info`, which bounds what the
    // kernel writes there. Every bit pattern is a valid `tcp_ao_info_opt`.
    let rc = unsafe {
        ffi::getsockopt(
            stream.as_fd().as_raw_fd(),
            ffi::IPPROTO_TCP,
            ffi::TCP_AO_INFO,
            (&raw mut info).cast::<c_void>(),
            &raw mut len,
        )
    };
    if rc < 0 {
        let e = io::Error::last_os_error();
        return match e.raw_os_error() {
            Some(ENOENT) => Ok(None),
            _ => Err(e),
        };
    }
    let key = |bit, id| (info.flags & bit != 0).then_some(id);
    Ok(Some(AoState {
        current: key(CURRENT, info.current_key),
        next: key(NEXT, info.rnext),
        good: info.pkt_good,
        bad: info
            .pkt_bad
            .saturating_add(info.pkt_key_not_found)
            .saturating_add(info.pkt_ao_required),
    }))
}

/// Whether this kernel takes `auth` for sessions with `peer`: it is set on a
/// socket that goes no further.
///
/// # Errors
/// The `socket(2)` or `setsockopt(2)` failure: `ENOPROTOOPT` from a kernel
/// without the option.
pub fn check_auth(peer: IpAddr, auth: &TcpAuth) -> io::Result<()> {
    let peer = peer.to_canonical();
    let family = if peer.is_ipv6() {
        ffi::AF_INET6
    } else {
        ffi::AF_INET
    };
    before_connect(crate::connect::socket(family)?.as_fd(), peer, auth)
}

fn target_of(stream: &TcpStream) -> io::Result<Target<'_>> {
    let peer = stream.peer_addr()?.ip();
    Ok(Target::new(stream.as_fd(), peer.is_ipv6(), peer))
}

fn len_of<T>() -> ffi::socklen_t {
    // invariant: the structs are at most 288 octets long.
    ffi::socklen_t::try_from(size_of::<T>()).unwrap_or(0)
}

/// `setsockopt(fd, IPPROTO_TCP, name, value, sizeof(*value))`, for the
/// `#[repr(C)]` struct that `name` takes.
#[expect(unsafe_code, reason = "FFI call with a borrowed struct")]
fn set_struct<T>(fd: BorrowedFd<'_>, name: c_int, value: &T) -> io::Result<()> {
    // SAFETY: `fd` is borrowed for the whole call, so it stays open;
    // `value` is borrowed for it too, and the length given is its size. The
    // kernel only reads it.
    let rc = unsafe {
        ffi::setsockopt(
            fd.as_raw_fd(),
            ffi::IPPROTO_TCP,
            name,
            (&raw const *value).cast::<c_void>(),
            len_of::<T>(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_has_one_to_eighty_octets_and_is_not_shown() {
        assert_eq!(Secret::new(Vec::new()), None);
        assert_eq!(Secret::new(vec![1; 81]), None);
        let secret = Secret::new(vec![b'k'; 80]).unwrap();
        assert_eq!(secret.len(), 80);
        assert_eq!(format!("{secret:?}"), "Secret(..)");
        let short = Secret::new(b"ab".to_vec()).unwrap();
        let padded = short.padded();
        assert_eq!((&padded[..3], padded.len()), (&b"ab\0"[..], 80));
    }

    /// An IPv4 neighbor of a dual-stack listener is its IPv4-mapped
    /// address there, and has a prefix length of 32 all the same.
    #[test]
    fn a_neighbor_is_named_in_the_family_of_the_socket() {
        let fd = std::io::stderr();
        let of = |v6, peer: &str| {
            let t = Target::new(fd.as_fd(), v6, peer.parse().unwrap());
            (t.addr.octets, t.prefix)
        };
        let (a, prefix) = of(false, "192.0.2.1");
        assert_eq!(a[..2], 2u16.to_ne_bytes());
        assert_eq!((&a[2..8], prefix), (&[0, 0, 192, 0, 2, 1][..], 32));
        let (a, prefix) = of(true, "192.0.2.1");
        assert_eq!(a[..2], 10u16.to_ne_bytes());
        assert_eq!(&a[18..24], [0xff, 0xff, 192, 0, 2, 1]);
        assert_eq!(prefix, 32);
        assert_eq!(of(true, "::ffff:192.0.2.1"), (a, prefix));
        let (a, prefix) = of(true, "2001:db8::1");
        assert_eq!(a[8..12], [0x20, 1, 0x0d, 0xb8]);
        assert_eq!((a[23], prefix), (1, 128));
    }
}

/// Real sockets: none of this needs a privilege. TCP-AO needs Linux 6.7
/// built with it, without which those tests say so and pass.
#[cfg(all(test, not(miri)))]
mod socket_tests {
    use super::*;

    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use std::time::Duration;

    use crate::TcpConnect;

    /// `<asm-generic/errno.h>`.
    const ENOPROTOOPT: i32 = 92;

    fn md5(key: &str) -> TcpAuth {
        TcpAuth::Md5(Secret::new(key.as_bytes().to_vec()).unwrap())
    }

    fn ao_key(send_id: u8, recv_id: u8, secret: &str) -> AoKey {
        AoKey {
            send_id,
            recv_id,
            algorithm: AoAlgorithm::HmacSha1,
            include_options: true,
            secret: Secret::new(secret.as_bytes().to_vec()).unwrap(),
        }
    }

    fn ao(keys: &[AoKey]) -> TcpAuth {
        TcpAuth::Ao(keys.into())
    }

    fn has(auth: &TcpAuth) -> bool {
        match check_auth("127.0.0.1".parse().unwrap(), auth) {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(ENOPROTOOPT) => {
                eprintln!("skipped: this kernel lacks the option");
                false
            }
            Err(e) => panic!("{e}"),
        }
    }

    /// A listener, and the address of it a neighbor connects to from
    /// itself: IPv4, IPv6, and IPv4 to a dual-stack listener.
    fn listeners() -> Vec<(TcpListener, SocketAddr)> {
        let mut out = Vec::new();
        for (bind, host) in [
            ("127.0.0.1:0", "127.0.0.1"),
            ("[::1]:0", "::1"),
            ("[::]:0", "127.0.0.1"),
        ] {
            if let Ok(l) = TcpListener::bind(bind) {
                let port = l.local_addr().unwrap().port();
                out.push((l, SocketAddr::new(host.parse().unwrap(), port)));
            }
        }
        out
    }

    fn connect(to: SocketAddr, auth: Option<&TcpAuth>) -> io::Result<TcpStream> {
        let c = TcpConnect {
            auth: auth.cloned(),
            ..TcpConnect::default()
        };
        // Long enough for the SYN to be sent again, after a second.
        c.connect(to, Duration::from_millis(1500))
    }

    fn talk(a: &mut TcpStream, b: &mut TcpStream) {
        for s in [&*a, &*b] {
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        }
        let mut got = [0; 4];
        a.write_all(b"ping").unwrap();
        b.read_exact(&mut got).unwrap();
        b.write_all(b"pong").unwrap();
        a.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"pong");
    }

    fn times_out(r: io::Result<TcpStream>, what: &str) {
        let e = r.expect_err(what);
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{what}: {e}");
    }

    /// RFC 2385 §2.0: a segment without the right signature is dropped
    /// with no response, so what is wrong looks like nobody there.
    #[test]
    fn md5_sessions_need_the_same_key_at_both_ends() {
        let (right, wrong) = (md5("right"), md5("wrong"));
        if !has(&right) {
            return;
        }
        for (l, to) in listeners() {
            set_listener_auth(&l, to.ip(), None, Some(&right)).unwrap();
            let mut near = connect(to, Some(&right)).unwrap();
            let (mut far, _) = l.accept().unwrap();
            set_accepted_auth(&far, &right).unwrap();
            talk(&mut near, &mut far);
            times_out(connect(to, Some(&wrong)), "a wrong key");
            times_out(connect(to, None), "no key");
            // A changed key is for new connections; then none is needed.
            set_listener_auth(&l, to.ip(), Some(&right), Some(&wrong)).unwrap();
            connect(to, Some(&wrong)).unwrap();
            talk(&mut near, &mut far);
            set_listener_auth(&l, to.ip(), Some(&wrong), None).unwrap();
            connect(to, None).unwrap();
            // Taking away what is not there is no error.
            set_listener_auth(&l, to.ip(), Some(&wrong), None).unwrap();
        }
    }

    /// A range's key is for the addresses in it, but for one that has its
    /// own, and stays with the connections made with it.
    #[test]
    fn a_range_has_one_md5_key() {
        let (all, own) = (md5("all"), md5("own"));
        if !has(&all) {
            return;
        }
        for (l, to) in listeners() {
            let host = to.ip();
            let (range, other) = if host.is_ipv4() {
                (("127.0.0.0".parse().unwrap(), 8), "10.0.0.0")
            } else {
                (("::".parse().unwrap(), 96), "2001:db8::")
            };
            let set = |r, old, new| set_listener_range_auth(&l, r, old, new).unwrap();
            // Not the range it is in.
            set((other.parse().unwrap(), 8), None, Some(&own));
            connect(to, None).unwrap();
            drop(l.accept().unwrap());
            set(range, None, Some(&all));
            let mut near = connect(to, Some(&all)).unwrap();
            let (mut far, _) = l.accept().unwrap();
            // The neighbor's own from here on, not the range's.
            set_accepted_auth(&far, &all).unwrap();
            talk(&mut near, &mut far);
            times_out(connect(to, None), "no key");
            set_listener_auth(&l, host, None, Some(&own)).unwrap();
            connect(to, Some(&own)).unwrap();
            times_out(connect(to, Some(&all)), "the range's");
            set_listener_auth(&l, host, Some(&own), None).unwrap();
            connect(to, Some(&all)).unwrap();
            set(range, Some(&all), None);
            connect(to, None).unwrap();
            talk(&mut near, &mut far);
            let refused = set_listener_range_auth(&l, range, None, Some(&ao(&[ao_key(1, 1, "x")])));
            assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }

    /// A connection that came before the listener had the key is held to it
    /// once accepted.
    #[test]
    fn a_connection_older_than_the_key_goes_no_further() {
        let key = md5("right");
        if !has(&key) {
            return;
        }
        for (l, to) in listeners() {
            let mut near = connect(to, None).unwrap();
            let (mut far, _) = l.accept().unwrap();
            set_accepted_auth(&far, &key).unwrap();
            near.write_all(b"unsigned").unwrap();
            far.set_read_timeout(Some(Duration::from_millis(400)))
                .unwrap();
            // The C library signals every thread when a test beside this one changes what the
            // process may do.
            let e = loop {
                match far.read(&mut [0; 8]) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    read => break read.unwrap_err(),
                }
            };
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}");
        }
    }

    #[test]
    fn an_ipv4_listener_has_no_place_for_an_ipv6_neighbor() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = "2001:db8::1".parse().unwrap();
        set_listener_auth(&l, peer, None, Some(&md5("x"))).unwrap();
    }

    #[test]
    fn ao_sessions_need_a_key_in_common() {
        let ours = ao(&[ao_key(1, 2, "right")]);
        if !has(&ours) {
            return;
        }
        for algorithm in [AoAlgorithm::HmacSha1, AoAlgorithm::Aes128Cmac] {
            for include_options in [true, false] {
                let key = |send, recv, secret| AoKey {
                    algorithm,
                    include_options,
                    ..ao_key(send, recv, secret)
                };
                let (ours, theirs) = (ao(&[key(1, 2, "right")]), ao(&[key(2, 1, "right")]));
                for (l, to) in listeners() {
                    set_listener_auth(&l, to.ip(), None, Some(&ours)).unwrap();
                    let mut near = connect(to, Some(&theirs)).unwrap();
                    let (mut far, _) = l.accept().unwrap();
                    set_accepted_auth(&far, &ours).unwrap();
                    talk(&mut near, &mut far);
                    let state = ao_state(&far).unwrap().unwrap();
                    assert_eq!((state.current, state.next), (Some(1), Some(2)));
                    assert!(state.good > 0 && state.bad == 0, "{state:?}");
                }
            }
        }
        for (l, to) in listeners() {
            set_listener_auth(&l, to.ip(), None, Some(&ours)).unwrap();
            for (what, wrong) in [
                ("a wrong secret", Some(ao(&[ao_key(2, 1, "wrong")]))),
                ("a key we do not have", Some(ao(&[ao_key(3, 1, "right")]))),
                ("tcp md5", Some(md5("right"))),
                ("nothing", None),
            ] {
                times_out(connect(to, wrong.as_ref()), what);
            }
            // From one option to the other, and to none.
            set_listener_auth(&l, to.ip(), Some(&ours), Some(&md5("x"))).unwrap();
            connect(to, Some(&md5("x"))).unwrap();
            set_listener_auth(&l, to.ip(), Some(&md5("x")), Some(&ours)).unwrap();
            connect(to, Some(&ao(&[ao_key(2, 1, "right")]))).unwrap();
            set_listener_auth(&l, to.ip(), Some(&ours), None).unwrap();
            connect(to, None).unwrap();
        }
    }

    /// TCP-AO is for the whole of a connection: one made without it is
    /// refused.
    #[test]
    fn an_unsigned_connection_cannot_become_an_ao_one() {
        let keys = ao(&[ao_key(1, 1, "k")]);
        if !has(&keys) {
            return;
        }
        for (l, to) in listeners() {
            let _near = connect(to, None).unwrap();
            let (far, _) = l.accept().unwrap();
            assert_eq!(ao_state(&far).unwrap(), None);
            let e = set_accepted_auth(&far, &keys).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    /// RFC 5925 §4 and §7.4: the ends take the new key one after the
    /// other, the segments move to it once both have it, and the old one
    /// goes, all on one connection.
    #[test]
    fn ao_keys_change_under_a_connection() {
        let (old, new) = (ao_key(1, 1, "old"), ao_key(2, 2, "new"));
        let before = [old.clone()];
        if !has(&ao(&before)) {
            return;
        }
        for (l, to) in listeners() {
            set_listener_auth(&l, to.ip(), None, Some(&ao(&before))).unwrap();
            let mut near = connect(to, Some(&ao(&before))).unwrap();
            let (mut far, _) = l.accept().unwrap();
            let keys = |s: &TcpStream| {
                let s = ao_state(s).unwrap().unwrap();
                (s.current, s.next)
            };
            talk(&mut near, &mut far);
            // One end has both: it asks for the new one, and the other,
            // which does not know it, goes on with the old.
            let both = [new.clone(), old.clone()];
            change_ao_keys(&near, &before, &both).unwrap();
            talk(&mut near, &mut far);
            assert_eq!(keys(&near), (Some(1), Some(2)));
            assert_eq!(keys(&far), (Some(1), Some(1)));
            // So does the other: within an exchange, both sign with it.
            change_ao_keys(&far, &before, &both).unwrap();
            talk(&mut near, &mut far);
            talk(&mut near, &mut far);
            assert_eq!(keys(&near), (Some(2), Some(2)));
            assert_eq!(keys(&far), (Some(2), Some(2)));
            let after = [new.clone()];
            change_ao_keys(&near, &both, &after).unwrap();
            change_ao_keys(&far, &both, &after).unwrap();
            talk(&mut near, &mut far);
            // A key in use that is deleted hands over to the first at once.
            let third = [ao_key(3, 3, "third")];
            change_ao_keys(&far, &after, &third).unwrap();
            change_ao_keys(&near, &after, &third).unwrap();
            talk(&mut near, &mut far);
            assert_eq!(keys(&near), (Some(3), Some(3)));
        }
    }
}
