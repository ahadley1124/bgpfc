//! Hand-written `extern "C"` declarations and constants (AGENTS.md §1.4):
//! only what the crate uses, with the uapi header each comes from. std
//! already links the C library, so these add no dependency.
//!
//! Everything here is private; the safe wrappers in the sibling modules
//! are the crate's interface.

#![allow(
    non_camel_case_types,
    clippy::struct_field_names,
    reason = "C names, as in the headers they are cited from"
)]

use std::ffi::c_long;
use std::ffi::{c_char, c_int, c_short, c_uint, c_ulong, c_ushort, c_void};

/// `IFNAMSIZ`, <linux/if.h>: the longest interface name with its zero.
pub(crate) const IFNAMSIZ: usize = 16;

/// `uid_t` / `gid_t`: `__kernel_uid32_t`, `<asm-generic/posix_types.h>`.
pub(crate) type uid_t = c_uint;
/// See [`uid_t`].
pub(crate) type gid_t = c_uint;
/// `size_t`.
pub(crate) type size_t = usize;
/// `ssize_t`.
pub(crate) type ssize_t = isize;
/// `socklen_t`, `<bits/types.h>`.
pub(crate) type socklen_t = c_uint;
/// `__kernel_sa_family_t`, `<linux/socket.h>`.
pub(crate) type sa_family_t = c_ushort;
/// `pid_t`: `__kernel_pid_t`, `<asm-generic/posix_types.h>`.
pub(crate) type pid_t = c_int;
/// `id_t`: `__id_t`, an unsigned 32-bit integer (`<bits/typesizes.h>`).
pub(crate) type id_t = c_uint;
/// `idtype_t`: an enum in `<sys/wait.h>` with the values of
/// `<linux/wait.h>`, so as wide as an `unsigned int`.
pub(crate) type idtype_t = c_uint;
/// `nfds_t`, `<sys/poll.h>`: an `unsigned long` in glibc and musl.
pub(crate) type nfds_t = c_ulong;

// <bits/socket.h>
pub(crate) const AF_INET: c_int = 2;
pub(crate) const AF_INET6: c_int = 10;
pub(crate) const AF_NETLINK: c_int = 16;
pub(crate) const AF_PACKET: c_int = 17;
// <bits/socket_type.h>
pub(crate) const SOCK_STREAM: c_int = 1;
pub(crate) const SOCK_DGRAM: c_int = 2;
pub(crate) const SOCK_RAW: c_int = 3;
pub(crate) const SOCK_CLOEXEC: c_int = 0o2_000_000;
pub(crate) const SOCK_NONBLOCK: c_int = 0o4_000;
// <linux/netlink.h>
pub(crate) const NETLINK_ROUTE: c_int = 0;
pub(crate) const NETLINK_NETFILTER: c_int = 12;
pub(crate) const NETLINK_ADD_MEMBERSHIP: c_int = 1;
// <linux/socket.h>
pub(crate) const SOL_NETLINK: c_int = 270;
// <asm-generic/socket.h>
pub(crate) const SOL_PACKET: c_int = 263;
// <linux/if_packet.h>
pub(crate) const PACKET_ADD_MEMBERSHIP: c_int = 1;
pub(crate) const PACKET_MR_MULTICAST: u16 = 0;
pub(crate) const PACKET_OUTGOING: u8 = 4;
// <linux/if_ether.h>
pub(crate) const ETH_P_802_2: u16 = 0x0004;

pub(crate) const SOL_SOCKET: c_int = 1;
pub(crate) const SO_REUSEADDR: c_int = 2;
pub(crate) const SO_ERROR: c_int = 4;
pub(crate) const SO_BROADCAST: c_int = 6;
pub(crate) const SO_KEEPALIVE: c_int = 9;
pub(crate) const SO_PRIORITY: c_int = 12;
pub(crate) const SO_RCVBUF: c_int = 8;
pub(crate) const SO_RCVBUFFORCE: c_int = 33;
pub(crate) const SO_SNDBUFFORCE: c_int = 32;
pub(crate) const SO_BINDTODEVICE: c_int = 25;
// <linux/socket.h>
pub(crate) const MSG_TRUNC: c_int = 0x20;
pub(crate) const MSG_DONTWAIT: c_int = 0x40; // <linux/socket.h>
pub(crate) const MSG_NOSIGNAL: c_int = 0x4000; // <linux/socket.h>
// <linux/in.h>
pub(crate) const IPPROTO_IP: c_int = 0;
pub(crate) const IPPROTO_TCP: c_int = 6;
pub(crate) const IPPROTO_IPV6: c_int = 41;
pub(crate) const IPPROTO_ICMPV6: c_int = 58;
pub(crate) const IP_TOS: c_int = 1;
pub(crate) const IP_TTL: c_int = 2;
pub(crate) const IP_PKTINFO: c_int = 8;
pub(crate) const IP_RECVTTL: c_int = 12;
pub(crate) const IP_FREEBIND: c_int = 15;
pub(crate) const IP_MINTTL: c_int = 21;
pub(crate) const IP_MULTICAST_IF: c_int = 32;
pub(crate) const IP_MULTICAST_TTL: c_int = 33;
pub(crate) const IP_MULTICAST_LOOP: c_int = 34;
pub(crate) const IP_ADD_MEMBERSHIP: c_int = 35;
// <linux/in6.h>
pub(crate) const IPV6_UNICAST_HOPS: c_int = 16;
pub(crate) const IPV6_CHECKSUM: c_int = 7;
pub(crate) const IPV6_MULTICAST_IF: c_int = 17;
pub(crate) const IPV6_MULTICAST_HOPS: c_int = 18;
pub(crate) const IPV6_MULTICAST_LOOP: c_int = 19;
pub(crate) const IPV6_ADD_MEMBERSHIP: c_int = 20;
pub(crate) const IPV6_V6ONLY: c_int = 26;
pub(crate) const IPV6_RECVPKTINFO: c_int = 49;
pub(crate) const IPV6_PKTINFO: c_int = 50;
pub(crate) const IPV6_RECVHOPLIMIT: c_int = 51;
pub(crate) const IPV6_HOPLIMIT: c_int = 52;
pub(crate) const IPV6_TCLASS: c_int = 67;
pub(crate) const IPV6_MINHOPCOUNT: c_int = 73;
pub(crate) const IPV6_FREEBIND: c_int = 78;
// <linux/icmpv6.h>
pub(crate) const ICMPV6_FILTER: c_int = 1;
// <linux/tcp.h>
pub(crate) const TCP_KEEPIDLE: c_int = 4;
pub(crate) const TCP_KEEPINTVL: c_int = 5;
pub(crate) const TCP_KEEPCNT: c_int = 6;
pub(crate) const TCP_SAVE_SYN: c_int = 27;
pub(crate) const TCP_SAVED_SYN: c_int = 28;
pub(crate) const TCP_MD5SIG: c_int = 14;
pub(crate) const TCP_MD5SIG_EXT: c_int = 32;
pub(crate) const TCP_MD5SIG_FLAG_PREFIX: u8 = 0x1;
pub(crate) const TCP_AO_ADD_KEY: c_int = 38;
pub(crate) const TCP_AO_DEL_KEY: c_int = 39;
pub(crate) const TCP_AO_INFO: c_int = 40;
/// `TCP_MD5SIG_MAXKEYLEN` and `TCP_AO_MAXKEYLEN`.
pub(crate) const TCP_MAXKEYLEN: usize = 80;
pub(crate) const TCP_AO_KEYF_EXCLUDE_OPT: u8 = 1 << 1;
// <asm-generic/signal.h>
pub(crate) const SIGHUP: c_int = 1;
pub(crate) const SIGINT: c_int = 2;
pub(crate) const SIGKILL: c_int = 9;
pub(crate) const SIGTERM: c_int = 15;
// <asm-generic/errno-base.h>
pub(crate) const EPERM: c_int = 1;
pub(crate) const ESRCH: c_int = 3;
pub(crate) const EINTR: c_int = 4;
pub(crate) const EINVAL: c_int = 22;
pub(crate) const ENOTTY: c_int = 25;
// <asm-generic/errno.h>
pub(crate) const EINPROGRESS: c_int = 115;
// <linux/sched.h>
pub(crate) const CLONE_NEWNET: c_int = 0x4000_0000;
// <linux/nsfs.h>: `NS_GET_NSTYPE` is `_IO(NSIO, 0x3)` with `NSIO` 0xb7, and
// `_IO(type, nr)` is `(type << 8) | nr` (<asm-generic/ioctl.h>: no
// direction and no size bits).
pub(crate) const NS_GET_NSTYPE: c_ulong = 0xb703;
// <linux/sockios.h>, <linux/ethtool.h>
pub(crate) const SIOCETHTOOL: c_ulong = 0x8946;
pub(crate) const ETHTOOL_GSET: u32 = 1;
// <linux/capability.h>
pub(crate) const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
pub(crate) const LINUX_CAPABILITY_U32S_3: usize = 2;
// <linux/prctl.h>
pub(crate) const PR_SET_PDEATHSIG: c_int = 1;
pub(crate) const PR_SET_KEEPCAPS: c_int = 8;
pub(crate) const PR_CAP_AMBIENT: c_int = 47;
pub(crate) const PR_CAP_AMBIENT_CLEAR_ALL: c_ulong = 4;
// <asm-generic/fcntl.h>
pub(crate) const F_SETFD: c_int = 2;
pub(crate) const F_GETFL: c_int = 3;
pub(crate) const F_SETFL: c_int = 4;
pub(crate) const FD_CLOEXEC: c_int = 1;
pub(crate) const O_CLOEXEC: c_int = 0o2_000_000;
pub(crate) const O_NONBLOCK: c_int = 0o4_000;
// <asm-generic/poll.h>
pub(crate) const POLLIN: c_short = 0x1;
pub(crate) const POLLOUT: c_short = 0x4;
pub(crate) const POLLERR: c_short = 0x8;
pub(crate) const POLLHUP: c_short = 0x10;
// `_SC_OPEN_MAX`: <bits/confname.h> in glibc, <unistd.h> in musl.
pub(crate) const SC_OPEN_MAX: c_int = 4;
// <linux/wait.h>
pub(crate) const WEXITED: c_int = 0x0000_0004;
pub(crate) const WNOWAIT: c_int = 0x0100_0000;
pub(crate) const P_PID: idtype_t = 1;
// <asm-generic/siginfo.h>
pub(crate) const SI_MAX_SIZE: usize = 128;

/// `siginfo_t`, `<asm-generic/siginfo.h>`: a union padded to
/// `SI_MAX_SIZE` bytes on every architecture, aligned like the `long` and
/// pointer members it holds. `waitid` fills it in and nothing here reads
/// it, so it is declared by size and alignment only.
#[repr(C)]
pub(crate) struct siginfo_t {
    pub(crate) opaque: [c_ulong; SI_MAX_SIZE / size_of::<c_ulong>()],
}

/// `struct sockaddr_ll`, `<linux/if_packet.h>`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct sockaddr_ll {
    pub(crate) sll_family: u16,
    /// In network order.
    pub(crate) sll_protocol: u16,
    pub(crate) sll_ifindex: c_int,
    pub(crate) sll_hatype: u16,
    pub(crate) sll_pkttype: u8,
    pub(crate) sll_halen: u8,
    pub(crate) sll_addr: [u8; 8],
}

/// `struct sockaddr_nl`, `<linux/netlink.h>`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct sockaddr_nl {
    pub(crate) nl_family: sa_family_t,
    pub(crate) nl_pad: c_ushort,
    pub(crate) nl_pid: u32,
    pub(crate) nl_groups: u32,
}

/// `struct sockaddr`, `<linux/socket.h>` (`__kernel_sockaddr_storage`'s
/// first member) and `<bits/socket.h>`: the generic address `bind(2)` and
/// `connect(2)` take, which each family's address is cast to. Nothing
/// builds one; it names the pointee of those casts.
#[repr(C)]
pub(crate) struct sockaddr {
    pub(crate) sa_family: sa_family_t,
    pub(crate) sa_data: [c_char; 14],
}

/// `struct sockaddr_in`, `<linux/in.h>`: port and address in network
/// order, padded to the size of a [`sockaddr`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct sockaddr_in {
    pub(crate) sin_family: sa_family_t,
    /// `__be16`.
    pub(crate) sin_port: u16,
    /// `struct in_addr`: one `__be32`.
    pub(crate) sin_addr: u32,
    pub(crate) sin_zero: [u8; 8],
}

/// `struct sockaddr_in6`, `<linux/in6.h>`. `struct in6_addr` is a union
/// of 16 octets, eight `__be16` and four `__be32`, so it is held as its
/// octets here; the `__be32` before it keeps it at offset 8, and the
/// struct aligned to 4, as the union would.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct sockaddr_in6 {
    pub(crate) sin6_family: sa_family_t,
    /// `__be16`.
    pub(crate) sin6_port: u16,
    /// `__be32`.
    pub(crate) sin6_flowinfo: u32,
    pub(crate) sin6_addr: [u8; 16],
    pub(crate) sin6_scope_id: u32,
}

/// `struct __kernel_sockaddr_storage`, `<linux/socket.h>`: room for an
/// address of any family, aligned as a pointer, held as its octets.
#[repr(C, align(8))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct sockaddr_storage {
    pub(crate) octets: [u8; 128],
}

/// `struct iovec`, `<linux/uio.h>`.
#[repr(C)]
pub(crate) struct iovec {
    pub(crate) iov_base: *mut c_void,
    pub(crate) iov_len: size_t,
}

/// `struct msghdr`, `<bits/socket.h>`, which is the kernel's
/// `struct user_msghdr` (`include/linux/socket.h`).
#[repr(C)]
pub(crate) struct msghdr {
    pub(crate) msg_name: *mut c_void,
    pub(crate) msg_namelen: socklen_t,
    pub(crate) msg_iov: *mut iovec,
    pub(crate) msg_iovlen: size_t,
    pub(crate) msg_control: *mut c_void,
    pub(crate) msg_controllen: size_t,
    pub(crate) msg_flags: c_int,
}

/// `struct tcp_md5sig`, `<linux/tcp.h>`.
#[repr(C)]
pub(crate) struct tcp_md5sig {
    pub(crate) tcpm_addr: sockaddr_storage,
    pub(crate) tcpm_flags: u8,
    pub(crate) tcpm_prefixlen: u8,
    pub(crate) tcpm_keylen: u16,
    pub(crate) tcpm_ifindex: c_int,
    pub(crate) tcpm_key: [u8; TCP_MAXKEYLEN],
}

/// `struct tcp_ao_add`, `<linux/tcp.h>`. The bit fields are one `__u32`:
/// see [`bit_field`].
#[repr(C, align(8))]
pub(crate) struct tcp_ao_add {
    pub(crate) addr: sockaddr_storage,
    pub(crate) alg_name: [u8; 64],
    pub(crate) ifindex: i32,
    /// `set_current`, `set_rnext`.
    pub(crate) flags: u32,
    pub(crate) reserved2: u16,
    pub(crate) prefix: u8,
    pub(crate) sndid: u8,
    pub(crate) rcvid: u8,
    pub(crate) maclen: u8,
    pub(crate) keyflags: u8,
    pub(crate) keylen: u8,
    pub(crate) key: [u8; TCP_MAXKEYLEN],
}

/// `struct tcp_ao_del`, `<linux/tcp.h>`.
#[repr(C, align(8))]
pub(crate) struct tcp_ao_del {
    pub(crate) addr: sockaddr_storage,
    pub(crate) ifindex: i32,
    /// `set_current`, `set_rnext`, `del_async`.
    pub(crate) flags: u32,
    pub(crate) reserved2: u16,
    pub(crate) prefix: u8,
    pub(crate) sndid: u8,
    pub(crate) rcvid: u8,
    pub(crate) current_key: u8,
    pub(crate) rnext: u8,
    pub(crate) keyflags: u8,
}

/// `struct tcp_ao_info_opt`, `<linux/tcp.h>`.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct tcp_ao_info_opt {
    /// `set_current`, `set_rnext`, `ao_required`, `set_counters`,
    /// `accept_icmps`.
    pub(crate) flags: u32,
    pub(crate) reserved2: u16,
    pub(crate) current_key: u8,
    pub(crate) rnext: u8,
    pub(crate) pkt_good: u64,
    pub(crate) pkt_bad: u64,
    pub(crate) pkt_key_not_found: u64,
    pub(crate) pkt_ao_required: u64,
    pub(crate) pkt_dropped_icmp: u64,
}

/// The `n`th one-bit field of a `__u32`, as the C ABI of Linux lays bit
/// fields out: from the least significant bit on a little-endian machine,
/// from the most significant on a big-endian one.
pub(crate) const fn bit_field(n: u32) -> u32 {
    if cfg!(target_endian = "big") {
        1 << (31 - n)
    } else {
        1 << n
    }
}

/// `struct ifreq`, `<linux/if.h>`: a name, and a union of 24 octets of which
/// `ifru_data`, a pointer, is what `SIOCETHTOOL` reads.
#[repr(C)]
pub(crate) struct ifreq_data {
    pub(crate) ifr_name: [u8; IFNAMSIZ],
    pub(crate) ifr_data: *mut c_void,
    pub(crate) rest: [u8; 24 - size_of::<usize>()],
}

/// `struct ethtool_cmd`, `<linux/ethtool.h>`, as octets: 44 of them, words of 32
/// bits aligned.
#[repr(C, align(4))]
pub(crate) struct ethtool_cmd {
    pub(crate) octets: [u8; 44],
}

/// `struct pollfd`, `<asm-generic/poll.h>`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct pollfd {
    pub(crate) fd: c_int,
    pub(crate) events: c_short,
    pub(crate) revents: c_short,
}

/// `struct __user_cap_header_struct`, `<linux/capability.h>`: which
/// layout of the sets `capget(2)` and `capset(2)` use, and whose (`pid` 0:
/// the calling thread's).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct cap_user_header {
    pub(crate) version: u32,
    pub(crate) pid: c_int,
}

/// `struct __user_cap_data_struct`, `<linux/capability.h>`: 32
/// capabilities of each set. Version 3 takes
/// [`LINUX_CAPABILITY_U32S_3`] of them, bits 0-31 then 32-63.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct cap_user_data {
    pub(crate) effective: u32,
    pub(crate) permitted: u32,
    pub(crate) inheritable: u32,
}

/// A signal handler as `signal(2)` takes it (`<signal.h>`).
pub(crate) type sighandler_t = extern "C" fn(c_int);

#[allow(
    unsafe_code,
    reason = "AGENTS.md §1.4: the one place OS entry points are declared"
)]
// SAFETY: the signatures are those of the headers cited. A `safe fn` takes and returns integers
// alone, none of which names a descriptor, and has no precondition: whatever it is given, the
// worst is an error, or a process that ends. Those that take a descriptor are not `safe`, as
// the caller has to have it open.
unsafe extern "C" {
    // <sys/socket.h>
    pub(crate) safe fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub(crate) fn bind(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int;
    pub(crate) fn listen(fd: c_int, backlog: c_int) -> c_int; // listen(2)
    pub(crate) fn connect(fd: c_int, addr: *const sockaddr, len: socklen_t) -> c_int; // connect(2)
    pub(crate) fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: size_t,
        flags: c_int,
        addr: *const sockaddr_nl,
        addrlen: socklen_t,
    ) -> ssize_t;
    pub(crate) fn recv(fd: c_int, buf: *mut c_void, len: size_t, flags: c_int) -> ssize_t;
    pub(crate) fn sendmsg(fd: c_int, msg: *const msghdr, flags: c_int) -> ssize_t; // sendmsg(2)
    pub(crate) fn recvmsg(fd: c_int, msg: *mut msghdr, flags: c_int) -> ssize_t; // recvmsg(2)
    pub(crate) fn setsockopt(
        fd: c_int,
        level: c_int,
        name: c_int,
        value: *const c_void,
        len: socklen_t,
    ) -> c_int;
    pub(crate) fn getsockopt(
        fd: c_int,
        level: c_int,
        name: c_int,
        value: *mut c_void,
        len: *mut socklen_t,
    ) -> c_int; // getsockopt(2)
    // <poll.h>, poll(2)
    pub(crate) fn poll(fds: *mut pollfd, nfds: nfds_t, timeout: c_int) -> c_int;
    // <unistd.h>
    pub(crate) fn pipe2(fds: *mut c_int, flags: c_int) -> c_int; // pipe(2)
    pub(crate) fn write(fd: c_int, buf: *const c_void, count: size_t) -> ssize_t;
    pub(crate) safe fn getuid() -> uid_t;
    pub(crate) safe fn setuid(uid: uid_t) -> c_int;
    pub(crate) safe fn setgid(gid: gid_t) -> c_int;
    pub(crate) safe fn getpid() -> pid_t; // getpid(2)
    pub(crate) safe fn getppid() -> pid_t; // getppid(2)
    pub(crate) safe fn _exit(status: c_int) -> !; // _exit(2)
    // <grp.h>
    pub(crate) fn setgroups(size: size_t, list: *const gid_t) -> c_int;
    // <signal.h>
    pub(crate) fn signal(signum: c_int, handler: sighandler_t) -> c_ulong;
    pub(crate) safe fn kill(pid: pid_t, sig: c_int) -> c_int; // kill(2)
    // <sys/prctl.h>, prctl(2): variadic there, so variadic here; callers
    // pass all four `unsigned long` arguments the C wrapper reads.
    pub(crate) fn prctl(option: c_int, ...) -> c_int;
    // <net/if.h>, if_nametoindex(3)
    pub(crate) fn if_nametoindex(name: *const c_char) -> c_uint;
    pub(crate) fn if_indextoname(index: c_uint, name: *mut c_char) -> *mut c_char;
    // <malloc.h>, malloc_trim(3): glibc only.
    #[cfg(target_env = "gnu")]
    pub(crate) safe fn malloc_trim(pad: usize) -> c_int;
    // <malloc.h>, mallopt(3): glibc only.
    #[cfg(target_env = "gnu")]
    pub(crate) safe fn mallopt(param: c_int, value: c_int) -> c_int;
    // <fcntl.h>, fcntl(2): variadic there, so variadic here; F_SETFD
    // reads an `int`.
    pub(crate) fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    // <unistd.h>, sysconf(3)
    pub(crate) safe fn sysconf(name: c_int) -> c_long;
    // <sched.h>, setns(2)
    pub(crate) fn setns(fd: c_int, nstype: c_int) -> c_int;
    // <sys/ioctl.h>, ioctl(2): variadic there, so variadic here. glibc
    // declares the request `unsigned long`, musl `int`; every request
    // passed here fits both. NS_GET_NSTYPE takes no third argument.
    pub(crate) fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    // <sys/capability.h>, capget(2) and capset(2): system call wrappers
    // both glibc and musl export.
    pub(crate) fn capget(header: *mut cap_user_header, data: *mut cap_user_data) -> c_int;
    pub(crate) fn capset(header: *mut cap_user_header, data: *const cap_user_data) -> c_int;
    // <sys/wait.h>
    pub(crate) fn waitid(
        idtype: idtype_t,
        id: id_t,
        infop: *mut siginfo_t,
        options: c_int,
    ) -> c_int; // waitid(2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    /// AGENTS.md §1.4: every `#[repr(C)]` struct asserts its layout.
    #[test]
    fn layouts_match_the_headers() {
        // sizeof(struct sockaddr_nl) == 12 on every Linux target.
        assert_eq!(size_of::<sockaddr_ll>(), 20);
        assert_eq!(align_of::<sockaddr_ll>(), 4);
        assert_eq!(size_of::<sockaddr_nl>(), 12);
        assert_eq!(align_of::<sockaddr_nl>(), 4);
        assert_eq!(size_of::<sa_family_t>(), 2);
        assert_eq!(size_of::<uid_t>(), 4);
        assert_eq!(size_of::<pid_t>(), 4);
        assert_eq!(size_of::<socklen_t>(), 4);
        assert_eq!(size_of::<size_t>(), size_of::<usize>());
    }

    /// The addresses `bind(2)` and `connect(2)` take, and `poll(2)`'s
    /// descriptor, also under AGENTS.md §1.4.
    #[test]
    fn socket_address_layouts_match_the_headers() {
        use std::mem::offset_of;
        // sizeof(struct sockaddr) == 16, the size every IPv4 address is
        // padded to (`__SOCK_SIZE__`, <linux/in.h>).
        assert_eq!(size_of::<sockaddr>(), 16);
        assert_eq!(align_of::<sockaddr>(), 2);
        assert_eq!(size_of::<sockaddr_in>(), 16);
        assert_eq!(align_of::<sockaddr_in>(), 4);
        assert_eq!(offset_of!(sockaddr_in, sin_port), 2);
        assert_eq!(offset_of!(sockaddr_in, sin_addr), 4);
        // sizeof(struct __kernel_sockaddr_storage) == 128.
        assert_eq!(size_of::<sockaddr_storage>(), 128);
        assert_eq!(align_of::<sockaddr_storage>(), 8);
        // sizeof(struct tcp_md5sig) == 216.
        assert_eq!(size_of::<tcp_md5sig>(), 216);
        assert_eq!(align_of::<tcp_md5sig>(), 8);
        assert_eq!(offset_of!(tcp_md5sig, tcpm_keylen), 130);
        assert_eq!(offset_of!(tcp_md5sig, tcpm_key), 136);
        // sizeof(struct tcp_ao_add) == 288, tcp_ao_del 144,
        // tcp_ao_info_opt 48.
        assert_eq!(size_of::<tcp_ao_add>(), 288);
        assert_eq!(align_of::<tcp_ao_add>(), 8);
        assert_eq!(offset_of!(tcp_ao_add, flags), 196);
        assert_eq!(offset_of!(tcp_ao_add, prefix), 202);
        assert_eq!(offset_of!(tcp_ao_add, key), 208);
        assert_eq!(size_of::<tcp_ao_del>(), 144);
        assert_eq!(align_of::<tcp_ao_del>(), 8);
        assert_eq!(offset_of!(tcp_ao_del, prefix), 138);
        assert_eq!(offset_of!(tcp_ao_del, keyflags), 143);
        assert_eq!(size_of::<tcp_ao_info_opt>(), 48);
        assert_eq!(align_of::<tcp_ao_info_opt>(), 8);
        assert_eq!(offset_of!(tcp_ao_info_opt, current_key), 6);
        assert_eq!(offset_of!(tcp_ao_info_opt, pkt_good), 8);
        // sizeof(struct sockaddr_in6) == 28 on every Linux target.
        assert_eq!(size_of::<sockaddr_in6>(), 28);
        assert_eq!(align_of::<sockaddr_in6>(), 4);
        assert_eq!(offset_of!(sockaddr_in6, sin6_port), 2);
        assert_eq!(offset_of!(sockaddr_in6, sin6_flowinfo), 4);
        assert_eq!(offset_of!(sockaddr_in6, sin6_addr), 8);
        assert_eq!(offset_of!(sockaddr_in6, sin6_scope_id), 24);
        // sizeof(struct pollfd) == 8: an int and two shorts.
        assert_eq!(size_of::<pollfd>(), 8);
        assert_eq!(align_of::<pollfd>(), 4);
        assert_eq!(offset_of!(pollfd, events), 4);
        assert_eq!(offset_of!(pollfd, revents), 6);
        assert_eq!(size_of::<nfds_t>(), size_of::<c_ulong>());
    }

    /// `recvmsg(2)`'s types, also under AGENTS.md §1.4.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn interface_request_layouts_match_the_headers() {
        // sizeof(struct ifreq) == 40 and sizeof(struct ethtool_cmd) == 44 on
        // 64-bit targets.
        #[cfg(target_pointer_width = "64")]
        assert_eq!((size_of::<ifreq_data>(), align_of::<ifreq_data>()), (40, 8));
        assert_eq!(
            (size_of::<ethtool_cmd>(), align_of::<ethtool_cmd>()),
            (44, 4)
        );
    }

    #[test]
    fn message_layouts_match_the_headers() {
        use std::mem::offset_of;
        assert_eq!((size_of::<iovec>(), align_of::<iovec>()), (16, 8));
        assert_eq!((size_of::<msghdr>(), align_of::<msghdr>()), (56, 8));
        assert_eq!(offset_of!(msghdr, msg_iov), 16);
        assert_eq!(offset_of!(msghdr, msg_iovlen), 24);
        assert_eq!(offset_of!(msghdr, msg_control), 32);
        assert_eq!(offset_of!(msghdr, msg_controllen), 40);
        assert_eq!(offset_of!(msghdr, msg_flags), 48);
    }

    /// `waitid(2)`'s types, also under AGENTS.md §1.4.
    #[test]
    fn waitid_layouts_match_the_headers() {
        // sizeof(siginfo_t) == SI_MAX_SIZE == 128 on every Linux target.
        assert_eq!(size_of::<siginfo_t>(), 128);
        assert_eq!(align_of::<siginfo_t>(), align_of::<c_ulong>());
        assert_eq!(size_of::<id_t>(), 4);
        assert_eq!(size_of::<idtype_t>(), 4);
    }

    /// `capget(2)` and `capset(2)`'s types, also under AGENTS.md §1.4.
    #[test]
    fn capability_layouts_match_the_headers() {
        // sizeof(struct __user_cap_header_struct) == 8 and
        // sizeof(struct __user_cap_data_struct) == 12 on every Linux
        // target: `__u32` and `int` fields only.
        assert_eq!(size_of::<cap_user_header>(), 8);
        assert_eq!(align_of::<cap_user_header>(), 4);
        assert_eq!(size_of::<cap_user_data>(), 12);
        assert_eq!(align_of::<cap_user_data>(), 4);
    }

    /// The ioctl number, from its parts as `<asm-generic/ioctl.h>`
    /// builds it.
    #[test]
    fn ns_get_nstype_is_io_nsio_3() {
        const NSIO: c_ulong = 0xb7;
        const IOC_TYPESHIFT: c_ulong = 8;
        assert_eq!(NS_GET_NSTYPE, (NSIO << IOC_TYPESHIFT) | 0x3);
    }
}
