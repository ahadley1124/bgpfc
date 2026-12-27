//! The unsafe FFI boundary of bgpfc: the netlink socket, signals,
//! privilege drop and capability inspection.
//!
//! This is the only crate in the workspace that may contain `unsafe`
//! (AGENTS.md §1.3). It exports safe wrappers only; raw pointers and file
//! descriptors never cross its boundary. Every entry point is declared by
//! hand in `ffi.rs` with the header it comes from (AGENTS.md §1.4).
//!
//! Implements: `netlink(7)` socket plumbing for `bgpfc-fib`, with the
//! `rtnetlink(7)` multicast groups it follows the kernel's routes by; the
//! self-pipe signal handler of AGENTS.md §3; the two privilege modes of
//! the README; with the `profiling` feature, the counting allocator of
//! `docs/PROFILING.md`.
//!
//! Also implements, for the supervised RPKI sidecar, the child-process
//! controls std lacks: a parent-death signal (`prctl(2)`) and sending a
//! chosen signal (`kill(2)`).
//!
//! It also keeps bgpfcd's ambient capabilities and file descriptors
//! from the child.
//!
//! And it sets TCP keep-alive on a connection (`tcp(7)`), which std
//! cannot, for the RTR client's connections to its caches (RFC 8210 §9).
//!
//! It joins a network namespace (`setns(2)`), for a daemon told to run in
//! one, and drops the capability that took (`capset(2)`).
//!
//! And it opens outgoing TCP connections with a TTL, a DSCP and a source
//! address set before the SYN, and sets the TTL of an accepted one, which std
//! cannot either, for bgpfcd's BGP sessions (`multihop`, `local-address`).
//!
//! And it gives sockets their TCP MD5 (RFC 2385) and TCP-AO (RFC 5925)
//! keys; the kernel does the signing.
//!
//! And it tells the TTL and the destination of the UDP datagrams it
//! receives, and sends some with a TTL and a DS field, for BFD (RFC 5881).
//!
//! And it turns interface names into indexes and back, and says how fast a link is.
//!
//! And it opens raw sockets on one interface, for the OSPF of `bgpfc-igpd` (RFC
//! 2328 §A.1, RFC 5340 §A.1), and sockets for the frames that IS-IS goes in.
//!
//! And it has the C library return freed memory to the system
//! (`malloc_trim(3)`).
//!
//! And it has the processor fetch memory that is needed soon, for the tables of routes.
#![cfg(target_os = "linux")]

#[cfg(feature = "profiling")]
pub mod alloc;
mod auth;
mod caps;
mod connect;
mod fetch;
mod ffi;
mod icmp6;
mod inherit;
mod interface;
mod link;
mod link_udp;
mod listen;
mod memory;
mod netlink;
mod netns;
mod privilege;
mod process;
mod raw;
mod signal;
mod tcp;
mod udp;

pub use auth::{
    AoAlgorithm, AoKey, AoState, Secret, TcpAuth, ao_state, change_ao_keys, check_auth,
    set_accepted_auth, set_listener_auth, set_listener_range_auth,
};
pub use caps::{Capability, Effective, drop_capability, keep_capabilities, keep_only};
pub use connect::{TcpConnect, mark_routing_traffic, min_ttl, set_min_ttl, set_ttl, ttl};
pub use fetch::fetch;
pub use icmp6::RouterSocket;
pub use inherit::clear_ambient_capabilities;
pub use inherit::inherit_only_standard_streams;
pub use interface::{interface_index, interface_name, link_speed};
pub use link::LinkSocket;
pub use link_udp::{LinkUdp, LinkUdpOptions};
pub use listen::{listen_in, mark_listener, save_syns, set_listener_ttl, syn_ttl};
pub use memory::{give_back_free_memory, keep_little_free_memory};
pub use netlink::NetlinkSocket;
pub use netns::{NetNs, NetNsError, NsId, threads};
pub use privilege::{Identity, drop_to, is_root, lookup_group, lookup_user};
pub use process::send_signal_to_group;
pub use process::wait_for_exit;
pub use process::{ChildSignal, send_signal, set_parent_death_signal};
pub use raw::{Packet, RawOptions, RawSocket};
pub use signal::{Signal, Signals};
pub use tcp::{TcpKeepalive, send_at_once, set_tcp_keepalive, tcp_keepalive};
pub use udp::{Datagram, UdpReceiver, udp_sender};
