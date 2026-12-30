//! Listener threads and the peer table: an accepted connection is handed to
//! the peer thread for its source address, or closed if no such neighbour
//! is configured (AGENTS.md §3). One from an address in the range of a
//! `dynamic-neighbors` block goes to the coordinator, which makes the
//! neighbor (`dynamic.rs`).
//!
//! Implements: RFC 4271 §8.2.1 (listen on port 179; unconfigured peers are
//! refused, as `AcceptConnectionsUnconfiguredPeers` is supported only for
//! the ranges of `dynamic-neighbors`).
//! A connection is given the neighbor's TTL before anything is sent on it,
//! and refused when the neighbor has a `local-address` and the connection
//! reached another of ours (`docs/config.md`, "Neighbors"). RFC 5082 §3: a
//! connection from a neighbor with `ttl-security` is refused when its SYN
//! came from too far away. RFC 2385 and RFC 5925: a neighbor's keys are on
//! the listeners before its SYN arrives.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream};
use std::num::NonZeroU8;
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, TrySendError};
use std::thread;
use std::time::Duration;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::scope;

use crate::auth::{Auths, PeerAuth};
use crate::control::CoordMsg;
use crate::messages::PeerInput;
use crate::peer::PeerHandle;

/// The configured neighbours, by address.
/// The peer table is replaced on reload, so readers take a lock; nothing
/// holds it for longer than a lookup.
pub(crate) type PeerTable = Arc<std::sync::RwLock<HashMap<IpAddr, PeerHandle>>>;

/// The prefix of a `dynamic-neighbors` block, and the interface of the VRF that they are in.
type Range = (Prefix, Option<Arc<str>>);

/// What a listener goes by: who may connect, and who takes the connection.
#[derive(Clone, Debug)]
pub(crate) struct Door {
    /// The neighbors there are.
    pub(crate) peers: PeerTable,
    /// The `dynamic-neighbors` ranges, replaced on reload.
    pub(crate) ranges: Arc<std::sync::RwLock<Vec<Range>>>,
    /// The coordinator, for connections from them.
    pub(crate) coord: SyncSender<CoordMsg>,
}

impl Door {
    /// Take connections from the ranges of `config` from now on.
    pub(crate) fn follow(&self, config: &bgpfc_config::Config) {
        if let Ok(mut ranges) = self.ranges.write() {
            let device = |d| config.device_of(d).map(Into::into);
            let all = config.dynamic.iter();
            *ranges = all.map(|d| (d.prefix, device(&d.neighbor))).collect();
        }
    }

    /// Whether the coordinator may make `addr` in the VRF `device` a neighbor.
    fn in_range(&self, addr: IpAddr, device: Option<&str>) -> bool {
        let is_its = |(p, of): &Range| p.covers(addr) && of.as_deref() == device;
        (self.ranges.read()).is_ok_and(|r| r.iter().any(is_its))
    }
}

/// The coordinator's hold on a listening socket, which a thread of
/// [`listen`] serves.
#[derive(Debug)]
pub(crate) struct Listener(TcpListener);

impl Listener {
    /// Make the listener fit for neighbors with `ttl-security`: its
    /// SYN-ACKs leave with TTL 255 (RFC 5082 §3: "all IP packets"), for
    /// such a neighbor drops any other, and the SYNs are kept for
    /// [`admit`]. The listener serves every neighbor, so those without
    /// `ttl-security` get a SYN-ACK with TTL 255 too.
    pub(crate) fn secure_ttl(&self) {
        if let Err(e) = bgpfc_sys::set_listener_ttl(&self.0, NonZeroU8::MAX)
            .and_then(|()| bgpfc_sys::save_syns(&self.0))
        {
            bgpfc_log::error!("cannot prepare the listener for ttl-security", error = e);
        }
    }

    /// Take connections from the addresses in `peer` signed as `new` says from now on, or
    /// unsigned for `None`; `old` is how it was until now.
    ///
    /// # Errors
    /// The kernel's.
    pub(crate) fn authenticate(
        &self,
        peer: Prefix,
        old: Option<&PeerAuth>,
        new: Option<&PeerAuth>,
    ) -> std::io::Result<()> {
        let addr = scope::raw(peer.addr());
        let (old, new) = (old.map(|a| &a.keys), new.map(|a| &a.keys));
        if peer == Prefix::host(peer.addr()) {
            bgpfc_sys::set_listener_auth(&self.0, addr, old, new)
        } else {
            bgpfc_sys::set_listener_range_auth(&self.0, (addr, peer.prefix_len()), old, new)
        }
    }
}

/// `<asm-generic/errno.h>`: a kernel without the address family.
const EAFNOSUPPORT: i32 = 97;

/// What takes the place of `addr` where there is no IPv6: every address of the host, the
/// default, is every IPv4 address then.
fn instead(addr: SocketAddr) -> Option<SocketAddr> {
    let every = SocketAddr::from((Ipv4Addr::UNSPECIFIED, addr.port()));
    (addr.ip() == Ipv6Addr::UNSPECIFIED).then_some(every)
}

/// Whether a listener on `addr` is to leave IPv4 to one of `others`, those in the same VRF: one on
/// every address takes IPv4 too, and Linux has no two listeners take the same connections.
pub(crate) fn leaves_v4(addr: SocketAddr, mut others: impl Iterator<Item = SocketAddr>) -> bool {
    addr.ip() == Ipv6Addr::UNSPECIFIED && others.any(|o| o.is_ipv4() && o.port() == addr.port())
}

/// Bind `addr`, which the host need not have if `free`, without IPv4 if `only_v6`, and serve it on
/// a new thread, with the keys of `auths`.
///
/// # Errors
/// The error of binding or of setting a key, so the daemon can refuse to
/// start.
pub(crate) fn listen(
    addr: SocketAddr,
    (device, free, only_v6): (Option<&str>, bool, bool),
    door: Door,
    auths: &Auths,
) -> std::io::Result<Listener> {
    let bind = |addr| match device {
        None if !free && !only_v6 => TcpListener::bind(addr),
        device => bgpfc_sys::listen_in(addr, device, (free, only_v6)),
    };
    let (listener, addr) = match (bind(addr), instead(addr)) {
        (Err(e), Some(other)) if e.raw_os_error() == Some(EAFNOSUPPORT) => (bind(other)?, other),
        (listener, _) => (listener?, addr),
    };
    // RFC 4271 Appendix E: BGP goes out as routing traffic, the SYN-ACKs
    // included. A SHOULD: no reason to refuse to start.
    if let Err(e) = bgpfc_sys::mark_listener(&listener) {
        bgpfc_log::warn!("cannot set the dscp", address = addr, error = e);
    }
    let within: Option<Arc<str>> = device.map(Into::into);
    let handle = Listener(listener.try_clone()?);
    for (peer, auth) in auths {
        handle.authenticate(*peer, None, Some(auth))?;
    }
    bgpfc_log::info!("listening", address = addr);
    thread::Builder::new()
        .name(format!("listen-{addr}"))
        .spawn(move || accept_loop(&listener, &door, within.as_deref()))?;
    Ok(handle)
}

fn accept_loop(listener: &TcpListener, door: &Door, device: Option<&str>) {
    let mut fails = false;
    loop {
        let (stream, from) = match listener.accept() {
            Ok(x) => x,
            Err(e) => {
                // As long as there are no more file descriptors it fails at once, each time.
                if !std::mem::replace(&mut fails, true) {
                    bgpfc_log::warn!("accept failed", error = e);
                }
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        fails = false;
        let ip = address_of(from);
        let peer = door.peers.read().ok().and_then(|t| t.get(&ip).cloned());
        let Some(peer) = peer.filter(|p| p.device.as_deref() == device) else {
            if door.in_range(ip, device) {
                // Dropped when many come at once: they try again.
                let sent = door.coord.try_send(CoordMsg::Incoming(stream, ip));
                if sent.is_err() {
                    bgpfc_log::warn!("coordinator busy, dropping connection", from = from);
                }
                continue;
            }
            bgpfc_log::debug!("connection from unconfigured address", from = from);
            drop(stream);
            continue;
        };
        hand_over(stream, &peer);
    }
}

/// Give `stream`, a connection from `peer`, to its thread, or close it if
/// it may not go there.
pub(crate) fn hand_over(stream: TcpStream, peer: &PeerHandle) {
    bgpfc_log::debug!("incoming connection", peer = peer.addr);
    if admit(&stream, peer) {
        pass_on(stream, peer);
    }
}

/// Give `stream`, which [`admit`] lets in, to the thread of `peer`.
pub(crate) fn pass_on(stream: TcpStream, peer: &PeerHandle) {
    let peer_addr = peer.addr;
    match peer.tx.try_send(PeerInput::Incoming(stream)) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => {
            bgpfc_log::warn!("peer queue full, dropping connection", peer = peer_addr);
        }
        Err(TrySendError::Disconnected(_)) => {
            bgpfc_log::warn!("peer thread gone", peer = peer_addr);
        }
    }
}

/// Whether a connection from `peer` may go to its thread, made ready for
/// it if so.
///
/// With a `local-address`, the connection must have reached that address:
/// one to another address of ours would run the session from there, and
/// end with that address's interface, which `local-address` is meant to
/// avoid (BIRD's `local` refuses it likewise). With a TTL, it is set
/// before anything is sent, so that the OPEN goes out with it; the SYN-ACK
/// has gone already, with the listener's TTL. A connection whose TTL
/// cannot be set is closed rather than left sending with another.
pub(crate) fn admit(stream: &TcpStream, peer: &PeerHandle) -> bool {
    if let Some(local) = peer.local {
        match stream.local_addr() {
            Ok(to) if address_of(to) == local => {}
            Ok(to) => {
                bgpfc_log::info!(
                    "connection to another local address, closing",
                    peer = peer.addr,
                    to = address_of(to),
                    local_address = local
                );
                return false;
            }
            Err(e) => {
                bgpfc_log::warn!(
                    "cannot read the local address, closing",
                    peer = peer.addr,
                    error = e
                );
                return false;
            }
        }
    }
    // Made in the moment before the listener had the neighbor's keys, or
    // before a reload changed them, it would run without them.
    if let Some(auth) = &peer.auth
        && let Err(e) = bgpfc_sys::set_accepted_auth(stream, &auth.keys)
    {
        bgpfc_log::warn!(
            "cannot sign the connection, closing",
            peer = peer.addr,
            error = e
        );
        return false;
    }
    if let Some(least) = peer.min_ttl
        && !secured(stream, peer.addr, least)
    {
        return false;
    }
    if let Some(ttl) = peer.ttl
        && let Err(e) = bgpfc_sys::set_ttl(stream, ttl)
    {
        bgpfc_log::warn!("cannot set the ttl, closing", peer = peer.addr, error = e);
        return false;
    }
    true
}

/// Whether a connection from `peer`, which has `ttl-security`, came from
/// near enough (RFC 5082 §3), with the kernel told to drop what arrives on
/// it with a TTL below `least` from now on. Its SYN was there before the
/// socket was, so its TTL is looked at here; what the peer sent since the
/// SYN came the same way. Without a SYN to look at, from a connection that
/// was being made while a reload turned `ttl-security` on, the peer has to
/// connect again.
fn secured(stream: &TcpStream, peer: IpAddr, least: NonZeroU8) -> bool {
    let checked = bgpfc_sys::set_min_ttl(stream, least).and_then(|()| bgpfc_sys::syn_ttl(stream));
    match checked {
        Ok(Some(ttl)) if ttl >= least.get() => true,
        Ok(ttl) => {
            bgpfc_log::warn!(
                "connection from further away than ttl-security allows, closing",
                peer = peer,
                ttl = ttl.map_or_else(|| "unknown".to_owned(), |t| t.to_string()),
                least = least
            );
            false
        }
        Err(e) => {
            bgpfc_log::warn!("cannot check the ttl, closing", peer = peer, error = e);
            false
        }
    }
}

/// The address at one end of a connection as the peer table has it: a
/// link-local one with the interface it is on.
pub(crate) fn address_of(end: SocketAddr) -> IpAddr {
    if let SocketAddr::V6(v6) = end
        && v6.scope_id() != 0
        && let Ok(name) = bgpfc_sys::interface_name(v6.scope_id())
        && let Some(scoped) = scope::scoped(*v6.ip(), &name)
    {
        return IpAddr::V6(scoped);
    }
    canonical(end.ip())
}

/// Where to connect to for `addr`: the interface of a link-local one is looked
/// up each time, as it may have come since.
pub(crate) fn target_of(addr: IpAddr, port: u16) -> std::io::Result<SocketAddr> {
    match (scope::interface(addr), scope::raw(addr)) {
        (Some(name), IpAddr::V6(v6)) => {
            let index = bgpfc_sys::interface_index(&name)?;
            Ok(SocketAddr::V6(SocketAddrV6::new(v6, port, 0, index)))
        }
        _ => Ok(SocketAddr::new(addr, port)),
    }
}

/// An IPv4 peer reaching a dual-stack listener shows up as `::ffff:a.b.c.d`;
/// the peer table is keyed by the plain IPv4 address.
pub(crate) fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Read;
    use std::sync::mpsc::{Receiver, sync_channel};
    use std::time::Duration;

    use crate::messages::PeerInput;

    /// A listener on `at` serving a table with the one neighbor `peer`,
    /// whose thread is the queue returned.
    fn serve(
        at: &str,
        peer: IpAddr,
        set: impl FnOnce(&mut PeerHandle),
    ) -> (SocketAddr, Receiver<PeerInput>) {
        let (tx, rx) = sync_channel(4);
        let mut handle = PeerHandle::on(peer, tx);
        set(&mut handle);
        let table: PeerTable = Arc::new(std::sync::RwLock::new(HashMap::from([(peer, handle)])));
        let listener = TcpListener::bind(at).unwrap();
        Listener(listener.try_clone().unwrap()).secure_ttl();
        let addr = listener.local_addr().unwrap();
        let door = Door {
            peers: table,
            ranges: Arc::default(),
            coord: sync_channel(1).0,
        };
        thread::spawn(move || accept_loop(&listener, &door, None));
        (addr, rx)
    }

    fn incoming(rx: &Receiver<PeerInput>) -> TcpStream {
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(PeerInput::Incoming(s)) => s,
            other => panic!("{other:?}"),
        }
    }

    /// The neighbor's TTL is on the connection before its thread sees it.
    #[test]
    fn accepted_connections_get_the_neighbors_ttl() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let (addr, rx) = serve("127.0.0.1:0", peer, |h| h.ttl = NonZeroU8::new(5));
        let _near = TcpStream::connect(addr).unwrap();
        assert_eq!(bgpfc_sys::ttl(&incoming(&rx)).unwrap(), 5);
        let (addr, rx) = serve("127.0.0.1:0", peer, |_| {});
        let _near = TcpStream::connect(addr).unwrap();
        // The listener's, which `serve` prepared for `ttl-security`.
        assert_eq!(bgpfc_sys::ttl(&incoming(&rx)).unwrap(), 255);
    }

    /// RFC 5082 §3: a connection whose SYN came with a TTL below 256 less
    /// the hops is closed before its thread sees it, and on one that is
    /// taken the kernel drops what comes from too far away.
    #[test]
    fn ttl_security_looks_at_the_syn_and_then_at_every_segment() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let (addr, rx) = serve("127.0.0.1:0", peer, |h| {
            h.ttl = NonZeroU8::new(255);
            h.min_ttl = NonZeroU8::new(254);
        });
        let connect = |ttl| {
            bgpfc_sys::TcpConnect {
                ttl: NonZeroU8::new(ttl),
                // The SYN-ACK comes with 255.
                min_ttl: NonZeroU8::new(255),
                local: None,
                device: None,
                free_bind: false,
                auth: None,
            }
            .connect(addr, Duration::from_secs(5))
            .unwrap()
        };
        let mut far = connect(253);
        far.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_eq!(far.read(&mut [0; 1]).unwrap(), 0, "closed");
        assert!(rx.try_recv().is_err());
        let _near = connect(254);
        let accepted = incoming(&rx);
        assert_eq!(bgpfc_sys::min_ttl(&accepted).unwrap(), 254);
        assert_eq!(bgpfc_sys::ttl(&accepted).unwrap(), 255);
    }

    /// A connection the listener took before it had the neighbor's key is
    /// signed from there on, so an unsigned neighbor gets no further.
    #[test]
    fn a_connection_older_than_the_key_is_held_to_it() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let auth = crate::auth::tests::md5("k");
        if bgpfc_sys::check_auth(peer, &auth.keys).is_err() {
            eprintln!("skipped: this kernel has no TCP MD5");
            return;
        }
        let (addr, rx) = serve("127.0.0.1:0", peer, |h| h.auth = Some(auth));
        let mut near = TcpStream::connect(addr).unwrap();
        let mut far = incoming(&rx);
        std::io::Write::write_all(&mut near, b"x").unwrap();
        far.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        assert!(far.read(&mut [0; 1]).is_err(), "dropped");
    }

    /// docs/config.md, "Neighbors": with a `local-address`, a connection
    /// to another address of ours is closed before its thread sees it.
    #[test]
    fn connections_to_another_local_address_are_refused() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let other: IpAddr = "127.0.0.2".parse().unwrap();
        let (addr, rx) = serve("127.0.0.1:0", peer, |h| {
            h.local = Some(other);
            h.ttl = NonZeroU8::new(1);
        });
        let mut near = TcpStream::connect(addr).unwrap();
        near.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // Closed: the neighbor reads the end of the stream.
        assert_eq!(near.read(&mut [0; 1]).unwrap(), 0);
        assert!(rx.try_recv().is_err());
        // The configured address is taken, with the neighbor's TTL.
        let (addr, rx) = serve("127.0.0.1:0", peer, |h| {
            h.local = Some(peer);
            h.ttl = NonZeroU8::new(1);
        });
        let _near = TcpStream::connect(addr).unwrap();
        let accepted = incoming(&rx);
        assert_eq!(accepted.local_addr().unwrap().ip(), peer);
        assert_eq!(bgpfc_sys::ttl(&accepted).unwrap(), 1);
    }

    #[test]
    fn every_address_is_every_ipv4_address_without_ipv6() {
        let of = |a: &str| instead(a.parse().unwrap()).map(|a| a.to_string());
        assert_eq!(of("[::]:179").as_deref(), Some("0.0.0.0:179"));
        assert_eq!(of("[2001:db8::1]:179"), None);
        assert_eq!(of("192.0.2.1:179"), None);
    }

    #[test]
    fn mapped_addresses_fold_to_ipv4() {
        assert_eq!(
            canonical("::ffff:192.0.2.1".parse().unwrap()),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            canonical("2001:db8::1".parse().unwrap()),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            canonical("10.0.0.1".parse().unwrap()),
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
    }
}
