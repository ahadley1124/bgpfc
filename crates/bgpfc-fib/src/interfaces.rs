//! The interfaces of this host as an IGP needs them: what kind of link each is on,
//! its MTU, and its addresses with their prefix lengths. Read whole whenever
//! anything about them changes, as there are few of them and changes are rare.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use bgpfc_sys::NetlinkSocket;
use bgpfc_wire::prefix::Prefix;

use crate::FibError;
use crate::kernel::{
    self, RTM_DELADDR, RTM_DELLINK, RTM_NEWADDR, RTM_NEWLINK, RTNLGRP_IPV4_IFADDR,
    RTNLGRP_IPV6_IFADDR, RTNLGRP_LINK,
};
use crate::netlink::{self, Attr, Message, NetlinkError};

/// `IFLA_ADDRESS` and `IFLA_MTU`, `<linux/if_link.h>`.
const IFLA_ADDRESS: u16 = 1;
const IFLA_MTU: u16 = 4;
/// `ARPHRD_ETHER`, `<linux/if_arp.h>`.
const ARPHRD_ETHER: u16 = 1;
/// `IFF_UP`, `IFF_LOOPBACK`, `IFF_POINTOPOINT`, `IFF_RUNNING` and `IFF_MULTICAST`,
/// `<linux/if.h>`.
const IFF_UP: u32 = 0x1;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_POINTOPOINT: u32 = 0x10;
const IFF_RUNNING: u32 = 0x40;
const IFF_MULTICAST: u32 = 0x1000;
/// `IFA_FLAGS`, `<linux/if_addr.h>`: all 32 bits of the flags.
const IFA_FLAGS: u16 = 8;
/// `IFA_F_DADFAILED` and `IFA_F_TENTATIVE`: the address is not ours, or not yet.
const NOT_OURS: u32 = 0x08 | 0x40;
/// `IFA_F_DEPRECATED`: it is not to be used for anything new.
const DEPRECATED: u32 = 0x20;
/// Changes that come within this are one.
const GATHER: Duration = Duration::from_millis(10);
/// Room for a datagram ([`crate::monitor`]).
const BUF: usize = 64 << 10;

/// Whether an interface can be used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Link {
    /// Nobody has turned it on.
    #[default]
    Off,
    /// It is on (`IFF_UP`), and has no carrier.
    NoCarrier,
    /// It is on, and its link is there (`IFF_RUNNING`).
    There,
}

/// An interface.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Interface {
    /// `ifi_index`.
    pub index: u32,
    /// Its name.
    pub name: String,
    /// Whether it is up, and has a carrier (`IFF_UP`, `IFF_RUNNING`).
    pub up: bool,
    /// The same for those that do without a carrier.
    pub link: Link,
    /// Whether it is the loopback interface (`IFF_LOOPBACK`).
    pub loopback: bool,
    /// Whether its link has two ends (`IFF_POINTOPOINT`).
    pub point_to_point: bool,
    /// `ifi_flags`, all of them.
    pub flags: u32,
    /// Its MTU.
    pub mtu: u32,
    /// Its address, if its link is an Ethernet.
    pub mac: Option<[u8; 6]>,
    /// Its addresses, with the lengths of their prefixes, in the order that the kernel
    /// has them: the first of IPv4 is the primary one.
    pub addresses: Vec<(IpAddr, u8)>,
    /// Those that are not to be used for anything new, as while a network gets another prefix.
    pub deprecated: Vec<(IpAddr, u8)>,
    /// Addresses of ours with the other ends of their links, where that is no address of the
    /// network that ours is in (`ip address add ... peer ...`).
    pub peers: Vec<(IpAddr, Prefix)>,
}

impl Interface {
    /// Whether packets can be sent to all on its link.
    #[must_use]
    pub const fn has_groups(&self) -> bool {
        self.flags & IFF_MULTICAST != 0
    }
}

/// The interfaces, and those of them that were down in between.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Interfaces {
    /// All of them, by index.
    pub all: BTreeMap<u32, Interface>,
    /// Those that went down or away since the last time, whatever they are now: the
    /// kernel removed the routes through them.
    pub lost: Vec<u32>,
}

/// Decode an `RTM_NEWLINK` payload: all but the addresses.
fn link(payload: &[u8]) -> Result<Option<Interface>, NetlinkError> {
    let Some(known) = kernel::decode_link(payload)? else {
        return Ok(None);
    };
    // invariant: decode_link found a whole `struct ifinfomsg`, whose type is at 2
    // and whose flags are at 8.
    let (head, rest) = payload.split_at(kernel::IFINFOMSG_LEN);
    let flags = u32::from_ne_bytes([head[8], head[9], head[10], head[11]]);
    let ethernet = u16::from_ne_bytes([head[2], head[3]]) == ARPHRD_ETHER;
    let (mut mtu, mut mac) = (0, None);
    for Attr { ty, value } in netlink::parse_attrs(rest)? {
        match ty {
            IFLA_MTU => mtu = value.first_chunk().map_or(0, |v| u32::from_ne_bytes(*v)),
            IFLA_ADDRESS if ethernet => mac = value.try_into().ok(),
            _ => {}
        }
    }
    Ok(Some(Interface {
        index: known.index,
        name: known.name,
        up: flags & (IFF_UP | IFF_RUNNING) == IFF_UP | IFF_RUNNING,
        link: match (flags & IFF_UP, flags & IFF_RUNNING) {
            (0, _) => Link::Off,
            (_, 0) => Link::NoCarrier,
            _ => Link::There,
        },
        loopback: flags & IFF_LOOPBACK != 0,
        point_to_point: flags & IFF_POINTOPOINT != 0,
        flags,
        mtu,
        mac,
        addresses: Vec::new(),
        deprecated: Vec::new(),
        peers: Vec::new(),
    }))
}

/// Decode an `RTM_NEWADDR` payload: the address, whose interface says where it is, and its
/// prefix length, and whether it is deprecated; `None` for one that is not ours, or not yet.
fn address(payload: &[u8]) -> Result<Option<(kernel::Address, u8, bool)>, NetlinkError> {
    let Some(known) = kernel::decode_address(payload)? else {
        return Ok(None);
    };
    // invariant: decode_address found a whole `struct ifaddrmsg`: the family, the
    // prefix length, eight bits of flags, the scope and the index.
    let (head, rest) = payload.split_at(kernel::IFADDRMSG_LEN);
    let mut flags = u32::from(head[2]);
    for Attr { ty, value } in netlink::parse_attrs(rest)? {
        if ty == IFA_FLAGS {
            flags = value
                .first_chunk()
                .map_or(flags, |v| u32::from_ne_bytes(*v));
        }
    }
    let is_deprecated = flags & DEPRECATED != 0;
    Ok((flags & NOT_OURS == 0).then_some((known, head[1], is_deprecated)))
}

/// Take one message of the dump `seq`, if there is one, or a notification, whose number is
/// 0; whether it ended the dump.
fn take(m: &Message<'_>, seq: Option<u32>, found: &mut Interfaces) -> Result<bool, FibError> {
    let lost = &mut found.lost;
    let ours = Some(m.header.seq) == seq;
    match m.header.ty {
        netlink::NLMSG_DONE if ours => return Ok(true),
        netlink::NLMSG_ERROR if ours => {
            return Err(FibError::Kernel(-netlink::parse_error(m.payload)?));
        }
        RTM_NEWLINK if ours => {
            if let Some(i) = link(m.payload)? {
                found.all.insert(i.index, i);
            }
        }
        RTM_NEWADDR if ours => {
            if let Some((known, len, is_deprecated)) = address(m.payload)?
                && let Some(i) = found.all.get_mut(&known.index)
            {
                if is_deprecated {
                    i.deprecated.push((known.addr, len));
                    return Ok(false);
                }
                i.addresses.push((known.addr, len));
                let other = known.network.filter(|n| !n.covers(known.addr));
                i.peers.extend(other.map(|n| (known.addr, n)));
            }
        }
        // Notifications: what is there is read whole, but not that something was gone.
        RTM_NEWLINK => lost.extend(link(m.payload)?.filter(|i| !i.up).map(|i| i.index)),
        RTM_DELLINK => lost.extend(link(m.payload)?.map(|i| i.index)),
        RTM_DELADDR => lost.extend(kernel::decode_address(m.payload)?.map(|a| a.index)),
        _ => {}
    }
    Ok(false)
}

/// The index and the table of the VRF called `name`, or `None` if there is no such interface or it is not
/// a VRF.
///
/// # Errors
/// The socket's, or a malformed reply.
pub fn vrf(name: &str) -> Result<Option<(u32, u32)>, FibError> {
    let socket = NetlinkSocket::open()?;
    socket.send(&kernel::encode_link_dump(1))?;
    let (mut buf, mut found) = (vec![0; BUF], None);
    loop {
        let n = socket.recv(&mut buf)?;
        for m in netlink::parse(&buf[..n])? {
            match m.header.ty {
                netlink::NLMSG_DONE => return Ok(found),
                netlink::NLMSG_ERROR => {
                    return Err(FibError::Kernel(-netlink::parse_error(m.payload)?));
                }
                RTM_NEWLINK => {
                    if let Some(link) = kernel::decode_link(m.payload)?
                        && link.name == name
                    {
                        found = kernel::decode_vrf_table(m.payload)?.map(|t| (link.index, t));
                    }
                }
                _ => {}
            }
        }
    }
}

/// Follows the interfaces.
#[derive(Debug)]
pub struct Watch {
    socket: NetlinkSocket,
    seq: u32,
    buf: Vec<u8>,
    /// What was lost since the last read.
    lost: Vec<u32>,
    dirty: bool,
}

impl Watch {
    /// Subscribe to what happens to interfaces and addresses.
    ///
    /// # Errors
    /// The socket's.
    pub fn open() -> Result<Watch, FibError> {
        let groups = [RTNLGRP_LINK, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV6_IFADDR];
        Ok(Watch {
            socket: NetlinkSocket::open_subscribed(&groups)?,
            seq: 0,
            buf: vec![0; BUF],
            lost: Vec::new(),
            dirty: true,
        })
    }

    /// Wait for up to `timeout` until something changed, and read all of it; `None` if
    /// nothing did. The first time it is read at once.
    ///
    /// # Errors
    /// The socket's, or a malformed reply.
    pub fn next(&mut self, timeout: Duration) -> Result<Option<Interfaces>, FibError> {
        if !self.dirty && !self.socket.wait(Some(timeout))? {
            return Ok(None);
        }
        // Until all of it is read, should that fail.
        self.dirty = true;
        // Nothing is on its way that the first read has not.
        let gather = if self.seq == 0 {
            Duration::ZERO
        } else {
            GATHER
        };
        while self.socket.wait(Some(gather))? {
            self.receive(None, &mut Interfaces::default())?;
        }
        let mut found = Interfaces::default();
        // What happens from here on, the read may have come by already: `receive` says so.
        self.dirty = false;
        let done = self.read(&mut found);
        self.dirty |= done.is_err();
        done?;
        found.lost = std::mem::take(&mut self.lost);
        found.lost.sort_unstable();
        found.lost.dedup();
        Ok(Some(found))
    }

    fn read(&mut self, found: &mut Interfaces) -> Result<(), FibError> {
        for request in [kernel::encode_link_dump, kernel::encode_address_dump] {
            self.seq = self.seq.wrapping_add(1).max(1);
            self.socket.send(&request(self.seq))?;
            while !self.receive(Some(self.seq), found)? {}
        }
        Ok(())
    }

    /// Take the next datagram; whether it ended the dump `seq`. A notification, or one that was
    /// missed, has all read again.
    fn receive(&mut self, seq: Option<u32>, found: &mut Interfaces) -> Result<bool, FibError> {
        let n = match self.socket.recv(&mut self.buf) {
            Ok(n) => n,
            // Something was missed, which a read from the beginning makes good.
            Err(e) if e.raw_os_error() == Some(crate::monitor::ENOBUFS) => {
                self.dirty = true;
                return Ok(false);
            }
            Err(e) => return Err(e.into()),
        };
        let mut done = false;
        for m in netlink::parse(&self.buf[..n])? {
            done |= take(&m, seq, found)?;
            // Something changed while it was read: it is read again.
            self.dirty |= seq.is_some_and(|seq| m.header.seq != seq);
        }
        self.lost.append(&mut found.lost);
        Ok(done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(ty: u16, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        netlink::push_attr(&mut out, ty, value);
        out
    }

    fn message(ty: u16, seq: u32, parts: &[&[u8]]) -> Vec<u8> {
        netlink::encode(ty, 0, seq, &parts.concat())
    }

    /// Take `messages` while the dump `seq` is read.
    fn feed_in(seq: Option<u32>, messages: &[Vec<u8>], found: &mut Interfaces) -> bool {
        let octets = messages.concat();
        let all = netlink::parse(&octets).unwrap();
        all.iter()
            .map(|m| take(m, seq, found).unwrap())
            .fold(false, |a, b| a | b)
    }

    fn feed(messages: &[Vec<u8>], found: &mut Interfaces) -> bool {
        feed_in(Some(1), messages, found)
    }

    /// `struct ifinfomsg` of interface 2 with `flags`, and its name and MTU.
    fn eth0(flags: u32) -> Vec<u8> {
        let mut head = vec![0; 16];
        head[4..8].copy_from_slice(&2u32.to_ne_bytes());
        head[2..4].copy_from_slice(&1u16.to_ne_bytes());
        head[8..12].copy_from_slice(&flags.to_ne_bytes());
        let mac = attr(1, &[2, 0, 0, 0, 0, 7]);
        [
            head,
            mac,
            attr(3, b"eth0\0"),
            attr(4, &9000u32.to_ne_bytes()),
        ]
        .concat()
    }

    fn addr(family: u8, len: u8, flags: u32, address: &[u8]) -> Vec<u8> {
        let mut head = vec![family, len, 0, 0];
        head.extend(2u32.to_ne_bytes());
        [head, attr(1, address), attr(8, &flags.to_ne_bytes())].concat()
    }

    #[test]
    fn a_dump_says_what_there_is() {
        let mut found = Interfaces::default();
        let link_local = "fe80::1".parse::<std::net::Ipv6Addr>().unwrap();
        let done = feed(
            &[
                message(RTM_NEWLINK, 1, &[&eth0(0x1043)]),
                message(RTM_NEWADDR, 1, &[&addr(2, 24, 0x80, &[192, 0, 2, 1])]),
                message(RTM_NEWADDR, 1, &[&addr(10, 64, 0x80, &link_local.octets())]),
                // `IFA_LOCAL`: ours, and the other end.
                message(
                    RTM_NEWADDR,
                    1,
                    &[
                        &addr(2, 32, 0x80, &[10, 0, 0, 1]),
                        &attr(2, &[192, 0, 2, 9]),
                    ],
                ),
                // Tentative: another may have it.
                message(RTM_NEWADDR, 1, &[&addr(10, 64, 0x40, &[1; 16])]),
                message(RTM_NEWADDR, 1, &[&addr(10, 64, 0x20, &[0x20; 16])]),
                message(netlink::NLMSG_DONE, 1, &[&[0; 4]]),
            ],
            &mut found,
        );
        assert!(done && found.lost.is_empty());
        let expected = Interface {
            index: 2,
            name: "eth0".to_owned(),
            up: true,
            link: Link::There,
            loopback: false,
            point_to_point: false,
            flags: 0x1043,
            mtu: 9000,
            mac: Some([2, 0, 0, 0, 0, 7]),
            addresses: vec![
                ([192, 0, 2, 1].into(), 24),
                (link_local.into(), 64),
                ([192, 0, 2, 9].into(), 32),
            ],
            deprecated: vec![([0x20; 16].into(), 64)],
            peers: vec![([192, 0, 2, 9].into(), "10.0.0.1/32".parse().unwrap())],
        };
        assert_eq!(found.all.into_values().collect::<Vec<_>>(), [expected]);
        for (flags, is) in [(0x1002, Link::Off), (0x1003, Link::NoCarrier)] {
            let i = link(&eth0(flags)).unwrap().unwrap();
            assert_eq!((i.link, i.up), (is, false));
        }
    }

    #[test]
    fn what_was_down_in_between_is_noted() {
        let mut found = Interfaces::default();
        // Up without a carrier, then up; and an address that goes.
        feed(&[message(RTM_NEWLINK, 0, &[&eth0(0x1003)])], &mut found);
        assert_eq!(found.lost, [2]);
        found.lost.clear();
        feed(&[message(RTM_NEWLINK, 0, &[&eth0(0x1043)])], &mut found);
        assert_eq!(found.lost, []);
        let gone = addr(2, 24, 0, &[192, 0, 2, 1]);
        feed(&[message(RTM_DELADDR, 0, &[&gone])], &mut found);
        feed(&[message(RTM_DELLINK, 0, &[&eth0(0)])], &mut found);
        assert_eq!(found.lost, [2, 2]);
        assert!(found.all.is_empty(), "read by dumps alone");
        // The same between two dumps.
        found.lost.clear();
        feed_in(
            None,
            &[message(RTM_NEWLINK, 0, &[&eth0(0x1003)])],
            &mut found,
        );
        assert_eq!((found.lost, found.all.len()), (vec![2], 0));
    }

    #[test]
    #[cfg(not(miri))]
    fn the_loopback_interface_is_found() {
        let mut watch = Watch::open().unwrap();
        let found = watch.next(Duration::ZERO).unwrap().unwrap();
        let lo = found.all.values().find(|i| i.name == "lo").unwrap();
        assert!(lo.loopback && lo.mtu > 0);
    }

    /// Addresses that come while all is read, which takes long with thousands of others: what is
    /// told last is what there is.
    #[test]
    #[cfg(not(miri))]
    #[ignore = "needs CAP_SYS_ADMIN and CAP_NET_ADMIN: joins a network namespace and changes it"]
    fn netns_no_change_is_lost_while_the_interfaces_are_read() {
        use crate::monitor::root_tests::{in_namespace, ip};

        in_namespace(|| {
            ip("link set lo up");
            ip("link add in0 type veth peer name in1");
            let many =
                (0..4000).map(|n| format!("addr add 10.{}.{}.1/32 dev in0\n", n / 250, n % 250));
            let file = std::env::temp_dir().join(format!("bgpfc-in-{}", std::process::id()));
            std::fs::write(&file, many.collect::<String>()).unwrap();
            ip(&format!("-batch {}", file.display()));
            std::fs::remove_file(&file).unwrap();
            let mut watch = Watch::open().unwrap();
            watch.next(Duration::ZERO).unwrap();
            for n in 1..=100 {
                // `lo` is read first.
                watch.dirty = true;
                let change = std::thread::spawn(move || {
                    std::thread::sleep(GATHER + Duration::from_micros(n * 50));
                    ip(&format!("addr add 127.0.1.{n}/32 dev lo"));
                });
                let mut last = watch.next(Duration::ZERO).unwrap();
                change.join().unwrap();
                while let Some(new) = watch.next(Duration::from_millis(5)).unwrap() {
                    last = Some(new);
                }
                let lo = &last.unwrap().all[&1].addresses;
                let added = IpAddr::from([127, 0, 1, u8::try_from(n).unwrap()]);
                assert!(lo.iter().any(|(a, _)| *a == added), "{n}");
            }
        });
    }
}
