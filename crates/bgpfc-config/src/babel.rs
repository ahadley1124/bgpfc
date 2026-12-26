//! What the `babel` protocols of a file in BIRD's language are for `bgpfc-igpd`, which runs them
//! (`docs/bird.md`). Our own language has none.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use bgpfc_babel::Rtt;
use bgpfc_babel::auth::Auth;

use crate::bird::Interface;

/// A protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Babel {
    /// What it is called.
    pub name: String,
    /// It has a channel for IPv4.
    pub ipv4: bool,
    /// And for IPv6.
    pub ipv6: bool,
    /// `randomize router id`: the upper half of the router ID is another one after each start.
    pub random_router_id: bool,
    /// `interface`, in the order of the file: the first that an interface is one of is for it.
    pub interfaces: Vec<BabelInterface>,
}

impl Babel {
    /// How long a route that is lost is kept: four times the interval of updates that is the
    /// longest, so that nobody still has one through us.
    ///
    /// NOTE(interop): as in BIRD, of all `interface` there are, used or not.
    #[must_use]
    pub fn hold(&self) -> Duration {
        let all = self.interfaces.iter().map(|i| i.update * 4);
        all.max().unwrap_or_default().max(Duration::from_secs(1))
    }
}

/// `type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkType {
    /// `wired`.
    Wired,
    /// `wireless`.
    Wireless,
    /// `tunnel`.
    Tunnel,
}

/// `interface`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BabelInterface {
    /// The names.
    pub names: Vec<Interface>,
    /// `type`.
    pub kind: LinkType,
    /// `rxcost`.
    pub rxcost: u16,
    /// `limit`: how many of 16 Hellos have to come.
    pub limit: u8,
    /// `check link`.
    pub check_link: bool,
    /// `hello interval`.
    pub hello: Duration,
    /// `update interval`.
    pub update: Duration,
    /// `port`.
    pub port: u16,
    /// `tx length`: the octets of a packet at most, with its headers.
    pub tx_length: Option<u16>,
    /// `tx class` or `tx dscp`.
    pub class: u8,
    /// `tx priority`.
    pub priority: u32,
    /// `next hop`.
    pub next_hop: NextHop,
    /// `extended next hop`.
    pub extended: bool,
    /// `rtt cost` and so on, and `send timestamps`.
    pub rtt: Rtt,
    /// `authentication mac`, with the passwords.
    pub auth: Option<Auth>,
}

/// `next hop` of an interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NextHop {
    /// `ipv4`; an address of the interface without it.
    pub ipv4: Option<Ipv4Addr>,
    /// `ipv6`; its link-local address without it.
    pub ipv6: Option<Ipv6Addr>,
    /// `prefer ipv6`.
    pub prefer_ipv6: bool,
}
