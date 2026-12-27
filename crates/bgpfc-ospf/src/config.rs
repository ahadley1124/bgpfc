//! What the operator says, as the engine takes it.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use crate::Version;
use crate::auth::Auth;

/// The backbone.
pub const BACKBONE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

/// One OSPF process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The version: 2 for IPv4, or 3.
    pub version: Version,
    /// Whose routes these are; in version 3 either (RFC 5838).
    pub afi: Afi,
    /// Our Router ID.
    pub router: Ipv4Addr,
    /// The areas that we are in.
    pub areas: BTreeMap<Ipv4Addr, AreaConfig>,
    /// How many paths of one cost a route may have.
    pub max_paths: usize,
    /// Whether others are to route around us (RFC 6987).
    pub stub_router: bool,
    /// Whose ways it goes.
    pub manner: Manner,
    /// What we do if a router starts again.
    pub restart: Restart,
    /// Whether the nearest of the routers that tell of a route from outside is always used, as in
    /// RFC 1583, whatever area it is in (RFC 2328 §16.4.1, §C.1).
    pub rfc1583: bool,
    /// What we are to a VPN.
    pub role: Role,
    /// Whether routes from outside that several routers tell of alike are used together.
    pub merge_externals: bool,
}

/// What a router is to a VPN whose sites speak OSPF (RFC 4577).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Role {
    /// Nothing.
    #[default]
    Plain,
    /// The provider's edge: it marks the external routes that it tells a site of, and takes none
    /// that are marked, which would be its own come back (§4.2.5.1, the DN bit).
    ProviderEdge,
}

/// What there is of the graceful restart of RFC 3623.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Restart {
    /// Nothing.
    #[default]
    None,
    /// We help a neighbor that starts again (§B.2, `RestartHelperSupport`).
    Helps,
}

/// Whose ways to go where there are several.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Manner {
    /// Those of the RFCs: we are in the areas that an interface is up in (RFC 3509 §2.1,
    /// "Actively Attached area"), and the not-so-stubby areas of a border router hear of its own
    /// external routes as well as the backbone (RFC 3101 §2.3).
    #[default]
    Rfc,
    /// Those of BIRD: we are in every area of the configuration, and a border router tells the
    /// backbone alone.
    Bird,
}

/// An area.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AreaConfig {
    /// What comes into it from outside.
    pub kind: AreaKind,
    /// Ranges of its prefixes that other areas see as one (§C.2).
    pub ranges: Vec<Range>,
    /// Ranges of the prefixes from outside of a not-so-stubby area that the rest of the AS sees as
    /// one (RFC 3101 §3.2).
    pub externals: Vec<ExternalRange>,
    /// Networks that are told of, or not, whatever we are on.
    pub stubnets: Vec<Stubnet>,
}

/// What an area takes from outside the AS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AreaKind {
    /// Everything.
    #[default]
    Normal,
    /// Nothing but a default route (§3.6).
    Stub(Stub),
    /// The same, and it has AS boundary routers of its own (RFC 3101).
    Nssa(Nssa),
}

/// A not-so-stubby area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nssa {
    /// How it gets out.
    pub stub: Stub,
    /// The default route that goes in with the prefixes of other areas, as one from outside.
    pub default: Option<External>,
    /// Whether a border router always tells the rest of the AS of its external routes, and not
    /// only if it is chosen (RFC 3101 §3.1, `NSSATranslatorRole`).
    pub always_translates: bool,
    /// For how many seconds it goes on with that once another is chosen
    /// (`TranslatorStabilityInterval`).
    pub stability: u32,
}

/// How an area without external routes gets out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stub {
    /// Whether it gets the prefixes of other areas.
    pub summaries: bool,
    /// The cost of the default route that a border router puts in.
    pub default_cost: u32,
}

/// Prefixes of an area that go out as one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    /// All of these.
    pub prefix: Prefix,
    /// Whether they go out at all.
    pub advertise: bool,
}

/// A stub network that the operator has a say about. Those of our interfaces that it covers are
/// not told of by themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stubnet {
    /// The network.
    pub prefix: Prefix,
    /// What it is told with, as if we were on it; `None` if it is not told of.
    pub cost: Option<u16>,
    /// Whether it covers all networks in it, and not only itself.
    pub covers_all: bool,
}

impl AreaConfig {
    /// The range that a prefix from outside is in: "the most specific" (RFC 3101 §3.2).
    pub(crate) fn external_range(&self, prefix: Prefix) -> Option<&ExternalRange> {
        let its = self.externals.iter().filter(|r| r.prefix.contains(&prefix));
        its.max_by_key(|r| r.prefix.prefix_len())
    }

    /// Whether a stub network of our interfaces is told of as it is.
    pub(crate) fn tells(&self, prefix: Prefix) -> bool {
        let covers = |s: &Stubnet| s.prefix == prefix || s.covers_all && s.prefix.contains(&prefix);
        !self.stubnets.iter().any(covers)
    }
}

/// Prefixes from outside that go from a not-so-stubby area to the others as one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalRange {
    /// All of these.
    pub prefix: Prefix,
    /// Whether they go out at all.
    pub advertise: bool,
    /// The tag that the one has.
    pub tag: u32,
}

impl AreaKind {
    /// Whether AS-external-LSAs are flooded in it.
    #[must_use]
    pub const fn takes_externals(self) -> bool {
        matches!(self, AreaKind::Normal)
    }

    pub(crate) const fn stub(self) -> Option<Stub> {
        match self {
            AreaKind::Normal => None,
            AreaKind::Stub(s) => Some(s),
            AreaKind::Nssa(n) => Some(n.stub),
        }
    }

    pub(crate) const fn nssa(self) -> Option<Nssa> {
        match self {
            AreaKind::Nssa(n) => Some(n),
            _ => None,
        }
    }

    pub(crate) const fn is_nssa(self) -> bool {
        matches!(self, AreaKind::Nssa(_))
    }

    /// What the neighbors have to agree to (§10.5, RFC 3101 §2.1).
    pub(crate) const fn bits(self) -> (bool, bool) {
        (self.takes_externals(), self.is_nssa())
    }
}

/// What kind of link an interface is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One with several routers, who choose a Designated Router.
    Broadcast,
    /// One with several, as [`Kind::Broadcast`], that carries no packets to all.
    NonBroadcast,
    /// One with two.
    PointToPoint,
    /// One that stands for a link of two with each router on it, and carries no packets to all.
    PointToMultipoint,
    /// None by itself, but a way through an area to another router of the backbone (§15). The
    /// engine sees by itself whether there is one, where it goes and what it costs.
    Virtual {
        /// The area.
        transit: Ipv4Addr,
        /// The router.
        router: Ipv4Addr,
    },
    /// One without routers, whose prefixes are told all the same.
    Passive,
    /// None: the addresses are the router's own.
    Loopback,
}

impl Kind {
    /// Whether there is a Designated Router.
    #[must_use]
    pub const fn has_designated(self) -> bool {
        matches!(self, Kind::Broadcast | Kind::NonBroadcast)
    }

    /// Whether all on it are in one network: they are not on a link of two (§8.2, §10.5).
    pub(crate) const fn has_mask(self) -> bool {
        !matches!(self, Kind::PointToPoint | Kind::Virtual { .. })
    }

    /// Whether each packet goes to one neighbor (§8.1).
    #[must_use]
    pub const fn is_unicast(self) -> bool {
        matches!(self, Kind::NonBroadcast | Kind::PointToMultipoint)
    }

    /// Whether it is told of as a link to each neighbor.
    #[must_use]
    pub const fn is_of_pairs(self) -> bool {
        matches!(self, Kind::PointToPoint | Kind::PointToMultipoint)
    }
}

/// Who is on a link that carries no packets to all (§C.5, §C.6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Statics {
    /// The addresses of the others, and whether each may become Designated Router.
    pub neighbors: Vec<(IpAddr, bool)>,
    /// `PollInterval`: seconds between Hellos to one that is silent, on a [`Kind::NonBroadcast`].
    pub poll: u32,
    /// Whether there is nobody else.
    pub strict: bool,
}

/// What stands for our end of a link of two in the router-LSA of version 2.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum End {
    /// Our address on it, as §12.4.1.1 has it for a link with addresses.
    #[default]
    Address,
    /// The number of the interface, as for one without.
    Number,
}

/// An interface that is up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceConfig {
    /// A number that no other has, which is our Interface ID (RFC 5340 §3.1.2): the kernel's for
    /// it, unless there are several on one of the kernel's.
    pub index: u32,
    /// Its name.
    pub name: String,
    /// The Instance ID, which has several sets of routers share a link (RFC 5340 §2.4, RFC 6549).
    pub instance: u8,
    /// The area that it is in.
    pub area: Ipv4Addr,
    /// What it is on.
    pub kind: Kind,
    /// Whether its link is there. Without, only our addresses on it are told of (§9.1,
    /// "Loopback").
    pub has_link: bool,
    /// What it costs to send by it.
    pub cost: u16,
    /// Seconds between Hellos.
    pub hello: u16,
    /// Seconds without one after which a neighbor is gone.
    pub dead: u32,
    /// Seconds to listen for who is Designated Router before one is chosen; RFC 2328 §9.1 has
    /// it be those of `dead`.
    pub wait: u32,
    /// Seconds after which what was not acknowledged is sent again.
    pub retransmit: u16,
    /// Seconds that a packet takes to get across.
    pub delay: u16,
    /// Whether we would be Designated Router; 0 for never.
    pub priority: u8,
    /// How packets are authenticated.
    pub auth: Auth,
    /// The largest packet that it takes.
    pub mtu: u16,
    /// The largest one that we send, but for one with an LSA that is longer.
    pub longest: u16,
    /// Whether a neighbor may have another one.
    pub ignore_mtu: bool,
    /// Where our packets come from: the address in version 2, the link-local one
    /// in version 3.
    pub source: IpAddr,
    /// Our addresses of the family routed for, but link-local ones, with their
    /// prefix lengths. In version 2 the first is the source, unless it has the other end of the
    /// link in the place of a network, and is not told of.
    pub addresses: Vec<(IpAddr, u8)>,
    /// How long the prefix of the network is said to be in the Hellos of version 2. On a link of
    /// two nobody looks at it (§10.5).
    pub mask: u8,
    /// Version 2.
    pub end: End,
    /// Where packets for all routers go in the place of the groups.
    pub everybody: Option<IpAddr>,
    /// Whether a link of two has no link-LSA (RFC 5340 §4.4.3.8, `LinkLSASuppression`).
    pub no_link_lsa: bool,
    /// Who is there, on a link of a kind that cannot say so by itself.
    pub statics: Statics,
}

impl InterfaceConfig {
    /// The network that version 2 speaks on.
    pub(crate) fn network(&self) -> Option<Prefix> {
        let (addr, len) = self.addresses.first()?;
        Prefix::new(*addr, *len)
    }

    /// What stands for our end of the link in a router-LSA of `version`.
    pub(crate) fn own_end(&self, version: Version) -> u32 {
        match (version, self.source) {
            (Version::V2, IpAddr::V4(a))
                if self.end == End::Address || self.kind != Kind::PointToPoint =>
            {
                a.to_bits()
            }
            _ => self.index,
        }
    }

    /// Whether packets are sent and taken on it.
    #[must_use]
    pub const fn speaks(&self) -> bool {
        self.has_link && !matches!(self.kind, Kind::Passive | Kind::Loopback)
    }

    /// Whether sessions on it can go on when it becomes `new`.
    pub(crate) fn same_session(&self, new: &InterfaceConfig) -> bool {
        let same = InterfaceConfig {
            cost: new.cost,
            retransmit: new.retransmit,
            wait: new.wait,
            delay: new.delay,
            longest: new.longest,
            auth: new.auth.clone(),
            name: new.name.clone(),
            addresses: new.addresses.clone(),
            mask: new.mask,
            end: new.end,
            everybody: new.everybody,
            no_link_lsa: new.no_link_lsa,
            statics: new.statics.clone(),
            ..self.clone()
        };
        same == *new && (self.addresses.first() == new.addresses.first() || self.source.is_ipv6())
    }
}

/// A route from outside that we tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct External {
    /// Whether the metric is of type 2.
    pub type_2: bool,
    /// The metric.
    pub metric: u32,
    /// The tag.
    pub tag: u32,
    /// The router to go to in place of us: one that is on a network of OSPF's as well, so that
    /// others need not go by us (RFC 2328 §12.4.4.1).
    pub forward: Option<IpAddr>,
}
