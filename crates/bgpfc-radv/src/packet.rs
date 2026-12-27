//! Router advertisements with their options, and whether a solicitation is one.
//!
//! Implements: RFC 4861 §4.1, §4.2, §4.6 and §6.1.1; RFC 4191 §2.2 and §2.3; RFC 8106 §5; RFC
//! 9762 §4.

use std::net::Ipv6Addr;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::reader::{Reader, Truncated};

use crate::config::Domain;

/// `Router Solicitation` (RFC 4861 §4.1).
pub const SOLICITATION: u8 = 133;
/// `Router Advertisement` (§4.2).
pub const ADVERTISEMENT: u8 = 134;

/// The kinds of options (RFC 4861 §4.6, RFC 4191 §2.3, RFC 8106 §5).
const SOURCE_LINK_LAYER: u8 = 1;
const PREFIX: u8 = 3;
const MTU: u8 = 5;
const ROUTE: u8 = 24;
const SERVERS: u8 = 25;
const DOMAINS: u8 = 31;

/// Whether to prefer a router, or a route through it (RFC 4191 §2.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Preference {
    /// `11`.
    Low,
    /// `00`.
    #[default]
    Medium,
    /// `01`.
    High,
}

impl Preference {
    /// The octet with it in the place that it has.
    const fn bits(self) -> u8 {
        match self {
            Preference::Low => 0x18,
            Preference::Medium => 0,
            Preference::High => 0x08,
        }
    }

    /// RFC 4191 §2.2: "10 [...] MUST NOT be sent", and it "MUST be treated as if it had the value
    /// 00".
    const fn of(octet: u8) -> Preference {
        match octet & 0x18 {
            0x18 => Preference::Low,
            0x08 => Preference::High,
            _ => Preference::Medium,
        }
    }
}

/// The flags of a prefix (RFC 4861 §4.6.2, RFC 9762 §4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags {
    /// It is on the link.
    pub on_link: bool,
    /// Hosts make addresses in it themselves.
    pub autonomous: bool,
    /// Hosts had better ask for a prefix of their own.
    pub delegated: bool,
}

/// An option.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Opt {
    /// `Prefix Information`.
    Prefix {
        /// The prefix.
        prefix: Prefix,
        /// Its flags.
        flags: Flags,
        /// Seconds that it is on the link for.
        valid: u32,
        /// Seconds that addresses in it are to be used for.
        preferred: u32,
    },
    /// `MTU`.
    Mtu(u32),
    /// `Route Information`.
    Route {
        /// Where to.
        prefix: Prefix,
        /// Whether to prefer it.
        preference: Preference,
        /// Seconds that it holds for.
        lifetime: u32,
    },
    /// `Recursive DNS Server`.
    Servers {
        /// Seconds that they may be used for.
        lifetime: u32,
        /// At least one.
        servers: Vec<Ipv6Addr>,
    },
    /// `DNS Search List`.
    Domains {
        /// Seconds that they may be used for.
        lifetime: u32,
        /// At least one.
        domains: Vec<Domain>,
    },
    /// Any other, by its type.
    Other(u8, Vec<u8>),
}

/// An advertisement.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Advertisement {
    /// `Cur Hop Limit`.
    pub hop_limit: u8,
    /// `Managed address configuration`.
    pub managed: bool,
    /// `Other configuration`.
    pub other: bool,
    /// Whether to prefer the router as the way to everywhere.
    pub preference: Preference,
    /// Seconds that it is one for.
    pub lifetime: u16,
    /// `Reachable Time`, in milliseconds.
    pub reachable: u32,
    /// `Retrans Timer`, in milliseconds.
    pub retransmit: u32,
    /// The options.
    pub options: Vec<Opt>,
}

impl Opt {
    /// The octets that it takes.
    #[must_use]
    pub fn size(&self) -> usize {
        match self {
            Opt::Prefix { .. } => 32,
            Opt::Mtu(_) => 8,
            // RFC 4191 §2.3: as much of the prefix as its length needs.
            Opt::Route { prefix, .. } => 8 + usize::from(prefix.prefix_len()).div_ceil(64) * 8,
            Opt::Servers { servers, .. } => 8 + 16 * servers.len(),
            Opt::Domains { domains, .. } => {
                let names: usize = domains.iter().map(|d| d.as_bytes().len()).sum();
                8 + names.next_multiple_of(8)
            }
            Opt::Other(_, octets) => (2 + octets.len()).next_multiple_of(8),
        }
    }

    /// Append it: its type, its length in units of eight octets, and what it says.
    fn write(&self, out: &mut Vec<u8>) {
        let start = out.len();
        let kind = match self {
            Opt::Prefix { .. } => PREFIX,
            Opt::Mtu(_) => MTU,
            Opt::Route { .. } => ROUTE,
            Opt::Servers { .. } => SERVERS,
            Opt::Domains { .. } => DOMAINS,
            Opt::Other(kind, _) => *kind,
        };
        let units = u8::try_from(self.size() / 8).unwrap_or(u8::MAX);
        out.extend_from_slice(&[kind, units]);
        let octets = |p: &Prefix| match p.addr() {
            std::net::IpAddr::V6(a) => a.octets(),
            std::net::IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        };
        match self {
            Opt::Prefix {
                prefix,
                flags,
                valid,
                preferred,
            } => {
                let flag = |on, bit| if on { bit } else { 0 };
                let flags = flag(flags.on_link, 0x80)
                    | flag(flags.autonomous, 0x40)
                    | flag(flags.delegated, 0x10);
                out.extend_from_slice(&[prefix.prefix_len(), flags]);
                out.extend_from_slice(&valid.to_be_bytes());
                out.extend_from_slice(&preferred.to_be_bytes());
                out.extend_from_slice(&[0; 4]);
                out.extend_from_slice(&octets(prefix));
            }
            Opt::Mtu(mtu) => {
                out.extend_from_slice(&[0; 2]);
                out.extend_from_slice(&mtu.to_be_bytes());
            }
            Opt::Route {
                prefix,
                preference,
                lifetime,
            } => {
                out.extend_from_slice(&[prefix.prefix_len(), preference.bits()]);
                out.extend_from_slice(&lifetime.to_be_bytes());
                let units = usize::from(prefix.prefix_len()).div_ceil(64);
                out.extend(octets(prefix).into_iter().take(8 * units));
            }
            Opt::Servers { lifetime, servers } => {
                out.extend_from_slice(&[0; 2]);
                out.extend_from_slice(&lifetime.to_be_bytes());
                out.extend(servers.iter().flat_map(Ipv6Addr::octets));
            }
            Opt::Domains { lifetime, domains } => {
                out.extend_from_slice(&[0; 2]);
                out.extend_from_slice(&lifetime.to_be_bytes());
                out.extend(domains.iter().flat_map(Domain::as_bytes));
            }
            Opt::Other(_, octets) => out.extend_from_slice(octets),
        }
        // RFC 8106 §5.2: "MUST be padded with zeros".
        out.resize(start + self.size(), 0);
    }

    /// Read the next one; `None` for one that says nothing, or nothing that it may say.
    fn read(r: &mut Reader<'_>) -> Result<Option<Opt>, Truncated> {
        let (kind, units) = (r.u8()?, r.u8()?);
        // RFC 4861 §4.6: "Nodes MUST silently discard an ND packet that contains an option with
        // length zero."
        let len = usize::from(units)
            .checked_mul(8)
            .and_then(|n| n.checked_sub(2));
        let mut r = r.sub(len.ok_or(Truncated)?)?;
        let v6 = |octets: &[u8], len| {
            let mut address = [0; 16];
            address
                .iter_mut()
                .zip(octets)
                .for_each(|(to, from)| *to = *from);
            Prefix::new(Ipv6Addr::from(address).into(), len)
        };
        Ok(match kind {
            PREFIX if units == 4 => {
                let (len, flags) = (r.u8()?, r.u8()?);
                let (valid, preferred) = (r.u32()?, r.u32()?);
                r.u32()?;
                v6(r.rest(), len).map(|prefix| Opt::Prefix {
                    prefix,
                    flags: Flags {
                        on_link: flags & 0x80 != 0,
                        autonomous: flags & 0x40 != 0,
                        delegated: flags & 0x10 != 0,
                    },
                    valid,
                    preferred,
                })
            }
            MTU if units == 1 => {
                r.u16()?;
                Some(Opt::Mtu(r.u32()?))
            }
            ROUTE if units < 4 => {
                let (len, flags, lifetime) = (r.u8()?, r.u8()?, r.u32()?);
                let has_all = r.remaining() * 8 >= usize::from(len);
                (v6(r.rest(), len).filter(|_| has_all)).map(|prefix| Opt::Route {
                    prefix,
                    preference: Preference::of(flags),
                    lifetime,
                })
            }
            // RFC 8106 §5.1: 3 and more, by two for each address.
            SERVERS if units > 2 && units % 2 == 1 => {
                r.u16()?;
                let lifetime = r.u32()?;
                let mut servers = Vec::new();
                while let Ok(a) = r.array::<16>() {
                    servers.push(a.into());
                }
                Some(Opt::Servers { lifetime, servers })
            }
            DOMAINS if units > 1 => {
                r.u16()?;
                let lifetime = r.u32()?;
                let mut domains = Vec::new();
                while let Some(domain) = Domain::read(&mut r) {
                    domains.push(domain);
                }
                (!domains.is_empty()).then_some(Opt::Domains { lifetime, domains })
            }
            other => Some(Opt::Other(other, r.rest().to_vec())),
        })
    }
}

impl Advertisement {
    /// What hosts are told otherwise by `other`, another router on the link (RFC 4861 §6.2.7);
    /// `None` if nothing. What either leaves open differs from nothing.
    #[must_use]
    pub fn differs(&self, other: &Advertisement) -> Option<&'static str> {
        let differ = |a: u32, b: u32| a != 0 && b != 0 && a != b;
        let mtu = |a: &Advertisement| {
            let mut all = a.options.iter();
            all.find_map(|o| if let Opt::Mtu(n) = o { Some(*n) } else { None })
                .unwrap_or(0)
        };
        let holds = |a: &Advertisement, of: &Prefix| {
            a.options.iter().find_map(|o| match o {
                Opt::Prefix {
                    prefix,
                    valid,
                    preferred,
                    ..
                } if prefix == of => Some((*valid, *preferred)),
                _ => None,
            })
        };
        let is_another = |o: &Opt| {
            matches!(o, Opt::Prefix { prefix, valid, preferred, .. }
                if holds(other, prefix).is_some_and(|h| h != (*valid, *preferred)))
        };
        if differ(self.hop_limit.into(), other.hop_limit.into()) {
            Some("current hop limit")
        } else if self.managed != other.managed {
            Some("managed")
        } else if self.other != other.other {
            Some("other config")
        } else if differ(self.reachable, other.reachable) {
            Some("reachable time")
        } else if differ(self.retransmit, other.retransmit) {
            Some("retrans timer")
        } else if differ(mtu(self), mtu(other)) {
            Some("link mtu")
        } else if self.options.iter().any(is_another) {
            Some("lifetimes of a prefix")
        } else {
            None
        }
    }

    /// The octets before the options.
    pub const HEAD: usize = 16;

    /// The octets after the IPv6 header, with zeros for the checksum, which the kernel fills in.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let size: usize = self.options.iter().map(Opt::size).sum();
        let mut out = Vec::with_capacity(Advertisement::HEAD + size);
        out.extend_from_slice(&[ADVERTISEMENT, 0, 0, 0]);
        let flag = |on, bit| if on { bit } else { 0 };
        // RFC 4191 §2.2: "If the Router Lifetime is zero, the preference value MUST be set to
        // (00) by the sender".
        let preference = if self.lifetime == 0 {
            Preference::Medium
        } else {
            self.preference
        };
        let flags = flag(self.managed, 0x80) | flag(self.other, 0x40) | preference.bits();
        out.extend_from_slice(&[self.hop_limit, flags]);
        out.extend_from_slice(&self.lifetime.to_be_bytes());
        out.extend_from_slice(&self.reachable.to_be_bytes());
        out.extend_from_slice(&self.retransmit.to_be_bytes());
        for o in &self.options {
            o.write(&mut out);
        }
        out
    }

    /// Read one.
    ///
    /// # Errors
    /// It ends too early, or has an option without a length.
    pub fn decode(octets: &[u8]) -> Result<Advertisement, Truncated> {
        let mut r = Reader::new(octets);
        let (kind, code) = (r.u8()?, r.u8()?);
        if (kind, code) != (ADVERTISEMENT, 0) {
            return Err(Truncated);
        }
        r.u16()?;
        let (hop_limit, flags, lifetime) = (r.u8()?, r.u8()?, r.u16()?);
        let mut a = Advertisement {
            hop_limit,
            managed: flags & 0x80 != 0,
            other: flags & 0x40 != 0,
            preference: Preference::of(flags),
            lifetime,
            reachable: r.u32()?,
            retransmit: r.u32()?,
            options: Vec::new(),
        };
        while !r.is_empty() {
            a.options.extend(Opt::read(&mut r)?);
        }
        Ok(a)
    }
}

/// Whether `octets` are a solicitation as RFC 4861 §6.1.1 has them, sent from `source`: "A router
/// MUST silently discard any received Router Solicitation messages that do not satisfy all of the
/// following validity checks". The hop limit is for the caller, and the checksum for the kernel.
#[must_use]
pub fn is_solicitation(octets: &[u8], source: Ipv6Addr) -> bool {
    let mut r = Reader::new(octets);
    // The type, the code, the checksum and four octets that mean nothing.
    let Ok([SOLICITATION, 0, ..]) = r.array::<8>() else {
        return false;
    };
    while !r.is_empty() {
        let (Ok(kind), Ok(units)) = (r.u8(), r.u8()) else {
            return false;
        };
        let rest = (usize::from(units) * 8).checked_sub(2);
        if rest.is_none_or(|n| r.take(n).is_err()) {
            return false;
        }
        // "If the IP source address is the unspecified address, there is no source link-layer
        // address option in the message."
        if kind == SOURCE_LINK_LAYER && source.is_unspecified() {
            return false;
        }
    }
    true
}
