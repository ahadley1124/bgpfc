//! What a route goes through: a [`Hop`], or several shared by weight
//! ([`Hops`], multipath).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use bgpfc_wire::encap::Encap;

/// What a route goes through: the immediate next hop, and the interface
/// it is reached on when known. A BGP next hop on a connected network is
/// its own gateway; one further away goes through the gateway of the
/// kernel route that resolves it (RFC 4271 §9.1.2.1, BIRD's `gateway
/// recursive`). Two routes through one gateway on different interfaces
/// are different routes: IPv4 removes the routes through an interface
/// that goes down without a word, and a next hop that comes back through
/// another interface must be installed again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hop {
    /// The gateway (`RTA_GATEWAY`, or `RTA_VIA` for an IPv6 gateway of an
    /// IPv4 route).
    pub gateway: IpAddr,
    /// The interface index (`RTA_OIF`); `None` leaves it to the kernel.
    pub oif: Option<u32>,
    /// Whether the gateway is on the interface's link though no route
    /// covers it (`RTNH_F_ONLINK`), as the kernel route that resolves the
    /// next hop says, such as an IGP's route over an unnumbered link: the
    /// kernel refuses such a gateway without it.
    pub onlink: bool,
    /// What packets are put into (`RTA_ENCAP`).
    pub encap: Encap,
}

impl Hop {
    /// Nowhere: what goes to the destination is dropped (`RTN_BLACKHOLE`). The
    /// unspecified address is no host's, so it is the gateway of no other
    /// hop (RFC 1122 §3.2.1.3).
    pub const DISCARD: Hop = Hop {
        gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        oif: None,
        onlink: false,
        encap: Encap::None,
    };

    /// Whether it is [`Hop::DISCARD`].
    #[must_use]
    pub fn is_discard(&self) -> bool {
        *self == Hop::DISCARD
    }
}

impl fmt::Display for Hop {
    /// `blackhole`, `GATEWAY`, or `GATEWAY dev OIF`, then ` onlink` if so.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_discard() {
            return f.write_str("blackhole");
        }
        match self.oif {
            Some(oif) => write!(f, "{} dev {oif}", self.gateway)?,
            None => write!(f, "{}", self.gateway)?,
        }
        if self.onlink {
            f.write_str(" onlink")?;
        }
        if !self.encap.is_nothing() {
            write!(f, " {}", self.encap)?;
        }
        Ok(())
    }
}

/// One hop of several, and its share of the traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Weighted {
    /// The hop.
    pub hop: Hop,
    /// Its weight, 1 to 256: the kernel holds the weight less one in the
    /// octet `rtnh_hops` (`<linux/rtnetlink.h>`), and sends the hop its
    /// weight's share of the flows.
    pub weight: u16,
}

/// The greatest weight a hop can have ([`Weighted::weight`]).
pub const MAX_WEIGHT: u16 = 256;

/// What a route goes through: one hop, or several that share the traffic
/// (multipath). Several are in one order, whatever order they came in, so
/// that two routes through the same hops compare equal.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Hops {
    /// One.
    One(Hop),
    /// Several, sorted, each once.
    Several(Arc<[Weighted]>),
}

impl From<Hop> for Hops {
    fn from(hop: Hop) -> Hops {
        Hops::One(hop)
    }
}

impl Hops {
    /// The hops `hops`, in any order; `None` for none. A hop named twice
    /// has the weight of both, as the kernel spreads traffic over it; a
    /// single hop has no weight. Weights are taken within 1 to
    /// [`MAX_WEIGHT`].
    #[must_use]
    pub fn new(mut hops: Vec<Weighted>) -> Option<Hops> {
        hops.sort_unstable();
        hops.dedup_by(|next, kept| {
            let same = next.hop == kept.hop;
            if same {
                kept.weight = kept.weight.saturating_add(next.weight);
            }
            same
        });
        for h in &mut hops {
            h.weight = h.weight.clamp(1, MAX_WEIGHT);
        }
        match hops[..] {
            [] => None,
            [h] => Some(Hops::One(h.hop)),
            _ => Some(Hops::Several(hops.into())),
        }
    }

    /// Each hop with its weight, 1 for a single one.
    pub fn iter(&self) -> impl Iterator<Item = Weighted> + '_ {
        let (one, several): (Option<Weighted>, &[Weighted]) = match self {
            Hops::One(hop) => (
                Some(Weighted {
                    hop: *hop,
                    weight: 1,
                }),
                &[],
            ),
            Hops::Several(hops) => (None, hops),
        };
        one.into_iter().chain(several.iter().copied())
    }

    /// Whether a route believed to go through these is the kernel's
    /// through `kernel`: the same hops and weights, a hop believed without
    /// an interface matching the kernel's on any.
    #[must_use]
    pub fn matches(&self, kernel: &Hops) -> bool {
        let same = |a: Weighted, b: Weighted| {
            a.weight == b.weight
                && a.hop.gateway == b.hop.gateway
                && a.hop.onlink == b.hop.onlink
                && a.hop.encap == b.hop.encap
                && a.hop.oif.is_none_or(|oif| Some(oif) == b.hop.oif)
        };
        self.count() == kernel.count() && self.iter().zip(kernel.iter()).all(|(a, b)| same(a, b))
    }

    /// How many hops, one at least.
    #[must_use]
    pub fn count(&self) -> usize {
        match self {
            Hops::One(_) => 1,
            Hops::Several(hops) => hops.len(),
        }
    }

    /// Whether there are several.
    #[must_use]
    pub fn several(&self) -> bool {
        matches!(self, Hops::Several(_))
    }
}

impl fmt::Display for Hops {
    /// The hop, or each hop with ` weight N`, separated by `, `.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Hops::One(hop) => hop.fmt(f),
            Hops::Several(hops) => {
                for (i, h) in hops.iter().enumerate() {
                    let sep = if i == 0 { "" } else { ", " };
                    write!(f, "{sep}{} weight {}", h.hop, h.weight)?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hop(gateway: &str, oif: Option<u32>, weight: u16) -> Weighted {
        Weighted {
            hop: Hop {
                gateway: gateway.parse().unwrap(),
                oif,
                onlink: false,
                encap: Encap::None,
            },
            weight,
        }
    }

    #[test]
    fn several_hops_are_a_sorted_set() {
        let (a, b) = (hop("192.0.2.1", Some(2), 1), hop("192.0.2.2", Some(3), 3));
        let hops = Hops::new(vec![b, a]).unwrap();
        assert_eq!(Hops::new(vec![a, b]), Some(hops.clone()));
        assert!(hops.several());
        assert_eq!(hops.iter().collect::<Vec<_>>(), vec![a, b]);
        assert_eq!(
            hops.to_string(),
            "192.0.2.1 dev 2 weight 1, 192.0.2.2 dev 3 weight 3"
        );
        // One hop twice is that hop, with the share of both.
        let twice = Hops::new(vec![a, b, a]).unwrap();
        assert_eq!(twice.iter().map(|h| h.weight).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(Hops::new(vec![a, a]), Some(Hops::One(a.hop)));
        assert_eq!(Hops::new(vec![b]), Some(b.hop.into()));
        assert_eq!(Hops::new(vec![]), None);
        // Weights the kernel can hold.
        let wild = Hops::new(vec![hop("192.0.2.1", None, 0), hop("192.0.2.2", None, 999)]);
        assert_eq!(
            wild.unwrap().iter().map(|h| h.weight).collect::<Vec<_>>(),
            [1, 256]
        );
    }

    #[test]
    fn hops_believed_match_the_kernels() {
        let set = |oif, weight| {
            Hops::new(vec![
                hop("192.0.2.1", oif, 1),
                hop("192.0.2.2", Some(3), weight),
            ])
            .unwrap()
        };
        let kernel = set(Some(2), 1);
        assert!(kernel.matches(&kernel));
        assert!(set(None, 1).matches(&kernel));
        assert!(!set(Some(9), 1).matches(&kernel));
        assert!(!set(Some(2), 2).matches(&kernel));
        // One of them is not both.
        let one = Hops::One(hop("192.0.2.1", Some(2), 1).hop);
        assert!(!one.matches(&kernel) && !kernel.matches(&one));
        assert!(one.matches(&one));
        let three = Hops::new(
            kernel
                .iter()
                .chain([hop("192.0.2.3", Some(4), 1)])
                .collect(),
        )
        .unwrap();
        assert!(!three.matches(&kernel) && !kernel.matches(&three));
    }
}
