//! What a process is told.

use std::fmt;
use std::net::Ipv6Addr;
use std::time::Duration;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::reader::Reader;

use crate::packet::{Flags, Preference};

/// A name of a search list, as RFC 1035 §3.1 has it: labels, each after its length, and a zero.
#[derive(Clone, PartialEq, Eq)]
pub struct Domain(Vec<u8>);

impl Domain {
    /// The name that `text` is, with dots between the labels.
    #[must_use]
    pub fn new(text: &str) -> Option<Domain> {
        let mut octets = Vec::with_capacity(text.len() + 2);
        for label in text.split('.') {
            let len = u8::try_from(label.len()).ok()?;
            if !(1..=63).contains(&len) {
                return None;
            }
            octets.push(len);
            octets.extend_from_slice(label.as_bytes());
        }
        octets.push(0);
        // RFC 1035 §2.3.4: 255 octets or less.
        (octets.len() <= 255).then_some(Domain(octets))
    }

    /// Its octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The next one; `None` if there is none, but zeros to the end.
    pub(crate) fn read(r: &mut Reader<'_>) -> Option<Domain> {
        let mut octets = Vec::new();
        loop {
            let len = r.u8().ok()?;
            octets.push(len);
            match len {
                0 if octets.len() > 1 => return Some(Domain(octets)),
                1..=63 => octets.extend_from_slice(r.take(len.into()).ok()?),
                _ => return None,
            }
        }
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut r = Reader::new(&self.0);
        let mut first = true;
        while let Ok(len @ 1..) = r.u8() {
            let label = r.take(len.into()).unwrap_or_default();
            let dot = if std::mem::take(&mut first) { "" } else { "." };
            write!(f, "{dot}{}", String::from_utf8_lossy(label))?;
        }
        Ok(())
    }
}

impl fmt::Debug for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.to_string())
    }
}

/// How long something holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lifetime {
    /// In seconds.
    pub seconds: u32,
    /// Only while the router is active ([`Radv::set_active`](crate::Radv::set_active)), and
    /// not at all else.
    pub while_active: bool,
}

impl Lifetime {
    /// What it is now.
    #[must_use]
    pub(crate) const fn now(self, active: bool) -> u32 {
        if active || !self.while_active {
            self.seconds
        } else {
            0
        }
    }
}

/// How long names and their servers hold (RFC 8106 §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interval {
    /// So many seconds.
    Seconds(u32),
    /// So many times the longest interval between advertisements.
    Times(u32),
}

impl Default for Interval {
    /// "The value of Lifetime SHOULD by default be at least 3 * `MaxRtrAdvInterval`".
    fn default() -> Interval {
        Interval::Times(3)
    }
}

/// What hosts are told of the prefixes within one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefixInfo {
    /// The one.
    pub within: Prefix,
    /// Nothing.
    pub skip: bool,
    /// Its flags.
    pub flags: Flags,
    /// How long it is on the link.
    pub valid: Lifetime,
    /// How long addresses in it are to be used.
    pub preferred: Lifetime,
}

impl PrefixInfo {
    /// What they are told without anything else said.
    ///
    /// NOTE(interop): a day and four hours, as BIRD, and not the 30 and 7 days of RFC 4861
    /// §6.2.1.
    #[must_use]
    pub fn usual(within: Prefix) -> PrefixInfo {
        let holds = |seconds| Lifetime {
            seconds,
            while_active: false,
        };
        PrefixInfo {
            within,
            skip: false,
            flags: Flags {
                on_link: true,
                autonomous: true,
                delegated: false,
            },
            valid: holds(86_400),
            preferred: holds(14_400),
        }
    }
}

/// What is said besides, in the order in which it is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Name servers.
    pub servers: Vec<(Ipv6Addr, Interval)>,
    /// Domains to look names up in.
    pub domains: Vec<(Domain, Interval)>,
    /// Options that have no meaning here: type and octets.
    pub custom: Vec<(u8, Vec<u8>)>,
}

/// Which of the options of an interface stand in the place of those for all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Own {
    /// The name servers.
    pub servers: bool,
    /// The domains.
    pub domains: bool,
    /// The others.
    pub custom: bool,
}

/// Of the process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// What is said of prefixes on every interface, after what an interface has.
    pub prefixes: Vec<PrefixInfo>,
    /// What is said on every interface.
    pub options: Options,
}

/// What an interface has to say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// `MinRtrAdvInterval` and `MaxRtrAdvInterval` (RFC 4861 §6.2.1), in seconds.
    pub interval: (u32, u32),
    /// The least time between two advertisements to all (§10, `MIN_DELAY_BETWEEN_RAS`), in
    /// seconds.
    pub delay: u32,
    /// Who asks is answered alone.
    pub unicast: bool,
    /// `AdvManagedFlag`.
    pub managed: bool,
    /// `AdvOtherConfigFlag`.
    pub other: bool,
    /// `AdvLinkMTU`; 0 for none.
    pub mtu: u32,
    /// `AdvReachableTime`, in milliseconds.
    pub reachable: u32,
    /// `AdvRetransTimer`, in milliseconds.
    pub retransmit: u32,
    /// `AdvCurHopLimit`.
    pub hop_limit: u8,
    /// `AdvDefaultLifetime`.
    pub lifetime: Lifetime,
    /// Whether to prefer us as the way to everywhere.
    pub preference: Preference,
    /// How long routes hold that do not say.
    pub route_lifetime: Lifetime,
    /// How they are preferred.
    pub route_preference: Preference,
    /// How long hosts are told that a prefix is gone, in seconds.
    pub prefix_linger: u32,
    /// The same of a route.
    pub route_linger: u32,
    /// What is said of prefixes.
    pub prefixes: Vec<PrefixInfo>,
    /// What else is said.
    pub options: Options,
    /// What of that is all of it.
    pub own: Own,
}

impl Default for Settings {
    fn default() -> Settings {
        let holds = |while_active| Lifetime {
            seconds: 1800,
            while_active,
        };
        Settings {
            interval: (200, 600),
            delay: 3,
            unicast: false,
            managed: false,
            other: false,
            mtu: 0,
            reachable: 0,
            retransmit: 0,
            hop_limit: 64,
            lifetime: holds(true),
            preference: Preference::Medium,
            route_lifetime: holds(false),
            route_preference: Preference::Medium,
            prefix_linger: 1800,
            route_linger: 1800,
            prefixes: Vec::new(),
            options: Options::default(),
            own: Own::default(),
        }
    }
}

/// An interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceConfig {
    /// The kernel's number of it.
    pub index: u32,
    /// Its name.
    pub name: String,
    /// Its link is there.
    pub has_carrier: bool,
    /// The link-local address that it says to be at.
    pub source: Ipv6Addr,
    /// The prefixes of its addresses that hold beyond the link.
    pub networks: Vec<Prefix>,
    /// What it has to say.
    pub settings: Settings,
}

/// `n` seconds.
pub(crate) const fn seconds(n: u32) -> Duration {
    Duration::from_secs(n as u64)
}
