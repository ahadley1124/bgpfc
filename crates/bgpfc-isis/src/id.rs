//! Who and what: the numbers of systems, areas, LSPs and levels.
//!
//! Implements: RFC 1142 §7.1, §9.8 (their parts); RFC 3719 §3.1 (six octets).

use std::fmt;
use std::str::FromStr;

/// A router.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SystemId(pub [u8; 6]);

impl fmt::Display for SystemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, octet) in self.0.iter().enumerate() {
            write!(
                f,
                "{}{octet:02x}",
                if matches!(i, 2 | 4) { "." } else { "" }
            )?;
        }
        Ok(())
    }
}

impl FromStr for SystemId {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<SystemId, Self::Err> {
        const WHY: &str = "a system ID is like 1920.0000.2001";
        let groups: Vec<&str> = s.split('.').collect();
        if groups.len() != 3 || groups.iter().any(|g| g.len() != 4) {
            return Err(WHY);
        }
        let octets = hex(&groups.concat()).ok_or(WHY)?;
        octets.try_into().map(SystemId).map_err(|_| WHY)
    }
}

/// The octets that `digits` spell, two digits each.
fn hex(digits: &str) -> Option<Vec<u8>> {
    let (pairs, []) = digits.as_bytes().as_chunks::<2>() else {
        return None;
    };
    let digit = |d: u8| char::from(d).to_digit(16);
    pairs
        .iter()
        .map(|[hi, lo]| u8::try_from(digit(*hi)? * 16 + digit(*lo)?).ok())
        .collect()
}

/// A router, or a LAN by the router that speaks for it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId {
    /// The router.
    pub system: SystemId,
    /// Which of its LANs, or 0 for itself.
    pub lan: u8,
}

impl NodeId {
    /// The router itself.
    #[must_use]
    pub const fn router(system: SystemId) -> NodeId {
        NodeId { system, lan: 0 }
    }

    /// Whether it is a LAN.
    #[must_use]
    pub const fn is_lan(self) -> bool {
        self.lan != 0
    }

    pub(crate) fn from_octets(octets: [u8; 7]) -> NodeId {
        let [system @ .., lan] = octets;
        NodeId {
            system: SystemId(system),
            lan,
        }
    }

    pub(crate) fn octets(self) -> [u8; 7] {
        let mut out = [self.lan; 7];
        out[..6].copy_from_slice(&self.system.0);
        out
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:02x}", self.system, self.lan)
    }
}

/// An LSP: a part of what a node says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LspId {
    /// Whose.
    pub node: NodeId,
    /// Which part.
    pub number: u8,
}

impl LspId {
    /// The last one that there can be.
    pub(crate) const LAST: LspId = LspId {
        node: NodeId {
            system: SystemId([0xff; 6]),
            lan: 0xff,
        },
        number: 0xff,
    };

    pub(crate) fn from_octets(octets: [u8; 8]) -> LspId {
        let [node @ .., number] = octets;
        LspId {
            node: NodeId::from_octets(node),
            number,
        }
    }

    pub(crate) fn octets(self) -> [u8; 8] {
        let mut out = [self.number; 8];
        out[..7].copy_from_slice(&self.node.octets());
        out
    }

    /// The one after it.
    pub(crate) fn next(self) -> LspId {
        LspId::from_octets(
            u64::from_be_bytes(self.octets())
                .wrapping_add(1)
                .to_be_bytes(),
        )
    }
}

impl fmt::Display for LspId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{:02x}", self.node, self.number)
    }
}

/// An area: 1 to 13 octets.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Area(Box<[u8]>);

impl Area {
    /// The area with these octets.
    #[must_use]
    pub fn new(octets: &[u8]) -> Option<Area> {
        (1..=13)
            .contains(&octets.len())
            .then(|| Area(octets.into()))
    }

    /// Its octets.
    #[must_use]
    pub fn octets(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Area {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, octet) in self.0.iter().enumerate() {
            write!(f, "{}{octet:02x}", if i % 2 == 1 { "." } else { "" })?;
        }
        Ok(())
    }
}

impl FromStr for Area {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Area, Self::Err> {
        // Where the dots are has no meaning.
        hex(&s.replace('.', ""))
            .and_then(|octets| Area::new(&octets))
            .ok_or("an area is like 49.0001: 1 to 13 octets in hexadecimal digits")
    }
}

/// An address on a LAN.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mac(pub [u8; 6]);

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, octet) in self.0.iter().enumerate() {
            write!(f, "{}{octet:02x}", if i > 0 { ":" } else { "" })?;
        }
        Ok(())
    }
}

/// Level 1, inside an area, or level 2, between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// Inside an area.
    One,
    /// Between areas.
    Two,
}

impl Level {
    /// Both.
    pub const ALL: [Level; 2] = [Level::One, Level::Two];

    pub(crate) const fn index(self) -> usize {
        match self {
            Level::One => 0,
            Level::Two => 1,
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.index() + 1)
    }
}

/// Level 1, level 2 or both, as the two bits of a circuit type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Levels(u8);

impl Levels {
    /// Level 1 alone.
    pub const ONE: Levels = Levels(1);
    /// Level 2 alone.
    pub const TWO: Levels = Levels(2);
    /// Both.
    pub const BOTH: Levels = Levels(3);

    pub(crate) const fn from_bits(bits: u8) -> Levels {
        Levels(bits & 3)
    }

    pub(crate) const fn bits(self) -> u8 {
        self.0
    }

    /// Whether `level` is among them.
    #[must_use]
    pub const fn has(self, level: Level) -> bool {
        self.0 & (1 << level.index()) != 0
    }

    /// Those that `other` has too.
    #[must_use]
    pub const fn and(self, other: Levels) -> Levels {
        Levels(self.0 & other.0)
    }

    /// Whether there are none.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Each of them.
    pub fn iter(self) -> impl Iterator<Item = Level> {
        Level::ALL.into_iter().filter(move |l| self.has(*l))
    }
}

impl fmt::Display for Levels {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            1 => "1",
            2 => "2",
            3 => "1-2",
            _ => "none",
        })
    }
}
