//! The PDUs: their headers, which have fields of fixed places, and what follows.
//!
//! Implements: RFC 1142 §9.5 to §9.13, as amended by RFC 3719 §3.

use bgpfc_igp::checksum;
use bgpfc_wire::reader::{Reader, Truncated};

use crate::id::{Level, Levels, LspId, NodeId, SystemId};
use crate::tlv::{Entry, Tlvs};

/// The Intradomain Routeing Protocol Discriminator (§9.5).
const DISCRIMINATOR: u8 = 0x83;
/// Octets that every PDU begins with.
const COMMON: usize = 8;

/// The places of fields of an LSP (§9.8).
pub(crate) const LIFETIME: std::ops::Range<usize> = 10..12;
/// Where the checksum begins to count.
const SUMMED: usize = 12;
const CHECKSUM: std::ops::Range<usize> = 24..26;

/// The Overload bit of an LSP.
pub const OVERLOAD: u8 = 0x04;
/// The Attached bit for the default metric.
pub const ATTACHED: u8 = 0x08;

/// What a PDU is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A hello on a LAN.
    LanHello(Level),
    /// A hello on a link of two.
    P2pHello,
    /// A part of what a node says.
    Lsp(Level),
    /// The list of all LSPs in a range.
    Complete(Level),
    /// A list of some LSPs.
    Partial(Level),
}

impl Kind {
    const fn number(self) -> u8 {
        match self {
            Kind::LanHello(Level::One) => 15,
            Kind::LanHello(Level::Two) => 16,
            Kind::P2pHello => 17,
            Kind::Lsp(Level::One) => 18,
            Kind::Lsp(Level::Two) => 20,
            Kind::Complete(Level::One) => 24,
            Kind::Complete(Level::Two) => 25,
            Kind::Partial(Level::One) => 26,
            Kind::Partial(Level::Two) => 27,
        }
    }

    const ALL: [Kind; 9] = [
        Kind::LanHello(Level::One),
        Kind::LanHello(Level::Two),
        Kind::P2pHello,
        Kind::Lsp(Level::One),
        Kind::Lsp(Level::Two),
        Kind::Complete(Level::One),
        Kind::Complete(Level::Two),
        Kind::Partial(Level::One),
        Kind::Partial(Level::Two),
    ];

    /// Octets of the header.
    pub(crate) const fn header(self) -> usize {
        match self {
            Kind::LanHello(_) | Kind::Lsp(_) => 27,
            Kind::P2pHello => 20,
            Kind::Complete(_) => 33,
            Kind::Partial(_) => 17,
        }
    }

    /// Where the length of the PDU is.
    const fn length(self) -> usize {
        match self {
            Kind::LanHello(_) | Kind::P2pHello => 17,
            _ => COMMON,
        }
    }

    /// The first octets of one.
    pub(crate) fn begin(self) -> Vec<u8> {
        // RFC 3719 §3: "Implementations MUST use an ID Length of 6", for which 0
        // stands, as it does for three areas at most.
        let header = u8::try_from(self.header()).unwrap_or(u8::MAX);
        vec![DISCRIMINATOR, header, 1, 0, self.number(), 1, 0, 0]
    }

    /// Fill in the length of a PDU that is whole.
    pub(crate) fn end(self, pdu: &mut [u8]) {
        let len = u16::try_from(pdu.len()).unwrap_or(u16::MAX).to_be_bytes();
        let at = self.length();
        put(pdu, at..at + 2, &len);
    }
}

/// Write `octets` at `at`.
pub(crate) fn put(pdu: &mut [u8], at: std::ops::Range<usize>, octets: &[u8]) {
    if let Some(place) = pdu.get_mut(at) {
        place.copy_from_slice(octets);
    }
}

/// Why octets are no PDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// A field goes past the end, or the header is not as long as it says.
    Length,
    /// They are of another protocol, version or kind.
    Unknown,
    /// Its system IDs do not have six octets.
    IdLength,
    /// Its areas may have more than three addresses.
    Areas,
}

impl From<Truncated> for Malformed {
    fn from(_: Truncated) -> Malformed {
        Malformed::Length
    }
}

/// A PDU that is whole, whose TLVs are in bounds.
#[derive(Clone, Copy, Debug)]
pub struct Frame<'a> {
    /// What it is.
    pub kind: Kind,
    /// All of it, without what came after it.
    pub octets: &'a [u8],
    /// Its TLVs.
    pub tlvs: Tlvs<'a>,
}

impl<'a> Frame<'a> {
    /// The PDU at the start of `octets`, which a link may have made longer.
    ///
    /// # Errors
    /// There is none.
    pub fn read(octets: &'a [u8]) -> Result<Frame<'a>, Malformed> {
        let mut r = Reader::new(octets);
        let [
            discriminator,
            header,
            version_1,
            id,
            kind,
            version_2,
            _,
            areas,
        ] = r.array()?;
        // RFC 3719 §3.3: "If a router receives a PDU with a value other than 1 for
        // either field, it MUST drop the packet".
        if discriminator != DISCRIMINATOR || version_1 != 1 || version_2 != 1 {
            return Err(Malformed::Unknown);
        }
        // RFC 3719 §3.1.
        if id != 0 && id != 6 {
            return Err(Malformed::IdLength);
        }
        // RFC 3719 §3.2: "maximumAreaAddresses that is not 0 or 3, it MUST discard".
        if areas != 0 && areas != 3 {
            return Err(Malformed::Areas);
        }
        // The upper three bits are reserved.
        let kind = Kind::ALL.into_iter().find(|k| k.number() == kind & 0x1f);
        let kind = kind.ok_or(Malformed::Unknown)?;
        if usize::from(header) != kind.header() {
            return Err(Malformed::Length);
        }
        let mut r = Reader::new(octets);
        r.take(kind.length())?;
        let len = usize::from(r.u16()?);
        let octets = octets.get(..len).ok_or(Malformed::Length)?;
        let tlvs = Tlvs::read(octets.get(kind.header()..).ok_or(Malformed::Length)?)?;
        Ok(Frame { kind, octets, tlvs })
    }

    /// Its header after what all of them have.
    fn fields(&self) -> Reader<'a> {
        let mut r = Reader::new(self.octets);
        // invariant: `read` saw the whole header.
        let _ = r.take(COMMON);
        r
    }

    /// The hello that it is.
    ///
    /// # Errors
    /// It is another PDU.
    pub fn hello(&self) -> Result<Hello, Truncated> {
        let mut r = self.fields();
        let circuit = r.u8()?;
        let source = SystemId(r.array()?);
        let holding = r.u16()?;
        r.u16()?;
        let (priority, lan) = match self.kind {
            Kind::LanHello(_) => (r.u8()? & 0x7f, NodeId::from_octets(r.array()?)),
            Kind::P2pHello => (
                0,
                NodeId {
                    system: source,
                    lan: r.u8()?,
                },
            ),
            _ => return Err(Truncated),
        };
        Ok(Hello {
            levels: Levels::from_bits(circuit),
            source,
            holding,
            priority,
            lan,
        })
    }

    /// The header of the LSP that it is.
    ///
    /// # Errors
    /// It is another PDU.
    pub fn lsp(&self) -> Result<Lsp, Truncated> {
        if !matches!(self.kind, Kind::Lsp(_)) {
            return Err(Truncated);
        }
        Lsp::read(self.octets)
    }

    /// Whether the checksum of the LSP that it is is right. RFC 3719 §7: one of zero is
    /// not.
    #[must_use]
    pub fn is_intact(&self) -> bool {
        let summed = self.octets.get(SUMMED..).unwrap_or_default();
        checksum::is_right(summed, CHECKSUM.start - SUMMED)
    }

    /// Who sent the list that it is, and what of the LSPs it is all of.
    ///
    /// # Errors
    /// It is another PDU.
    pub fn list(&self) -> Result<List, Truncated> {
        let mut r = self.fields();
        r.u16()?;
        let source = NodeId::from_octets(r.array()?);
        let range = match self.kind {
            Kind::Complete(_) => {
                let (first, last) = (r.array()?, r.array()?);
                Some((LspId::from_octets(first), LspId::from_octets(last)))
            }
            Kind::Partial(_) => None,
            _ => return Err(Truncated),
        };
        Ok(List { source, range })
    }

    /// The LSPs that it lists.
    pub fn entries(&self) -> impl Iterator<Item = Entry> + use<'a> {
        self.tlvs.of(crate::tlv::ENTRIES).flat_map(Entry::read_all)
    }
}

/// A hello.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hello {
    /// The levels that the sender is of on the circuit.
    pub levels: Levels,
    /// Who sent it.
    pub source: SystemId,
    /// Seconds after which it is to be forgotten.
    pub holding: u16,
    /// How much the sender would be Designated Intermediate System.
    pub priority: u8,
    /// The LAN as the sender has it, or the sender with the number of its circuit.
    pub lan: NodeId,
}

impl Hello {
    /// The PDU as far as its header, whose length is to be filled in at the end.
    pub(crate) fn begin(&self, kind: Kind) -> Vec<u8> {
        let mut out = kind.begin();
        out.push(self.levels.bits());
        out.extend(self.source.0);
        out.extend(self.holding.to_be_bytes());
        out.extend([0, 0]);
        if kind == Kind::P2pHello {
            out.push(self.lan.lan);
        } else {
            out.push(self.priority & 0x7f);
            out.extend(self.lan.octets());
        }
        out
    }
}

/// The header of an LSP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lsp {
    /// Which it is, how long it has left, its sequence number and its checksum.
    pub entry: Entry,
    /// [`OVERLOAD`], [`ATTACHED`] and more.
    pub flags: u8,
}

impl Lsp {
    pub(crate) fn read(octets: &[u8]) -> Result<Lsp, Truncated> {
        let mut r = Reader::new(octets);
        r.take(LIFETIME.start)?;
        let lifetime = r.u16()?;
        let id = LspId::from_octets(r.array()?);
        Ok(Lsp {
            entry: Entry {
                id,
                lifetime,
                sequence: r.u32()?,
                checksum: r.u16()?,
            },
            flags: r.u8()?,
        })
    }

    /// The PDU as far as its header, with no length, lifetime or checksum.
    pub(crate) fn begin(&self, level: Level) -> Vec<u8> {
        let mut out = Kind::Lsp(level).begin();
        out.extend([0; 4]);
        out.extend(self.entry.id.octets());
        out.extend(self.entry.sequence.to_be_bytes());
        out.extend([0, 0, self.flags]);
        out
    }
}

/// Fill in the checksum of an LSP that is otherwise whole.
pub(crate) fn sum(lsp: &mut [u8]) {
    put(lsp, CHECKSUM, &[0, 0]);
    let sum = checksum::of(
        lsp.get(SUMMED..).unwrap_or_default(),
        CHECKSUM.start - SUMMED,
    );
    put(lsp, CHECKSUM, &sum.to_be_bytes());
}

/// An LSP with what changes on its way, its lifetime and checksum, as zero, which is how
/// it is signed (RFC 5304 §2).
pub(crate) fn still(lsp: &[u8]) -> Vec<u8> {
    let mut lsp = lsp.to_vec();
    put(&mut lsp, LIFETIME, &[0, 0]);
    put(&mut lsp, CHECKSUM, &[0, 0]);
    lsp
}

/// The header of a sequence numbers PDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct List {
    /// Who sent it.
    pub source: NodeId,
    /// The first and the last LSP of which it lists all, if it is complete.
    pub range: Option<(LspId, LspId)>,
}

impl List {
    /// The PDU as far as its header, whose length is to be filled in at the end.
    pub(crate) fn begin(&self, level: Level) -> Vec<u8> {
        let kind = match self.range {
            Some(_) => Kind::Complete(level),
            None => Kind::Partial(level),
        };
        let mut out = kind.begin();
        out.extend([0, 0]);
        out.extend(self.source.octets());
        if let Some((first, last)) = self.range {
            out.extend(first.octets());
            out.extend(last.octets());
        }
        out
    }
}
