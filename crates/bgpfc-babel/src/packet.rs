//! Packets (RFC 8966 §4): a header, TLVs, and a trailer of more of them. What one TLV of a
//! packet leaves out is in those before it, so that a packet is read and written as a whole.

use std::collections::VecDeque;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::reader::{Reader, Truncated};

/// §4.2: "The arbitrary but carefully chosen value 42".
const MAGIC: u8 = 42;
/// The version of the protocol.
const VERSION: u8 = 2;
/// Octets of the header.
pub const HEADER: usize = 4;
/// A metric or cost that nothing can be reached with.
pub const INFINITY: u16 = 0xffff;

/// §4.4: sub-TLVs from here on make the whole TLV one to be ignored if they are not known.
const MANDATORY: u8 = 0x80;
/// §4.6.5: the U flag.
const UNICAST: u16 = 0x8000;
/// §4.6.9: the P flag.
const SETS_PREFIX: u8 = 0x80;
/// §4.6.9: the R flag.
const SETS_ROUTER: u8 = 0x40;

/// The types of TLVs (RFC 8966 §5, RFC 8967 §8).
pub(crate) mod kind {
    pub(crate) const PAD_1: u8 = 0;
    pub(crate) const ACK_REQUEST: u8 = 2;
    pub(crate) const ACK: u8 = 3;
    pub(crate) const HELLO: u8 = 4;
    pub(crate) const IHU: u8 = 5;
    pub(crate) const ROUTER_ID: u8 = 6;
    pub(crate) const NEXT_HOP: u8 = 7;
    pub(crate) const UPDATE: u8 = 8;
    pub(crate) const ROUTE_REQUEST: u8 = 9;
    pub(crate) const SEQNO_REQUEST: u8 = 10;
    pub(crate) const MAC: u8 = 16;
    pub(crate) const COUNTER: u8 = 17;
    pub(crate) const CHALLENGE_REQUEST: u8 = 18;
    pub(crate) const CHALLENGE_REPLY: u8 = 19;
    /// A sub-TLV (RFC 9616 §7).
    pub(crate) const TIMESTAMP: u8 = 3;
}

/// §4.1.4, RFC 9229 §4: how an address is encoded.
mod ae {
    pub(super) const WILDCARD: u8 = 0;
    pub(super) const IPV4: u8 = 1;
    pub(super) const IPV6: u8 = 2;
    pub(super) const LINK_LOCAL: u8 = 3;
    /// An IPv4 prefix whose next hop is an IPv6 address.
    pub(super) const IPV4_VIA_IPV6: u8 = 4;
}

/// Who a route is from (§4.1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouterId(pub u64);

impl RouterId {
    /// §4.1.3: "MUST NOT consist of either all binary zeroes [...] or all binary ones".
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != 0 && self.0 != u64::MAX
    }
}

impl fmt::Display for RouterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, octet) in self.0.to_be_bytes().iter().enumerate() {
            let colon = if i == 0 { "" } else { ":" };
            write!(f, "{colon}{octet:02x}")?;
        }
        Ok(())
    }
}

/// A route, or that there is none any more (§4.6.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Update {
    /// To where; `None` for every route that the sender has told of, with an infinite metric.
    pub prefix: Option<Prefix>,
    /// The next hop. One of IPv6 for an IPv4 prefix is as RFC 9229 has it. `None` only where
    /// the metric is infinite.
    pub next_hop: Option<IpAddr>,
    /// Who the route is from; nobody where the metric is infinite and nothing says.
    pub router: Option<RouterId>,
    /// The sequence number that this one has given it.
    pub seqno: u16,
    /// The metric that the sender has, or [`INFINITY`].
    pub metric: u16,
    /// Until when there is another update at the latest, in hundredths of a second.
    pub interval: u16,
}

/// A TLV, with what those before it say of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tlv {
    /// §4.6.3: the receiver is to say that it has got the packet.
    AckRequest {
        /// What it is to say.
        opaque: u16,
        /// Within so many hundredths of a second.
        interval: u16,
    },
    /// §4.6.4: it does.
    Ack {
        /// What was asked for.
        opaque: u16,
    },
    /// §4.6.5.
    Hello {
        /// It is for one neighbor, and counted for that one alone.
        unicast: bool,
        /// The how-manieth.
        seqno: u16,
        /// Until when there is another at the latest, in hundredths of a second; 0 says
        /// nothing.
        interval: u16,
        /// When it was sent, by the clock of the sender (RFC 9616 §6.1).
        sent: Option<u32>,
    },
    /// §4.6.6: "I heard you".
    Ihu {
        /// Who was heard; `None` for who gets this.
        to: Option<IpAddr>,
        /// At what cost, or [`INFINITY`].
        rxcost: u16,
        /// Until when there is another at the latest, in hundredths of a second.
        interval: u16,
        /// When the last Hello of its was sent, by its clock, and when it came, by the clock of
        /// the sender of this (RFC 9616 §6.2).
        heard: Option<(u32, u32)>,
    },
    /// §4.6.9.
    Update(Update),
    /// §4.6.10: the receiver is to tell of the route to this prefix, or of all it has.
    RouteRequest(Option<Prefix>),
    /// §4.6.11: the receiver is to tell of a route that is newer.
    SeqnoRequest {
        /// To where.
        prefix: Prefix,
        /// Of this router.
        router: RouterId,
        /// With this sequence number at least.
        seqno: u16,
        /// How many times it may still be handed on, and one more.
        hops: u8,
    },
    /// RFC 8967 §6.3, with the nonce.
    ChallengeRequest(Vec<u8>),
    /// RFC 8967 §6.4, likewise.
    ChallengeReply(Vec<u8>),
}

/// Why a packet is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoPacket {
    /// Another protocol or version, which is nothing to complain about (§4.2).
    Strange,
    /// It ends before its length does.
    Short,
}

/// A packet in its parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Split<'a> {
    /// The header and the body, which a MAC is of (RFC 8967 §4.1).
    pub signed: &'a [u8],
    /// The TLVs of the body.
    pub body: &'a [u8],
    /// What comes after it.
    pub trailer: &'a [u8],
}

/// Take a packet apart (§4.2).
///
/// # Errors
/// It is none.
pub fn split(packet: &[u8]) -> Result<Split<'_>, NoPacket> {
    let mut r = Reader::new(packet);
    let magic = r.u8().map_err(|_| NoPacket::Short)?;
    let version = r.u8().map_err(|_| NoPacket::Short)?;
    if (magic, version) != (MAGIC, VERSION) {
        return Err(NoPacket::Strange);
    }
    let len = r.u16().map_err(|_| NoPacket::Short)?;
    let body = r.take(len.into()).map_err(|_| NoPacket::Short)?;
    Ok(Split {
        signed: &packet[..HEADER + body.len()],
        body,
        trailer: r.rest(),
    })
}

/// The TLVs or sub-TLVs of a sequence, each with its type, where it starts and its value.
/// Padding of one octet has no length (§4.6.1).
#[derive(Clone, Debug)]
pub(crate) struct Sequence<'a>(Reader<'a>);

impl<'a> Sequence<'a> {
    pub(crate) fn new(octets: &'a [u8]) -> Sequence<'a> {
        Sequence(Reader::new(octets))
    }
}

impl<'a> Iterator for Sequence<'a> {
    /// `Truncated` for one that is longer than what there is.
    type Item = (u8, usize, Result<&'a [u8], Truncated>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let at = self.0.position();
            let kind = self.0.u8().ok()?;
            if kind == kind::PAD_1 {
                continue;
            }
            let value = self.0.u8().and_then(|len| self.0.take(len.into()));
            if value.is_err() {
                self.0.rest();
            }
            return Some((kind, at, value));
        }
    }
}

/// What reading a TLV came to.
enum Read {
    /// This.
    Tlv(Tlv),
    /// Nothing: it is of an unknown kind, or only for those after it.
    Nothing,
}

/// A prefix and the next hop that an Update has for it.
type To = (Prefix, Option<IpAddr>);

/// One that is not laid out as it has to be.
struct Malformed;

impl From<Truncated> for Malformed {
    fn from(_: Truncated) -> Malformed {
        Malformed
    }
}

/// What the TLVs of a body say.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Body {
    /// Each that is known and is not to be ignored.
    pub tlvs: Vec<Tlv>,
    /// The type of the first that is malformed, and where it is in the body.
    pub malformed: Option<(u8, usize)>,
}

/// Read the TLVs of a body that `from` has sent.
///
/// A TLV that is malformed is left out, as one that is to be ignored (§4.6.9 and others). What
/// comes after one that is longer than the body cannot be found.
#[must_use]
pub fn read(body: &[u8], from: Ipv6Addr) -> Body {
    let mut state = State {
        next_hop_v6: from.into(),
        ..State::default()
    };
    let mut out = Body::default();
    for (kind, at, value) in Sequence::new(body) {
        let read = value.map_err(Malformed::from);
        match read.and_then(|v| state.tlv(kind, v)) {
            Ok(Read::Tlv(tlv)) => out.tlvs.push(tlv),
            Ok(Read::Nothing) => {}
            Err(Malformed) => {
                out.malformed.get_or_insert((kind, at));
            }
        }
    }
    out
}

/// What the TLVs of a packet have said so far that others leave out (§4.5).
struct State {
    router: Option<RouterId>,
    next_hop_v4: Option<IpAddr>,
    /// At first where the packet is from.
    next_hop_v6: IpAddr,
    prefix_v4: Option<[u8; 16]>,
    /// RFC 9229 §4.1: "A new compression state for AE 4".
    prefix_v4_via_v6: Option<[u8; 16]>,
    prefix_v6: Option<[u8; 16]>,
}

impl Default for State {
    fn default() -> State {
        State {
            router: None,
            next_hop_v4: None,
            next_hop_v6: Ipv6Addr::UNSPECIFIED.into(),
            prefix_v4: None,
            prefix_v4_via_v6: None,
            prefix_v6: None,
        }
    }
}

/// What sub-TLVs say.
struct Subs {
    /// Up to two times (RFC 9616 §6).
    times: Option<(u32, Option<u32>)>,
    /// One is not known that has to be.
    ignore: bool,
}

/// The sub-TLVs in what is left of `r` (§4.4).
fn subs(r: &mut Reader<'_>) -> Result<Subs, Malformed> {
    let mut out = Subs {
        times: None,
        ignore: false,
    };
    for (kind, _, value) in Sequence::new(r.rest()) {
        let mut value = Reader::new(value?);
        // RFC 9616 §6.1: one that is too short is ignored by itself.
        if kind == kind::TIMESTAMP
            && let Ok(first) = value.u32()
        {
            out.times = Some((first, value.u32().ok()));
        }
        // This has the prefix of a source among them (RFC 9079 §5.1), of which there is
        // nothing here.
        out.ignore |= kind & MANDATORY != 0;
    }
    Ok(out)
}

/// The octets of a prefix, as many as it needs, of an address of up to `N` octets (§4.1.5).
fn prefix_octets<const N: usize>(r: &mut Reader<'_>, len: u8) -> Result<[u8; N], Malformed> {
    let octets = r.take(usize::from(len.div_ceil(8)))?;
    let mut out = [0; N];
    out.get_mut(..octets.len())
        .ok_or(Malformed)?
        .copy_from_slice(octets);
    Ok(out)
}

/// The prefix in a request; `None` for one of an unknown encoding.
fn requested(r: &mut Reader<'_>, ae: u8, len: u8) -> Result<Option<Prefix>, Malformed> {
    let addr: IpAddr = match ae {
        // RFC 9229 §2.3: "AEs 1 (IPv4) and 4 (v4-via-v6) MUST be treated in the same manner".
        ae::IPV4 | ae::IPV4_VIA_IPV6 => Ipv4Addr::from(prefix_octets::<4>(r, len)?).into(),
        ae::IPV6 => Ipv6Addr::from(prefix_octets::<16>(r, len)?).into(),
        _ => return Ok(None),
    };
    Prefix::new(addr, len).map(Some).ok_or(Malformed)
}

/// `octets` as the end of a link-local address (§4.1.4).
fn link_local(octets: [u8; 8]) -> Ipv6Addr {
    let host = u128::from(u64::from_be_bytes(octets));
    Ipv6Addr::from_bits(0xfe80 << 112 | host)
}

impl State {
    fn tlv(&mut self, kind: u8, value: &[u8]) -> Result<Read, Malformed> {
        let mut r = Reader::new(value);
        let r = &mut r;
        let tlv = match kind {
            kind::ACK_REQUEST => {
                r.u16()?;
                let (opaque, interval) = (r.u16()?, r.u16()?);
                Tlv::AckRequest { opaque, interval }
            }
            kind::ACK => Tlv::Ack { opaque: r.u16()? },
            kind::HELLO => return hello(r),
            kind::IHU => return ihu(r),
            kind::ROUTER_ID => {
                r.u16()?;
                self.router = Some(RouterId(u64::from_be_bytes(r.array()?)));
                return Ok(Read::Nothing);
            }
            kind::NEXT_HOP => {
                let ae = r.u8()?;
                r.u8()?;
                match ae {
                    ae::IPV4 => self.next_hop_v4 = Some(Ipv4Addr::from(r.array()?).into()),
                    ae::IPV6 => self.next_hop_v6 = Ipv6Addr::from(r.array()?).into(),
                    ae::LINK_LOCAL => self.next_hop_v6 = link_local(r.array()?).into(),
                    // §4.6.8: it "MUST NOT be 0"; RFC 9229 §4.2: nor 4, which is ignored.
                    ae::WILDCARD => return Err(Malformed),
                    _ => {}
                }
                return Ok(Read::Nothing);
            }
            kind::UPDATE => return self.update(r),
            kind::ROUTE_REQUEST => {
                let (ae, len) = (r.u8()?, r.u8()?);
                match ae {
                    // §4.6.10: "A Request TLV with AE set to 0 and Plen not set to 0 MUST be
                    // ignored."
                    ae::WILDCARD if len == 0 => Tlv::RouteRequest(None),
                    ae::WILDCARD => return Err(Malformed),
                    _ => match requested(r, ae, len)? {
                        Some(prefix) => Tlv::RouteRequest(Some(prefix)),
                        None => return Ok(Read::Nothing),
                    },
                }
            }
            kind::SEQNO_REQUEST => {
                let (ae, len, seqno, hops) = (r.u8()?, r.u8()?, r.u16()?, r.u8()?);
                r.u8()?;
                let router = RouterId(u64::from_be_bytes(r.array()?));
                // §4.6.11: neither the encoding nor the hop count may be 0, nor the router
                // none.
                if ae == ae::WILDCARD || hops == 0 || !router.is_valid() {
                    return Err(Malformed);
                }
                let Some(prefix) = requested(r, ae, len)? else {
                    return Ok(Read::Nothing);
                };
                Tlv::SeqnoRequest {
                    prefix,
                    router,
                    seqno,
                    hops,
                }
            }
            // §4.3: "TLVs with an unknown type value MUST be silently ignored". Those of
            // RFC 8967 are read before, and ignored now (§4.3 of it).
            _ => return Ok(Read::Nothing),
        };
        let ignore = subs(r)?.ignore;
        Ok(if ignore {
            Read::Nothing
        } else {
            Read::Tlv(tlv)
        })
    }

    /// §4.6.9.
    fn update(&mut self, r: &mut Reader<'_>) -> Result<Read, Malformed> {
        let (ae, flags, len, omitted) = (r.u8()?, r.u8()?, r.u8()?, r.u8()?);
        let (interval, seqno, metric) = (r.u16()?, r.u16()?, r.u16()?);
        let is_retraction = metric == INFINITY;
        let mut update = Update {
            prefix: None,
            next_hop: None,
            router: None,
            seqno,
            metric,
            interval,
        };
        if ae == ae::WILDCARD {
            // "Update TLVs with finite metric and AE equal to 0 MUST be ignored. If the metric
            // is infinite and AE is 0, Plen and Omitted MUST both be 0".
            if !is_retraction || len != 0 || omitted != 0 {
                return Err(Malformed);
            }
        } else {
            let Some((prefix, next_hop)) = self.prefix(r, (ae, flags), (len, omitted))? else {
                return Ok(Read::Nothing);
            };
            update.prefix = Some(prefix);
            update.next_hop = next_hop;
        }
        update.router = self.router;
        let ignore = subs(r)?.ignore;
        // "if there is no suitable TLV, then this update is ignored", for the router as for
        // the next hop. A router that §4.1.3 forbids is none.
        let router = self.router.filter(|r| r.is_valid());
        if !is_retraction && (router.is_none() || update.next_hop.is_none()) {
            return Err(Malformed);
        }
        Ok(if ignore {
            Read::Nothing
        } else {
            Read::Tlv(Tlv::Update(update))
        })
    }

    /// The prefix of an Update and its next hop, with what it says for those after it: "even if
    /// the TLV is otherwise ignored" (§4.5). `None` for one that is of no use.
    fn prefix(
        &mut self,
        r: &mut Reader<'_>,
        (ae, flags): (u8, u8),
        (len, omitted): (u8, u8),
    ) -> Result<Option<To>, Malformed> {
        let v6 = Some(self.next_hop_v6);
        let (default, width, next_hop) = match ae {
            ae::IPV4 => (&mut self.prefix_v4, 4, self.next_hop_v4),
            ae::IPV4_VIA_IPV6 => (&mut self.prefix_v4_via_v6, 4, v6),
            ae::IPV6 => (&mut self.prefix_v6, 16, v6),
            ae::LINK_LOCAL => (&mut None, 8, v6),
            // "Update TLVs with an unknown value in the AE field MUST be silently ignored."
            _ => return Ok(None),
        };
        let omitted = usize::from(omitted);
        let needed = usize::from(len.div_ceil(8));
        if needed > width || omitted > needed {
            return Err(Malformed);
        }
        let mut octets = match *default {
            Some(default) if omitted > 0 => default,
            // "if the Omitted field is not zero and there is no such TLV, then this Update MUST
            // be ignored".
            None if omitted > 0 => return Err(Malformed),
            _ => [0; 16],
        };
        octets[omitted..].fill(0);
        octets[omitted..needed].copy_from_slice(r.take(needed - omitted)?);
        // "any bits beyond Plen [...] are cleared".
        if let Some(last) = needed.checked_sub(1)
            && !len.is_multiple_of(8)
        {
            octets[last] &= 0xff << (8 - len % 8);
        }
        if flags & SETS_PREFIX != 0 {
            *default = Some(octets);
        }
        if flags & SETS_ROUTER != 0 {
            // "taken from the 8 last octets of the address", or the whole of a shorter one with
            // zeros before it.
            let first = width.saturating_sub(8);
            let id = octets[first..width]
                .iter()
                .fold(0, |id, o| id << 8 | u64::from(*o));
            self.router = Some(RouterId(id));
        }
        let addr: IpAddr = match width {
            4 => Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]).into(),
            16 => Ipv6Addr::from(octets).into(),
            // Nobody else is on the link.
            _ => return Ok(None),
        };
        let prefix = Prefix::new(addr, len).ok_or(Malformed)?;
        Ok(Some((prefix, next_hop)))
    }
}

/// §4.6.5. The other flags are ignored.
fn hello(r: &mut Reader<'_>) -> Result<Read, Malformed> {
    let (flags, seqno, interval) = (r.u16()?, r.u16()?, r.u16()?);
    let subs = subs(r)?;
    if subs.ignore {
        return Ok(Read::Nothing);
    }
    Ok(Read::Tlv(Tlv::Hello {
        unicast: flags & UNICAST != 0,
        seqno,
        interval,
        sent: subs.times.map(|t| t.0),
    }))
}

/// §4.6.6.
fn ihu(r: &mut Reader<'_>) -> Result<Read, Malformed> {
    let ae = r.u8()?;
    r.u8()?;
    let (rxcost, interval) = (r.u16()?, r.u16()?);
    let to = match ae {
        ae::WILDCARD => None,
        ae::IPV4 => Some(Ipv4Addr::from(r.array()?).into()),
        ae::IPV6 => Some(Ipv6Addr::from(r.array()?).into()),
        ae::LINK_LOCAL => Some(link_local(r.array()?).into()),
        // "IHU TLVs with an unknown value in the AE field MUST be silently ignored", and
        // those with 4 as well (RFC 9229 §4.2).
        _ => return Ok(Read::Nothing),
    };
    let subs = subs(r)?;
    if subs.ignore {
        return Ok(Read::Nothing);
    }
    Ok(Read::Tlv(Tlv::Ihu {
        to,
        rxcost,
        interval,
        heard: subs
            .times
            .and_then(|(first, second)| Some((first, second?))),
    }))
}

/// A packet that is being put together.
struct Writer {
    octets: Vec<u8>,
    router: Option<RouterId>,
    next_hop_v4: Option<Ipv4Addr>,
    next_hop_v6: Ipv6Addr,
    /// The IPv6 prefix that others may leave out the beginning of.
    prefix_v6: Option<Prefix>,
    /// It has a Hello with a time in it.
    is_timed: bool,
    /// What the clock says as it is sent.
    now: u32,
}

/// One packet with as many of `tlvs` as go into `most` octets, from `from`, with the time `now`
/// where a Hello has any; `None` once there are none left. One that has no room in a packet of
/// its own is dropped.
#[must_use]
pub fn write(tlvs: &mut VecDeque<Tlv>, most: usize, from: Ipv6Addr, now: u32) -> Option<Vec<u8>> {
    let empty = || Writer {
        octets: vec![MAGIC, VERSION, 0, 0],
        router: None,
        next_hop_v4: None,
        next_hop_v6: from,
        prefix_v6: None,
        is_timed: false,
        now,
    };
    let mut w = empty();
    while let Some(tlv) = tlvs.front() {
        let before = w.octets.len();
        w.tlv(tlv);
        if w.octets.len() > most {
            w.octets.truncate(before);
            if before > HEADER {
                break;
            }
            w = empty();
        }
        tlvs.pop_front();
    }
    if w.octets.len() == HEADER {
        return None;
    }
    seal(&mut w.octets);
    Some(w.octets)
}

/// Write how long the body of `packet` is.
pub(crate) fn seal(packet: &mut [u8]) {
    let len = u16::try_from(packet.len().saturating_sub(HEADER)).unwrap_or(u16::MAX);
    if let Some(at) = packet.get_mut(2..HEADER) {
        at.copy_from_slice(&len.to_be_bytes());
    }
}

/// Put a TLV with the value `value` at the end of `out`.
pub(crate) fn put(out: &mut Vec<u8>, kind: u8, value: &[&[u8]]) {
    let len = value.iter().map(|v| v.len()).sum::<usize>();
    // invariant: what is put together here has 192 octets and a few at most.
    out.extend([kind, u8::try_from(len).unwrap_or(u8::MAX)]);
    for v in value {
        out.extend_from_slice(v);
    }
}

/// The octets of `prefix` that its length needs, and its encoding.
fn encoded(prefix: &Prefix) -> (u8, Vec<u8>) {
    let (ae, mut octets) = match prefix.addr() {
        IpAddr::V4(a) => (ae::IPV4, a.octets().to_vec()),
        IpAddr::V6(a) => (ae::IPV6, a.octets().to_vec()),
    };
    octets.truncate(usize::from(prefix.prefix_len().div_ceil(8)));
    (ae, octets)
}

impl Writer {
    fn tlv(&mut self, tlv: &Tlv) {
        let out = &mut self.octets;
        match tlv {
            Tlv::AckRequest { opaque, interval } => {
                let value = [[0; 2], opaque.to_be_bytes(), interval.to_be_bytes()];
                put(out, kind::ACK_REQUEST, &[value.as_flattened()]);
            }
            Tlv::Ack { opaque } => put(out, kind::ACK, &[&opaque.to_be_bytes()]),
            Tlv::Hello {
                unicast,
                seqno,
                interval,
                sent,
            } => {
                let flags = if *unicast { UNICAST } else { 0 };
                let value = [flags, *seqno, *interval].map(u16::to_be_bytes);
                let mut time = Vec::new();
                if sent.is_some() {
                    // RFC 9616 §3.2: "computed just before the packet is passed to the network
                    // stack".
                    put(&mut time, kind::TIMESTAMP, &[&self.now.to_be_bytes()]);
                    self.is_timed = true;
                }
                put(out, kind::HELLO, &[value.as_flattened(), &time]);
            }
            Tlv::Ihu {
                to,
                rxcost,
                interval,
                heard,
            } => {
                let (ae, addr) = match to {
                    None => (ae::WILDCARD, Vec::new()),
                    Some(IpAddr::V4(a)) => (ae::IPV4, a.octets().to_vec()),
                    Some(IpAddr::V6(a)) if a.is_unicast_link_local() => {
                        (ae::LINK_LOCAL, a.octets()[8..].to_vec())
                    }
                    Some(IpAddr::V6(a)) => (ae::IPV6, a.octets().to_vec()),
                };
                let value = [[ae, 0], rxcost.to_be_bytes(), interval.to_be_bytes()];
                let mut times = Vec::new();
                // RFC 9616 §3.2: "it MUST ensure that its IHU TLV is sent in a packet that also
                // contains a timestamped Hello TLV".
                if let Some((sent, came)) = heard.filter(|_| self.is_timed) {
                    let both = [sent.to_be_bytes(), came.to_be_bytes()];
                    put(&mut times, kind::TIMESTAMP, &[both.as_flattened()]);
                }
                put(out, kind::IHU, &[value.as_flattened(), &addr, &times]);
            }
            Tlv::Update(u) => self.update(u),
            Tlv::RouteRequest(prefix) => {
                let (ae, octets) = prefix.as_ref().map_or((ae::WILDCARD, Vec::new()), encoded);
                let len = prefix.map_or(0, |p| p.prefix_len());
                put(out, kind::ROUTE_REQUEST, &[&[ae, len], &octets]);
            }
            Tlv::SeqnoRequest {
                prefix,
                router,
                seqno,
                hops,
            } => {
                let (ae, octets) = encoded(prefix);
                let [high, low] = seqno.to_be_bytes();
                let head = [ae, prefix.prefix_len(), high, low, *hops, 0];
                let router = router.0.to_be_bytes();
                put(out, kind::SEQNO_REQUEST, &[&head, &router, &octets]);
            }
            Tlv::ChallengeRequest(nonce) => put(out, kind::CHALLENGE_REQUEST, &[nonce]),
            Tlv::ChallengeReply(nonce) => put(out, kind::CHALLENGE_REPLY, &[nonce]),
        }
    }

    /// An Update, after a Router-Id and a Next Hop where those before it have said others.
    fn update(&mut self, u: &Update) {
        let out = &mut self.octets;
        if u.metric < INFINITY {
            if let Some(router) = u.router.filter(|r| self.router != Some(*r)) {
                put(out, kind::ROUTER_ID, &[&[0; 2], &router.0.to_be_bytes()]);
                self.router = Some(router);
            }
            match u.next_hop {
                Some(IpAddr::V4(a)) if self.next_hop_v4 != Some(a) => {
                    put(out, kind::NEXT_HOP, &[&[ae::IPV4, 0], &a.octets()]);
                    self.next_hop_v4 = Some(a);
                }
                Some(IpAddr::V6(a)) if self.next_hop_v6 != a => {
                    put(out, kind::NEXT_HOP, &[&[ae::IPV6, 0], &a.octets()]);
                    self.next_hop_v6 = a;
                }
                _ => {}
            }
        }
        let (mut ae, mut octets) = u
            .prefix
            .as_ref()
            .map_or((ae::WILDCARD, Vec::new()), encoded);
        let (mut flags, mut omitted) = (0, 0);
        if ae == ae::IPV4 && matches!(u.next_hop, Some(IpAddr::V6(_))) {
            ae = ae::IPV4_VIA_IPV6;
        }
        if let Some(prefix) = u.prefix.filter(|p| p.addr().is_ipv6()) {
            omitted = self.prefix_v6.map_or(0, |before| {
                // Whole octets of both.
                let both = before.prefix_len().min(prefix.prefix_len()) / 8;
                let same = encoded(&before).1.into_iter().zip(&octets);
                same.take(both.into()).take_while(|(a, b)| a == *b).count()
            });
            if omitted > 0 {
                octets.drain(..omitted);
            } else {
                flags = SETS_PREFIX;
                self.prefix_v6 = Some(prefix);
            }
        }
        let len = u.prefix.map_or(0, |p| p.prefix_len());
        // invariant: 16 at most.
        let head = [ae, flags, len, u8::try_from(omitted).unwrap_or(0)];
        let numbers = [u.interval, u.seqno, u.metric].map(u16::to_be_bytes);
        put(out, kind::UPDATE, &[&head, numbers.as_flattened(), &octets]);
    }
}
