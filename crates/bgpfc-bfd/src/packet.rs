//! The BFD Control packet (RFC 5880 §4.1).

use std::fmt;
use std::num::{NonZeroU8, NonZeroU32};

/// The Mandatory Section, in octets.
pub(crate) const HEADER: usize = 24;
const VERSION: u8 = 1;

/// `Sta`, the state of a session (RFC 5880 §4.1, §6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    /// Held down by an operator.
    AdminDown = 0,
    /// Nothing heard, or the path failed.
    Down = 1,
    /// The neighbor is heard and does not say yet that it hears us.
    Init = 2,
    /// Both hear each other.
    Up = 3,
}

impl State {
    fn from_bits(bits: u8) -> State {
        match bits & 3 {
            0 => State::AdminDown,
            1 => State::Down,
            2 => State::Init,
            _ => State::Up,
        }
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            State::AdminDown => "AdminDown",
            State::Down => "Down",
            State::Init => "Init",
            State::Up => "Up",
        })
    }
}

/// `Diag`, why the sender's session last changed its state (RFC 5880 §4.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Diag {
    /// 0.
    #[default]
    None,
    /// 1: nothing came for the Detection Time.
    DetectionTimeExpired,
    /// 2.
    EchoFailed,
    /// 3: the neighbor says its session is down.
    NeighborSignaledDown,
    /// 4.
    ForwardingPlaneReset,
    /// 5.
    PathDown,
    /// 6.
    ConcatenatedPathDown,
    /// 7.
    AdministrativelyDown,
    /// 8.
    ReverseConcatenatedPathDown,
    /// 9 to 31, reserved.
    Unknown(u8),
}

impl Diag {
    const fn from_bits(bits: u8) -> Diag {
        match bits & 0x1f {
            0 => Diag::None,
            1 => Diag::DetectionTimeExpired,
            2 => Diag::EchoFailed,
            3 => Diag::NeighborSignaledDown,
            4 => Diag::ForwardingPlaneReset,
            5 => Diag::PathDown,
            6 => Diag::ConcatenatedPathDown,
            7 => Diag::AdministrativelyDown,
            8 => Diag::ReverseConcatenatedPathDown,
            n => Diag::Unknown(n),
        }
    }

    const fn bits(self) -> u8 {
        match self {
            Diag::None => 0,
            Diag::DetectionTimeExpired => 1,
            Diag::EchoFailed => 2,
            Diag::NeighborSignaledDown => 3,
            Diag::ForwardingPlaneReset => 4,
            Diag::PathDown => 5,
            Diag::ConcatenatedPathDown => 6,
            Diag::AdministrativelyDown => 7,
            Diag::ReverseConcatenatedPathDown => 8,
            Diag::Unknown(n) => n & 0x1f,
        }
    }
}

impl fmt::Display for Diag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Diag::None => "none",
            Diag::DetectionTimeExpired => "control detection time expired",
            Diag::EchoFailed => "echo function failed",
            Diag::NeighborSignaledDown => "neighbor signaled session down",
            Diag::ForwardingPlaneReset => "forwarding plane reset",
            Diag::PathDown => "path down",
            Diag::ConcatenatedPathDown => "concatenated path down",
            Diag::AdministrativelyDown => "administratively down",
            Diag::ReverseConcatenatedPathDown => "reverse concatenated path down",
            Diag::Unknown(n) => return write!(f, "unknown ({n})"),
        })
    }
}

/// The flags of a packet (RFC 5880 §4.1), but for the A bit, which goes with
/// the Authentication Section, and the M bit, which is never set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flags(u8);

impl Flags {
    /// `P`: the sender verifies connectivity or a change of a parameter.
    pub const POLL: Flags = Flags(0x20);
    /// `F`: the answer to a packet with [`Flags::POLL`].
    pub const FINAL: Flags = Flags(0x10);
    /// `C`: the sender's BFD does not share fate with its control plane.
    pub const CONTROL_PLANE_INDEPENDENT: Flags = Flags(0x08);
    /// `D`: the sender wants no periodic packets.
    pub const DEMAND: Flags = Flags(0x02);

    /// Whether the flag `other` is among these.
    #[must_use]
    pub const fn has(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }
}

const AUTHENTICATED: u8 = 0x04;
const MULTIPOINT: u8 = 0x01;

/// The Mandatory Section of a packet. The intervals are in microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Why the sender's session changed its state.
    pub diag: Diag,
    /// The state of the sender's session.
    pub state: State,
    /// The flags.
    pub flags: Flags,
    /// Detect Mult.
    pub multiplier: NonZeroU8,
    /// My Discriminator.
    pub my_discr: NonZeroU32,
    /// Your Discriminator; `None` when the sender does not know it yet.
    pub your_discr: Option<NonZeroU32>,
    /// Desired Min TX Interval.
    pub desired_min_tx: u32,
    /// Required Min RX Interval; 0 wants no periodic packets.
    pub required_min_rx: u32,
    /// Required Min Echo RX Interval; 0 takes no Echo packets.
    pub required_min_echo_rx: u32,
}

/// Why a packet is discarded before a session sees it (RFC 5880 §6.8.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Not version 1.
    Version(u8),
    /// The Length field is below the minimum or beyond the payload.
    Length,
    /// Detect Mult is zero.
    ZeroMultiplier,
    /// The Multipoint bit is set.
    Multipoint,
    /// My Discriminator is zero.
    ZeroDiscriminator,
    /// Your Discriminator is zero in a state in which the sender knows it.
    UnknownYourDiscriminator,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DecodeError::Version(v) => return write!(f, "version {v}"),
            DecodeError::Length => "wrong length",
            DecodeError::ZeroMultiplier => "detect multiplier of zero",
            DecodeError::Multipoint => "multipoint bit set",
            DecodeError::ZeroDiscriminator => "discriminator of zero",
            DecodeError::UnknownYourDiscriminator => {
                "your discriminator of zero in state Init or Up"
            }
        })
    }
}

impl std::error::Error for DecodeError {}

fn word(octets: &[u8], at: usize) -> Option<u32> {
    let four: [u8; 4] = octets.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(four))
}

impl Packet {
    /// The packet in the UDP payload `octets`, and its Authentication
    /// Section if the A bit says that there is one. The checks are those of
    /// RFC 5880 §6.8.6, in its order.
    ///
    /// # Errors
    /// Why the packet "MUST be discarded".
    pub fn decode(octets: &[u8]) -> Result<(Packet, Option<&[u8]>), DecodeError> {
        let header = octets.get(..HEADER).ok_or(DecodeError::Length)?;
        let version = header[0] >> 5;
        if version != VERSION {
            return Err(DecodeError::Version(version));
        }
        let authenticated = header[1] & AUTHENTICATED != 0;
        let length = usize::from(header[3]);
        if length < HEADER + if authenticated { 2 } else { 0 } {
            return Err(DecodeError::Length);
        }
        let section = octets.get(HEADER..length).ok_or(DecodeError::Length)?;
        let multiplier = NonZeroU8::new(header[2]).ok_or(DecodeError::ZeroMultiplier)?;
        if header[1] & MULTIPOINT != 0 {
            return Err(DecodeError::Multipoint);
        }
        // invariant: the header has all five words.
        let word = |at| word(header, at).unwrap_or(0);
        let my_discr = NonZeroU32::new(word(4)).ok_or(DecodeError::ZeroDiscriminator)?;
        let your_discr = NonZeroU32::new(word(8));
        let state = State::from_bits(header[1] >> 6);
        if your_discr.is_none() && matches!(state, State::Init | State::Up) {
            return Err(DecodeError::UnknownYourDiscriminator);
        }
        let packet = Packet {
            diag: Diag::from_bits(header[0]),
            state,
            flags: Flags(header[1] & 0x3a),
            multiplier,
            my_discr,
            your_discr,
            desired_min_tx: word(12),
            required_min_rx: word(16),
            required_min_echo_rx: word(20),
        };
        Ok((packet, authenticated.then_some(section)))
    }

    /// The packet with an Authentication Section of `section` octets to
    /// follow; none for 0.
    pub(crate) fn header(&self, section: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + usize::from(section));
        out.push(VERSION << 5 | self.diag.bits());
        let auth = if section > 0 { AUTHENTICATED } else { 0 };
        out.push((self.state as u8) << 6 | self.flags.0 | auth);
        out.push(self.multiplier.get());
        out.push(24 + section);
        for word in [
            self.my_discr.get(),
            self.your_discr.map_or(0, NonZeroU32::get),
            self.desired_min_tx,
            self.required_min_rx,
            self.required_min_echo_rx,
        ] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// The octets of the packet, without authentication.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.header(0)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    /// A packet laid out as in the figure of §4.1: state Up with P, C and
    /// D, "control detection time expired", 3 times 300 ms.
    const UP: [u8; 24] = [
        0x21, 0xea, 3, 24, // Vers 1, Diag 1; Sta 3, P C D; Detect Mult; Length
        0, 0, 0, 7, // My Discriminator
        0, 0, 1, 2, // Your Discriminator
        0, 4, 0x93, 0xe0, // 300000
        0, 1, 0x86, 0xa0, // 100000
        0, 0, 0xc3, 0x50, // 50000
    ];

    pub(crate) fn packet() -> impl Strategy<Value = Packet> {
        (
            0u8..32,
            0u8..4,
            any::<u8>(),
            (any::<NonZeroU8>(), any::<NonZeroU32>()),
            any::<NonZeroU32>(),
            any::<[u32; 3]>(),
        )
            .prop_map(
                |(diag, state, flags, (multiplier, mine), yours, w)| Packet {
                    diag: Diag::from_bits(diag),
                    state: State::from_bits(state),
                    flags: Flags(flags & 0x3a),
                    multiplier,
                    my_discr: mine,
                    your_discr: Some(yours),
                    desired_min_tx: w[0],
                    required_min_rx: w[1],
                    required_min_echo_rx: w[2],
                },
            )
    }

    #[test]
    fn a_packet_is_laid_out_as_in_the_figure() {
        let (p, section) = Packet::decode(&UP).unwrap();
        assert_eq!(section, None);
        assert_eq!(
            p,
            Packet {
                diag: Diag::DetectionTimeExpired,
                state: State::Up,
                flags: Flags(0x2a),
                multiplier: NonZeroU8::new(3).unwrap(),
                my_discr: NonZeroU32::new(7).unwrap(),
                your_discr: NonZeroU32::new(258),
                desired_min_tx: 300_000,
                required_min_rx: 100_000,
                required_min_echo_rx: 50_000,
            }
        );
        assert!(p.flags.has(Flags::POLL) && p.flags.has(Flags::DEMAND));
        assert!(p.flags.has(Flags::CONTROL_PLANE_INDEPENDENT) && !p.flags.has(Flags::FINAL));
        assert_eq!(p.encode(), UP);
    }

    /// RFC 5880 §6.8.6, up to the choice of a session.
    #[test]
    fn what_must_be_discarded_is() {
        let with = |change: &dyn Fn(&mut Vec<u8>)| {
            let mut b = UP.to_vec();
            change(&mut b);
            Packet::decode(&b).map(|_| ())
        };
        assert_eq!(with(&|b| b[0] = 0x41), Err(DecodeError::Version(2)));
        assert_eq!(with(&|b| b[0] = 0x01), Err(DecodeError::Version(0)));
        assert_eq!(with(&|b| b[3] = 23), Err(DecodeError::Length));
        assert_eq!(with(&|b| b.truncate(23)), Err(DecodeError::Length));
        assert_eq!(with(&Vec::clear), Err(DecodeError::Length));
        assert_eq!(with(&|b| b[3] = 25), Err(DecodeError::Length));
        // With the A bit there is a section of 2 octets at least.
        assert_eq!(with(&|b| b[1] |= 4), Err(DecodeError::Length));
        assert_eq!(
            with(&|b| {
                b[1] |= 4;
                b[3] = 26;
            }),
            Err(DecodeError::Length)
        );
        assert_eq!(with(&|b| b[2] = 0), Err(DecodeError::ZeroMultiplier));
        assert_eq!(with(&|b| b[1] |= 1), Err(DecodeError::Multipoint));
        assert_eq!(with(&|b| b[7] = 0), Err(DecodeError::ZeroDiscriminator));
        let no_your = |sta: u8| {
            with(&|b| {
                b[1] = sta << 6;
                b[8..12].fill(0);
            })
        };
        assert_eq!(no_your(3), Err(DecodeError::UnknownYourDiscriminator));
        assert_eq!(no_your(2), Err(DecodeError::UnknownYourDiscriminator));
        assert_eq!(no_your(1), Ok(()));
        assert_eq!(no_your(0), Ok(()));
        // What follows the Length is not the packet's.
        assert_eq!(with(&|b| b.push(9)), Ok(()));
    }

    #[test]
    fn the_authentication_section_ends_with_the_length() {
        let mut b = UP.to_vec();
        b[1] |= 4;
        b[3] = 27;
        b.extend_from_slice(&[1, 3, 9, 8]);
        assert_eq!(Packet::decode(&b).unwrap().1, Some(&[1, 3, 9][..]));
    }

    proptest! {
        #![proptest_config(crate::proptest_config(256))]

        #[test]
        fn decode_undoes_encode(p in packet()) {
            let octets = p.encode();
            prop_assert_eq!(Packet::decode(&octets), Ok((p, None)));
        }

        #[test]
        fn what_decodes_encodes_the_same(b in proptest::collection::vec(any::<u8>(), 24)) {
            if let Ok((p, None)) = Packet::decode(&b) {
                prop_assert_eq!(p.encode(), b);
            }
        }
    }
}
