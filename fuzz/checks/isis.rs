//! What arrives on a link must never make an IS-IS process panic, whatever kind of link it
//! is and whatever state the process is in. Every PDU that it sends in answer can be read
//! and is no larger than the link takes, every LSP among them has a good checksum, and it
//! always has something to do next, at the latest the next hello.
//!
//! The input is an octet that says what kind of link it is, of which levels the process is,
//! and whether IPv6 has a topology of its own, and then steps: an octet for how much time
//! passes (times 100 ms), one for the kind of PDU, one with the length, and as much of it.
//! Kind 0 is a whole PDU; 15 to 27 are what follows the first eight octets of the PDU of
//! that number, whose length is filled in, and the checksum of an LSP. Any other kind is a
//! hello that makes the neighbor adjacent, whatever is in the step.
//!
//! Shared by the fuzz target of this name and by the test that replays `fuzz/seeds`
//! (AGENTS.md §5).

use std::time::{Duration, Instant};

use bgpfc_igp::checksum;
use bgpfc_isis::auth::Auth;
use bgpfc_isis::pdu::{Frame, Kind as Pdu};
use bgpfc_isis::{
    CircuitConfig, Config, External, Families, Isis, Kind, Leak, Levels, Mac, Output, SystemId,
};

const US: SystemId = SystemId([0, 0, 0, 0, 0, 1]);
const NEIGHBOR: [u8; 6] = [0, 0, 0, 0, 0, 2];
const OUR_MAC: Mac = Mac([2, 0, 0, 0, 0, 1]);
const THEIR_MAC: Mac = Mac([2, 0, 0, 0, 0, 2]);
const MTU: u16 = 1497;

fn circuit(index: u32, kind: Kind) -> CircuitConfig {
    let v4 = std::net::Ipv4Addr::from(0xc000_0201 + (index << 8));
    CircuitConfig {
        index,
        name: String::new(),
        kind,
        levels: Levels::BOTH,
        metric: 10,
        hello: 3,
        multiplier: 10,
        priority: 64,
        auth: Auth::None,
        mtu: MTU,
        mac: OUR_MAC,
        v4: vec![(v4, 24)],
        v6: vec![("2001:db8::1".parse().expect("an address"), 64)],
        link_local: Some("fe80::1".parse().expect("an address")),
    }
}

/// Look at what the process put out.
fn watch(out: &mut Vec<Output>) {
    for o in out.drain(..) {
        if let Output::Send { packet, .. } = o {
            assert!(packet.len() <= MTU.into(), "{} octets", packet.len());
            let frame = Frame::read(&packet).expect("a PDU");
            assert!(!matches!(frame.kind, Pdu::Lsp(_)) || frame.is_intact());
        }
    }
}

/// Octets of the header of the PDU of a number.
fn header(kind: u8) -> u8 {
    match kind {
        17 => 20,
        24 | 25 => 33,
        26 | 27 => 17,
        _ => 27,
    }
}

/// The PDU that a step stands for.
fn pdu(lan: bool, two: bool, kind: u8, step: &[u8]) -> Vec<u8> {
    if kind == 0 {
        return step.to_vec();
    }
    let hello = !(15..=27).contains(&kind);
    let kind = match kind {
        k if !hello => k,
        _ if !lan => 17,
        _ => 15 + u8::from(two),
    };
    let mut out = vec![0x83, header(kind), 1, 0, kind, 1, 0, 0];
    if hello {
        // Of both levels, for 30 s; the length is filled in below.
        out.push(3);
        out.extend(NEIGHBOR);
        out.extend([0, 30, 0, 0]);
        if lan {
            out.push(65);
            out.extend(NEIGHBOR);
        }
        out.push(9);
        out.extend([1, 2, 1, 0x49]);
        out.extend([132, 4, 192, 0, 3, 2]);
        out.extend([
            232, 16, 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ]);
        out.extend([229, 4, 0, 0, 0, 2]);
        out.extend([6, 6]);
        out.extend(OUR_MAC.0);
        // Up, on our circuit 1.
        out.extend([240, 15, 0, 0, 0, 0, 9]);
        out.extend(US.0);
        out.extend([0, 0, 0, 1]);
    } else {
        out.extend(step);
    }
    out.resize(out.len().max(header(kind).into()), 0);
    let at = if matches!(kind, 15..=17) { 17 } else { 8 };
    let len = u16::try_from(out.len()).expect("at most 263 octets");
    out[at..at + 2].copy_from_slice(&len.to_be_bytes());
    if matches!(kind, 18 | 20) {
        out[24..26].fill(0);
        let sum = checksum::of(&out[12..], 12);
        out[24..26].copy_from_slice(&sum.to_be_bytes());
    }
    out
}

pub(crate) fn check(data: &[u8]) {
    let Some((which, mut rest)) = data.split_first() else {
        return;
    };
    let kind = if which & 1 == 0 {
        Kind::PointToPoint
    } else {
        Kind::Broadcast
    };
    let config = Config {
        system: US,
        areas: vec!["49".parse().expect("an area")],
        levels: match which >> 1 & 3 {
            0 => Levels::ONE,
            1 => Levels::TWO,
            _ => Levels::BOTH,
        },
        families: Families { v4: true, v6: true },
        multi_topology: which & 8 != 0,
        hostname: "us".to_owned(),
        router_id: None,
        auth: [Auth::None, Auth::None],
        leak: Leak::All,
        max_paths: 4,
        overload: false,
    };
    let two = config.levels == Levels::TWO;
    let mut now = Instant::now();
    let mut isis = Isis::new(config, now, 7);
    let mut out = Vec::new();
    isis.circuit_up(circuit(1, kind), now, &mut out);
    isis.circuit_up(circuit(2, Kind::Passive), now, &mut out);
    let prefix = "203.0.113.0/24".parse().expect("a prefix");
    isis.set_external(prefix, Some(External { metric: 5, tag: 7 }), now);
    watch(&mut out);
    while let [time, step_kind, len, more @ ..] = rest {
        let (step, after) = more.split_at(usize::from(*len).min(more.len()));
        rest = after;
        let end = now + Duration::from_millis(100) * u32::from(*time);
        while let Some(at) = isis.deadline().filter(|at| *at <= end) {
            now = now.max(at);
            isis.tick(now, &mut out);
            watch(&mut out);
        }
        now = end;
        let packet = pdu(kind == Kind::Broadcast, two, *step_kind, step);
        isis.receive(1, THEIR_MAC, &packet, now, &mut out);
        watch(&mut out);
        let next = isis.deadline().expect("a hello to come");
        assert!(next <= now + Duration::from_secs(3));
        // What it shows of itself can be shown.
        assert_eq!(isis.table().iter().count(), isis.table().len());
        let _ = isis
            .database(now)
            .map(|(_, h, tlvs)| h.entry.id.to_string().len() + tlvs.areas().len())
            .sum::<usize>();
    }
}
