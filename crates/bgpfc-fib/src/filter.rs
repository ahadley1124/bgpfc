//! Flow specifications as nftables rules (RFC 8955 §4.2, §5.1, §7).
//!
//! All of them are in tables of our own, one for each IP version, which are
//! written anew, whole, in one transaction, and nothing else is ever touched.
//! The chain that packets come through has a rule for each flow specification,
//! in their order. Where a component has several ways to match, each is a rule
//! in a chain of its own that goes on to the next such component, and the last
//! chain has the actions.
//!
//! The sessions with our neighbors are asked about first, and what belongs to
//! one is let through, so that no rule of a neighbor's can cut us off from
//! those that could take it back.

#[cfg(not(miri))]
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;

use bgpfc_wire::flow::{self, Action, Component, Field, Pattern, Term};

#[cfg(not(miri))]
use crate::FibError;
#[cfg(not(miri))]
use crate::netlink;
use crate::nft::{Base, Batch, Expr, Op, Verdict};
#[cfg(not(miri))]
use crate::nft::{Count, dump_rules, parse_counter};

/// A flow specification to enforce.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Rule {
    /// Whether it is about IPv6 packets.
    pub v6: bool,
    /// Its octets.
    pub octets: Arc<[u8]>,
    /// What to do.
    pub actions: Vec<Action>,
}

/// Why a rule is not enforced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// It has an action there is nothing for.
    Action(Action),
    /// No packet matches it.
    Nothing,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Action(a) => write!(f, "no way to {a}"),
            Refusal::Nothing => f.write_str("matches nothing"),
        }
    }
}

/// One way for a component to match: expressions that all have to hold.
type Way = Vec<Expr>;

const TCP: u64 = 6;
const UDP: u64 = 17;

fn load(base: Base, offset: u8, len: u8) -> Expr {
    Expr::Payload { base, offset, len }
}

/// The last `len` octets of `v`.
fn low(v: u64, len: usize) -> Vec<u8> {
    v.to_be_bytes()[8 - len..].to_vec()
}

fn mask(mask: Vec<u8>) -> Expr {
    let xor = vec![0; mask.len()];
    Expr::Mask { mask, xor }
}

/// The values up to `max` that match `terms`, as ranges.
fn ranges(terms: &[Term], max: u64) -> Vec<RangeInclusive<u64>> {
    // What matches changes at the values alone.
    let mut starts = vec![0];
    for t in terms {
        starts.extend([t.value, t.value.saturating_add(1)]);
    }
    starts.retain(|s| *s <= max);
    starts.sort_unstable();
    starts.dedup();
    let mut all: Vec<RangeInclusive<u64>> = Vec::new();
    for (i, start) in starts.iter().enumerate() {
        if !flow::matches(terms, *start) {
            continue;
        }
        let end = starts.get(i + 1).map_or(max, |next| next - 1);
        match all.last_mut() {
            Some(last) if last.end() + 1 == *start => *last = *last.start()..=end,
            _ => all.push(*start..=end),
        }
    }
    all
}

/// The ways for what `read` loads, `len` octets shifted by `shift` bits, to be
/// in one of `ranges` of values up to `max`; none at all where any value is.
fn within(
    read: &[Expr],
    ranges: &[RangeInclusive<u64>],
    (max, len, shift): (u64, usize, u32),
) -> Option<Vec<Way>> {
    if ranges == [RangeInclusive::new(0, max)] {
        return None;
    }
    let ways = ranges.iter().map(|r| {
        let (from, to) = (r.start() << shift, r.end() << shift);
        let mut way = read.to_vec();
        if from == to {
            way.push(Expr::Is(Op::Eq, low(from, len)));
            return way;
        }
        if *r.start() > 0 {
            way.push(Expr::Is(Op::Ge, low(from, len)));
        }
        if *r.end() < max {
            way.push(Expr::Is(Op::Le, low(to, len)));
        }
        way
    });
    Some(ways.collect())
}

/// The same for what is in the header of the upper-layer protocol, which has to
/// be there even if any value will do.
fn header(read: Expr, ranges: &[RangeInclusive<u64>], (max, len): (u64, usize)) -> Vec<Way> {
    let read = [read];
    within(&read, ranges, (max, len, 0)).unwrap_or_else(|| vec![read.to_vec()])
}

/// The way for an address to match `p`: none for one that all do.
fn address(p: &Pattern, source: bool) -> Option<Vec<Way>> {
    if p.len == 0 {
        return None;
    }
    let bits = |from: u8, to: u8| -> u128 {
        let up_to = |n: u8| u128::MAX.checked_shr(n.into()).unwrap_or(0);
        up_to(from) & !up_to(to)
    };
    let (offset, len, addr, wanted) = match p.addr {
        IpAddr::V4(a) => {
            let wanted = bits(96 + p.offset, 96 + p.len).to_be_bytes()[12..].to_vec();
            (12, 4, a.octets().to_vec(), wanted)
        }
        IpAddr::V6(a) => {
            let wanted = bits(p.offset, p.len).to_be_bytes().to_vec();
            (8, 16, a.octets().to_vec(), wanted)
        }
    };
    let offset = if source { offset } else { offset + len };
    let mut way = vec![load(Base::Network, offset, len)];
    if wanted.iter().any(|b| *b != 0xff) {
        way.push(mask(wanted));
    }
    way.push(Expr::Is(Op::Eq, addr));
    Some(vec![way])
}

/// The ways for the bits of a header to match terms of bitmask operators: each
/// run of terms joined by AND is one.
fn flags(read: &[Expr], terms: &[Term], len: usize) -> Vec<Way> {
    let mut ways: Vec<Way> = Vec::new();
    for t in terms {
        let flow::Test::Bits { all, not } = t.test else {
            continue;
        };
        if !t.and || ways.is_empty() {
            ways.push(Vec::new());
        }
        let Some(way) = ways.last_mut() else { continue };
        way.extend_from_slice(read);
        way.push(mask(low(t.value, len)));
        // All of the bits, or any.
        way.push(match (all, not) {
            (true, false) => Expr::Is(Op::Eq, low(t.value, len)),
            (true, true) => Expr::Is(Op::Ne, low(t.value, len)),
            (false, false) => Expr::Is(Op::Ne, low(0, len)),
            (false, true) => Expr::Is(Op::Eq, low(0, len)),
        });
    }
    ways
}

/// What a packet is, of several fragments or not.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Piece {
    Whole,
    First,
    Middle,
    Last,
}

impl Piece {
    const ALL: [Piece; 4] = [Piece::Whole, Piece::First, Piece::Middle, Piece::Last];

    /// The bits of RFC 8955 §4.2.2.12.
    const fn bits(self) -> u64 {
        match self {
            Piece::Whole => 0,
            Piece::First => flow::FIRST_FRAGMENT,
            Piece::Middle => flow::IS_FRAGMENT,
            Piece::Last => flow::IS_FRAGMENT | flow::LAST_FRAGMENT,
        }
    }

    /// Whether its offset is zero, and whether more follow.
    const fn place(self) -> (bool, bool) {
        match self {
            Piece::Whole => (true, false),
            Piece::First => (true, true),
            Piece::Middle => (false, true),
            Piece::Last => (false, false),
        }
    }
}

/// The ways for a packet to be one of the fragments that match.
fn fragments(terms: &[Term], v6: bool) -> Option<Vec<Way>> {
    let test = |set: bool| if set { Op::Ne } else { Op::Eq };
    let mut ways = Vec::new();
    let mut whole = true;
    for piece in Piece::ALL {
        let (at_start, more) = piece.place();
        let offset = test(!at_start);
        if v6 {
            // RFC 8200 §4.5: the offset in 13 bits, two reserved, and the M flag.
            if !flow::matches(terms, piece.bits()) {
                whole = false;
                continue;
            }
            let read = |present| Expr::Fragment {
                offset: if present { 0 } else { 2 },
                len: if present { 1 } else { 2 },
                present,
            };
            ways.push(if piece == Piece::Whole {
                vec![read(true), Expr::Is(Op::Eq, vec![0])]
            } else {
                vec![
                    read(false),
                    mask(low(0xfff8, 2)),
                    Expr::Is(offset, low(0, 2)),
                    read(false),
                    mask(low(1, 2)),
                    Expr::Is(test(more), low(0, 2)),
                ]
            });
            continue;
        }
        let with = [false, true].map(|df| {
            let bit = if df { flow::DF } else { 0 };
            flow::matches(terms, piece.bits() | bit)
        });
        whole &= with == [true, true];
        for (df, _) in [false, true].iter().zip(with).filter(|(_, on)| *on) {
            // RFC 791 §3.1: DF, MF and the offset in 13 bits.
            let read = load(Base::Network, 6, 2);
            let mut way = vec![
                read.clone(),
                mask(low(0x1fff, 2)),
                Expr::Is(offset, low(0, 2)),
                read.clone(),
                mask(low(0x2000, 2)),
                Expr::Is(test(more), low(0, 2)),
            ];
            if with != [true, true] {
                way.extend([read, mask(low(0x4000, 2)), Expr::Is(test(*df), low(0, 2))]);
            } else if *df {
                // Once is enough where it makes no difference.
                continue;
            }
            ways.push(way);
        }
    }
    (!whole).then_some(ways)
}

/// The protocols that match: those of the component, if there is one, of which
/// other components leave only some (§4.2.2.4 to §4.2.2.9).
fn protocols(all: &[Component], v6: bool) -> Vec<RangeInclusive<u64>> {
    let one = |v| RangeInclusive::new(v, v);
    let mut left = vec![RangeInclusive::new(0, 255)];
    let mut only = |some: Vec<RangeInclusive<u64>>| {
        left = (left.iter())
            .flat_map(|a| (some.iter()).map(|b| *a.start().max(b.start())..=*a.end().min(b.end())))
            .filter(|r| !r.is_empty())
            .collect();
    };
    for c in all {
        match c {
            Component::Field(Field::Protocol, terms) => only(ranges(terms, 255)),
            Component::Field(Field::Port | Field::DestinationPort | Field::SourcePort, _) => {
                only(vec![one(TCP), one(UDP)]);
            }
            Component::Field(Field::TcpFlags, _) => only(vec![one(TCP)]),
            Component::Field(Field::IcmpType | Field::IcmpCode, _) => {
                let icmp = if v6 { 58 } else { 1 };
                only(vec![one(icmp)]);
            }
            _ => {}
        }
    }
    left
}

/// What has to hold for a packet to match a rule: of each, one way. No rule to
/// match everything has any.
fn conditions(all: &[Component], v6: bool) -> Vec<Vec<Way>> {
    let network = |offset, len| load(Base::Network, offset, len);
    let port = |offset, terms: &[Term]| {
        let read = load(Base::Transport, offset, 2);
        header(read, &ranges(terms, 0xffff), (0xffff, 2))
    };
    let u16s = (0xffff, 2, 0);
    let mut out: Vec<Option<Vec<Way>>> = Vec::new();
    let mut protocol = Some(protocols(all, v6)).filter(|p| *p != [RangeInclusive::new(0, 255)]);
    for c in all {
        // The protocol before what is in its header.
        if let Component::Field(..) = c
            && let Some(protocols) = protocol.take()
        {
            out.push(within(&[Expr::Protocol], &protocols, (255, 1, 0)));
        }
        let (field, terms) = match c {
            Component::Destination(p) => {
                out.push(address(p, false));
                continue;
            }
            Component::Source(p) => {
                out.push(address(p, true));
                continue;
            }
            Component::Field(field, terms) => (*field, terms),
        };
        out.push(match field {
            Field::Protocol => None,
            Field::SourcePort => Some(port(0, terms)),
            Field::DestinationPort => Some(port(2, terms)),
            Field::Port => Some([port(0, terms), port(2, terms)].concat()),
            Field::IcmpType | Field::IcmpCode => {
                let offset = u8::from(field == Field::IcmpCode);
                let read = load(Base::Transport, offset, 1);
                Some(header(read, &ranges(terms, 0xff), (0xff, 1)))
            }
            Field::TcpFlags => Some(flags(&[load(Base::Transport, 12, 2)], terms, 2)),
            // The Total Length, or the Payload Length, which leaves out the
            // header of 40 octets.
            Field::Length if v6 => {
                let ranges = ranges(terms, 0xffff + 40);
                let less: Vec<_> = (ranges.iter())
                    .filter(|r| *r.end() >= 40)
                    .map(|r| r.start().saturating_sub(40)..=r.end() - 40)
                    .collect();
                within(&[network(4, 2)], &less, u16s)
            }
            Field::Length => within(&[network(2, 2)], &ranges(terms, 0xffff), u16s),
            Field::Dscp if v6 => {
                let read = [network(0, 2), mask(low(0x0fc0, 2))];
                within(&read, &ranges(terms, 0x3f), (0x3f, 2, 6))
            }
            Field::Dscp => {
                let read = [network(1, 1), mask(low(0xfc, 1))];
                within(&read, &ranges(terms, 0x3f), (0x3f, 1, 2))
            }
            Field::Fragment => fragments(terms, v6),
            Field::FlowLabel => {
                let read = [network(0, 4), mask(low(0xf_ffff, 4))];
                within(&read, &ranges(terms, 0xf_ffff), (0xf_ffff, 4, 0))
            }
        });
    }
    out.into_iter().flatten().collect()
}

/// The rules that carry out `actions`; `None` if there is no way to.
///
/// Where two contradict each other (§7.7), the lowest rate holds, and of two
/// marks the last. Samples (`S`) are not taken.
fn actions(all: &[Action], v6: bool) -> Result<Vec<Vec<Expr>>, Refusal> {
    let mut out = vec![vec![Expr::Counter]];
    let mut go_on = false;
    for a in all {
        match *a {
            Action::RateBytes(0) | Action::RatePackets(0) => {
                out.push(vec![Expr::Verdict(Verdict::Drop)]);
                return Ok(out);
            }
            // Past what the kernel can count with, nothing is over the rate.
            Action::RateBytes(n) | Action::RatePackets(n) if n > MOST => {}
            Action::RateBytes(rate) | Action::RatePackets(rate) => {
                let octets = matches!(a, Action::RateBytes(_));
                out.push(vec![
                    Expr::Over { rate, octets },
                    Expr::Verdict(Verdict::Drop),
                ]);
            }
            Action::Flags { go_on: on, .. } => go_on = on,
            Action::Mark(dscp) => {
                // The version, the traffic class and, of IPv6, four bits of the
                // flow label.
                let (kept, shift) = if v6 { (0xf03f, 6) } else { (0xff03, 2) };
                out.push(vec![
                    load(Base::Network, 0, 2),
                    Expr::Mask {
                        mask: low(kept, 2),
                        xor: low(u64::from(dscp) << shift, 2),
                    },
                    Expr::Write {
                        offset: 0,
                        len: 2,
                        checksum: !v6,
                    },
                ]);
            }
            Action::ToVrf(_) | Action::ToAddress { .. } => return Err(Refusal::Action(*a)),
        }
    }
    // §7.3: without the bit "the evaluation of the traffic filters stops".
    if !go_on {
        out.push(vec![Expr::Verdict(Verdict::Accept)]);
    }
    Ok(out)
}

/// Ten gigaoctets a second: with more the kernel's arithmetic overflows.
const MOST: u64 = 10_000_000_000;

/// The chain that packets come through, and the set of our neighbors.
const ENTRY: &str = "prerouting";
const NEIGHBORS: &str = "neighbors";

/// The chain of the `n`th rule, or of its component `k`.
fn chain_name(n: usize, k: usize) -> String {
    if k == 0 {
        format!("rule{n}")
    } else {
        format!("rule{n}.{k}")
    }
}

/// `ARPHRD_LOOPBACK` (`<linux/if_arp.h>`).
const LOOPBACK: u16 = 772;

/// Let through what comes from this host itself and what is of a session with
/// one of `neighbors`: BGP (RFC 4271 §8), and BFD over one hop (RFC 5881 §4),
/// its Echo packets, and over several (RFC 5883 §5).
fn exempt(batch: &mut Batch, v6: bool, neighbors: &[IpAddr]) {
    let accept = || Expr::Verdict(Verdict::Accept);
    let loopback = LOOPBACK.to_ne_bytes().to_vec();
    batch.rule(
        v6,
        ENTRY,
        &[Expr::InterfaceType, Expr::Is(Op::Eq, loopback), accept()],
    );
    let ours: Vec<IpAddr> = (neighbors.iter().copied())
        .filter(|a| a.is_ipv6() == v6)
        .collect();
    if ours.is_empty() {
        return;
    }
    batch.addresses(v6, NEIGHBORS, &ours);
    let (offset, len) = if v6 { (8, 16) } else { (12, 4) };
    for (protocol, at, port) in [
        (TCP, 0, 179),
        (TCP, 2, 179),
        (UDP, 2, 3784),
        (UDP, 2, 3785),
        (UDP, 2, 4784),
    ] {
        batch.rule(
            v6,
            ENTRY,
            &[
                Expr::Protocol,
                Expr::Is(Op::Eq, low(protocol, 1)),
                load(Base::Transport, at, 2),
                Expr::Is(Op::Eq, low(port, 2)),
                load(Base::Network, offset, len),
                Expr::In(NEIGHBORS),
                accept(),
            ],
        );
    }
}

/// The rules of one flow specification, each with its chain, the entry left out
/// of the names: what the entry chain gets first.
fn compile(n: usize, rule: &Rule) -> Result<Vec<(String, Vec<Expr>)>, Refusal> {
    let all = flow::components(&rule.octets, rule.v6).ok_or(Refusal::Nothing)?;
    if !flow::can_match(&all, rule.v6) {
        return Err(Refusal::Nothing);
    }
    let last = actions(&rule.actions, rule.v6)?;
    let (single, several): (Vec<_>, Vec<_>) =
        (conditions(&all, rule.v6).into_iter()).partition(|ways| ways.len() == 1);
    if several.iter().any(Vec::is_empty) {
        return Err(Refusal::Nothing);
    }
    let mut entry: Vec<Expr> = single.into_iter().flatten().flatten().collect();
    entry.push(Expr::Verdict(Verdict::Jump(chain_name(n, 0))));
    let mut out = vec![(ENTRY.to_owned(), entry)];
    for (k, ways) in several.iter().enumerate() {
        for way in ways {
            let next = Expr::Verdict(Verdict::Goto(chain_name(n, k + 1)));
            let exprs = way.iter().cloned().chain([next]).collect();
            out.push((chain_name(n, k), exprs));
        }
    }
    out.extend(last.into_iter().map(|e| (chain_name(n, several.len()), e)));
    Ok(out)
}

/// Write all of `rules`, which are in their order, for one IP version. The
/// refused ones are left out.
fn table(batch: &mut Batch, v6: bool, rules: &[Rule], neighbors: &[IpAddr]) {
    batch.fresh_table(v6);
    let compiled: Vec<_> = (rules.iter().enumerate())
        .filter(|(_, r)| r.v6 == v6)
        .filter_map(|(n, r)| compile(n, r).ok())
        .collect();
    batch.chain(v6, ENTRY, true);
    exempt(batch, v6, neighbors);
    for rules in compiled {
        // A chain has to be there before a rule can go to it.
        let mut last = ENTRY;
        for (chain, _) in &rules {
            if chain != last {
                batch.chain(v6, chain, false);
                last = chain;
            }
        }
        for (chain, exprs) in &rules {
            batch.rule(v6, chain, exprs);
        }
    }
}

/// Why `rule` cannot be enforced, if it cannot.
#[must_use]
pub fn refusal(rule: &Rule) -> Option<Refusal> {
    compile(0, rule).err()
}

/// Put `rules` in the order in which packets are matched with them (§5.1).
pub fn order(rules: &mut [Rule]) {
    rules.sort_by(|a, b| {
        (a.v6.cmp(&b.v6)).then_with(|| flow::precedence(&a.octets, &b.octets, a.v6))
    });
}

/// The kernel's tables of flow specifications.
#[cfg(not(miri))]
#[derive(Debug)]
pub struct Filter {
    socket: bgpfc_sys::NetlinkSocket,
    seq: u32,
    /// What is in force, in order.
    rules: Vec<Rule>,
    /// What rules counted before the tables were last written, which starts
    /// their counters anew.
    counted: BTreeMap<(bool, Arc<[u8]>), Count>,
}

#[cfg(not(miri))]
impl Filter {
    /// Open the socket and remove what an earlier run left.
    ///
    /// # Errors
    /// [`FibError`] if the kernel has no nftables or does not let us use it.
    pub fn open() -> Result<Filter, FibError> {
        let socket = bgpfc_sys::NetlinkSocket::open_netfilter()?;
        let mut filter = Filter {
            socket,
            seq: 1,
            rules: Vec::new(),
            counted: BTreeMap::new(),
        };
        filter.clear()?;
        Ok(filter)
    }

    /// Have `rules`, in their order, in force and no others, all at once. What
    /// is of a session with one of `neighbors` is let through. Those with a
    /// [`refusal`] are left out.
    ///
    /// # Errors
    /// [`FibError`], and then what was in force still is.
    pub fn set(&mut self, rules: Vec<Rule>, neighbors: &[IpAddr]) -> Result<(), FibError> {
        // What was counted so far is lost with the old rules otherwise.
        let mut counted: BTreeMap<_, _> = (self.counters()?.into_iter())
            .map(|(r, count)| ((r.v6, r.octets), count))
            .collect();
        let mut batch = Batch::begin(self.seq);
        for v6 in [false, true] {
            if rules.iter().any(|r| r.v6 == v6) {
                table(&mut batch, v6, &rules, neighbors);
            } else {
                batch.remove_table(v6);
            }
        }
        self.commit(batch)?;
        counted
            .retain(|(v6, octets), _| (rules.iter()).any(|r| r.v6 == *v6 && r.octets == *octets));
        self.counted = counted;
        self.rules = rules;
        Ok(())
    }

    /// Have none in force, and no table.
    ///
    /// # Errors
    /// As [`Filter::set`].
    pub fn clear(&mut self) -> Result<(), FibError> {
        let mut batch = Batch::begin(self.seq);
        batch.remove_table(false);
        batch.remove_table(true);
        self.commit(batch)?;
        self.rules.clear();
        self.counted.clear();
        Ok(())
    }

    /// The rules in force, in order, and how much matched each.
    ///
    /// # Errors
    /// [`FibError`] if the kernel does not say.
    pub fn counters(&mut self) -> Result<Vec<(Rule, Count)>, FibError> {
        let mut now: BTreeMap<String, Count> = BTreeMap::new();
        for v6 in [false, true] {
            if !self.rules.iter().any(|r| r.v6 == v6) {
                continue;
            }
            let seq = self.seq;
            self.seq = seq.wrapping_add(1);
            self.socket.send(&dump_rules(v6, seq))?;
            self.replies(|m| {
                if m.header.seq != seq {
                    return Ok(false);
                }
                now.extend(parse_counter(m.header.ty, m.payload)?);
                Ok(m.header.ty == netlink::NLMSG_DONE)
            })?;
        }
        Ok((self.rules.iter().enumerate())
            .map(|(n, rule)| {
                // The counter is in the chain of the actions, the last one.
                let mut count = Count::default();
                let own = (0..).map(|k| now.get(&chain_name(n, k)));
                for c in own.take(16).flatten() {
                    count = *c;
                }
                if let Some(before) = self.counted.get(&(rule.v6, Arc::clone(&rule.octets))) {
                    count.packets += before.packets;
                    count.octets += before.octets;
                }
                (rule.clone(), count)
            })
            .collect())
    }

    fn commit(&mut self, batch: Batch) -> Result<(), FibError> {
        let (octets, last, next) = batch.end();
        self.seq = next;
        self.socket.set_send_buffer(octets.len())?;
        self.socket.send(&octets)?;
        self.replies(|m| Ok(m.header.seq == last && m.header.ty == netlink::NLMSG_ERROR))
    }

    /// Read what the kernel answers until `done` says that it is all. An error
    /// in it is one.
    fn replies(
        &self,
        mut done: impl FnMut(&netlink::Message<'_>) -> Result<bool, FibError>,
    ) -> Result<(), FibError> {
        let mut buf = vec![0; 1 << 16];
        loop {
            let n = self.socket.recv(&mut buf)?;
            for m in netlink::parse(&buf[..n])? {
                if m.header.ty == netlink::NLMSG_ERROR {
                    let errno = netlink::parse_error(m.payload)?;
                    if errno != 0 {
                        return Err(FibError::Kernel(-errno));
                    }
                }
                if done(&m)? {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
