//! What the compiled rules make of packets, by running them as the kernel
//! would, against what RFC 8955 says of the packet and the rule.

use proptest::prelude::*;

use super::*;

/// What a rule can ask about. The headers are made from it.
#[derive(Clone, Debug)]
struct Packet {
    v6: bool,
    source: u8,
    destination: u8,
    protocol: u8,
    ports: (u16, u16),
    icmp: (u8, u8),
    flags: u16,
    length: u16,
    dscp: u8,
    label: u32,
    df: bool,
    piece: usize,
}

impl Packet {
    fn address(&self, last: u8) -> Vec<u8> {
        if self.v6 {
            let mut a = vec![0; 16];
            a[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
            a[15] = last;
            a
        } else {
            vec![192, 0, 2, last]
        }
    }

    fn piece(&self) -> Piece {
        Piece::ALL[self.piece % 4]
    }

    /// The IP header.
    fn network(&self) -> Vec<u8> {
        let (at_start, more) = self.piece().place();
        let mut h = Vec::new();
        if self.v6 {
            let first = 6u32 << 28 | u32::from(self.dscp) << 22 | self.label;
            h.extend(first.to_be_bytes());
            h.extend((self.length - 40).to_be_bytes());
            h.extend([0, 64]);
        } else {
            h.extend([0x45, self.dscp << 2 | 1]);
            h.extend(self.length.to_be_bytes());
            h.extend([0, 1]);
            let place =
                u16::from(self.df) << 14 | u16::from(more) << 13 | if at_start { 0 } else { 185 };
            h.extend(place.to_be_bytes());
            h.extend([64, self.protocol, 0, 0]);
        }
        h.extend(self.address(self.source));
        h.extend(self.address(self.destination));
        h
    }

    fn transport(&self) -> Option<Vec<u8>> {
        if !self.piece().place().0 {
            return None;
        }
        let mut h = Vec::new();
        match self.protocol {
            6 | 17 => {
                h.extend(self.ports.0.to_be_bytes());
                h.extend(self.ports.1.to_be_bytes());
                h.extend([0; 8]);
                h.extend((0x5000 | self.flags).to_be_bytes());
            }
            _ => h.extend([self.icmp.0, self.icmp.1, 0, 0]),
        }
        Some(h)
    }

    fn fragment_header(&self) -> Option<Vec<u8>> {
        let (at_start, more) = self.piece().place();
        if self.piece() == Piece::Whole {
            return None;
        }
        let place = u16::from(more) | if at_start { 0 } else { 185 << 3 };
        Some([&[self.protocol, 0][..], &place.to_be_bytes(), &[0; 4]].concat())
    }

    /// Whether `c` matches, by the RFCs' words.
    fn matches(&self, c: &Component) -> bool {
        let first = self.piece().place().0;
        let icmp = if self.v6 { 58 } else { 1 };
        let (field, terms) = match c {
            Component::Destination(p) => return self.at(p, self.destination),
            Component::Source(p) => return self.at(p, self.source),
            Component::Field(field, terms) => (*field, terms),
        };
        let has = |v: u64| flow::matches(terms, v);
        let ports = matches!(self.protocol, 6 | 17) && first;
        match field {
            Field::Protocol => has(self.protocol.into()),
            Field::Port => ports && (has(self.ports.0.into()) || has(self.ports.1.into())),
            Field::SourcePort => ports && has(self.ports.0.into()),
            Field::DestinationPort => ports && has(self.ports.1.into()),
            Field::IcmpType => self.protocol == icmp && first && has(self.icmp.0.into()),
            Field::IcmpCode => self.protocol == icmp && first && has(self.icmp.1.into()),
            Field::TcpFlags => self.protocol == 6 && first && has(self.flags.into()),
            Field::Length => has(self.length.into()),
            Field::Dscp => has(self.dscp.into()),
            Field::FlowLabel => has(self.label.into()),
            Field::Fragment => {
                let df = if self.df && !self.v6 { flow::DF } else { 0 };
                has(self.piece().bits() | df)
            }
        }
    }

    fn at(&self, p: &Pattern, last: u8) -> bool {
        let addr = self.address(last);
        let of = match p.addr {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        (p.offset..p.len).all(|bit| {
            let (at, bit) = (usize::from(bit / 8), 7 - bit % 8);
            addr[at] >> bit & 1 == of[at] >> bit & 1
        })
    }

    /// Run the rules of the entry chain for `rules`: how the packet leaves,
    /// which rules counted it, and its header then.
    fn run(&self, compiled: &[(String, Vec<Expr>)]) -> Ran {
        let mut ran = Ran {
            verdict: None,
            counted: Vec::new(),
            rates: Vec::new(),
            network: self.network(),
        };
        self.chain(ENTRY, compiled, &mut ran);
        ran
    }

    fn chain(&self, name: &str, all: &[(String, Vec<Expr>)], ran: &mut Ran) {
        for (_, exprs) in all.iter().filter(|(chain, _)| chain == name) {
            let mut register = Vec::new();
            'rule: for e in exprs {
                let read = |from: Option<&[u8]>, offset: u8, len: u8| {
                    let at = usize::from(offset);
                    from.and_then(|h| h.get(at..at + usize::from(len)))
                        .map(<[u8]>::to_vec)
                };
                match e {
                    Expr::Payload { base, offset, len } => {
                        let transport = self.transport();
                        let header = match base {
                            Base::Network => Some(&ran.network[..]),
                            Base::Transport => transport.as_deref(),
                        };
                        let Some(v) = read(header, *offset, *len) else {
                            break 'rule;
                        };
                        register = v;
                    }
                    Expr::Fragment { present: true, .. } => {
                        register = vec![self.fragment_header().is_some().into()];
                    }
                    Expr::Fragment { offset, len, .. } => {
                        let Some(v) = read(self.fragment_header().as_deref(), *offset, *len) else {
                            break 'rule;
                        };
                        register = v;
                    }
                    Expr::Protocol => register = vec![self.protocol],
                    Expr::InterfaceType => register = 1u16.to_ne_bytes().to_vec(),
                    Expr::Mask { mask, xor } => {
                        assert_eq!((register.len(), register.len()), (mask.len(), xor.len()));
                        for (r, (m, x)) in register.iter_mut().zip(mask.iter().zip(xor)) {
                            *r = *r & m ^ x;
                        }
                    }
                    Expr::Is(op, with) => {
                        assert_eq!(register.len(), with.len());
                        let holds = match op {
                            Op::Eq => register == *with,
                            Op::Ne => register != *with,
                            Op::Le => register <= *with,
                            Op::Ge => register >= *with,
                        };
                        if !holds {
                            break 'rule;
                        }
                    }
                    Expr::In(_) => unreachable!("no set in a rule"),
                    Expr::Write { offset, .. } => {
                        let at = usize::from(*offset);
                        ran.network[at..at + register.len()].copy_from_slice(&register);
                    }
                    Expr::Counter => ran.counted.push(name.to_owned()),
                    Expr::Over { rate, .. } => {
                        // Not over it, for this one packet.
                        ran.rates.push(*rate);
                        break 'rule;
                    }
                    Expr::Verdict(v) => {
                        match v {
                            Verdict::Accept => ran.verdict = Some(true),
                            Verdict::Drop => ran.verdict = Some(false),
                            Verdict::Jump(to) => self.chain(to, all, ran),
                            Verdict::Goto(to) => {
                                self.chain(to, all, ran);
                                return;
                            }
                        }
                        if ran.verdict.is_some() {
                            return;
                        }
                        break 'rule;
                    }
                }
            }
        }
    }
}

struct Ran {
    /// Accepted, dropped, or past all rules.
    verdict: Option<bool>,
    counted: Vec<String>,
    rates: Vec<u64>,
    network: Vec<u8>,
}

fn rule(v6: bool, octets: &[u8], actions: &[Action]) -> Rule {
    assert!(flow::components(octets, v6).is_some(), "{octets:?}");
    Rule {
        v6,
        octets: octets.into(),
        actions: actions.to_vec(),
    }
}

/// Values near those that packets have.
fn number(max: u64) -> BoxedStrategy<u64> {
    prop_oneof![0..=max.min(4), 0..=max].boxed()
}

fn terms_of(kind: u8, max: u64, len: u8) -> BoxedStrategy<Vec<u8>> {
    let term = (any::<bool>(), 0u8..8, number(max));
    proptest::collection::vec(term, 1..4)
        .prop_map(move |terms| {
            let mut out = vec![kind];
            let last = terms.len() - 1;
            for (i, (and, test, value)) in terms.into_iter().enumerate() {
                let test = if matches!(kind, 9 | 12) {
                    test & 3
                } else {
                    test
                };
                let and = u8::from(and && i > 0) << 6;
                out.push(u8::from(i == last) << 7 | and | len << 4 | test);
                out.extend(low(value, 1 << len));
            }
            out
        })
        .boxed()
}

fn octets(v6: bool) -> BoxedStrategy<Vec<u8>> {
    let addr = move |kind: u8| {
        (0..=8u8, 0..8u8)
            .prop_map(move |(bits, last)| {
                if v6 {
                    let len = 120 + bits;
                    let mut out = vec![kind, len, 0, 0x20, 1, 0xd, 0xb8];
                    out.extend([0; 11]);
                    if bits > 0 {
                        out.push(last & !0xff_u8.checked_shr(bits.into()).unwrap_or(0));
                    }
                    out
                } else {
                    let mut out = vec![kind, 24 + bits, 192, 0, 2];
                    if bits > 0 {
                        out.push(last & !0xff_u8.checked_shr(bits.into()).unwrap_or(0));
                    }
                    out
                }
            })
            .boxed()
    };
    let mut parts: Vec<BoxedStrategy<Vec<u8>>> = vec![addr(1), addr(2)];
    let fields: [(u8, u64, u8); 10] = [
        (3, 60, 0),
        (4, 0xffff, 1),
        (5, 0xffff, 1),
        (6, 0xffff, 1),
        (7, 255, 0),
        (8, 255, 0),
        (9, 0xfff, 1),
        (10, 0xffff, 1),
        (11, 63, 0),
        (12, 15, 0),
    ];
    parts.extend(fields.map(|(kind, max, len)| terms_of(kind, max, len)));
    if v6 {
        parts.push(terms_of(13, 0xf_ffff, 2));
    }
    let n = parts.len();
    (parts, proptest::collection::btree_set(0..n, 1..4))
        .prop_map(|(parts, chosen)| {
            (parts.into_iter().enumerate())
                .filter(|(i, _)| chosen.contains(i))
                .flat_map(|(_, p)| p)
                .collect()
        })
        .boxed()
}

fn packet(v6: bool) -> BoxedStrategy<Packet> {
    let small = |max: u16| prop_oneof![0..=max.min(5), 0..=max].boxed();
    let protocol = prop_oneof![Just(6u8), Just(17), Just(if v6 { 58 } else { 1 }), 0..5u8];
    (
        (0..8u8, 0..8u8, protocol),
        (small(0xffff), small(0xffff)),
        (0..6u8, 0..6u8, small(0xfff)),
        (small(0xffff), 0..64u8, 0..0xf_ffffu32),
        (any::<bool>(), 0..4usize),
    )
        .prop_map(move |(who, ports, l4, ip, place)| Packet {
            v6,
            source: who.0,
            destination: who.1,
            protocol: who.2,
            ports,
            icmp: (l4.0, l4.1),
            flags: l4.2,
            length: ip.0.max(40),
            dscp: ip.1,
            label: ip.2,
            df: place.0,
            piece: place.1,
        })
        .boxed()
}

fn case() -> BoxedStrategy<(Vec<u8>, Vec<u8>, Packet)> {
    any::<bool>()
        .prop_flat_map(|v6| (octets(v6), octets(v6), packet(v6)))
        .boxed()
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: if cfg!(miri) { 8 } else { 4096 },
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// A packet is dropped by the first rule all of whose components match it,
    /// and by no other.
    #[test]
    fn packets_meet_the_rules_that_match_them((first, second, packet) in case()) {
        let mark = [Action::Mark(9), Action::Flags { go_on: true, sample: false }];
        let rules = [
            rule(packet.v6, &first, &mark),
            rule(packet.v6, &second, &[Action::RateBytes(0)]),
        ];
        let mut compiled = Vec::new();
        for (n, r) in rules.iter().enumerate() {
            compiled.extend(compile(n, r).unwrap_or_default());
        }
        let ran = packet.run(&compiled);
        let hit = |r: &Rule| {
            let all = flow::components(&r.octets, r.v6).unwrap();
            all.iter().all(|c| packet.matches(c))
        };
        let marked = hit(&rules[0]);
        // The second sees the mark that the first left.
        let mut then = packet.clone();
        if marked {
            then.dscp = 9;
        }
        let all = flow::components(&rules[1].octets, packet.v6).unwrap();
        let dropped = all.iter().all(|c| then.matches(c));
        prop_assert_eq!(ran.verdict, dropped.then_some(false), "{:?} {:?}", rules, packet);
        prop_assert_eq!(ran.counted.len(), usize::from(marked) + usize::from(dropped));
        prop_assert_eq!(ran.network, then.network());
    }
}

/// RFC 8955 §4.3.2: 192.0.2.0/24 from 203.0.113.0/24 and port 137 to 139 or
/// 8080.
const EXAMPLE: [u8; 18] = [
    0x01, 0x18, 0xc0, 0x00, 0x02, 0x02, 0x18, 0xcb, 0x00, 0x71, 0x04, 0x03, 0x89, 0x45, 0x8b, 0x91,
    0x1f, 0x90,
];

#[test]
fn the_ways_of_a_component_are_a_chain() {
    let compiled = compile(3, &rule(false, &EXAMPLE, &[Action::RateBytes(1000)])).unwrap();
    let chains: Vec<&str> = compiled.iter().map(|(chain, _)| chain.as_str()).collect();
    // TCP or UDP, then a port of either side, then what to do.
    assert_eq!(
        chains,
        [
            ENTRY, "rule3", "rule3", "rule3.1", "rule3.1", "rule3.1", "rule3.1", "rule3.2",
            "rule3.2", "rule3.2"
        ]
    );
    let over = Expr::Over {
        rate: 1000,
        octets: true,
    };
    assert_eq!(compiled[8].1, [over, Expr::Verdict(Verdict::Drop)]);
    assert_eq!(compiled[9].1, [Expr::Verdict(Verdict::Accept)]);
}

#[test]
fn what_cannot_be_done_is_refused() {
    let to = Action::ToAddress {
        to: [192, 0, 2, 1].into(),
        copy: false,
    };
    let refused = refusal(&rule(false, &EXAMPLE, &[to]));
    assert_eq!(refused, Some(Refusal::Action(to)));
    assert_eq!(refused.unwrap().to_string(), "no way to redirect 192.0.2.1");
    // Port 80 and 81 at once, and none of ICMP has one.
    for nothing in [
        &[5, 0x01, 80, 0xc1, 81][..],
        &[4, 0x81, 80, 7, 0x81, 8],
        &[10, 0x80, 1],
    ] {
        assert_eq!(
            refusal(&rule(false, nothing, &[])),
            Some(Refusal::Nothing),
            "{nothing:?}"
        );
    }
    // Longer than its header is every IPv6 packet, and no shorter.
    assert_eq!(
        refusal(&rule(true, &[10, 0x84, 40], &[])),
        Some(Refusal::Nothing)
    );
    assert_eq!(refusal(&rule(false, &EXAMPLE, &[])), None);
}

#[test]
fn rules_are_put_in_the_order_of_the_rfc() {
    let drop = [Action::RateBytes(0)];
    let mut rules = vec![
        rule(true, &[3, 0x81, 6], &drop),
        rule(false, &[3, 0x81, 6], &drop),
        rule(false, &[1, 24, 192, 0, 2], &drop),
        rule(false, &[1, 25, 192, 0, 2, 0], &drop),
    ];
    order(&mut rules);
    let first: Vec<(bool, u8)> = rules.iter().map(|r| (r.v6, r.octets[1])).collect();
    assert_eq!(
        first,
        [(false, 25), (false, 24), (false, 0x81), (true, 0x81)]
    );
}

#[test]
fn a_transaction_is_framed() {
    let mut batch = Batch::begin(7);
    table(&mut batch, false, &[rule(false, &EXAMPLE, &[])], &[]);
    let (octets, last, next) = batch.end();
    let messages = crate::netlink::parse(&octets).unwrap();
    let kinds: Vec<u16> = messages.iter().map(|m| m.header.ty).collect();
    // Begin; the table made, removed and made again; a chain; rules; end.
    assert_eq!(kinds[..5], [0x10, 0xa00, 0xa02, 0xa00, 0xa03]);
    assert_eq!(kinds.last(), Some(&0x11));
    let asked: Vec<u32> = (messages.iter())
        .filter(|m| m.header.flags & crate::netlink::NLM_F_ACK != 0)
        .map(|m| m.header.seq)
        .collect();
    assert_eq!(asked, [last]);
    assert_eq!(messages.last().unwrap().header.seq, last + 1);
    assert_eq!(next, last + 2);
    for m in &messages {
        // Every attribute is well formed (`struct nfgenmsg` first).
        crate::netlink::parse_attrs(&m.payload[4..]).unwrap();
    }
}

/// Needs root: the kernel takes what is written, `nft` shows it, and packets
/// are counted and dropped. Run with `cargo test -p bgpfc-fib -- --ignored`
/// in a network namespace of its own (`unshare -n`).
#[cfg(not(miri))]
#[test]
#[ignore = "needs root and nft, in a network namespace of its own"]
fn the_kernel_takes_the_rules() {
    let mut filter = Filter::open().unwrap();
    let nft = || {
        let out = std::process::Command::new("nft")
            .args(["list", "ruleset"])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let neighbors = ["192.0.2.9".parse().unwrap(), "2001:db8::9".parse().unwrap()];
    let six = [
        &[1, 32, 0, 0x20, 1, 0xd, 0xb8, 3, 0x81, 58, 7, 0x81, 1][..],
        &[
            8, 0x85, 3, 10, 0x13, 0, 80, 0xd5, 5, 0xdc, 11, 0x81, 10, 12, 0x80, 6, 13,
        ],
        &[0xa1, 0, 1, 2, 3],
    ]
    .concat();
    let rules = vec![
        rule(
            false,
            &EXAMPLE,
            &[Action::RatePackets(100), Action::Mark(10)],
        ),
        rule(
            false,
            &[9, 0x01, 2, 0xc2, 0x10, 12, 0x80, 5],
            &[Action::RateBytes(0)],
        ),
        rule(true, &six, &[Action::RateBytes(1000), Action::Mark(10)]),
    ];
    filter.set(rules.clone(), &neighbors).unwrap();
    let shown = nft();
    for text in [
        "table ip bgpfc_flowspec",
        "table ip6 bgpfc_flowspec",
        "elements = { 192.0.2.9 }",
        "ip daddr 192.0.2.0/24 ip saddr 203.0.113.0/24",
        "th dport 137-139 goto rule0.2",
        "th sport 8080 goto rule0.2",
        "limit rate over 100/second burst 100 packets drop",
        "ip dscp set af11",
        "limit rate over 1000 bytes/second",
        "ip6 dscp set af11",
        "type filter hook prerouting priority -450; policy accept;",
    ] {
        assert!(shown.contains(text), "{text}:\n{shown}");
    }
    let counted = filter.counters().unwrap();
    assert_eq!(counted.len(), 3);
    assert!(counted.iter().all(|(_, c)| *c == Count::default()));
    // A great many at once, and none.
    let many: Vec<Rule> = (0..5000u32)
        .map(|n| {
            let [_, _, a, b] = n.to_be_bytes();
            let octets = [&[1, 32, 10, 0, a, b][..], &EXAMPLE[10..]].concat();
            rule(false, &octets, &[Action::RateBytes(0)])
        })
        .collect();
    filter.set(many, &neighbors).unwrap();
    assert!(nft().contains("ip daddr 10.0.19.135"));
    filter.set(Vec::new(), &neighbors).unwrap();
    assert_eq!(nft(), "");
}
