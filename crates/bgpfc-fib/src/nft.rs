//! nftables messages: a table, its chains and the rules in them, as one
//! transaction that the kernel takes whole or not at all.
//!
//! Layouts and numbers from `<linux/netfilter/nfnetlink.h>` and
//! `<linux/netfilter/nf_tables.h>`. Attribute values are in network byte order,
//! unlike those of rtnetlink.

use std::net::IpAddr;

use crate::netlink::{self, NetlinkError, parse_attrs, push_attr};

/// `NFNL_SUBSYS_NFTABLES`, the high octet of a message type.
const SUBSYSTEM: u16 = 10;
/// `NFNL_MSG_BATCH_BEGIN` and `NFNL_MSG_BATCH_END`.
const BATCH_BEGIN: u16 = 0x10;
const BATCH_END: u16 = 0x11;

/// `enum nf_tables_msg_types`.
const NEW_TABLE: u16 = 0;
const DEL_TABLE: u16 = 2;
const NEW_CHAIN: u16 = 3;
const NEW_RULE: u16 = 6;
const GET_RULE: u16 = 7;
const NEW_SET: u16 = 9;
const NEW_SET_ELEMENTS: u16 = 12;

/// `NFPROTO_IPV4` and `NFPROTO_IPV6`, the family of a table.
const fn family(v6: bool) -> u8 {
    if v6 { 10 } else { 2 }
}

/// `NF_INET_PRE_ROUTING`: before the packet is routed.
const PRE_ROUTING: u32 = 0;
/// Before `NF_IP_PRI_CONNTRACK_DEFRAG` (-400), which puts fragments together: a
/// rule may be about them.
const PRIORITY: i32 = -450;

/// Which header a [`Expr::Payload`] is taken from (`enum nft_payload_bases`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Base {
    /// The IP header.
    Network = 1,
    /// That of the upper-layer protocol. There is none in a fragment but the
    /// first, and a rule that asks for it does not match one.
    Transport = 2,
}

/// `enum nft_cmp_ops`, for octets in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Eq = 0,
    Ne = 1,
    Le = 3,
    Ge = 5,
}

/// Where a rule sends the packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// `NF_ACCEPT`: past this table.
    Accept,
    /// `NF_DROP`.
    Drop,
    /// `NFT_JUMP` to a chain, and back at its end.
    Jump(String),
    /// `NFT_GOTO` a chain, from which it goes back to where the last jump was.
    Goto(String),
}

/// One expression of a rule. Those that load put the value in one register, and
/// those that test or change it take it from there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Expr {
    /// Octets of a header.
    Payload { base: Base, offset: u8, len: u8 },
    /// Octets of the IPv6 fragment header, or whether there is one.
    Fragment { offset: u8, len: u8, present: bool },
    /// The upper-layer protocol, past the extension headers of IPv6
    /// (`NFT_META_L4PROTO`).
    Protocol,
    /// What kind of interface it came from (`NFT_META_IIFTYPE`), in the byte
    /// order of the host.
    InterfaceType,
    /// The value, with `mask`, and then the bits of `xor` turned.
    Mask { mask: Vec<u8>, xor: Vec<u8> },
    /// The value compares so with `with`, or the rule does not match.
    Is(Op, Vec<u8>),
    /// The value is in the set.
    In(&'static str),
    /// Write the value to the IP header, and keep the checksum of an IPv4 one
    /// right.
    Write { offset: u8, len: u8, checksum: bool },
    /// Count the packets and octets.
    Counter,
    /// Holds for what is over a rate a second, of octets or packets.
    Over { rate: u64, octets: bool },
    /// The end.
    Verdict(Verdict),
}

/// `NLA_F_NESTED`.
const NESTED: u16 = 0x8000;

fn nest(out: &mut Vec<u8>, ty: u16, fill: impl FnOnce(&mut Vec<u8>)) {
    let mut inner = Vec::new();
    fill(&mut inner);
    push_attr(out, ty | NESTED, &inner);
}

fn push_u32(out: &mut Vec<u8>, ty: u16, v: u32) {
    push_attr(out, ty, &v.to_be_bytes());
}

fn push_name(out: &mut Vec<u8>, ty: u16, name: &str) {
    push_attr(out, ty, &[name.as_bytes(), &[0]].concat());
}

/// `NFT_REG_1`.
const REGISTER: u32 = 1;

fn value(out: &mut Vec<u8>, ty: u16, octets: &[u8]) {
    // NFTA_DATA_VALUE.
    nest(out, ty, |o| push_attr(o, 1, octets));
}

impl Expr {
    /// `NFTA_EXPR_NAME` and `NFTA_EXPR_DATA`, in an `NFTA_LIST_ELEM`.
    fn encode(&self, out: &mut Vec<u8>) {
        let mut data = Vec::new();
        let d = &mut data;
        let name = match self {
            Expr::Payload { base, offset, len } => {
                push_u32(d, 1, REGISTER);
                push_u32(d, 2, *base as u32);
                push_u32(d, 3, (*offset).into());
                push_u32(d, 4, (*len).into());
                "payload"
            }
            Expr::Fragment {
                offset,
                len,
                present,
            } => {
                push_u32(d, 1, REGISTER);
                // NEXTHDR_FRAGMENT.
                push_attr(d, 2, &[44]);
                push_u32(d, 3, (*offset).into());
                push_u32(d, 4, (*len).into());
                // NFT_EXTHDR_F_PRESENT.
                push_u32(d, 5, (*present).into());
                "exthdr"
            }
            Expr::Protocol | Expr::InterfaceType => {
                push_u32(d, 1, REGISTER);
                push_u32(d, 2, if *self == Expr::Protocol { 16 } else { 8 });
                "meta"
            }
            Expr::Mask { mask, xor } => {
                push_u32(d, 1, REGISTER);
                push_u32(d, 2, REGISTER);
                push_u32(d, 3, u32::try_from(mask.len()).unwrap_or(0));
                value(d, 4, mask);
                value(d, 5, xor);
                "bitwise"
            }
            Expr::Is(op, with) => {
                push_u32(d, 1, REGISTER);
                push_u32(d, 2, *op as u32);
                value(d, 3, with);
                "cmp"
            }
            Expr::In(set) => {
                push_name(d, 1, set);
                push_u32(d, 2, REGISTER);
                "lookup"
            }
            Expr::Write {
                offset,
                len,
                checksum,
            } => {
                push_u32(d, 2, Base::Network as u32);
                push_u32(d, 3, (*offset).into());
                push_u32(d, 4, (*len).into());
                push_u32(d, 5, REGISTER);
                // NFT_PAYLOAD_CSUM_INET, and where it is.
                push_u32(d, 6, (*checksum).into());
                push_u32(d, 7, if *checksum { 10 } else { 0 });
                "payload"
            }
            Expr::Counter => "counter",
            Expr::Over { rate, octets } => {
                push_attr(d, 1, &rate.to_be_bytes());
                push_attr(d, 2, &1u64.to_be_bytes());
                // As many packets at once as go in a second. Octets have that
                // without it.
                let burst = if *octets { 0 } else { *rate };
                push_u32(d, 3, u32::try_from(burst).unwrap_or(u32::MAX));
                // NFT_LIMIT_PKT_BYTES, NFT_LIMIT_F_INV.
                push_u32(d, 4, (*octets).into());
                push_u32(d, 5, 1);
                "limit"
            }
            Expr::Verdict(verdict) => {
                let (code, chain): (i32, Option<&str>) = match verdict {
                    Verdict::Drop => (0, None),
                    Verdict::Accept => (1, None),
                    Verdict::Jump(chain) => (-3, Some(chain)),
                    Verdict::Goto(chain) => (-4, Some(chain)),
                };
                // NFT_REG_VERDICT.
                push_u32(d, 1, 0);
                // NFTA_DATA_VERDICT.
                nest(d, 2, |o| {
                    nest(o, 2, |o| {
                        push_attr(o, 1, &code.to_be_bytes());
                        if let Some(chain) = chain {
                            push_name(o, 2, chain);
                        }
                    });
                });
                "immediate"
            }
        };
        nest(out, 1, |o| {
            push_name(o, 1, name);
            push_attr(o, 2 | NESTED, &data);
        });
    }
}

/// `struct nfgenmsg`.
fn header(family: u8, resource: u16) -> [u8; 4] {
    let [high, low] = resource.to_be_bytes();
    [family, 0, high, low]
}

/// A transaction being written.
#[derive(Debug)]
pub(crate) struct Batch {
    out: Vec<u8>,
    seq: u32,
    /// Where the last message starts.
    last: usize,
}

/// The name of the table.
pub const TABLE: &str = "bgpfc_flowspec";

impl Batch {
    /// Begin one whose first message has the number `seq`.
    pub(crate) fn begin(seq: u32) -> Batch {
        let mut b = Batch {
            out: Vec::new(),
            seq,
            last: 0,
        };
        b.put(BATCH_BEGIN, 0, &header(0, SUBSYSTEM));
        b
    }

    fn put(&mut self, ty: u16, flags: u16, payload: &[u8]) {
        self.last = self.out.len();
        let flags = netlink::NLM_F_REQUEST | flags;
        self.out
            .extend(netlink::encode(ty, flags, self.seq, payload));
        self.seq = self.seq.wrapping_add(1);
    }

    fn message(&mut self, ty: u16, flags: u16, v6: bool, fill: impl FnOnce(&mut Vec<u8>)) {
        let mut payload = header(family(v6), 0).to_vec();
        fill(&mut payload);
        self.put(SUBSYSTEM << 8 | ty, flags, &payload);
    }

    /// Start the table of a family anew, empty: what was in it goes with the
    /// transaction.
    pub(crate) fn fresh_table(&mut self, v6: bool) {
        self.remove_table(v6);
        self.new_table(v6);
    }

    fn new_table(&mut self, v6: bool) {
        self.message(NEW_TABLE, netlink::NLM_F_CREATE, v6, |p| {
            push_name(p, 1, TABLE);
            push_u32(p, 2, 0);
        });
    }

    /// Remove the table of a family, if there is one.
    pub(crate) fn remove_table(&mut self, v6: bool) {
        // Removing one that is not there is an error, making one that is not.
        self.new_table(v6);
        self.message(DEL_TABLE, 0, v6, |p| push_name(p, 1, TABLE));
    }

    /// A chain; with `hooked`, the one that packets come through.
    pub(crate) fn chain(&mut self, v6: bool, name: &str, hooked: bool) {
        self.message(NEW_CHAIN, netlink::NLM_F_CREATE, v6, |p| {
            push_name(p, 1, TABLE);
            push_name(p, 3, name);
            if hooked {
                nest(p, 4, |h| {
                    push_u32(h, 1, PRE_ROUTING);
                    push_attr(h, 2, &PRIORITY.to_be_bytes());
                });
                // NF_ACCEPT.
                push_u32(p, 5, 1);
                push_name(p, 7, "filter");
            }
        });
    }

    /// A set of addresses.
    pub(crate) fn addresses(&mut self, v6: bool, name: &str, all: &[IpAddr]) {
        const ID: u32 = 1;
        let (kind, len) = if v6 { (8, 16) } else { (7, 4) };
        self.message(NEW_SET, netlink::NLM_F_CREATE, v6, |p| {
            push_name(p, 1, TABLE);
            push_name(p, 2, name);
            push_u32(p, 3, 0);
            // What `nft` calls ipv4_addr and ipv6_addr, for it to show.
            push_u32(p, 4, kind);
            push_u32(p, 5, len);
            push_u32(p, 10, ID);
        });
        // An attribute has at most 64 KiB.
        for some in all.chunks(1024) {
            self.message(NEW_SET_ELEMENTS, netlink::NLM_F_CREATE, v6, |p| {
                push_name(p, 1, TABLE);
                push_name(p, 2, name);
                push_u32(p, 4, ID);
                nest(p, 3, |list| {
                    for addr in some {
                        nest(list, 1, |e| match addr {
                            IpAddr::V4(a) => value(e, 1, &a.octets()),
                            IpAddr::V6(a) => value(e, 1, &a.octets()),
                        });
                    }
                });
            });
        }
    }

    /// A rule at the end of `chain`.
    pub(crate) fn rule(&mut self, v6: bool, chain: &str, exprs: &[Expr]) {
        let flags = netlink::NLM_F_CREATE | netlink::NLM_F_APPEND;
        self.message(NEW_RULE, flags, v6, |p| {
            push_name(p, 1, TABLE);
            push_name(p, 2, chain);
            nest(p, 4, |list| {
                for e in exprs {
                    e.encode(list);
                }
            });
        });
    }

    /// The end: the octets to send, the number of the message whose
    /// acknowledgement says that all went well, and the next number to use.
    pub(crate) fn end(mut self) -> (Vec<u8>, u32, u32) {
        let acknowledged = self.seq.wrapping_sub(1);
        // nlmsg_flags.
        let at = self.last + 6;
        let flags = u16::from_ne_bytes([self.out[at], self.out[at + 1]]) | netlink::NLM_F_ACK;
        self.out[at..at + 2].copy_from_slice(&flags.to_ne_bytes());
        self.put(BATCH_END, 0, &header(0, SUBSYSTEM));
        (self.out, acknowledged, self.seq)
    }
}

/// Ask for every rule of our table of a family.
pub(crate) fn dump_rules(v6: bool, seq: u32) -> Vec<u8> {
    let mut payload = header(family(v6), 0).to_vec();
    push_name(&mut payload, 1, TABLE);
    let flags = netlink::NLM_F_REQUEST | netlink::NLM_F_DUMP;
    netlink::encode(SUBSYSTEM << 8 | GET_RULE, flags, seq, &payload)
}

/// How much matched.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Count {
    /// Packets.
    pub packets: u64,
    /// Their octets.
    pub octets: u64,
}

/// The chain of a dumped rule of ours, and what its counter has, if it has one.
pub(crate) fn parse_counter(
    ty: u16,
    payload: &[u8],
) -> Result<Option<(String, Count)>, NetlinkError> {
    if ty != SUBSYSTEM << 8 | NEW_RULE {
        return Ok(None);
    }
    let body = payload.get(4..).ok_or(NetlinkError::Truncated { at: 0 })?;
    let attrs = parse_attrs(body)?;
    let get = |attrs: &[netlink::Attr<'_>], ty: u16| {
        let found = attrs.iter().find(|a| a.ty & !NESTED == ty);
        found.map(|a| a.value.to_vec())
    };
    let name = |v: Vec<u8>| {
        let end = v.iter().position(|b| *b == 0).unwrap_or(v.len());
        String::from_utf8_lossy(&v[..end]).into_owned()
    };
    if get(&attrs, 1).map(name).as_deref() != Some(TABLE) {
        return Ok(None);
    }
    let (Some(chain), Some(exprs)) = (get(&attrs, 2).map(name), get(&attrs, 4)) else {
        return Ok(None);
    };
    for e in parse_attrs(&exprs)? {
        let expr = parse_attrs(e.value)?;
        if get(&expr, 1).map(name).as_deref() != Some("counter") {
            continue;
        }
        let data = get(&expr, 2).unwrap_or_default();
        let data = parse_attrs(&data)?;
        let number =
            |ty| (get(&data, ty).and_then(|v| v.try_into().ok())).map_or(0, u64::from_be_bytes);
        let count = Count {
            octets: number(1),
            packets: number(2),
        };
        return Ok(Some((chain, count)));
    }
    Ok(None)
}
