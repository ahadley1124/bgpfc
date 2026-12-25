//! BGP Link-State: the topology of an IGP, carried to whoever wants to see it.
//!
//! Implements: RFC 9552 §5.1 (TLVs, and their order in an NLRI), §5.2 (the NLRI
//! and its descriptors), §5.3 (the BGP-LS Attribute), §8.2.2 (what is malformed
//! and what is not). An NLRI or a TLV of a type that is not known is no error:
//! it is kept as it came, passed on, and shown as octets.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::nlri::Nlri;
use crate::prefix::{NlriError, Prefix};
use crate::reader::Reader;
use crate::types::Afi;

/// The AFI of the family (RFC 9552 §5.2).
pub const AFI: u16 = 16_388;
/// Its SAFI. Link-state of VPNs, SAFI 72, is not known here.
pub const SAFI: u8 = 71;
/// The type code of the BGP-LS Attribute (§5.3).
pub const ATTRIBUTE: u8 = 29;

/// NLRI types (§5.2, Table 1).
const NODE: u16 = 1;
const LINK: u16 = 2;
/// The two for prefixes are 3 and 4.
const PREFIX_V6: u16 = 4;

/// The TLVs that hold sub-TLVs: the Local and Remote Node Descriptors.
const LOCAL_NODE: u16 = 256;
const REMOTE_NODE: u16 = 257;

/// One TLV: its type and value.
type Tlv<'a> = (u16, &'a [u8]);

/// The TLVs in `bytes`; `None` when their lengths do not add up.
fn tlvs(bytes: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut r = Reader::new(bytes);
    let mut all = Vec::new();
    while !r.is_empty() {
        let kind = r.u16().ok()?;
        let len = r.u16().ok()?;
        all.push((kind, r.take(usize::from(len)).ok()?));
    }
    Some(all)
}

/// §5.1: "ordered in ascending order by TLV Type", those of one type by length
/// and then by value.
fn in_order(all: &[Tlv<'_>]) -> bool {
    all.windows(2)
        .all(|w| (w[0].0, w[0].1.len(), w[0].1) <= (w[1].0, w[1].1.len(), w[1].1))
}

/// Read one NLRI. §8.2.2: one whose TLVs are in the wrong order, or that has a
/// sub-TLV of a node twice, is passed over ("NLRI discard"); one whose lengths
/// are wrong makes the rest of the field unreadable.
pub(crate) fn read(r: &mut Reader<'_>) -> Result<Option<Nlri>, NlriError> {
    let whole = r.rest_peek();
    let cut = |_| NlriError::Truncated;
    let kind = r.u16().map_err(cut)?;
    let len = usize::from(r.u16().map_err(cut)?);
    let body = r.take(len).map_err(cut)?;
    // §5.2: "MUST handle unknown Link-State NLRI types as opaque objects".
    if (NODE..=PREFIX_V6).contains(&kind) {
        // The Protocol-ID and the Identifier come first.
        let all = body.get(9..).and_then(tlvs).ok_or(NlriError::Truncated)?;
        if !in_order(&all) {
            return Ok(None);
        }
        for (_, node) in all
            .iter()
            .filter(|(k, _)| matches!(*k, LOCAL_NODE | REMOTE_NODE))
        {
            let of_node = tlvs(node).ok_or(NlriError::Truncated)?;
            if !in_order(&of_node) || of_node.windows(2).any(|w| w[0].0 == w[1].0) {
                return Ok(None);
            }
        }
    }
    Ok(Some(Nlri {
        key: whole[..4 + len].into(),
        rest: Box::default(),
    }))
}

/// Whether the lengths in a BGP-LS Attribute add up (§8.2.2); one where they do
/// not is discarded.
#[must_use]
pub fn is_well_formed(attribute: &[u8]) -> bool {
    tlvs(attribute).is_some()
}

/// A value of a TLV, for people and programs to read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// A number.
    Number(u64),
    /// Several.
    Numbers(Vec<u64>),
    /// An address, a name, a prefix or octets.
    Text(String),
}

/// What a TLV says, by its name; `tlv-N` and octets for one that is not known.
pub type Field = (String, Value);

/// What a Link-State NLRI is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    /// `node`, `link`, `prefix`, or `type-N`.
    pub kind: String,
    /// Where the information is from: `isis-l1`, `isis-l2`, `ospfv2`, `direct`,
    /// `static`, `ospfv3`, or `protocol-N`. `None` for an unknown NLRI type.
    pub protocol: Option<String>,
    /// The BGP-LS Instance Identifier.
    pub instance: u64,
    /// The descriptors of the node, or of the one a link starts at.
    pub local: Vec<Field>,
    /// Those of the node it ends at.
    pub remote: Vec<Field>,
    /// Those of the link or prefix itself.
    pub descriptors: Vec<Field>,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        // Writing to a String cannot fail.
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// `v` as a number, of up to eight octets.
fn number(v: &[u8]) -> Option<u64> {
    (v.len() <= 8 && !v.is_empty()).then(|| v.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
}

fn numbers(v: &[u8], size: usize) -> Option<Value> {
    v.len()
        .is_multiple_of(size)
        .then(|| Value::Numbers(v.chunks(size).filter_map(number).collect()))
}

/// A bandwidth, in octets per second: an IEEE 754 number of 32 bits (RFC 5305
/// §3.4), without what follows the point.
fn bandwidth(v: &[u8]) -> Option<u64> {
    let bits = u32::from_be_bytes(v.try_into().ok()?);
    let (exponent, fraction) = (bits >> 23, u64::from(bits & 0x7f_ffff));
    match exponent {
        0..=126 => Some(0),
        // The sign, infinity and what is no number are past these.
        127..=149 => Some((fraction | 1 << 23) >> (150 - exponent)),
        150..=190 => Some((fraction | 1 << 23) << (exponent - 150)),
        _ => None,
    }
}

fn address(v: &[u8]) -> Option<Value> {
    let addr: IpAddr = match v.len() {
        4 => Ipv4Addr::from(<[u8; 4]>::try_from(v).ok()?).into(),
        16 => Ipv6Addr::from(<[u8; 16]>::try_from(v).ok()?).into(),
        _ => return None,
    };
    Some(Value::Text(addr.to_string()))
}

/// The IGP Router-ID of a node (§5.2.1.4): an OSPF one of four octets, with the
/// interface of a pseudonode in four more, or an IS-IS system ID of six, with
/// the number of a pseudonode in one more.
fn router_id(v: &[u8]) -> Value {
    let system = |v: &[u8]| {
        let parts: Vec<String> = v.chunks(2).map(hex).collect();
        parts.join(".")
    };
    let octets = |v: &[u8]| {
        let parts: Vec<String> = v.iter().map(ToString::to_string).collect();
        parts.join(".")
    };
    Value::Text(match v.len() {
        4 => octets(v),
        8 => format!("{}:{}", octets(&v[..4]), octets(&v[4..])),
        6 => system(v),
        7 => format!("{}.{:02x}", system(&v[..6]), v[6]),
        _ => hex(v),
    })
}

/// The name and value of a TLV; `v6` when it is about an IPv6 prefix. `None`
/// for one that is not known, or not as long as it has to be.
fn known(kind: u16, v: &[u8], v6: bool) -> Option<(&'static str, Value)> {
    let num = |name| Some((name, Value::Number(number(v)?)));
    let addr = |name| Some((name, address(v)?));
    let text = |name| Some((name, Value::Text(String::from_utf8_lossy(v).into_owned())));
    let raw = |name| Some((name, Value::Text(hex(v))));
    match kind {
        // §5.2.1.4, and RFC 9086 §5.1 for the last two.
        512 => num("as"),
        513 => num("bgp-ls-id"),
        514 => Some(("ospf-area", address(v).filter(|_| v.len() == 4)?)),
        515 => Some(("igp-router-id", router_id(v))),
        516 => addr("bgp-router-id"),
        517 => num("member-as"),
        // §5.2.2.
        258 if v.len() == 8 => Some(("link-ids", numbers(v, 4)?)),
        259 | 261 => addr("interface-address"),
        260 | 262 => addr("neighbor-address"),
        263 => Some(("topologies", numbers(v, 2)?)),
        // §5.2.3.
        264 => num("ospf-route-type"),
        265 => {
            let afi = if v6 { Afi::Ipv6 } else { Afi::Ipv4 };
            let prefix = Prefix::decode(&mut Reader::new(v), afi).ok()?;
            Some(("prefix", Value::Text(prefix.to_string())))
        }
        // §5.3.1.
        1024 => num("node-flags"),
        1025 | 1097 | 1157 => raw("opaque"),
        1026 => text("node-name"),
        1027 => raw("isis-area"),
        1028 | 1029 => addr("router-id"),
        // §5.3.2.
        1030 | 1031 => addr("remote-router-id"),
        1088 => num("admin-group"),
        1089 => Some(("max-bandwidth", Value::Number(bandwidth(v)?))),
        1090 => Some(("max-reservable-bandwidth", Value::Number(bandwidth(v)?))),
        1091 => {
            let each: Option<Vec<u64>> = v.chunks(4).map(bandwidth).collect();
            Some(("unreserved-bandwidth", Value::Numbers(each?)))
        }
        1092 => num("te-metric"),
        1093 => num("link-protection"),
        1094 => num("mpls-protocols"),
        1095 => num("igp-metric"),
        1096 => Some(("shared-risk-groups", numbers(v, 4)?)),
        1098 => text("link-name"),
        // §5.3.3.
        1152 => num("igp-flags"),
        1153 => Some(("tags", numbers(v, 4)?)),
        1154 => Some(("extended-tags", numbers(v, 8)?)),
        1155 => num("prefix-metric"),
        1156 => addr("ospf-forwarding-address"),
        _ => None,
    }
}

fn fields(all: &[Tlv<'_>], v6: bool) -> Vec<Field> {
    (all.iter())
        .map(|(kind, v)| match known(*kind, v, v6) {
            Some((name, value)) => (name.to_owned(), value),
            None => (format!("tlv-{kind}"), Value::Text(hex(v))),
        })
        .collect()
}

/// What `key`, the octets of an NLRI, is about.
#[must_use]
pub fn object(key: &[u8]) -> Option<Object> {
    let mut r = Reader::new(key);
    let kind = r.u16().ok()?;
    let _len = r.u16().ok()?;
    if !(NODE..=PREFIX_V6).contains(&kind) {
        return Some(Object {
            kind: format!("type-{kind}"),
            protocol: None,
            instance: 0,
            local: Vec::new(),
            remote: Vec::new(),
            descriptors: vec![("octets".to_owned(), Value::Text(hex(r.rest())))],
        });
    }
    let protocol = match r.u8().ok()? {
        1 => "isis-l1".to_owned(),
        2 => "isis-l2".to_owned(),
        3 => "ospfv2".to_owned(),
        4 => "direct".to_owned(),
        5 => "static".to_owned(),
        6 => "ospfv3".to_owned(),
        7 => "bgp".to_owned(),
        n => format!("protocol-{n}"),
    };
    let instance = number(r.take(8).ok()?)?;
    let all = tlvs(r.rest())?;
    let node = |which| {
        (all.iter().find(|(k, _)| *k == which))
            .and_then(|(_, v)| tlvs(v))
            .map_or(Vec::new(), |t| fields(&t, false))
    };
    let own: Vec<Tlv<'_>> = (all.iter().copied())
        .filter(|(k, _)| !matches!(*k, LOCAL_NODE | REMOTE_NODE))
        .collect();
    Some(Object {
        kind: match kind {
            NODE => "node",
            LINK => "link",
            _ => "prefix",
        }
        .to_owned(),
        protocol: Some(protocol),
        instance,
        local: node(LOCAL_NODE),
        remote: node(REMOTE_NODE),
        descriptors: fields(&own, kind == PREFIX_V6),
    })
}

/// What the BGP-LS Attribute says of it.
#[must_use]
pub fn attribute(value: &[u8]) -> Vec<Field> {
    tlvs(value).map_or(Vec::new(), |t| fields(&t, false))
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Number(n) => n.fmt(f),
            Value::Numbers(all) => {
                let all: Vec<String> = all.iter().map(ToString::to_string).collect();
                f.write_str(&all.join(","))
            }
            Value::Text(t) => f.write_str(t),
        }
    }
}

/// The destination `key` in a line: `node ospfv2 10.0.0.1`, `link ospfv2
/// 10.0.0.1 > 10.0.0.2 192.0.2.1`, `prefix ospfv2 10.0.0.1 198.51.100.0/24`.
pub(crate) fn show(key: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let Some(o) = object(key) else {
        return f.write_str(&hex(key));
    };
    let of = |fields: &[Field], name: &str| {
        (fields.iter().find(|(n, _)| n == name)).map(|(_, v)| v.to_string())
    };
    let router = |fields: &[Field]| of(fields, "igp-router-id").unwrap_or_else(|| "?".to_owned());
    f.write_str(&o.kind)?;
    let Some(protocol) = &o.protocol else {
        return write!(f, " {}", o.descriptors[0].1);
    };
    write!(f, " {protocol}")?;
    if o.instance != 0 {
        write!(f, "#{}", o.instance)?;
    }
    write!(f, " {}", router(&o.local))?;
    if o.kind == "link" {
        write!(f, " > {}", router(&o.remote))?;
    }
    for name in ["interface-address", "link-ids", "prefix"] {
        if let Some(v) = of(&o.descriptors, name) {
            write!(f, " {v}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nlri::Codec;

    /// A TLV.
    fn tlv(kind: u16, value: &[u8]) -> Vec<u8> {
        let len = u16::try_from(value.len()).unwrap();
        [&kind.to_be_bytes()[..], &len.to_be_bytes(), value].concat()
    }

    /// An NLRI of `kind` from `OSPFv2`, instance 0.
    fn nlri(kind: u16, tlvs: &[Vec<u8>]) -> Vec<u8> {
        tlv(
            kind,
            &[&[3, 0, 0, 0, 0, 0, 0, 0, 0][..], &tlvs.concat()].concat(),
        )
    }

    /// The descriptors of the node with OSPF Router ID 10.0.0.`n` in AS 65000.
    fn node(which: u16, n: u8) -> Vec<u8> {
        let of = [
            tlv(512, &65_000u32.to_be_bytes()),
            tlv(514, &[0, 0, 0, 0]),
            tlv(515, &[10, 0, 0, n]),
        ];
        tlv(which, &of.concat())
    }

    fn shown(bytes: &[u8]) -> Vec<String> {
        let (objects, _) = Codec::LinkState.decode(bytes, false, false).unwrap();
        (objects.all.iter())
            .map(|n| Codec::LinkState.show(&n.key).to_string())
            .collect()
    }

    #[test]
    fn nodes_links_and_prefixes_are_told_apart() {
        // RFC 9552 §5.2, Figures 7 to 9.
        let bytes = [
            nlri(1, &[node(256, 1)]),
            nlri(
                2,
                &[
                    node(256, 1),
                    node(257, 2),
                    tlv(259, &[192, 0, 2, 1]),
                    tlv(260, &[192, 0, 2, 2]),
                ],
            ),
            nlri(
                3,
                &[node(256, 1), tlv(264, &[1]), tlv(265, &[24, 198, 51, 100])],
            ),
            nlri(4, &[node(256, 1), tlv(265, &[32, 0x20, 1, 0xd, 0xb8])]),
            tlv(9, &[1, 2]),
        ]
        .concat();
        assert_eq!(
            shown(&bytes),
            [
                "node ospfv2 10.0.0.1",
                "link ospfv2 10.0.0.1 > 10.0.0.2 192.0.2.1",
                "prefix ospfv2 10.0.0.1 198.51.100.0/24",
                "prefix ospfv2 10.0.0.1 2001:db8::/32",
                "type-9 0102",
            ]
        );
        let (objects, _) = Codec::LinkState.decode(&bytes, false, false).unwrap();
        assert_eq!(objects.discarded, 0);
        let mut again = Vec::new();
        Codec::LinkState.encode(&objects.all, &[], &mut again);
        assert_eq!(again, bytes);
        let link = object(&objects.all[1].key).unwrap();
        assert_eq!(link.local[0], ("as".to_owned(), Value::Number(65_000)));
        let name = |n: &str| n.to_owned();
        assert_eq!(
            link.descriptors,
            [
                (name("interface-address"), Value::Text(name("192.0.2.1"))),
                (name("neighbor-address"), Value::Text(name("192.0.2.2"))),
            ]
        );
    }

    #[test]
    fn what_is_out_of_order_is_passed_over_and_what_is_cut_short_ends_it() {
        // §5.1, §8.2.2.
        let good = nlri(1, &[node(256, 1)]);
        let twice = [tlv(515, &[10, 0, 0, 1]), tlv(515, &[10, 0, 0, 2])].concat();
        for bad in [
            nlri(2, &[node(257, 2), node(256, 1)]),
            nlri(1, &[tlv(256, &[tlv(515, &[1]), tlv(512, &[1])].concat())]),
            nlri(1, &[tlv(256, &twice)]),
            nlri(3, &[tlv(263, &[0, 2, 0, 3]), tlv(263, &[0, 1])]),
        ] {
            let bytes = [bad, good.clone()].concat();
            let (objects, _) = Codec::LinkState.decode(&bytes, false, false).unwrap();
            assert_eq!((objects.all.len(), objects.discarded), (1, 1));
            assert_eq!(*objects.all[0].key, *good);
        }
        // Unknown TLVs are kept, whatever they hold.
        assert_eq!(shown(&nlri(1, &[node(256, 1), tlv(700, &[1])])).len(), 1);
        for cut in [
            &good[..good.len() - 1],
            &good[..3],
            &tlv(1, &[3, 0, 0]),
            &nlri(1, &[vec![1, 0, 0]]),
            &nlri(1, &[tlv(256, &[2, 0, 0, 9])]),
        ] {
            assert!(
                Codec::LinkState.decode(cut, false, false).is_err(),
                "{cut:?}"
            );
        }
    }

    #[test]
    fn the_attribute_is_read_by_name() {
        let bytes = [
            tlv(1026, b"r1"),
            tlv(1089, &1.25e9f32.to_be_bytes()),
            tlv(1095, &[0, 0, 10]),
            tlv(1096, &[0, 0, 0, 1, 0, 0, 0, 2]),
            tlv(1028, &[1, 2]),
            tlv(5000, &[0xab]),
        ]
        .concat();
        assert!(is_well_formed(&bytes) && !is_well_formed(&bytes[1..]));
        let all: Vec<String> = (attribute(&bytes).iter())
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        assert_eq!(
            all,
            [
                "node-name=r1",
                "max-bandwidth=1250000000",
                "igp-metric=10",
                "shared-risk-groups=1,2",
                "tlv-1028=0102",
                "tlv-5000=ab",
            ]
        );
    }
}
