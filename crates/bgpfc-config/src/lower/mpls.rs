//! The `mpls` block (`docs/config.md`, "Labels"), and what it asks of neighbors, and the
//! `srv6` block ("`SRv6`").

use std::collections::HashMap;
use std::net::Ipv6Addr;

use bgpfc_wire::nlri::Codec;
use bgpfc_wire::types::{AddressFamily, Safi};
use bgpfc_wire::vpn::Label;

use super::{Lowerer, Once};
use crate::ast::{Config, Mpls, Neighbor, Srv6};
use crate::parser::Statement;

/// Whether the routes of `family` have a label each, and are of no VPN.
fn is_labeled(family: AddressFamily) -> bool {
    matches!(Codec::of(family), Some(Codec::Labeled { vpn: false, .. }))
}

impl Lowerer {
    pub(super) fn mpls(&mut self, s: &Statement) -> Option<Mpls> {
        let mut labels = Once::new("labels");
        let mut srgb = Once::new("srgb");
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "labels" => labels.read(self, t, Self::label_range),
                "srgb" => srgb.read(self, t, Self::label_range),
                _ => self.unknown(t, "`mpls`"),
            }
        }
        if !labels.seen {
            self.err(s.pos, "`mpls` needs `labels`");
        }
        let (first, last) = labels.value?;
        if srgb.value.is_some_and(|b| b.0 <= last && first <= b.1) {
            self.err(s.pos, "`labels` and `srgb` have labels in common");
        }
        Some(Mpls {
            first,
            last,
            srgb: srgb.value,
        })
    }

    pub(super) fn srv6(&mut self, s: &Statement) -> Option<Srv6> {
        let mut sid = Once::new("sid");
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "sid" => sid.read(self, t, Self::own_sid),
                _ => self.unknown(t, "`srv6`"),
            }
        }
        Some(Srv6 { sid: sid.value })
    }

    /// `sid ADDRESS interface NAME;`.
    fn own_sid(&mut self, t: &Statement) -> Option<(Ipv6Addr, String)> {
        let [sid, word, name] = self.args(t, 3)? else {
            return None;
        };
        let at: Ipv6Addr = self.parse(sid, "an IPv6 address")?;
        if at.is_unspecified() || at.is_loopback() || at.is_multicast() {
            self.err(sid.pos, format!("`{at}` cannot be a SID"));
        }
        if word.value != "interface" {
            self.err(word.pos, "expected `interface` and the name of one");
            return None;
        }
        if name.value == "lo" {
            let why = "the kernel has no SID on `lo`: name another interface that is always up";
            self.err(name.pos, why);
        }
        Some((at, name.value.clone()))
    }

    /// The first and the last label.
    fn label_range(&mut self, t: &Statement) -> Option<(Label, Label)> {
        let [first, last] = self.args(t, 2)? else {
            return None;
        };
        let mut label = |a| {
            let n = self.parse::<u32>(a, "a label (16 to 1048575)")?;
            let label = Label::new(n).filter(|l| *l >= Label::FIRST);
            if label.is_none() {
                self.err(a.pos, format!("`{n}` is not a label from 16 to 1048575"));
            }
            label
        };
        let range = (label(first)?, label(last)?);
        if range.1 < range.0 {
            self.err(last.pos, "the last label is before the first");
        }
        Some(range)
    }

    /// The indices of our own prefixes (RFC 8669 §2: "a globally unique label index").
    fn label_indices(&mut self, config: &Config) {
        let block = config.mpls.and_then(|m| m.srgb);
        let mut seen = HashMap::new();
        for n in config.originate.iter().flat_map(|o| &o.networks) {
            let Some(index) = n.label_index else {
                continue;
            };
            let why = match block {
                None => Some("needs an `srgb` in the `mpls` block".to_owned()),
                Some((a, b)) if index > b.to_u32() - a.to_u32() => Some(format!(
                    "is not in the `srgb`, which ends at {}",
                    b.to_u32() - a.to_u32()
                )),
                _ => (seen.insert(index, n.prefix)).map(|p| format!("is that of {p} already")),
            };
            if let Some(why) = why {
                let prefix = n.prefix;
                self.err(
                    super::FILE_START,
                    format!("`label-index {index}` of {prefix} {why}"),
                );
            }
        }
    }

    /// What cannot be where the routes with labels are routes like others.
    pub(super) fn with_labels(&mut self, config: &Config) {
        self.label_indices(config);
        if config.srv6.is_some() && (config.vrf.is_some() || config.mpls.is_some()) {
            let why = "`srv6` is for the default VRF without labels: not with a `vrf`, which has a \
                       `sid` of its own, nor with `mpls`";
            self.err(super::FILE_START, why);
        }
        if config.mpls.is_none() {
            return;
        }
        if config.vrf.is_some() {
            let why = "`mpls` cannot be with a `vrf`, which has one label";
            self.err(super::FILE_START, why);
        }
        for n in config.neighbor_blocks() {
            self.labeled(n);
        }
    }

    fn labeled(&mut self, n: &Neighbor) {
        for family in n.families.iter().filter(|f| is_labeled(**f)) {
            let without = AddressFamily {
                safi: Safi::Unicast,
                ..*family
            };
            if n.families.contains(&without) {
                let why = format!(
                    "{} has both {family} and {without}: with `mpls` they are the same routes",
                    n.label()
                );
                self.err(n.pos, why);
            }
            let several = (n.add_path_receive.iter())
                .chain(n.add_path_send.iter().map(|(f, _)| f))
                .any(|f| f == family);
            if several {
                let why = format!("{}: `add-path` is not done for {family}", n.label());
                self.err(n.pos, why);
            }
        }
    }
}
