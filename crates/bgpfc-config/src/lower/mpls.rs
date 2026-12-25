//! The `mpls` block (`docs/config.md`, "Labels"), and what it asks of neighbors.

use bgpfc_wire::nlri::Codec;
use bgpfc_wire::types::{AddressFamily, Safi};
use bgpfc_wire::vpn::Label;

use super::{Lowerer, Once};
use crate::ast::{Config, Mpls, Neighbor};
use crate::parser::Statement;

/// Whether the routes of `family` have a label each, and are of no VPN.
fn is_labeled(family: AddressFamily) -> bool {
    matches!(Codec::of(family), Some(Codec::Labeled { vpn: false, .. }))
}

impl Lowerer {
    pub(super) fn mpls(&mut self, s: &Statement) -> Option<Mpls> {
        let mut labels = Once::new("labels");
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "labels" => labels.read(self, t, |l, t| {
                    let [first, last] = l.args(t, 2)? else {
                        return None;
                    };
                    let mut label = |a| {
                        let n = l.parse::<u32>(a, "a label (16 to 1048575)")?;
                        let label = Label::new(n).filter(|l| *l >= Label::FIRST);
                        if label.is_none() {
                            l.err(a.pos, format!("`{n}` is not a label from 16 to 1048575"));
                        }
                        label
                    };
                    let range = Mpls {
                        first: label(first)?,
                        last: label(last)?,
                    };
                    if range.last < range.first {
                        l.err(last.pos, "the last label is before the first");
                    }
                    Some(range)
                }),
                _ => self.unknown(t, "`mpls`"),
            }
        }
        if !labels.seen {
            self.err(s.pos, "`mpls` needs `labels`");
        }
        labels.value
    }

    /// What cannot be where the routes with labels are routes like others.
    pub(super) fn with_labels(&mut self, config: &Config) {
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
