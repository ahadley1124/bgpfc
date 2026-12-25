//! The `bgpsec` block and the statements of that name of a neighbor (`docs/config.md`, "Signed
//! paths").

use std::path::PathBuf;

use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::PeerKind;

use super::{Lowerer, Once};
use crate::ast::{Bgpsec, Config, Neighbor, NotValid};
use crate::error::Pos;
use crate::parser::Statement;

/// The statements of a neighbor, as they are read.
pub(super) struct Builder {
    on: Once<Option<bool>>,
    not_valid: Once<NotValid>,
    /// Where the latter is.
    at: Option<Pos>,
}

impl Builder {
    pub(super) fn new() -> Builder {
        Builder {
            on: Once::new("bgpsec"),
            not_valid: Once::new("bgpsec-not-valid"),
            at: None,
        }
    }

    pub(super) fn statement(&mut self, l: &mut Lowerer, s: &Statement) {
        if s.keyword == "bgpsec" {
            self.on.read(l, s, |l, s| {
                let a = l.arg(s)?;
                match a.value.as_str() {
                    "no" => Some(None),
                    "yes" => Some(Some(false)),
                    "required" => Some(Some(true)),
                    _ => {
                        let found =
                            format!("expected `yes`, `no` or `required`, found `{}`", a.value);
                        l.err(a.pos, found);
                        None
                    }
                }
            });
        } else {
            self.at = Some(s.pos);
            self.not_valid.read(l, s, |l, s| {
                let a = l.arg(s)?;
                match a.value.as_str() {
                    "accept" => Some(NotValid::Accept),
                    "drop" => Some(NotValid::Drop),
                    _ => {
                        let found = format!("expected `accept` or `drop`, found `{}`", a.value);
                        l.err(a.pos, found);
                        None
                    }
                }
            });
        }
    }

    pub(super) fn value(&self) -> Option<Bgpsec> {
        self.on.value.flatten().map(|required| Bgpsec {
            required,
            not_valid: self.not_valid.value.unwrap_or_default(),
        })
    }

    /// Where it is said what is to become of paths that are not valid, of a neighbor that sends
    /// no signed ones.
    pub(super) fn idle(&self) -> Option<Pos> {
        // One that is wrong has been reported.
        let off = !self.on.seen || self.on.value == Some(None);
        self.at.filter(|_| off)
    }
}

impl Lowerer {
    pub(super) fn bgpsec(&mut self, s: &Statement) -> Option<PathBuf> {
        let mut file = Once::new("key-file");
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "key-file" => file.read(self, t, |l, t| l.absolute_path(t, "")),
                _ => self.unknown(t, "`bgpsec`"),
            }
        }
        if !file.seen {
            self.err(s.pos, "`bgpsec` needs `key-file`");
        }
        file.value
    }

    /// What signed paths cannot be with.
    pub(super) fn with_signed_paths(&mut self, config: &Config) {
        for n in config.neighbor_blocks().filter(|n| n.bgpsec.is_some()) {
            self.signed(config, n);
        }
    }

    fn signed(&mut self, config: &Config, n: &Neighbor) {
        let mut why = Vec::new();
        if config.confederation.is_some() {
            why.push("`bgpsec` is not done in a `confederation` (RFC 8205 §4.3)");
        }
        // The signature is that of one AS, and the path would name two.
        if n.local_as.is_some() {
            why.push("`bgpsec` cannot be with `local-as` (RFC 8206)");
        }
        let unicast = [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST];
        if !n.families.iter().any(|f| unicast.contains(f)) {
            why.push("`bgpsec` is for `ipv4-unicast` and `ipv6-unicast`");
        }
        let drops = n.bgpsec.is_some_and(|b| b.not_valid == NotValid::Drop);
        if drops && config.kind(n) != PeerKind::External {
            why.push("`bgpsec-not-valid` is for external neighbors: a path from our own AS is not checked");
        }
        for why in why {
            self.err(n.pos, format!("{}: {why}", n.label()));
        }
    }
}
