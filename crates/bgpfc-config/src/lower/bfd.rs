//! `bfd` of a neighbor (RFC 5880, RFC 5882 §4.2).

use std::num::{NonZeroU8, NonZeroU32};

use super::{Lowerer, NeighborBuilder, Once};
use crate::ast::{Bfd, BfdAuth, BfdMethod, DEFAULT_BFD_INTERVAL, DEFAULT_BFD_MULTIPLIER};
use crate::parser::Statement;

/// The least and the most `interval` takes, in milliseconds. A session is as
/// good as the timers of the threads that serve it, and one slower than a
/// minute finds nothing the hold timer does not.
const INTERVALS: std::ops::RangeInclusive<u32> = 50..=60_000;

impl NeighborBuilder {
    /// `bfd yes;`, `bfd no;` or `bfd { ... }`.
    pub(super) fn bfd(&mut self, l: &mut Lowerer, s: &Statement) {
        if s.block.is_some() {
            let v = l.bfd_block(s);
            self.bfd_on.set(l, s.pos, Some(v.is_some()));
            self.bfd = v;
        } else {
            let on = l.yes_no(s);
            self.bfd_on.set(l, s.pos, on);
            self.bfd = (on == Some(true)).then(Bfd::default);
        }
    }
}

impl Lowerer {
    /// `bfd { ... }`.
    fn bfd_block(&mut self, s: &Statement) -> Option<Bfd> {
        let block = self.block(s, 0)?;
        let mut interval = Once::new("interval");
        let mut multiplier = Once::new("multiplier");
        let mut multihop = Once::new("multihop");
        let mut file = Once::new("password-file");
        let mut key_id = Once::new("password-id");
        let mut meticulous = Once::new("meticulous");
        for t in block {
            match t.keyword.as_str() {
                "interval" => {
                    let v = self.bfd_interval(t);
                    interval.set(self, t.pos, v);
                }
                "multiplier" => {
                    let v = self.parse_arg::<NonZeroU8>(t, "a number of packets (1-255)");
                    multiplier.set(self, t.pos, v);
                }
                "multihop" => {
                    let v = self.yes_no(t);
                    multihop.set(self, t.pos, v);
                }
                "password-file" => {
                    let v = self.path(t);
                    file.set(self, t.pos, v);
                }
                "password-id" => {
                    let v = self.parse_arg::<u8>(t, "a key ID (0-255)");
                    key_id.set(self, t.pos, v);
                }
                "meticulous" => {
                    let v = self.yes_no(t);
                    meticulous.set(self, t.pos, v);
                }
                _ => self.unknown(t, "`bfd`"),
            }
        }
        if !file.seen && (key_id.seen || meticulous.seen) {
            self.err(
                s.pos,
                "`password-id` and `meticulous` need a `password-file`",
            );
        }
        Some(Bfd {
            interval: interval.value.unwrap_or(DEFAULT_BFD_INTERVAL),
            receive: None,
            idle: None,
            passive: false,
            multiplier: multiplier.value.unwrap_or(DEFAULT_BFD_MULTIPLIER),
            multihop: multihop.value,
            auth: file.value.map(|file| BfdAuth {
                method: BfdMethod::Sha1,
                keys: Vec::new(),
                file,
                key_id: key_id.value.unwrap_or(1),
                meticulous: meticulous.value.unwrap_or(true),
            }),
        })
    }

    fn bfd_interval(&mut self, t: &Statement) -> Option<NonZeroU32> {
        let a = self.arg(t)?;
        let v = a.value.parse().ok().filter(|n| INTERVALS.contains(n));
        if v.is_none() {
            self.err(
                a.pos,
                format!("`{}` is not a number of milliseconds (50-60000)", a.value),
            );
        }
        v.and_then(NonZeroU32::new)
    }
}
