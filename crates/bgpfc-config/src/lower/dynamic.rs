//! `dynamic-neighbors` blocks: neighbors known by the range their addresses
//! are in, that come and go with their sessions.

use bgpfc_wire::prefix::Prefix;

use super::template::Template;
use super::{Lowerer, Once};
use crate::ast::{DEFAULT_DYNAMIC_LIMIT, DynamicNeighbors, MAX_DYNAMIC_LIMIT};
use crate::parser::Statement;

/// Statements that mean nothing for a neighbor that always connects to us.
const NOT_DYNAMIC: [&str; 2] = ["passive", "port"];

impl Lowerer {
    /// `dynamic-neighbors PREFIX { ... }`.
    pub(super) fn dynamic(
        &mut self,
        s: &Statement,
        templates: &[Template<'_>],
    ) -> Option<DynamicNeighbors> {
        let block = self.block(s, 1)?;
        let prefix: Prefix = self.parse(&s.args[0], "a prefix (`address/length`)")?;
        let mut limit = Once::new("limit");
        let mut own = Vec::new();
        for t in block {
            if t.keyword == "limit" {
                let v = self.dynamic_limit(t);
                limit.set(self, t.pos, v);
            } else if NOT_DYNAMIC.contains(&t.keyword.as_str()) {
                self.err(
                    t.pos,
                    format!(
                        "`{}` is for a neighbor we connect to; those of `dynamic-neighbors` \
                         connect to us",
                        t.keyword
                    ),
                );
            } else {
                own.push(t.clone());
            }
        }
        let mut neighbor = self.neighbor_block(
            s.pos,
            &own,
            templates,
            "`dynamic-neighbors`",
            (prefix.addr(), Some(prefix)),
        )?;
        neighbor.passive = true;
        Some(DynamicNeighbors {
            prefix,
            limit: limit.value.unwrap_or(DEFAULT_DYNAMIC_LIMIT),
            neighbor,
            names: None,
        })
    }

    /// `limit N`: each neighbor is a thread and a share of the memory, so
    /// there is always one.
    fn dynamic_limit(&mut self, s: &Statement) -> Option<u32> {
        let a = self.arg(s)?;
        let n = a.value.parse::<u32>().ok();
        let limit = n.filter(|n| (1..=MAX_DYNAMIC_LIMIT).contains(n));
        if limit.is_none() {
            let text = format!(
                "`{}` is not a number of neighbors, 1 to {MAX_DYNAMIC_LIMIT}",
                a.value
            );
            self.err(a.pos, text);
        }
        limit
    }
}
