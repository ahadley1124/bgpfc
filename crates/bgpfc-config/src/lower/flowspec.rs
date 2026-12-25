//! The `flowspec` block (`docs/config.md`, "Flow specifications").

use super::{Lowerer, Once};
use crate::ast::Flowspec;
use crate::parser::Statement;

impl Lowerer {
    pub(super) fn flowspec(&mut self, s: &Statement) -> Option<Flowspec> {
        let mut install = Once::new("install");
        let mut maximum_rules = Once::new("maximum-rules");
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "install" => install.read(self, t, Self::yes_no),
                "maximum-rules" => maximum_rules.read(self, t, |l, t| {
                    let a = l.arg(t)?;
                    let n = a.value.parse().ok().filter(|n| (1..=10_000).contains(n));
                    if n.is_none() {
                        l.err(
                            a.pos,
                            format!("`{}` is not a number from 1 to 10000", a.value),
                        );
                    }
                    n
                }),
                _ => self.unknown(t, "`flowspec`"),
            }
        }
        let d = Flowspec::default();
        Some(Flowspec {
            install: install.value.unwrap_or(d.install),
            maximum_rules: maximum_rules.value.unwrap_or(d.maximum_rules),
        })
    }
}
