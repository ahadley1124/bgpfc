//! `mrt { ... }`: the files of RFC 6396.

use std::ops::RangeInclusive;

use super::{Lowerer, Once};
use crate::ast::{DEFAULT_MRT_ROTATE, Mrt, MrtFile};
use crate::parser::Statement;

/// How long one file may cover, in seconds: from a minute, the least a name
/// with `%M` tells apart, to a day.
const PERIODS: RangeInclusive<u32> = 60..=86_400;

/// The conversions a file name takes.
const CONVERSIONS: &str = "YmdHMS%";

impl Lowerer {
    pub(super) fn mrt(&mut self, s: &Statement) -> Option<Mrt> {
        let mut table = Once::new("table");
        let mut updates = Once::new("updates");
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "table" => {
                    let v = self.mrt_file(t, "interval", None);
                    table.set(self, t.pos, v);
                }
                "updates" => {
                    let v = self.mrt_file(t, "rotate", Some(DEFAULT_MRT_ROTATE));
                    updates.set(self, t.pos, v);
                }
                _ => self.unknown(t, "`mrt`"),
            }
        }
        if !table.seen && !updates.seen {
            self.err(s.pos, "`mrt` needs a `table`, an `updates`, or both");
        }
        Some(Mrt {
            table: table.value,
            updates: updates.value,
            only: Vec::new(),
            whole_seconds: false,
        })
    }

    /// `KEYWORD FILE [OPTION SECONDS];`, where the option may be left out if
    /// there is a `default`.
    fn mrt_file(&mut self, t: &Statement, option: &str, default: Option<u32>) -> Option<MrtFile> {
        if t.block.is_some() {
            self.err(t.pos, format!("`{}` does not take a block", t.keyword));
            return None;
        }
        let (file, period) = match (t.args.as_slice(), default) {
            ([file], Some(default)) => (file, default),
            ([file, word, seconds], _) if word.value == option => {
                let n = seconds.value.parse().ok().filter(|n| PERIODS.contains(n));
                if n.is_none() {
                    self.err(
                        seconds.pos,
                        format!("`{}` is not a number of seconds (60-86400)", seconds.value),
                    );
                }
                (file, n?)
            }
            _ => {
                let (open, close) = default.map_or(("", ""), |_| ("[", "]"));
                self.err(
                    t.pos,
                    format!("`{}` takes FILE {open}{option} SECONDS{close}", t.keyword),
                );
                return None;
            }
        };
        if !file.value.starts_with('/') {
            self.err(
                file.pos,
                format!(
                    "`{}` needs an absolute path, found `{}`",
                    t.keyword, file.value
                ),
            );
            return None;
        }
        let mut rest = file.value.chars();
        while let Some(c) = rest.next() {
            if c == '%' && !rest.next().is_some_and(|c| CONVERSIONS.contains(c)) {
                self.err(
                    file.pos,
                    "a file name takes `%Y`, `%m`, `%d`, `%H`, `%M`, `%S` and `%%`",
                );
                return None;
            }
        }
        Some(MrtFile {
            name: file.value.clone(),
            period,
        })
    }
}
