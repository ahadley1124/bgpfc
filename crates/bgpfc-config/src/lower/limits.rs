//! `maximum-prefix`, `maximum-prefix-received` and `maximum-prefix-out`
//! (RFC 4271 §6.7; RFC 7454 §8; `docs/config.md`, "Prefix limits").

use std::time::Duration;

use super::{Lowerer, NeighborBuilder};
use crate::ast::{DEFAULT_LIMIT_WARNING, LimitAction, LimitOn, MaximumPrefix};
use crate::parser::{Arg, Statement};

/// The longest a session may be kept down for having had too many routes: a
/// day.
const MAX_RESTART: u32 = 86_400;

impl NeighborBuilder {
    /// `KEYWORD FAMILY N [warn PERCENT|off] [action ACTION]`, at most once
    /// for each family; only `maximum-prefix` takes the options.
    pub(super) fn maximum_prefix(&mut self, l: &mut Lowerer, t: &Statement, on: LimitOn) {
        let keyword = on.keyword();
        let ([family, max, options @ ..], None) = (&t.args[..], &t.block) else {
            l.err(
                t.pos,
                format!("`{keyword}` takes a family and a number of prefixes"),
            );
            return;
        };
        let family = l.family(family);
        let max = l.parse::<u32>(max, "a number of prefixes (1-4294967295)");
        let options = l.limit_options(on, options);
        let (Some(family), Some(max), Some((warn, action))) = (family, max, options) else {
            return;
        };
        if max == 0 {
            l.err(
                t.pos,
                format!("{keyword} must be at least 1; a policy rejects routes"),
            );
        } else if (self.maximum_prefix.iter()).any(|m| (m.on, m.family) == (on, family)) {
            l.err(
                t.pos,
                format!("`{keyword}` is given more than once for {family}"),
            );
        } else {
            self.maximum_prefix.push(MaximumPrefix {
                on,
                family,
                max,
                warn,
                action,
            });
        }
    }
}

impl Lowerer {
    /// The warning level and the action.
    fn limit_options(
        &mut self,
        on: LimitOn,
        mut rest: &[Arg],
    ) -> Option<(Option<u8>, LimitAction)> {
        // The other two have no room for a choice: routes rejected by policy
        // are not kept anyway, and those sent are ours to hold back.
        if on != LimitOn::Accepted {
            if let Some(extra) = rest.first() {
                self.err(
                    extra.pos,
                    format!("`{}` takes only a family and a number", on.keyword()),
                );
                return None;
            }
            return Some(if on == LimitOn::Sent {
                (None, LimitAction::Discard)
            } else {
                (None, LimitAction::Shutdown)
            });
        }
        let (mut warn, mut action) = (None, None);
        while let [kw, value, more @ ..] = rest {
            rest = more;
            match kw.value.as_str() {
                "warn" if warn.is_none() => warn = Some(self.warning(value).ok()?),
                "action" if action.is_none() => {
                    action = Some(match value.value.as_str() {
                        "shutdown" => LimitAction::Shutdown,
                        "discard" => LimitAction::Discard,
                        "log" => LimitAction::Log,
                        "disable" => LimitAction::Disable,
                        "restart" => {
                            let secs = rest.first();
                            rest = rest.get(1..).unwrap_or_default();
                            self.restart_after(value, secs)?
                        }
                        _ => {
                            self.err(
                                value.pos,
                                format!(
                                    "`{}` is not `shutdown`, `restart SECONDS`, `disable`, `discard` or `log`",
                                    value.value
                                ),
                            );
                            return None;
                        }
                    });
                }
                "warn" | "action" => {
                    self.err(kw.pos, format!("`{}` is given more than once", kw.value));
                    return None;
                }
                _ => {
                    self.err(
                        kw.pos,
                        format!("expected `warn` or `action`, found `{}`", kw.value),
                    );
                    return None;
                }
            }
        }
        if let [kw] = rest {
            self.err(
                kw.pos,
                format!("`{}` is not `warn PERCENT` or `action ACTION`", kw.value),
            );
            return None;
        }
        Some((
            warn.unwrap_or(Some(DEFAULT_LIMIT_WARNING)),
            action.unwrap_or(LimitAction::Shutdown),
        ))
    }

    /// `PERCENT` or `off`.
    fn warning(&mut self, a: &Arg) -> Result<Option<u8>, ()> {
        if a.value == "off" {
            return Ok(None);
        }
        let percent = (self.parse::<u8>(a, "a percentage (1-100) or `off`")).ok_or(())?;
        if !(1..=100).contains(&percent) {
            self.err(a.pos, "warn takes 1 to 100 percent, or `off`");
            return Err(());
        }
        Ok(Some(percent))
    }

    fn restart_after(&mut self, kw: &Arg, secs: Option<&Arg>) -> Option<LimitAction> {
        let Some(secs) = secs else {
            self.err(kw.pos, "`action restart` needs a number of seconds");
            return None;
        };
        let n = self.parse::<u32>(secs, "a number of seconds (1-86400)")?;
        if !(1..=MAX_RESTART).contains(&n) {
            self.err(secs.pos, "`action restart` takes 1 to 86400 seconds");
            return None;
        }
        Some(LimitAction::Restart(Duration::from_secs(n.into())))
    }
}
