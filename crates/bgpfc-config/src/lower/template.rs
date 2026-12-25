//! `template` blocks: statements that neighbors share. A neighbor is lowered
//! from its own statements and those of its template it does not override,
//! so that the rest of bgpfc never hears of templates.

use super::{Lowerer, NeighborBuilder};
use crate::error::Pos;
use crate::parser::Statement;

/// A `template NAME { ... }` block.
pub(super) struct Template<'s> {
    name: &'s str,
    block: &'s [Statement],
}

impl Lowerer {
    /// The templates of the file, wherever in it they are. Their statements
    /// are checked here, once, and for a template nobody uses too.
    pub(super) fn templates<'s>(&mut self, statements: &'s [Statement]) -> Vec<Template<'s>> {
        let mut out: Vec<Template<'s>> = Vec::new();
        for s in statements.iter().filter(|s| s.keyword == "template") {
            let Some(block) = self.block(s, 1) else {
                continue;
            };
            let name = s.args[0].value.as_str();
            if out.iter().any(|t| t.name == name) {
                self.err(s.pos, format!("template `{name}` is defined twice"));
                continue;
            }
            let mut b = NeighborBuilder::new("`template`");
            for t in block {
                b.statement(self, t);
            }
            out.push(Template { name, block });
        }
        out
    }

    /// The builder of a neighbor with the statements `own`, which has read
    /// those its template adds. `None`, with an error, if it names a template
    /// there is not.
    pub(super) fn builder_with_template(
        &mut self,
        own: &[Statement],
        templates: &[Template<'_>],
        context: &'static str,
    ) -> Option<NeighborBuilder> {
        let mut b = NeighborBuilder::new(context);
        let mut used: Option<Pos> = None;
        let mut found = true;
        for s in own.iter().filter(|s| s.keyword == "template") {
            let Some(name) = self.arg(s) else {
                found = false;
                continue;
            };
            if used.replace(s.pos).is_some() {
                self.err(s.pos, "`template` is given more than once");
                continue;
            }
            let Some(template) = templates.iter().find(|t| t.name == name.value) else {
                self.err(name.pos, format!("undefined template `{}`", name.value));
                found = false;
                continue;
            };
            // What is wrong with the statements themselves has been said
            // where the template was read.
            let (errors, warnings) = (self.errors.len(), self.warnings.len());
            for t in template.block.iter().filter(|t| !overridden(own, t)) {
                b.statement(self, t);
            }
            self.errors.truncate(errors);
            self.warnings.truncate(warnings);
        }
        found.then_some(b)
    }
}

/// Whether a neighbor's `own` statements leave nothing of `t`, a statement of
/// its template.
fn overridden(own: &[Statement], t: &Statement) -> bool {
    own.iter().any(|o| same(o, t) || turns_off(o, t))
}

/// Whether the two say the same thing of a neighbor, so that only one of them
/// can hold.
fn same(a: &Statement, b: &Statement) -> bool {
    // How many of the first arguments say what the statement is about.
    let subject = match a.keyword.as_str() {
        "maximum-prefix"
        | "maximum-prefix-received"
        | "maximum-prefix-out"
        | "long-lived-graceful-restart" => 1,
        "add-path" => 2,
        _ => 0,
    };
    let excludes = |x: &str, y: &str| {
        let pair = (a.keyword.as_str(), b.keyword.as_str());
        pair == (x, y) || pair == (y, x)
    };
    (a.keyword == b.keyword
        && (a.args.iter().take(subject).map(|a| &a.value)).eq(b
            .args
            .iter()
            .take(subject)
            .map(|a| &a.value)))
        || excludes("password-file", "tcp-ao")
        || excludes("multihop", "ttl-security")
}

/// Whether `own` turns off, or leaves out, what `t` only tunes: alone, `t`
/// would be an error.
fn turns_off(own: &Statement, t: &Statement) -> bool {
    let has = |family: &str| own.args.iter().any(|a| a.value == family);
    let off =
        matches!(own.args.first(), Some(a) if matches!(a.value.as_str(), "no" | "off" | "false"));
    match (own.keyword.as_str(), t.keyword.as_str()) {
        ("graceful-restart", "restart-time" | "stale-time" | "long-lived-graceful-restart")
        | ("enhanced-refresh", "refresh-stale-time") => off,
        (
            "families",
            "maximum-prefix"
            | "maximum-prefix-received"
            | "maximum-prefix-out"
            | "long-lived-graceful-restart",
        ) => t.args.first().is_some_and(|f| !has(&f.value)),
        ("families", "add-path") => t.args.get(1).is_some_and(|f| !has(&f.value)),
        ("families", "extended-next-hop") => !has("ipv4-unicast"),
        _ => false,
    }
}
