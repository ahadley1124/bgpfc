//! `show babel`, which `bgpfc-igpd` answers for each protocol ([`crate::igpd`]).

use bgpfc_birdc::command::{Babel, ShowBabel};
use bgpfc_birdc::reply::code;

use super::{Done, Failed, Out, Session, nothing};

/// The number of the lines about `what`.
const fn number(what: Babel) -> u16 {
    match what {
        Babel::Interfaces => code::BABEL_INTERFACES,
        Babel::Neighbors => code::BABEL_NEIGHBORS,
        Babel::Entries | Babel::Routes => code::BABEL_ENTRIES,
    }
}

impl Session<'_> {
    pub(super) fn babel(&self, b: &ShowBabel, out: &mut dyn Out) -> Done {
        let v = self.view()?;
        let listed = v.config.bird.iter().flat_map(|s| s.listed());
        let of = listed.filter(|p| p.kind == "Babel");
        let of = of.filter(|p| match &b.name {
            Some(name) => **name == *p.name,
            None => !p.disabled,
        });
        let mut is_first = true;
        for p in of {
            if !std::mem::take(&mut is_first) {
                out.line(number(b.what), "")?;
            }
            if p.disabled {
                out.line(number(b.what), &format!("{}: is not up", p.name))?;
                continue;
            }
            let pattern = b.interface.as_ref();
            let pattern = pattern.map_or_else(String::new, |i| format!(" \"{i}\""));
            let line = format!("show babel {} {}{pattern}", b.what.word(), p.name);
            let failed = |e| Failed::Said(code::RELOAD_FAILED, e);
            let mut lines = self.ctx.igpd.ask(&line).map_err(failed)?;
            let last = lines.pop();
            for (code, text) in lines {
                out.line(code, &text)?;
            }
            // There is nothing in it but if something went wrong.
            if let Some((code, text)) = last.filter(|(code, _)| *code != code::OK) {
                return Err(Failed::Said(code, text));
            }
        }
        if is_first {
            return Err(Session::not_running("Babel", b.name.as_deref()));
        }
        Ok(nothing())
    }
}
