//! `--scenario swing`: a neighbor that is never at rest, to find what a daemon
//! keeps that it should not, and what breaks it.
//!
//! The table is announced and withdrawn in part, up to all of it and down to
//! nothing; routes get other attributes; one prefix changes over and over; and
//! now and then the session ends, with a Cease or without a word, and is set up
//! again with the part of the table there was. What is announced at the end is
//! in the last line, to compare with what the daemon has.

use std::io::Write;
use std::thread;
use std::time::{Duration, Instant};

use bgpfc_prof::Line;
use bgpfc_wire::prefix::Prefix;

use crate::pack::Packer;
use crate::rng::Rng;
use crate::scenario::{Plan, RunError, end_of_rib, establish, say};
use crate::speaker::Session;
use crate::table::{Route, Table, family_of};

/// Routes of one step at the most: larger ones are cut, so that the time is
/// looked at in between.
const STEP: usize = 50_000;

/// What is announced: the first `active` of the routes in an order drawn once.
struct Swing<'a> {
    plan: &'a Plan,
    session: Session,
    table: &'a Table,
    routes: Vec<Route>,
    active: usize,
    rng: Rng,
}

pub(crate) fn run(
    plan: &Plan,
    session: Session,
    table: &Table,
    duration: Duration,
    out: &mut dyn Write,
) -> Result<Session, RunError> {
    let mut rng = Rng::new(plan.seed ^ 0x7377_696e_6700_0000);
    let mut routes = table.routes.clone();
    for i in (1..routes.len()).rev() {
        routes.swap(i, rng.index(i + 1));
    }
    let mut s = Swing {
        plan,
        session,
        table,
        active: routes.len(),
        routes,
        rng,
    };
    let start = Instant::now();
    let mut steps = 0u64;
    while start.elapsed() < duration {
        let step = s.step(out)?;
        steps += 1;
        let mut l = Line::default();
        l.field("event", "swing")
            .field("step", step)
            .field("active", s.active)
            .field("s", start.elapsed().as_secs());
        say(out, &l)?;
        let pause = s.rng.below(3000);
        thread::sleep(Duration::from_millis(pause));
    }
    let v4 = (s.routes[..s.active].iter())
        .filter(|r| r.prefix.addr().is_ipv4())
        .count();
    let mut l = Line::default();
    l.field("event", "swung")
        .field("steps", steps)
        .field("ipv4", v4)
        .field("ipv6", s.active - v4);
    say(out, &l)?;
    Ok(s.session)
}

impl Swing<'_> {
    /// Do something. What it was.
    fn step(&mut self, out: &mut dyn Write) -> Result<&'static str, RunError> {
        Ok(match self.rng.below(100) {
            0..45 => {
                let to = self.rng.index(self.routes.len() + 1);
                self.move_to(to)?;
                "part"
            }
            45..52 => {
                self.move_to(0)?;
                "nothing"
            }
            52..60 => {
                self.move_to(self.routes.len())?;
                "all"
            }
            60..80 => {
                self.other_paths()?;
                "paths"
            }
            80..92 => {
                self.flap_one()?;
                "one"
            }
            92..96 => {
                self.session.cease()?;
                self.again(out)?;
                "cease"
            }
            _ => {
                // Dropped as a machine that crashed drops it.
                self.session.abort();
                self.again(out)?;
                "crash"
            }
        })
    }

    fn packer(&self) -> Packer {
        let n = &self.session.negotiated;
        Packer::new(n.four_octet_as, n.extended)
    }

    fn announce(&mut self, from: usize, to: usize) -> Result<(), RunError> {
        for part in self.routes[from..to].chunks(STEP) {
            let messages = self.packer().routes(&self.table.sets, part)?;
            self.session.send(&messages)?;
        }
        Ok(())
    }

    /// Have `to` routes announced.
    fn move_to(&mut self, to: usize) -> Result<(), RunError> {
        if to > self.active {
            self.announce(self.active, to)?;
        } else {
            for part in self.routes[to..self.active].chunks(STEP) {
                let mut messages = Vec::new();
                let (v4, v6): (Vec<Prefix>, Vec<Prefix>) =
                    (part.iter().map(|r| r.prefix)).partition(|p| p.addr().is_ipv4());
                for prefixes in [v4, v6].iter().filter(|p| !p.is_empty()) {
                    let family = family_of(&prefixes[0]);
                    self.packer().withdraw(family, prefixes, &mut messages)?;
                }
                self.session.send(&messages)?;
            }
        }
        self.active = to;
        Ok(())
    }

    /// Give up to a tenth of what is announced other attributes, as an outage
    /// further away does.
    fn other_paths(&mut self) -> Result<(), RunError> {
        if self.active == 0 {
            return Ok(());
        }
        let n = self.rng.index(self.active.div_ceil(10)) + 1;
        let from = self.rng.index(self.active - n + 1);
        for i in from..from + n {
            // One another route of the family has.
            let k = self.rng.index(self.active);
            let other = self.routes[k];
            if family_of(&other.prefix) == family_of(&self.routes[i].prefix) {
                self.routes[i].set = other.set;
            }
        }
        self.announce(from, from + n)
    }

    /// Withdraw and announce one route many times.
    fn flap_one(&mut self) -> Result<(), RunError> {
        if self.active == 0 {
            return Ok(());
        }
        let r = self.routes[self.rng.index(self.active)];
        let family = family_of(&r.prefix);
        let mut messages = Vec::new();
        for _ in 0..self.rng.below(2000) {
            self.packer().withdraw(family, &[r.prefix], &mut messages)?;
            let set = &self.table.sets[r.set as usize];
            (self.packer()).announce(family, set, &[r.prefix], &mut messages)?;
        }
        self.session.send(&messages)?;
        Ok(())
    }

    /// A new session, with what was announced over the last.
    fn again(&mut self, out: &mut dyn Write) -> Result<(), RunError> {
        thread::sleep(Duration::from_millis(self.rng.below(5000)));
        self.session = establish(self.plan, out, None)?;
        self.announce(0, self.active)?;
        end_of_rib(&self.session, &self.packer(), &self.table.families())?;
        Ok(())
    }
}
