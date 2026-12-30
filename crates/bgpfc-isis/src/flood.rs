//! Flooding: LSPs go to everybody, each router keeps the newest, and lists of them show
//! who lacks which.
//!
//! Implements: RFC 1142 §7.3.14 to §7.3.17, as amended by RFC 3719 §7 and §8; RFC 5304
//! §2, RFC 6232 §3 and RFC 6233 §3 (purges).

use std::cmp::Ordering;
use std::time::{Duration, Instant};

use crate::circuit::Circuit;
use crate::db::{self, Entry, MAX_AGE, Seconds, ZERO_AGE};
use crate::engine::{Drop, Event, Isis, Output};
use crate::id::{Level, LspId, NodeId, SystemId};
use crate::pdu::{Frame, Kind, List, Lsp};
use crate::tlv::{self, PURGED_BY};

/// "`minimumLSPTransmissionInterval`" (§7.3.21): when an LSP goes again to a neighbor on
/// a link of two that has not acknowledged it.
const AGAIN: Duration = Duration::from_secs(5);
/// "`minimumBroadcastLSPTransmissionInterval`".
const REST: Duration = Duration::from_millis(33);
/// LSPs that go together before a rest (§7.3.15.6: "no more than 10").
const BURST: usize = 10;
/// "`completeSNPInterval`".
const LIST_EVERY: Duration = Duration::from_secs(10);
/// Less than "`partialSNPInterval`", which is 2 s at most: how long to gather what is to
/// be asked for or acknowledged.
const ASK_AFTER: Duration = Duration::from_millis(200);
/// LSPs that one level can have. An honest network has far fewer.
const MOST: usize = 65_536;
/// Our own LSPs are said again when they have this left: "`maximumLSPGenerationInterval`"
/// is 15 minutes (§7.3.21), so 300 s, and more for some, that not all go at once.
const RENEW: u32 = 300;

/// How often in all we go past an LSP of ours that is not authentic: a few times what there is of
/// after a start.
const OUTBID: u16 = 1024;
/// And up to which number: with one renewal in 15 minutes no LSP comes near it.
const BELIEVED: u32 = 1 << 31;

/// The TLVs that a purge may have (RFC 6233 §2, §4): authentication, who did it, and a name.
const OF_A_PURGE: [u8; 3] = [tlv::AUTH, PURGED_BY, tlv::HOSTNAME];

/// Which of two LSPs of one ID is newer (§7.3.16.1, §7.3.16.3): a purge, of those with
/// one number.
fn compare(a: &tlv::Entry, b: &tlv::Entry) -> Ordering {
    let rank = |e: &tlv::Entry| (e.sequence, e.lifetime == 0);
    rank(a).cmp(&rank(b))
}

/// When something is to be done about `entry`: ours are renewed in time, not all at once.
fn due(id: LspId, entry: &Entry, own: bool) -> Seconds {
    let early = RENEW + u32::from(id.number) % 60;
    if own && !entry.purged {
        entry.until.saturating_sub(early)
    } else {
        entry.until
    }
}

impl Isis {
    /// Queue `id` on every circuit with a neighbor at `level`, but on `except`, and forget
    /// what was to be asked or said of it.
    fn spread(&mut self, level: Level, id: LspId, except: Option<u32>, now: Instant) {
        for (index, circuit) in &mut self.circuits {
            if !circuit.has_up(level) {
                continue;
            }
            let side = circuit.side_mut(level);
            side.ask.remove(&id);
            if Some(*index) == except {
                side.send.clear(id);
            } else {
                side.send.put(id, now);
            }
        }
    }

    /// Ask for `id` on `circuit`, or acknowledge it.
    fn ask(
        circuit: &mut Circuit,
        level: Level,
        id: LspId,
        as_it_came: Option<tlv::Entry>,
        now: Instant,
    ) {
        let side = circuit.side_mut(level);
        side.ask.insert(id, as_it_came);
        side.ask_at.get_or_insert(now + ASK_AFTER);
    }

    /// Put `entry` in the database.
    pub(crate) fn store(&mut self, level: Level, id: LspId, entry: Entry, now: Instant) {
        let domain = self.domain_mut(level);
        let own = domain.own.contains(&id);
        let at = due(id, &entry, own);
        let old = domain.db.insert(id, entry);
        if let Some(old) = &old {
            // It may have been ours then, or not.
            domain.due.remove(&(due(id, old, false), id));
            domain.due.remove(&(due(id, old, true), id));
        }
        domain.due.insert((at, id));
        self.sweep_at = Some(self.sweep_at.map_or(at, |s| s.min(at)));
        let db = &self.domain(level).db;
        // The routes depend on what it says, not on its number.
        let said = |e: &Entry| (e.purged, e.flags(), e.octets[27..].to_vec());
        if old.as_ref().map(said) != db.get(&id).map(said) {
            self.spf.request(now);
        }
    }

    /// An LSP came (§7.3.15.1), by the neighbor `by`.
    pub(crate) fn take_lsp(
        &mut self,
        (index, by): (u32, SystemId),
        level: Level,
        frame: &Frame<'_>,
        now: Instant,
        out: &mut Vec<Output>,
    ) -> Result<(), Drop> {
        if let Err(why) = self.config.auth(level).verify(frame) {
            self.outbid(level, frame, now, out);
            return Err(Drop::Auth(why));
        }
        let new = frame.lsp().map_err(|_| Drop::Malformed)?.entry;
        // RFC 3719 §8: "Most implementations today ... simply drop the LSP"; and a purge
        // has the checksum of what it was (§7.3.16.4, note).
        if new.lifetime != 0 && !frame.is_intact() {
            return Err(Drop::Checksum);
        }
        self.check_purge(level, frame, new.lifetime == 0)?;
        let (id, purged) = (new.id, new.lifetime == 0);
        let domain = self.domain(level);
        let ours = domain.own.contains(&id);
        let clock = self.seconds(now);
        let old = domain.db.get(&id).map(|e| e.entry(clock));
        let order = old.map_or(Ordering::Greater, |old| compare(&new, &old));
        // §7.3.16.2: one number, and not one content.
        let confused = order == Ordering::Equal
            && !purged
            && old.is_some_and(|old| old.checksum != new.checksum);
        let Some(circuit) = self.circuits.get_mut(&index) else {
            return Ok(());
        };
        let lan = circuit.is_lan();
        let is_ours = id.node.system == self.config.system;
        if is_ours && ours && (order == Ordering::Greater || confused) {
            // §7.3.16.1: "it shall change its sequence number to be the next number
            // greater than the new one received".
            if purged {
                out.push(purged_by(level, id, frame));
            }
            if new.sequence == u32::MAX {
                // There is no greater one: what is out there is to go first.
                self.store_as_it_came(level, frame, now);
            }
            // A greater one may have come that we have not gone past yet.
            let floor = self.domain_mut(level).floor.entry(id).or_default();
            *floor = new.sequence.max(*floor);
            if new.sequence == u32::MAX {
                self.originate(now, out);
            } else {
                // No faster than for any other reason: another system with our ID has its own
                // LSP to say each time that it sees ours.
                self.changed(now);
            }
            return Ok(());
        }
        if is_ours && !ours && !purged && order == Ordering::Greater {
            // §7.3.15.1 c): of "a previous incarnation of the system".
            self.store_as_it_came(level, frame, now);
            self.purge(level, id, now);
            return Ok(());
        }
        match order {
            Ordering::Greater if old.is_none() && purged => {
                // §7.3.16.4 a): acknowledged and not kept.
                if !lan {
                    Isis::ask(circuit, level, id, Some(new), now);
                }
            }
            Ordering::Greater => {
                if old.is_none() && self.domain(level).db.len() >= MOST {
                    // §7.3.15.1: "It shall neither be stored nor acknowledged."
                    self.domain_mut(level).full = true;
                    self.changed(now);
                    return Err(Drop::Full);
                }
                if purged {
                    out.push(purged_by(level, id, frame));
                }
                if !purged || !self.store_with_who(level, frame, by, now) {
                    self.store_as_it_came(level, frame, now);
                }
                self.spread(level, id, Some(index), now);
                if let Some(c) = self.circuits.get_mut(&index).filter(|_| !lan) {
                    Isis::ask(c, level, id, None, now);
                }
            }
            Ordering::Equal if confused => self.purge(level, id, now),
            Ordering::Equal => {
                circuit.side_mut(level).send.clear(id);
                circuit.side_mut(level).ask.remove(&id);
                if !lan {
                    Isis::ask(circuit, level, id, None, now);
                }
            }
            Ordering::Less => {
                circuit.side_mut(level).ask.remove(&id);
                circuit.side_mut(level).send.put(id, now);
            }
        }
        Ok(())
    }

    /// RFC 6233 §3: "ISs MUST NOT accept LSPs with a non-zero Remaining Lifetime that
    /// contain the POI TLV", and "an implementation that implements authentication MUST
    /// NOT accept a purge that contains any TLV listed in the registry that is not
    /// acceptable in a purge".
    fn check_purge(&self, level: Level, frame: &Frame<'_>, purged: bool) -> Result<(), Drop> {
        let says_who = frame.tlvs.of(PURGED_BY).next().is_some();
        let more = frame
            .tlvs
            .iter()
            .any(|(kind, _)| !OF_A_PURGE.contains(&kind));
        let signed = !self.config.auth(level).is_none();
        if (!purged && says_who) || (purged && signed && more) {
            return Err(Drop::Purge);
        }
        Ok(())
    }

    /// RFC 5304 §2.1: a router that has begun anew with another password is told of its own LSPs
    /// from before, which it cannot take, and has to go past their numbers: "the IS-IS process
    /// SHOULD increase its own LSP Sequence Number accordingly". Anybody can send such a one, so
    /// it is not done for ever, and no number is believed that takes many of those there are.
    fn outbid(&mut self, level: Level, frame: &Frame<'_>, now: Instant, out: &mut Vec<Output>) {
        let Ok(Lsp { entry, .. }) = frame.lsp() else {
            return;
        };
        let domain = self.domain_mut(level);
        let floor = domain.floor.get(&entry.id).copied().unwrap_or(0);
        let ours = (domain.db.get(&entry.id)).filter(|_| domain.own.contains(&entry.id));
        let is_past = ours.is_some_and(|e| entry.sequence > e.sequence().max(floor));
        if is_past
            && entry.lifetime != 0
            && entry.sequence < BELIEVED
            && domain.outbid < OUTBID
            && frame.is_intact()
        {
            domain.outbid += 1;
            domain.floor.insert(entry.id, entry.sequence);
            self.originate(now, out);
        }
    }

    /// Store the purge in `frame`, if it does not say who made it, with that we have it from `by`.
    /// RFC 6232 §3: an IS "SHOULD add this TLV with both its own system ID and the system ID of
    /// the IS from which it received the purge". Whether it did.
    fn store_with_who(
        &mut self,
        level: Level,
        frame: &Frame<'_>,
        by: SystemId,
        now: Instant,
    ) -> bool {
        let Ok(Lsp { entry, .. }) = frame.lsp() else {
            return false;
        };
        if frame.tlvs.of(PURGED_BY).next().is_some() {
            return false;
        }
        let kind = Kind::Lsp(level);
        let auth = self.config.auth(level);
        let mut octets = frame.octets[..kind.header()].to_vec();
        auth.begin(&mut octets);
        for (kind, value) in frame.tlvs.iter().filter(|(kind, _)| *kind != tlv::AUTH) {
            tlv::push(&mut octets, kind, value);
        }
        let who = [&[2], &self.config.system.0[..], &by.0[..]].concat();
        tlv::push(&mut octets, PURGED_BY, &who);
        if octets.len() > self.lsp_size() {
            return false;
        }
        kind.end(&mut octets);
        auth.sign(kind, &mut octets);
        crate::pdu::sum(&mut octets);
        let new = Entry {
            octets: octets.into(),
            until: self.seconds(now) + u32::from(ZERO_AGE),
            purged: true,
        };
        self.store(level, entry.id, new, now);
        true
    }

    fn store_as_it_came(&mut self, level: Level, frame: &Frame<'_>, now: Instant) {
        let Ok(Lsp { entry, .. }) = frame.lsp() else {
            return;
        };
        let purged = entry.lifetime == 0;
        let left = if purged { ZERO_AGE } else { entry.lifetime };
        let new = Entry {
            octets: frame.octets.into(),
            until: self.seconds(now) + u32::from(left),
            purged,
        };
        self.store(level, entry.id, new, now);
    }

    /// Have everybody forget `id` (§7.3.16.4): its header goes out with no time left.
    pub(crate) fn purge(&mut self, level: Level, id: LspId, now: Instant) {
        let clock = self.seconds(now);
        let Some(old) = self.domain(level).db.get(&id) else {
            return;
        };
        if old.purged {
            return;
        }
        // "When a purge of an LSP with non-zero Remaining Lifetime is initiated, the
        // header shall be retained for MaxAge."
        let keep = if old.until > clock { MAX_AGE } else { ZERO_AGE };
        let mut octets = old.octets[..Kind::Lsp(level).header()].to_vec();
        crate::pdu::put(&mut octets, crate::pdu::LIFETIME, &[0, 0]);
        let auth = self.config.auth(level);
        auth.begin(&mut octets);
        // RFC 6232 §3: "If an IS generates a purge, it SHOULD include this TLV".
        let by = [&[1], &self.config.system.0[..]].concat();
        tlv::push(&mut octets, PURGED_BY, &by);
        Kind::Lsp(level).end(&mut octets);
        auth.sign(Kind::Lsp(level), &mut octets);
        // NOTE(interop): "A check of the checksum of a zero Remaining Lifetime LSP succeeds"
        // (§7.3.16.4), but FRR checks it, and leaves an LSP there whose purge fails.
        crate::pdu::sum(&mut octets);
        let entry = Entry {
            octets: octets.into(),
            until: clock + u32::from(keep),
            purged: true,
        };
        self.store(level, id, entry, now);
        self.spread(level, id, None, now);
    }

    /// LSPs whose time is up are purged, purges are forgotten, and ours renewed.
    ///
    /// Time: O(k log n), k those, n all there are.
    pub(crate) fn sweep(&mut self, now: Instant) {
        let clock = self.seconds(now);
        self.sweep_at = None;
        let mut next: Option<Seconds> = None;
        for level in Level::ALL {
            let domain = self.domain_mut(level);
            let (mut over, mut forget, mut renew) = (Vec::new(), Vec::new(), Vec::new());
            while let Some((_, id)) = domain.due.first().copied().filter(|(at, _)| *at <= clock) {
                domain.due.pop_first();
                // invariant: one that goes takes its time along.
                let e = domain.db.get(&id).unwrap();
                match (domain.own.contains(&id), e.purged) {
                    (true, false) => renew.push((id, e.sequence())),
                    (_, true) => forget.push(id),
                    (_, false) => over.push(id),
                }
            }
            let first = domain.due.first().map(|(at, _)| *at);
            next = [next, first].into_iter().flatten().min();
            let muted = domain.mute.values().any(|until| *until <= clock);
            let waiting = domain.mute.values().filter(|until| **until > clock).min();
            next = [next, waiting.copied()].into_iter().flatten().min();
            let domain = self.domain_mut(level);
            if muted || !renew.is_empty() {
                domain.mute.retain(|_, until| *until > clock);
                domain.floor.extend(renew);
                self.changed(now);
            }
            for id in forget {
                self.domain_mut(level).db.remove(&id);
                for c in self.circuits.values_mut() {
                    c.side_mut(level).send.clear(id);
                }
            }
            for id in over {
                self.purge(level, id, now);
            }
        }
        // What a purge put there meanwhile is sooner or later than the rest.
        self.sweep_at = [self.sweep_at, next].into_iter().flatten().min();
    }

    /// A list of LSPs came (§7.3.15.2).
    pub(crate) fn take_list(
        &mut self,
        index: u32,
        level: Level,
        frame: &Frame<'_>,
        now: Instant,
    ) -> Result<(), Drop> {
        self.config.auth(level).verify(frame).map_err(Drop::Auth)?;
        let list = frame.list().map_err(|_| Drop::Malformed)?;
        let clock = self.seconds(now);
        let Some(circuit) = self.circuits.get(&index) else {
            return Ok(());
        };
        let lan = circuit.is_lan();
        // §7.3.17: "only the Designated Intermediate System of the appropriate level shall
        // respond to the PSNP".
        if lan && list.range.is_none() && !self.speaks_for(circuit, level) {
            return Ok(());
        }
        let (domains, circuits) = (&self.domains, &mut self.circuits);
        let (db, Some(circuit)) = (&domains[level.index()].db, circuits.get_mut(&index)) else {
            return Ok(());
        };
        let mut said = std::collections::BTreeSet::new();
        for theirs in frame.entries() {
            said.insert(theirs.id);
            let Some(ours) = db.get(&theirs.id).map(|e| e.entry(clock)) else {
                let zero = theirs.lifetime == 0 || theirs.checksum == 0 || theirs.sequence == 0;
                if !zero {
                    Isis::ask(circuit, level, theirs.id, None, now);
                }
                continue;
            };
            let order = compare(&theirs, &ours);
            let other = theirs.checksum != ours.checksum && ours.lifetime != 0;
            match order {
                Ordering::Less => {
                    circuit.side_mut(level).ask.remove(&theirs.id);
                    circuit.side_mut(level).send.put(theirs.id, now);
                }
                Ordering::Equal if !other => {
                    if !lan {
                        circuit.side_mut(level).send.clear(theirs.id);
                    }
                }
                // Of one number and another content (§7.3.16.2) is the newer for both.
                _ => {
                    if !lan {
                        circuit.side_mut(level).send.clear(theirs.id);
                    }
                    Isis::ask(circuit, level, theirs.id, None, now);
                }
            }
        }
        if let Some((first, last)) = list.range.filter(|(first, last)| first <= last) {
            // c): what we have and the neighbor does not.
            let missing = db.range(first..=last);
            let missing = missing.filter(|(id, e)| !e.purged && !said.contains(*id));
            for (id, _) in missing {
                circuit.side_mut(level).send.put(*id, now);
            }
        }
        Ok(())
    }

    /// Send the lists that are due, complete ones and those that ask or acknowledge.
    pub(crate) fn send_lists(&mut self, level: Level, now: Instant, out: &mut Vec<Output>) {
        let up: Vec<u32> = self.circuits.keys().copied().collect();
        for index in up {
            let clock = self.seconds(now);
            let every = self.jitter(LIST_EVERY);
            let circuit = &self.circuits[&index];
            let (lan, side) = (circuit.is_lan(), circuit.side(level));
            let mut pdus = Vec::new();
            let complete = side.list_at.is_some_and(|at| at <= now) && circuit.has_up(level);
            if complete {
                let db = &self.domain(level).db;
                let all: Vec<_> = db.values().map(|e| e.entry(clock)).collect();
                pdus = self.lists(circuit, level, &all, true);
            }
            let asked = side.ask_at.is_some_and(|at| at <= now);
            if asked {
                let db = &self.domain(level).db;
                let all = side.ask.iter().map(|(id, said)| {
                    let known = db.get(id).map(|e| e.entry(clock));
                    // §7.3.15.2 b) 4): one that we do not have is of number 0.
                    said.or(known).unwrap_or(tlv::Entry {
                        id: *id,
                        lifetime: 0,
                        sequence: 0,
                        checksum: 0,
                    })
                });
                pdus.extend(self.lists(circuit, level, &all.collect::<Vec<_>>(), false));
            }
            let to = Isis::group(circuit, level);
            out.extend(pdus.into_iter().map(|pdu| Output::Send {
                interface: index,
                to,
                packet: pdu,
            }));
            let Some(circuit) = self.circuits.get_mut(&index) else {
                continue;
            };
            let side = circuit.side_mut(level);
            if side.list_at.is_some_and(|at| at <= now) {
                // §7.3.15.3 b): on a link of two only at the start.
                side.list_at = lan.then_some(now + every);
            }
            if asked {
                side.ask_at = None;
                side.ask.clear();
            }
        }
    }

    /// The PDUs that list `all`, in order, as many as it takes.
    fn lists(
        &self,
        circuit: &Circuit,
        level: Level,
        entries: &[tlv::Entry],
        complete: bool,
    ) -> Vec<Vec<u8>> {
        let auth = self.config.auth(level);
        let kind = if complete {
            Kind::Complete(level)
        } else {
            Kind::Partial(level)
        };
        let room = usize::from(circuit.config.mtu.min(LSP_SIZE)) - kind.header() - auth.len();
        // Fifteen to a TLV.
        let most = room / (2 + 15 * tlv::Entry::LEN) * 15;
        let mut parts: Vec<&[tlv::Entry]> = entries.chunks(most.max(1)).collect();
        if complete && parts.is_empty() {
            parts.push(&[]);
        }
        let final_part = parts.len().saturating_sub(1);
        let mut first = LspId::default();
        let mut lists = Vec::new();
        for (n, part) in parts.iter().enumerate() {
            // §7.3.17: "The ranges of the complete set of CSNPs shall be contiguous".
            let until = part
                .last()
                .filter(|_| n < final_part)
                .map_or(LspId::LAST, |entry| entry.id);
            let list = List {
                source: NodeId::router(self.config.system),
                range: complete.then_some((first, until)),
            };
            first = until.next();
            let mut packet = list.begin(level);
            auth.begin(&mut packet);
            let mut entries: Vec<Vec<u8>> = Vec::new();
            for e in *part {
                let mut octets = Vec::with_capacity(tlv::Entry::LEN);
                e.write(&mut octets);
                entries.push(octets);
            }
            tlv::push_all(
                &mut packet,
                tlv::ENTRIES,
                &[],
                entries.iter().map(|e| &e[..]),
            );
            kind.end(&mut packet);
            auth.sign(kind, &mut packet);
            lists.push(packet);
        }
        lists
    }

    /// Send the LSPs that are due, a burst on each circuit, and say whether more are.
    pub(crate) fn send_lsps(&mut self, level: Level, now: Instant, out: &mut Vec<Output>) -> bool {
        let clock = self.seconds(now);
        let mut more = false;
        for (index, circuit) in &mut self.circuits {
            if circuit.rest_until.is_some_and(|at| at > now) || !circuit.has_up(level) {
                continue;
            }
            let (to, lan) = (Isis::group(circuit, level), circuit.is_lan());
            let domain = &self.domains[level.index()];
            let side = circuit.side_mut(level);
            let mut sent = 0;
            while let Some((_, id)) = side.send.first().filter(|(at, _)| *at <= now) {
                if sent == BURST {
                    more = true;
                    break;
                }
                side.send.clear(id);
                let Some(entry) = domain.db.get(&id) else {
                    continue;
                };
                out.push(Output::Send {
                    interface: *index,
                    to,
                    packet: entry.sent(clock),
                });
                sent += 1;
                if !lan {
                    side.send.put(id, now + AGAIN);
                }
            }
            circuit.rest_until = (sent == BURST).then_some(now + REST);
        }
        more
    }

    /// Say `octets`, an LSP of ours that is whole but for its lifetime, digest and
    /// checksum.
    pub(crate) fn publish(&mut self, level: Level, id: LspId, mut octets: Vec<u8>, now: Instant) {
        let kind = Kind::Lsp(level);
        kind.end(&mut octets);
        self.config.auth(level).sign(kind, &mut octets);
        crate::pdu::put(&mut octets, crate::pdu::LIFETIME, &MAX_AGE.to_be_bytes());
        crate::pdu::sum(&mut octets);
        let entry = Entry {
            octets: octets.into(),
            until: self.seconds(now) + u32::from(MAX_AGE),
            purged: false,
        };
        self.domain_mut(level).own.insert(id);
        self.store(level, id, entry, now);
        self.spread(level, id, None, now);
    }

    /// Whether the clock of `level` is held for `id`, whose numbers are used up. §7.3.16.1:
    /// "disabled for a period of at least `MaxAge` + `ZeroAgeLifetime`".
    pub(crate) fn is_mute(&mut self, level: Level, id: LspId, now: Instant) -> bool {
        let clock = self.seconds(now);
        let until = clock + u32::from(db::MAX_AGE) + u32::from(ZERO_AGE);
        let domain = self.domain_mut(level);
        if domain.mute.contains_key(&id) {
            return true;
        }
        let known = domain.db.get(&id).map_or(0, Entry::sequence);
        let floor = domain.floor.get(&id).copied().unwrap_or(0);
        if known.max(floor) < u32::MAX {
            return false;
        }
        domain.mute.insert(id, until);
        domain.floor.remove(&id);
        domain.own.remove(&id);
        self.sweep_at = Some(self.sweep_at.map_or(until, |s| s.min(until)));
        self.purge(level, id, now);
        true
    }

    /// Octets of an LSP of ours: "originatingLSPBufferSize", 1492, or what goes over
    /// every circuit.
    pub(crate) fn lsp_size(&self) -> usize {
        let speaking = self.circuits.values().filter(|c| c.config.speaks());
        let least = speaking.map(|c| c.config.mtu).min().unwrap_or(LSP_SIZE);
        least.clamp(512, LSP_SIZE).into()
    }
}

/// "`ReceiveLSPBufferSize`" (§7.3.21).
const LSP_SIZE: u16 = 1492;

fn purged_by(level: Level, id: LspId, frame: &Frame<'_>) -> Output {
    let by = frame.tlvs.of(PURGED_BY).next();
    let by = by.and_then(|v| v.get(1..)?.first_chunk::<6>());
    Output::Event(Event::Purged {
        level,
        id,
        by: by.map(|s| SystemId(*s)),
    })
}
