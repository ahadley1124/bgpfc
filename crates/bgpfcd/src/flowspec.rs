//! The flowspec thread: has the kernel filter the traffic that the chosen flow
//! specifications say (RFC 8955 §7), through [`bgpfc_fib::filter`].
//!
//! The RIB thread only rings ([`Bell`]) when a rule came, went or changed. The
//! thread then asks for all there are, puts them in order and has them in force
//! at once, so that neither is ever waited for, and a storm of changes is one
//! change. It says what it would do and does nothing unless `flowspec { install
//! yes; }` is set.

use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;
use std::time::Duration;

use bgpfc_config::ast::Flowspec;
use bgpfc_fib::filter::{self, Filter, Rule};
use bgpfc_fib::nft::Count;
use bgpfc_wire::flow::Action;
use bgpfc_wire::nlri::Codec;
use bgpfc_wire::types::AddressFamily;

use crate::messages::{RibMsg, RibQuery, RibReply, RootEnds};

/// The families of the rules.
const FAMILIES: [AddressFamily; 2] = [AddressFamily::IPV4_FLOW, AddressFamily::IPV6_FLOW];

/// How long changes are gathered after one, so that many are one.
const GATHER: Duration = Duration::from_millis(50);

/// How long the RIB thread may take to answer.
const ANSWER: Duration = Duration::from_secs(30);

/// What the thread is told.
pub(crate) enum FlowMsg {
    /// Look whether the rules changed.
    Rung,
    /// What the configuration says now; whether it could be done.
    Configure(Settings, SyncSender<Result<(), String>>),
    /// What is in force and what is not.
    Show(SyncSender<Report>),
    /// Keep `CAP_NET_ADMIN` over the end of root.
    RootEnds(RootEnds, SyncSender<()>),
    /// Take the rules out of the kernel and end.
    Stop(SyncSender<()>),
}

/// What the thread goes by.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Settings {
    config: Flowspec,
    /// The addresses of the neighbors, whose sessions no rule touches.
    neighbors: Vec<IpAddr>,
}

/// What of `config` the thread goes by.
pub(crate) fn settings(config: &bgpfc_config::Config) -> Settings {
    let mut neighbors: Vec<IpAddr> = config.neighbors.iter().map(|n| n.addr).collect();
    neighbors.sort_unstable();
    neighbors.dedup();
    Settings {
        config: config.flowspec,
        neighbors,
    }
}

/// How the RIB thread says that rules changed.
#[derive(Clone, Debug)]
pub(crate) struct Bell {
    rung: Arc<AtomicBool>,
    thread: SyncSender<FlowMsg>,
}

impl Bell {
    /// Never waits: if the queue is full, the thread looks at the flag after
    /// what is in it.
    pub(crate) fn ring(&self) {
        self.rung.store(true, Ordering::Release);
        let _ = self.thread.try_send(FlowMsg::Rung);
    }
}

/// A rule, for the control plane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) rule: Rule,
    /// How much matched, if it is in force.
    pub(crate) count: Option<Count>,
    /// Why it is not, if it cannot be.
    pub(crate) refused: Option<String>,
}

/// The answer to [`FlowMsg::Show`].
#[derive(Clone, Debug, Default)]
pub(crate) struct Report {
    pub(crate) install: bool,
    /// In the order in which packets are matched with them.
    pub(crate) entries: Vec<Entry>,
    /// Why the last change could not be made.
    pub(crate) error: Option<String>,
}

/// The thread, for the rest of bgpfcd.
#[derive(Clone, Debug)]
pub(crate) struct Flows {
    tx: SyncSender<FlowMsg>,
    bell: Bell,
}

impl Flows {
    /// Start the thread, which has nothing to do before it is configured.
    pub(crate) fn start(rib: SyncSender<RibMsg>) -> std::io::Result<Flows> {
        let (tx, rx) = sync_channel(64);
        let rung = Arc::new(AtomicBool::new(false));
        let bell = Bell {
            rung: Arc::clone(&rung),
            thread: tx.clone(),
        };
        thread::Builder::new()
            .name("flowspec".to_owned())
            .spawn(move || {
                crate::vital::run("flowspec", || {
                    let mut enforcer = Enforcer::default();
                    serve(&mut enforcer, &rx, &rung, &|| ask(&rib));
                });
            })?;
        Ok(Flows { tx, bell })
    }

    pub(crate) fn bell(&self) -> Bell {
        self.bell.clone()
    }

    fn request<T>(&self, message: impl FnOnce(SyncSender<T>) -> FlowMsg) -> Result<T, String> {
        let (reply, answer) = sync_channel(1);
        let gone = |_| "the flowspec thread is gone".to_owned();
        self.tx.send(message(reply)).map_err(gone)?;
        answer
            .recv()
            .map_err(|_| "the flowspec thread is gone".to_owned())
    }

    /// Go by `settings` from now on.
    pub(crate) fn configure(&self, settings: Settings) -> Result<(), String> {
        self.request(|reply| FlowMsg::Configure(settings, reply))?
    }

    pub(crate) fn report(&self) -> Result<Report, String> {
        self.request(FlowMsg::Show)
    }

    /// The thread's part in [`crate::fib::keep_net_admin_over`].
    pub(crate) fn root_ends(&self, step: RootEnds) {
        let _ = self.request(|reply| FlowMsg::RootEnds(step, reply));
    }

    /// Take the rules out of the kernel.
    pub(crate) fn stop(&self) {
        let _ = self.request(FlowMsg::Stop);
    }
}

/// Every chosen flow specification; `None` if the RIB thread does not say.
fn ask(rib: &SyncSender<RibMsg>) -> Option<Vec<Rule>> {
    let (tx, rx) = sync_channel(1);
    rib.send(RibMsg::Query(Box::new(RibQuery::FlowRules), tx))
        .ok()?;
    match rx.recv_timeout(ANSWER) {
        Ok(RibReply::FlowRules(rules)) => Some(rules),
        _ => None,
    }
}

/// The rules in the Loc-RIB of `rib`.
pub(crate) fn rules(rib: &bgpfc_rib::Rib) -> Vec<Rule> {
    let of = |family: AddressFamily| {
        let v6 = Codec::of(family) == Some(Codec::Flow { v6: true });
        rib.loc_rib(family).filter_map(move |(p, r)| {
            let (_, octets) = rib.names().name(p)?;
            Some(Rule {
                v6,
                octets,
                actions: r.attrs.ext_communities().filter_map(Action::of).collect(),
            })
        })
    };
    FAMILIES.into_iter().flat_map(of).collect()
}

/// What the thread has done and is to do.
#[derive(Default)]
struct Enforcer {
    settings: Settings,
    filter: Option<Filter>,
    /// What is in force, or would be.
    kept: Vec<Rule>,
    refused: Vec<(Rule, String)>,
    error: Option<String>,
    /// Whether bgpfcd stopped being root without rules to enforce, and so without the
    /// capability to.
    unable: bool,
}

/// Serve `inbox` until told to stop. `rules` gives those there are.
fn serve(
    enforcer: &mut Enforcer,
    inbox: &Receiver<FlowMsg>,
    rung: &AtomicBool,
    rules: &dyn Fn() -> Option<Vec<Rule>>,
) {
    while let Ok(message) = inbox.recv() {
        match message {
            // One of several since the rules were asked for, unless it is still set.
            FlowMsg::Rung if !rung.load(Ordering::Acquire) => continue,
            FlowMsg::Rung => thread::sleep(GATHER),
            FlowMsg::Configure(settings, reply) => {
                let _ = reply.send(enforcer.configure(settings));
            }
            FlowMsg::Show(reply) => {
                let _ = reply.send(enforcer.report());
            }
            FlowMsg::RootEnds(step, reply) => enforcer.root_ends(step, &reply),
            FlowMsg::Stop(reply) => {
                enforcer.stop();
                let _ = reply.send(());
                return;
            }
        }
        if rung.swap(false, Ordering::AcqRel) {
            match rules() {
                Some(all) => enforcer.change(all, false),
                None => bgpfc_log::error!("flowspec: the rib thread did not say the rules"),
            }
        }
    }
}

/// Which of `all` are enforced under `config`, in order, and why the others are
/// not.
fn sort(mut all: Vec<Rule>, config: Flowspec) -> (Vec<Rule>, Vec<(Rule, String)>) {
    filter::order(&mut all);
    let (mut kept, mut refused) = (Vec::new(), Vec::new());
    for rule in all {
        let why = filter::refusal(&rule).map(|r| r.to_string()).or_else(|| {
            let most = usize::try_from(config.maximum_rules).unwrap_or(usize::MAX);
            (kept.len() >= most).then(|| format!("over maximum-rules {most}"))
        });
        match why {
            Some(why) => refused.push((rule, why)),
            None => kept.push(rule),
        }
    }
    (kept, refused)
}

fn show(rule: &Rule) -> String {
    let actions: Vec<String> = rule.actions.iter().map(ToString::to_string).collect();
    let codec = Codec::Flow { v6: rule.v6 };
    format!("{} {}", codec.show(&rule.octets), actions.join(" "))
}

impl Enforcer {
    /// Keep the capability over the end of root if there are rules to enforce, and no
    /// capability that nothing uses.
    fn root_ends(&mut self, step: RootEnds, reply: &SyncSender<()>) {
        if self.settings.config.install {
            crate::fib::root_ends(step, reply);
        } else {
            self.unable = true;
            let _ = reply.send(());
        }
    }

    fn configure(&mut self, settings: Settings) -> Result<(), String> {
        if settings == self.settings {
            return Ok(());
        }
        let install = settings.config.install;
        if install && self.unable {
            let why = "bgpfcd gave up root without rules to install, so this takes a restart";
            return Err(format!("flowspec: {why}"));
        }
        let mut result = Ok(());
        if install && self.filter.is_none() {
            match Filter::open() {
                Ok(f) => self.filter = Some(f),
                Err(e) => result = Err(format!("flowspec: no nftables: {e}")),
            }
        } else if !install && let Some(mut filter) = self.filter.take() {
            result = filter.clear().map_err(|e| format!("flowspec: {e}"));
        }
        self.settings = settings;
        self.error = result.clone().err();
        let mut all = std::mem::take(&mut self.kept);
        all.extend(
            std::mem::take(&mut self.refused)
                .into_iter()
                .map(|(r, _)| r),
        );
        self.change(all, true);
        result
    }

    /// Have the rules that `all` leaves in force, and no others; `anyway` even if
    /// they are the same, as the neighbors that no rule touches may be others.
    fn change(&mut self, all: Vec<Rule>, anyway: bool) {
        let (kept, refused) = sort(all, self.settings.config);
        let known: BTreeSet<&[u8]> = self.refused.iter().map(|(r, _)| &*r.octets).collect();
        for (rule, why) in &refused {
            if !known.contains(&*rule.octets) {
                bgpfc_log::warn!("flowspec: rule not enforced", rule = show(rule), why = why);
            }
        }
        let changed = kept != self.kept;
        if let Some(filter) = self.filter.as_mut().filter(|_| changed || anyway) {
            match filter.set(kept.clone(), &self.settings.neighbors) {
                Ok(()) => self.error = None,
                Err(e) => {
                    bgpfc_log::error!(
                        "flowspec: the kernel did not take the rules; those before are in force",
                        rules = kept.len(),
                        error = e
                    );
                    self.error = Some(e.to_string());
                }
            }
        }
        if changed {
            let mode = if self.settings.config.install {
                "install"
            } else {
                "dry-run"
            };
            bgpfc_log::info!(
                "flowspec: rules",
                mode = mode,
                rules = kept.len(),
                not_enforced = refused.len()
            );
            let before: HashSet<&Rule> = self.kept.iter().collect();
            for rule in kept.iter().filter(|r| !before.contains(r)) {
                bgpfc_log::debug!("flowspec: rule", mode = mode, rule = show(rule));
            }
        }
        self.kept = kept;
        self.refused = refused;
    }

    fn report(&mut self) -> Report {
        let counted = match &mut self.filter {
            None => Vec::new(),
            Some(filter) => match filter.counters() {
                Ok(counted) => counted,
                Err(e) => {
                    self.error = Some(e.to_string());
                    Vec::new()
                }
            },
        };
        let entry = |(rule, count): (Rule, Count)| Entry {
            rule,
            count: Some(count),
            refused: None,
        };
        let mut entries: Vec<Entry> = counted.into_iter().map(entry).collect();
        let known: HashSet<&Rule> = entries.iter().map(|e| &e.rule).collect();
        let others = self.kept.iter().filter(|r| !known.contains(r)).cloned();
        let others: Vec<Rule> = others.collect();
        entries.extend(others.into_iter().map(|rule| Entry {
            rule,
            count: None,
            refused: None,
        }));
        entries.extend(self.refused.iter().map(|(rule, why)| Entry {
            rule: rule.clone(),
            count: None,
            refused: Some(why.clone()),
        }));
        Report {
            install: self.settings.config.install,
            entries,
            error: self.error.clone(),
        }
    }

    fn stop(&mut self) {
        if let Some(filter) = &mut self.filter
            && let Err(e) = filter.clear()
        {
            bgpfc_log::error!("flowspec: rules left in the kernel", error = e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(port: u8, actions: &[Action]) -> Rule {
        Rule {
            v6: false,
            octets: Arc::new([5, 0x81, port]),
            actions: actions.to_vec(),
        }
    }

    const DROP: [Action; 1] = [Action::RateBytes(0)];

    #[test]
    fn rules_are_enforced_in_order_up_to_the_most_there_may_be() {
        let to = Action::ToAddress {
            to: [192, 0, 2, 1].into(),
            copy: false,
        };
        let all = vec![
            rule(3, &DROP),
            rule(2, &[to]),
            rule(4, &DROP),
            rule(1, &DROP),
        ];
        let config = Flowspec {
            install: true,
            maximum_rules: 2,
        };
        let (kept, refused) = sort(all, config);
        assert_eq!(kept, [rule(1, &DROP), rule(3, &DROP)]);
        let why: Vec<(u8, &str)> = (refused.iter())
            .map(|(r, why)| (r.octets[2], why.as_str()))
            .collect();
        assert_eq!(
            why,
            [
                (2, "no way to redirect 192.0.2.1"),
                (4, "over maximum-rules 2")
            ]
        );
    }

    #[test]
    fn a_ring_has_the_rules_asked_for_once_and_nothing_is_lost() {
        let (tx, rx) = sync_channel(1);
        let rung = Arc::new(AtomicBool::new(false));
        let bell = Bell {
            rung: Arc::clone(&rung),
            thread: tx.clone(),
        };
        // A full queue: the ring is seen all the same.
        let (reply, shown) = sync_channel(1);
        tx.send(FlowMsg::Show(reply)).unwrap();
        bell.ring();
        bell.ring();
        let asked = std::cell::Cell::new(0);
        let mut enforcer = Enforcer::default();
        let end = thread::spawn(move || {
            let (reply, stopped) = sync_channel(1);
            tx.send(FlowMsg::Stop(reply)).unwrap();
            stopped.recv().unwrap();
        });
        serve(&mut enforcer, &rx, &rung, &|| {
            asked.set(asked.get() + 1);
            Some(vec![rule(1, &DROP)])
        });
        end.join().unwrap();
        assert_eq!(asked.get(), 1);
        assert_eq!(shown.recv().unwrap().entries, []);
        let report = enforcer.report();
        assert!(!report.install);
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.entries[0].count, None);
    }

    #[test]
    fn one_who_gave_up_root_without_rules_cannot_begin_to_enforce_any() {
        let mut enforcer = Enforcer::default();
        let (reply, answer) = sync_channel(2);
        enforcer.root_ends(RootEnds::Soon, &reply);
        enforcer.root_ends(RootEnds::Now, &reply);
        assert_eq!(answer.try_iter().count(), 2);
        let mut settings = Settings::default();
        settings.config.maximum_rules = 7;
        assert_eq!(enforcer.configure(settings.clone()), Ok(()));
        let before = settings.clone();
        settings.config.install = true;
        let why = enforcer.configure(settings).unwrap_err();
        assert!(why.contains("restart"), "{why}");
        assert_eq!(enforcer.settings, before);
    }
}
