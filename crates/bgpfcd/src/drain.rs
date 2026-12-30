//! The graceful shutdown of sessions (RFC 8326 §4.2): which neighbors are
//! being drained, by the file or by `bgpfcctl graceful-shutdown`, and when
//! the sessions of the latter close.
//!
//! The coordinator owns the one [`Drains`] and tells the RIB thread, which
//! marks the routes (`bgpfc_rib::Rib::set_draining`), and the peer threads,
//! which close the sessions and keep them down. Orders of `bgpfcctl`
//! outlive a reload and end with bgpfcd; `graceful-shutdown yes` lasts as
//! long as it is in the file, and closes nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use bgpfc_config::Config;
use bgpfc_config::ast::{Also, GracefulShutdown, Neighbor};
use bgpfc_wire::update::PeerKind;

/// How long a session is drained before it closes, unless the operator
/// says: RFC 8326 §4.2 has the operator wait "for BGP routing convergence on
/// both ASBRs", and RFC 8327 §3.1 speaks of "a few minutes".
pub(crate) const DEFAULT_WAIT: Duration = Duration::from_secs(300);

/// What a neighbor is told of its graceful shutdown.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Drain {
    /// None.
    #[default]
    Off,
    /// Its routes are marked for others to move off; the session closes at
    /// the instant given, or not, with `graceful-shutdown yes` in the file.
    Draining(Option<Instant>),
    /// The session is closed and stays so until the shutdown is cancelled.
    Down,
}

/// `bgpfcctl graceful-shutdown`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Order {
    /// One neighbor, or every external one.
    pub(crate) neighbor: Option<IpAddr>,
    /// What to do.
    pub(crate) action: Action,
}

/// What an [`Order`] asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    /// Drain, and close after the wait.
    Begin {
        /// How long to drain.
        wait: Duration,
        /// The Shutdown Communication the session closes with (RFC 9003).
        message: Option<String>,
    },
    /// Take back what was ordered before: stop draining, or bring the
    /// session up again.
    Cancel,
}

/// One neighbor's shutdown as ordered.
#[derive(Clone, Debug)]
struct Ordered {
    closes: Instant,
    message: Option<String>,
    down: bool,
}

/// The neighbors being drained or shut down.
#[derive(Debug, Default)]
pub(crate) struct Drains {
    /// Those with `graceful-shutdown yes`.
    configured: BTreeSet<IpAddr>,
    /// Those shut down by order.
    ordered: BTreeMap<IpAddr, Ordered>,
    /// Those that the file has disabled.
    disabled: BTreeSet<IpAddr>,
    /// Those whose thread has not been told of its latest state.
    pub(crate) untold: BTreeSet<IpAddr>,
}

/// The neighbors of `config` with `graceful-shutdown yes`.
pub(crate) fn configured(config: &Config) -> BTreeSet<IpAddr> {
    config
        .neighbors
        .iter()
        .filter(|n| n.graceful_shutdown == GracefulShutdown::On)
        .map(|n| n.addr)
        .collect()
}

/// The external neighbors of `config` (RFC 8326 §4: EBGP sessions).
fn external(config: &Config) -> impl Iterator<Item = IpAddr> {
    config
        .neighbors
        .iter()
        .filter(|n| config.kind(n) == PeerKind::External)
        .map(|n| n.addr)
}

impl Drains {
    /// The file's, at the start.
    pub(crate) fn new(config: &Config) -> Drains {
        let mut drains = Drains {
            configured: configured(config),
            ..Drains::default()
        };
        drains.disable(config);
        drains
    }

    /// Have the neighbors be as `config`, a file in BIRD's language that was read again, has them:
    /// what commands did to them ends, as with BIRD.
    pub(crate) fn as_in_file(&mut self, config: &Config) {
        let all = config.neighbors.iter().map(|n| n.addr);
        let (off, on): (Vec<IpAddr>, Vec<IpAddr>) = all.partition(|a| self.disabled.contains(a));
        self.stop(&off, None, Instant::now());
        self.start(&on);
    }

    /// Stop the neighbors that are `disabled` in `config` and were not in the one before, and
    /// start those that are so no more.
    fn disable(&mut self, config: &Config) {
        let is = |n: &&bgpfc_config::ast::Neighbor| n.also.contains(&Also::Disabled);
        let now: BTreeSet<IpAddr> = (config.neighbors.iter().filter(is))
            .map(|n| n.addr)
            .collect();
        let before = std::mem::replace(&mut self.disabled, now);
        let new: Vec<IpAddr> = self.disabled.difference(&before).copied().collect();
        let gone: Vec<IpAddr> = before.difference(&self.disabled).copied().collect();
        self.stop(&new, None, Instant::now());
        self.start(&gone);
    }

    /// Follow what the file says of `new`, which joins the neighbors that there are.
    pub(crate) fn add(&mut self, new: &Neighbor) {
        if new.graceful_shutdown == GracefulShutdown::On && self.configured.insert(new.addr) {
            self.untold.insert(new.addr);
        }
        if new.also.contains(&Also::Disabled) && self.disabled.insert(new.addr) {
            self.stop(&[new.addr], None, Instant::now());
        }
    }

    /// Follow a reload to `config`: orders stay, but for neighbors that are
    /// gone or no longer external.
    pub(crate) fn configure(&mut self, config: &Config) {
        let before: BTreeSet<IpAddr> = std::mem::replace(&mut self.configured, configured(config));
        self.untold
            .extend(before.symmetric_difference(&self.configured));
        let external: BTreeSet<IpAddr> = external(config).collect();
        let there: BTreeSet<IpAddr> = config.neighbors.iter().map(|n| n.addr).collect();
        // One that is only to be down may be internal.
        (self.ordered).retain(|addr, o| external.contains(addr) || o.down && there.contains(addr));
        self.disable(config);
    }

    /// Carry out `order` for the neighbors of `config`, and say what was
    /// done.
    ///
    /// # Errors
    /// Why nothing was.
    pub(crate) fn order(
        &mut self,
        order: &Order,
        config: &Config,
        now: Instant,
    ) -> Result<String, String> {
        let mut named: Vec<IpAddr> = external(config).collect();
        if let Some(addr) = order.neighbor {
            if config.neighbor(addr).is_none() {
                return Err(format!("no neighbor {addr}"));
            }
            named.retain(|a| *a == addr);
            if named.is_empty() {
                return Err(format!(
                    "neighbor {addr} is internal: a graceful shutdown is for external sessions \
                     (RFC 8326 §4)"
                ));
            }
        }
        match &order.action {
            Action::Begin { wait, message } => {
                let closes = now
                    .checked_add(*wait)
                    .ok_or_else(|| "the wait is too long".to_owned())?;
                // One that is down already is where the order leads.
                named.retain(|a| self.state(*a) != Drain::Down);
                if named.is_empty() {
                    return Err("nothing to shut down".to_owned());
                }
                for addr in &named {
                    self.ordered.insert(
                        *addr,
                        Ordered {
                            closes,
                            message: message.clone(),
                            down: false,
                        },
                    );
                }
                self.untold.extend(&named);
                Ok(format!(
                    "graceful shutdown of {} begun; closing in {}s",
                    list(&named),
                    wait.as_secs()
                ))
            }
            Action::Cancel => {
                named.retain(|a| self.ordered.remove(a).is_some());
                if named.is_empty() {
                    return Err("no graceful shutdown to cancel".to_owned());
                }
                self.untold.extend(&named);
                let still: Vec<IpAddr> = named
                    .iter()
                    .copied()
                    .filter(|a| self.configured.contains(a))
                    .collect();
                let mut done = format!("graceful shutdown of {} cancelled", list(&named));
                if !still.is_empty() {
                    done.push_str("; still drained by `graceful-shutdown yes`: ");
                    done.push_str(&list(&still));
                }
                Ok(done)
            }
        }
    }

    /// Close the sessions with `neighbors` now and keep them closed, with `message` for
    /// the neighbors (RFC 9003), as BIRD's `disable` does. Those that were not closed.
    pub(crate) fn stop(
        &mut self,
        neighbors: &[IpAddr],
        message: Option<&str>,
        now: Instant,
    ) -> Vec<IpAddr> {
        let mut named = neighbors.to_vec();
        named.retain(|a| self.state(*a) != Drain::Down);
        for addr in &named {
            let order = Ordered {
                closes: now,
                message: message.map(str::to_owned),
                down: true,
            };
            self.ordered.insert(*addr, order);
        }
        self.untold.extend(&named);
        named
    }

    /// Let the sessions with `neighbors` come up again that an order closed. Those.
    pub(crate) fn start(&mut self, neighbors: &[IpAddr]) -> Vec<IpAddr> {
        let mut named = neighbors.to_vec();
        named.retain(|a| self.state(*a) == Drain::Down);
        for addr in &named {
            self.ordered.remove(addr);
        }
        self.untold.extend(&named);
        named
    }

    /// Where the shutdown of `addr` stands.
    pub(crate) fn state(&self, addr: IpAddr) -> Drain {
        match self.ordered.get(&addr) {
            Some(o) if o.down => Drain::Down,
            Some(o) => Drain::Draining(Some(o.closes)),
            None if self.configured.contains(&addr) => Drain::Draining(None),
            None => Drain::Off,
        }
    }

    /// Whether `addr` is being shut down, or was, by order: which only an
    /// order ends.
    pub(crate) fn is_ordered(&self, addr: IpAddr) -> bool {
        self.ordered.contains_key(&addr)
    }

    /// The Shutdown Communication the session with `addr` closes with.
    pub(crate) fn message(&self, addr: IpAddr) -> Option<String> {
        self.ordered.get(&addr).and_then(|o| o.message.clone())
    }

    /// The messages of all orders.
    pub(crate) fn messages(&self) -> Vec<(IpAddr, String)> {
        let ordered = self.ordered.iter();
        ordered
            .filter_map(|(a, o)| Some((*a, o.message.clone()?)))
            .collect()
    }

    /// The neighbors whose routes are to be marked.
    pub(crate) fn peers(&self) -> BTreeSet<IpAddr> {
        self.configured
            .iter()
            .chain(self.ordered.keys())
            .copied()
            .collect()
    }

    /// The sessions whose time to close has come by `now`, which are down
    /// from here on.
    pub(crate) fn close_due(&mut self, now: Instant) -> Vec<IpAddr> {
        let mut due = Vec::new();
        for (addr, o) in &mut self.ordered {
            if !o.down && o.closes <= now {
                o.down = true;
                due.push(*addr);
            }
        }
        self.untold.extend(&due);
        due
    }

    /// When [`Drains::close_due`] next has something to do.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.ordered
            .values()
            .filter(|o| !o.down)
            .map(|o| o.closes)
            .min()
    }
}

fn list(addrs: &[IpAddr]) -> String {
    addrs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(neighbors: &str) -> Config {
        bgpfc_config::parse_str(
            "t",
            &format!(
                "router-id 192.0.2.254; local-as 65000;
                 policy A {{ term t {{ action accept; }} }} {neighbors}"
            ),
        )
        .unwrap()
    }

    fn three() -> Config {
        config(
            "neighbor 192.0.2.1 { remote-as 65001; import A; export A; }
             neighbor 192.0.2.2 { remote-as 65002; import A; export A; graceful-shutdown yes; }
             neighbor 192.0.2.3 { remote-as 65000; import A; export A; }",
        )
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    fn begin(neighbor: Option<IpAddr>, secs: u64) -> Order {
        Order {
            neighbor,
            action: Action::Begin {
                wait: Duration::from_secs(secs),
                message: Some("maintenance".to_owned()),
            },
        }
    }

    const CANCEL: Action = Action::Cancel;

    #[test]
    fn a_session_is_drained_then_down_until_cancelled() {
        let cfg = three();
        let t0 = Instant::now();
        let mut d = Drains::new(&cfg);
        assert_eq!(d.state(ip(1)), Drain::Off);
        assert_eq!(d.state(ip(2)), Drain::Draining(None));
        assert!(d.next_deadline().is_none() && d.untold.is_empty());

        let done = d.order(&begin(Some(ip(1)), 60), &cfg, t0).unwrap();
        assert_eq!(done, "graceful shutdown of 192.0.2.1 begun; closing in 60s");
        let closes = t0 + Duration::from_secs(60);
        assert_eq!(d.state(ip(1)), Drain::Draining(Some(closes)));
        assert_eq!(d.next_deadline(), Some(closes));
        assert_eq!(d.peers(), BTreeSet::from([ip(1), ip(2)]));
        assert_eq!(d.close_due(t0), Vec::<IpAddr>::new());
        assert_eq!(d.close_due(closes), [ip(1)]);
        assert_eq!(d.state(ip(1)), Drain::Down);
        assert_eq!(d.message(ip(1)).as_deref(), Some("maintenance"));
        assert_eq!(d.next_deadline(), None);
        assert_eq!(d.close_due(closes), Vec::<IpAddr>::new());
        assert!(d.order(&begin(Some(ip(1)), 60), &cfg, t0).is_err());

        let cancel = Order {
            neighbor: Some(ip(1)),
            action: CANCEL,
        };
        d.order(&cancel, &cfg, t0).unwrap();
        assert_eq!(d.state(ip(1)), Drain::Off);
        assert!(d.order(&cancel, &cfg, t0).is_err());
    }

    /// RFC 8326 §4 is about EBGP sessions: `all` is every external one, and
    /// an internal one is refused by name.
    #[test]
    fn only_external_neighbors_are_drained() {
        let cfg = three();
        let t0 = Instant::now();
        let mut d = Drains::new(&cfg);
        assert!(d.order(&begin(Some(ip(3)), 1), &cfg, t0).is_err());
        assert!(d.order(&begin(Some(ip(9)), 1), &cfg, t0).is_err());
        d.order(&begin(None, 1), &cfg, t0).unwrap();
        assert_eq!(d.untold, BTreeSet::from([ip(1), ip(2)]));
        // What the file says outlasts the order.
        let done = d.order(
            &Order {
                neighbor: None,
                action: CANCEL,
            },
            &cfg,
            t0,
        );
        assert!(done.unwrap().ends_with("yes`: 192.0.2.2"));
        assert_eq!(d.state(ip(2)), Drain::Draining(None));
    }

    #[test]
    fn a_reload_keeps_orders_and_follows_the_file() {
        let cfg = three();
        let mut d = Drains::new(&cfg);
        d.order(&begin(None, 0), &cfg, Instant::now()).unwrap();
        d.close_due(Instant::now());
        d.untold.clear();
        let new = config(
            "neighbor 192.0.2.1 { remote-as 65001; import A; export A; hold-time 30; }
             neighbor 192.0.2.4 { remote-as 65004; import A; export A; graceful-shutdown yes; }",
        );
        d.configure(&new);
        assert_eq!(d.state(ip(1)), Drain::Down);
        assert_eq!(d.state(ip(2)), Drain::Off);
        assert_eq!(d.state(ip(4)), Drain::Draining(None));
        assert_eq!(d.untold, BTreeSet::from([ip(2), ip(4)]));
    }
}
