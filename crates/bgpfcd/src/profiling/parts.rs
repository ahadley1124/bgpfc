//! One report for the table, whose parts ([`crate::cores`]) each have their routes of a neighbor:
//! each part says what it has, and the last one to do so writes the line.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bgpfc_rib::profiling::Duplication;
use bgpfc_rib::shard::Shard;
use bgpfc_wire::types::AddressFamily;

/// What a report is about: every part sees a neighbor's sessions, and the markers in each, in
/// the same order, and so has the same numbers for them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Of {
    pub(super) peer: IpAddr,
    /// Which session of the neighbor's.
    pub(super) session: u64,
    pub(super) event: Event,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Event {
    Load,
    /// An End-of-RIB after the load, and how many markers there were before it.
    Marker(AddressFamily, u64),
    Down,
}

/// What a part has of a table load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Load {
    pub(super) up: Instant,
    pub(super) live_before: u64,
    pub(super) first: Option<Instant>,
    pub(super) end: Option<Instant>,
    pub(super) prefixes: usize,
    pub(super) updates: u64,
    pub(super) idle: bool,
}

impl Load {
    fn with(self, other: Load) -> Load {
        let earlier = if other.up < self.up { other } else { self };
        Load {
            up: earlier.up,
            live_before: earlier.live_before,
            first: self.first.into_iter().chain(other.first).min(),
            end: self.end.max(other.end),
            prefixes: self.prefixes + other.prefixes,
            updates: self.updates + other.updates,
            idle: self.idle || other.idle,
        }
    }
}

/// What a part's walk through its routes found, and how long it took.
pub(super) type Walk = (Duplication, Duration);

fn walks(a: Walk, b: Walk) -> Walk {
    let ((a, a_took), (b, b_took)) = (a, b);
    let sum = Duplication {
        destinations: a.destinations + b.destinations,
        table_bytes: a.table_bytes + b.table_bytes,
        routes: a.routes + b.routes,
        attr_sets: a.attr_sets + b.attr_sets,
        attr_values: a.attr_values + b.attr_values,
        interned: a.interned + b.interned,
        pool_bytes: a.pool_bytes + b.pool_bytes,
        as_paths: a.as_paths + b.as_paths,
        as_path_bytes: a.as_path_bytes + b.as_path_bytes,
        as_path_bytes_if_interned: a.as_path_bytes_if_interned + b.as_path_bytes_if_interned,
        candidate_bytes: a.candidate_bytes + b.candidate_bytes,
        adj_rib_out: a.adj_rib_out + b.adj_rib_out,
        pre_policy: a.pre_policy + b.pre_policy,
        pacing_bytes: a.pacing_bytes + b.pacing_bytes,
    };
    (sum, a_took.max(b_took))
}

/// What the parts have said that is not whole yet.
#[derive(Debug, Default)]
struct Whole {
    loads: HashMap<Of, (usize, Load)>,
    walks: HashMap<Of, (usize, Walk)>,
    passed: HashMap<Of, usize>,
    /// What has its line, so that the walks for it may begin.
    written: HashSet<Of>,
    /// Destinations, routes, and routes advertised, of each part.
    sizes: Vec<[usize; 3]>,
}

/// A part's access to what the others say.
#[derive(Clone, Debug)]
pub(super) struct Parts {
    pub(super) shard: Shard,
    whole: Arc<Mutex<Whole>>,
}

/// Add `said` to what the others said of the same, which this gives once all `of` have.
fn join<T: Copy>(
    all: &mut HashMap<Of, (usize, T)>,
    what: Of,
    of: usize,
    said: T,
    with: impl Fn(T, T) -> T,
) -> Option<T> {
    let (n, sum) = match all.remove(&what) {
        Some((n, sum)) => (n + 1, with(sum, said)),
        None => (1, said),
    };
    if n < of {
        all.insert(what, (n, sum));
        return None;
    }
    Some(sum)
}

impl Parts {
    /// Those of the table that has `shard`. Only the main table has several.
    pub(super) fn of(shard: Shard) -> Parts {
        static MAIN: Mutex<Option<Arc<Mutex<Whole>>>> = Mutex::new(None);
        let whole = if shard.of > 1 {
            let mut main = MAIN.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(main.get_or_insert_default())
        } else {
            Arc::default()
        };
        Parts { shard, whole }
    }

    fn with<T>(&self, f: impl FnOnce(&mut Whole) -> T) -> T {
        f(&mut self.whole.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The whole load, for the last part to end it.
    pub(super) fn load(&self, what: Of, load: Load) -> Option<Load> {
        self.with(|w| join(&mut w.loads, what, self.shard.of, load, Load::with))
    }

    /// Whether another part has ended this load, and not all have.
    pub(super) fn is_ending(&self, what: Of) -> bool {
        self.with(|w| w.loads.contains_key(&what))
    }

    /// Whether all parts have come to `what` with this one.
    pub(super) fn all_passed(&self, what: Of) -> bool {
        self.with(|w| {
            let n = w.passed.entry(what).or_default();
            *n += 1;
            let all = *n == self.shard.of;
            if all {
                w.passed.remove(&what);
            }
            all
        })
    }

    /// The line for `what` is written.
    pub(super) fn written(&self, what: Of) {
        self.with(|w| w.written.insert(what));
    }

    /// Whether it is.
    pub(super) fn is_written(&self, what: Of) -> bool {
        self.with(|w| w.written.contains(&what))
    }

    /// The walk through the whole table for `what`, for the last part to end its own.
    pub(super) fn walk(&self, what: Of, walk: Walk) -> Option<Walk> {
        self.with(|w| {
            let all = join(&mut w.walks, what, self.shard.of, walk, walks)?;
            w.written.remove(&what);
            Some(all)
        })
    }

    /// The session is over in every part: nothing more is said of it.
    pub(super) fn forget(&self, peer: IpAddr, session: u64) {
        let other = |o: &Of| o.peer != peer || o.session > session;
        self.with(|w| {
            w.loads.retain(|o, _| other(o));
            w.walks.retain(|o, _| other(o));
            w.passed.retain(|o, _| other(o));
            w.written.retain(other);
        });
    }

    /// The sizes of the table, now that this part has `own`.
    pub(super) fn sizes(&self, own: [usize; 3]) -> [usize; 3] {
        if self.shard.of == 1 {
            return own;
        }
        self.with(|w| {
            w.sizes.resize(self.shard.of, [0; 3]);
            w.sizes[self.shard.index] = own;
            let total = |i: usize| w.sizes.iter().map(|s| s[i]).sum();
            [total(0), total(1), total(2)]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn three() -> [Parts; 3] {
        let whole = Arc::default();
        [0, 1, 2].map(|index| Parts {
            shard: Shard { index, of: 3 },
            whole: Arc::clone(&whole),
        })
    }

    fn of(session: u64, event: Event) -> Of {
        let peer = "192.0.2.1".parse().unwrap();
        Of {
            peer,
            session,
            event,
        }
    }

    #[test]
    fn a_load_is_whole_with_the_last_part() {
        let [a, b, c] = three();
        let t = Instant::now();
        let at = |ms| t + Duration::from_millis(ms);
        let load = |up, first: Option<u64>, end: Option<u64>, prefixes, live_before| Load {
            up: at(up),
            live_before,
            first: first.map(at),
            end: end.map(at),
            prefixes,
            updates: prefixes as u64,
            idle: false,
        };
        let what = of(1, Event::Load);
        assert!(!a.is_ending(what));
        assert_eq!(a.load(what, load(5, Some(20), Some(30), 7, 100)), None);
        assert!(b.is_ending(what) && !b.is_ending(of(2, Event::Load)));
        // A part that had none of it says neither when it began nor when it ended.
        assert_eq!(b.load(what, load(3, None, None, 0, 50)), None);
        let whole = c.load(what, load(9, Some(10), Some(25), 4, 200));
        assert_eq!(whole, Some(load(3, Some(10), Some(30), 11, 50)));
        assert!(!a.is_ending(what));
    }

    #[test]
    fn a_walk_waits_for_the_line_and_is_added_up() {
        let [a, b, c] = three();
        let what = of(1, Event::Load);
        assert!(!b.is_written(what));
        a.written(what);
        assert!(b.is_written(what));
        let walk = |routes, ms| {
            let found = Duplication {
                routes,
                ..Duplication::default()
            };
            (found, Duration::from_millis(ms))
        };
        assert!(c.walk(what, walk(1, 5)).is_none());
        assert!(a.walk(what, walk(2, 9)).is_none());
        let (all, took) = b.walk(what, walk(4, 7)).unwrap();
        assert_eq!((all.routes, took), (7, Duration::from_millis(9)));
        assert!(!b.is_written(what));
    }

    #[test]
    fn what_a_session_left_goes_with_it() {
        let [a, b, c] = three();
        let marker = |session, n| of(session, Event::Marker(AddressFamily::IPV4_UNICAST, n));
        // One part may be markers ahead of the others.
        assert!(!a.all_passed(marker(1, 0)) && !a.all_passed(marker(1, 1)));
        assert!(!b.all_passed(marker(1, 0)));
        assert!(c.all_passed(marker(1, 0)));
        a.written(marker(1, 0));
        a.written(marker(2, 0));
        c.forget("192.0.2.1".parse().unwrap(), 1);
        assert!(!a.is_written(marker(1, 0)) && a.is_written(marker(2, 0)));
        assert!(a.with(|w| w.passed.is_empty()));
    }

    #[test]
    fn sizes_are_those_of_all_parts() {
        let [a, b, _] = three();
        assert_eq!(a.sizes([1, 2, 3]), [1, 2, 3]);
        assert_eq!(b.sizes([10, 20, 30]), [11, 22, 33]);
        assert_eq!(a.sizes([0, 0, 1]), [10, 20, 31]);
        let alone = Parts::of(Shard::default());
        assert_eq!(alone.sizes([5, 6, 7]), [5, 6, 7]);
    }
}
