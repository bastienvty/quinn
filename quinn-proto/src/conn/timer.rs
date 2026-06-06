use identity_hash::{IdentityHashable, IntMap};

use crate::conn::paths::PathId;
use crate::{
    Instant,
    // connection::qlog::{QlogSink, QlogSinkWithTime}, // TODO(@bastienvty): when rebase with quinn, re-enable qlog
};

/// For how many paths we keep the timers on the stack, before spilling onto the heap.
const STACK_TIMERS: usize = 4;

#[derive(Debug, Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash)]
pub(crate) enum Timer {
    /// Per connection timers.
    Conn(ConnTimer),
    /// Per path timers.
    PerPath(PathId, PathTimer),
}

#[derive(Debug, Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash)]
pub(crate) enum ConnTimer {
    /// When to close the connection after no activity
    Idle = 0,
    /// When the close timer expires, the connection has been gracefully terminated.
    Close = 1,
    /// When keys are discarded because they should not be needed anymore
    KeyDiscard = 2,
    /// When to send a `PING` frame to keep the connection alive
    KeepAlive = 3,
}

impl ConnTimer {
    const VALUES: [Self; 4] = [Self::Idle, Self::Close, Self::KeyDiscard, Self::KeepAlive];
}

#[derive(Debug, Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash)]
pub(crate) enum PathTimer {
    /// When to send an ack-eliciting probe packet or declare unacked packets lost
    LossDetection = 0,
    /// When pacing will allow us to send a packet
    Pacing = 1,
    /// When to give up on validating a new path to the peer
    PathValidation = 2,
    /// When to invalidate old CID and proactively push new one via NEW_CONNECTION_ID frame
    PushNewCid = 3,
    /// When to send an immediate ACK if there are unacked ack-eliciting packets of the peer
    MaxAckDelay = 4,
    /// When to confirm a suspected MTU black hole after the RTT-delay window
    BlackHoleDetection = 5,
    /// When to remove all path state after receiving a PATH_ABANDON frame
    Abandon = 6,
    /// When the peer failed to confirm the closure a path
    AbandonConfirm = 7,
    /// When to send a `PING` frame to keep the path alive
    KeepAlive = 8,
    /// When to report the path idle after no activity
    Idle = 9,
}

impl PathTimer {
    pub(crate) const VALUES: [Self; 10] = [
        Self::LossDetection,
        Self::Pacing,
        Self::PathValidation,
        Self::PushNewCid,
        Self::MaxAckDelay,
        Self::BlackHoleDetection,
        Self::Abandon,
        Self::AbandonConfirm,
        Self::KeepAlive,
        Self::Idle,
    ];
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PathTimerTable {
    timers: [Option<Instant>; PathTimer::VALUES.len()],
}

impl PathTimerTable {
    pub(crate) fn set(&mut self, timer: PathTimer, time: Instant) {
        self.timers[timer as usize] = Some(time);
    }

    pub(crate) fn stop(&mut self, timer: PathTimer) {
        self.timers[timer as usize] = None;
    }

    /// Set the timer to `time`, or stop it if `None` — the natural shape for re-arming from a
    /// recompute that may decide the timer should not be armed.
    pub(crate) fn set_or_stop(&mut self, timer: PathTimer, time: Option<Instant>) {
        match time {
            Some(time) => self.set(timer, time),
            None => self.stop(timer),
        }
    }

    /// Disarm every timer on this path (used when a path or the connection is torn down).
    pub(crate) fn clear(&mut self) {
        self.timers = [None; PathTimer::VALUES.len()];
    }

    /// The nearest armed timeout on this path, if any (used to fold into `Connection::poll_timeout`).
    pub(crate) fn peek(&self) -> Option<Instant> {
        self.timers.iter().flatten().copied().min()
    }

    /// Remove the next timer up until `now`, including it
    pub(crate) fn expire_before(&mut self, now: Instant) -> Option<(PathTimer, Instant)> {
        for timer in PathTimer::VALUES {
            if self.timers[timer as usize].is_some()
                && self.timers[timer as usize].expect("checked") <= now
            {
                return self.timers[timer as usize].take().map(|time| (timer, time));
            }
        }

        None
    }
}

/// Keeps track of the nearest timeout for each `Timer`
///
/// The [`TimerTable`] is advanced with [`TimerTable::expire_before`].
// TODO(@bastienvty): consider sorting timers by expiry or caching the nearest timeout in an
// Option to avoid iterating all timers on every peek. Both `peek` and `expire_before` currently
// perform a linear scan in the number of paths.
#[derive(Debug, Clone, Default)]
pub(crate) struct TimerTable {
    generic: [Option<Instant>; ConnTimer::VALUES.len()],
    path_timers: SmallMap<PathId, PathTimerTable, STACK_TIMERS>,
}

impl TimerTable {
    /// Sets the timer unconditionally.
    ///
    /// If the timer is already set, this will change the timer's value.
    pub(crate) fn set(&mut self, timer: Timer, time: Instant) {
        match timer {
            Timer::Conn(timer) => {
                self.generic[timer as usize] = Some(time);
            }
            Timer::PerPath(path_id, timer) => match self.path_timers.get_mut(&path_id) {
                None => {
                    let mut table = PathTimerTable::default();
                    table.set(timer, time);
                    self.path_timers.insert(path_id, table);
                }
                Some(table) => {
                    table.set(timer, time);
                }
            },
        }
    }

    pub(crate) fn set_or_stop(&mut self, timer: Timer, time: Option<Instant>) {
        match time {
            Some(time) => self.set(timer, time),
            None => self.stop(timer),
        }
    }

    pub(crate) fn stop(&mut self, timer: Timer) {
        match timer {
            Timer::Conn(timer) => {
                self.generic[timer as usize] = None;
            }
            Timer::PerPath(path_id, timer) => {
                if let Some(e) = self.path_timers.get_mut(&path_id) {
                    e.stop(timer);
                }
            }
        }
    }

    /// Stops all per-path timers
    pub(crate) fn stop_per_path(&mut self, path_id: PathId) {
        self.path_timers.remove(&path_id);
    }

    /// Get the next queued timeout
    pub(crate) fn peek(&self) -> Option<Instant> {
        let min_generic = self.generic.iter().filter_map(|&x| x).min();
        let min_path = self
            .path_timers
            .values()
            .flat_map(|p| p.timers.iter().filter_map(|&x| x))
            .min();

        match (min_generic, min_path) {
            (None, None) => None,
            (Some(val), None) => Some(val),
            (Some(a), Some(b)) => Some(a.min(b)),
            (None, Some(val)) => Some(val),
        }
    }

    /// Remove the next timer up until `now`, including it
    pub(crate) fn expire_before(&mut self, now: Instant) -> Option<(Timer, Instant)> {
        let (timer, instant) = self.expire_before_inner(now)?;
        Some((timer, instant))
    }

    fn expire_before_inner(&mut self, now: Instant) -> Option<(Timer, Instant)> {
        for timer in ConnTimer::VALUES {
            if self.generic[timer as usize].is_some()
                && self.generic[timer as usize].expect("checked") <= now
            {
                return self.generic[timer as usize]
                    .take()
                    .map(|time| (Timer::Conn(timer), time));
            }
        }

        let mut res = None;
        for (path_id, timers) in self.path_timers.iter_mut() {
            if let Some((timer, time)) = timers.expire_before(now) {
                res = Some((Timer::PerPath(*path_id, timer), time));
                break;
            }
        }

        // Only clean up the entry whose last timer was just consumed
        if res.is_some() {
            self.path_timers
                .retain(|_path_id, timers| timers.timers.iter().any(|t| t.is_some()));
        }
        res
    }

    pub(crate) fn clear(&mut self) {
        for timer in ConnTimer::VALUES {
            self.generic[timer as usize] = None;
        }
        self.path_timers.clear();
    }

    #[cfg(test)]
    pub(crate) fn values(&self) -> Vec<(Timer, Instant)> {
        let mut values = Vec::new();

        for timer in ConnTimer::VALUES {
            if let Some(time) = self.generic[timer as usize] {
                values.push((Timer::Conn(timer), time));
            }
        }

        for timer in PathTimer::VALUES {
            for (path_id, timers) in self.path_timers.iter() {
                if let Some(time) = timers.timers[timer as usize] {
                    values.push((Timer::PerPath(*path_id, timer), time));
                }
            }
        }

        values
    }
}

/// Works like a `HashMap` but stores up to `SIZE` items on the stack.
///
/// # Invariants
///
/// A given key is present in **at most one** of `stack` or `heap` at any time; never
/// both. [`Self::insert`] preserves this by draining any prior heap entry for the key
/// before filling a freed stack slot, and by replacing in place when the key already
/// lives on the stack. Callers rely on this to keep per-(path, epoch) timer state
/// coherent: seeing the key on one side is sufficient to know it is not on the other.
///
/// Freed stack slots are reused by subsequent [`Self::insert`] calls, so holes from
/// [`Self::remove`] do not push later insertions onto the heap. Heap-resident entries
/// are not migrated back onto the stack when a stack slot frees up.
#[derive(Debug, Clone)]
struct SmallMap<K, V, const SIZE: usize> {
    stack: [Option<(K, V)>; SIZE],
    heap: Option<IntMap<K, V>>,
}

impl<K, V, const SIZE: usize> Default for SmallMap<K, V, SIZE> {
    fn default() -> Self {
        Self {
            stack: [const { None }; SIZE],
            heap: None,
        }
    }
}

impl<K, V, const SIZE: usize> SmallMap<K, V, SIZE>
where
    K: std::cmp::Eq + std::hash::Hash + IdentityHashable,
{
    fn insert(&mut self, key: K, value: V) -> Option<V> {
        // check stack for space
        for el in self.stack.iter_mut() {
            match el {
                Some((k, v)) => {
                    if *k == key {
                        let old_value = std::mem::replace(v, value);
                        return Some(old_value);
                    }
                }
                None => {
                    // make sure to remove a potentially old value from the heap
                    let old_heap = self.heap.as_mut().and_then(|h| h.remove(&key));
                    *el = Some((key, value));

                    return old_heap;
                }
            }
        }

        // No space on the stack, use the heap
        let heap = self.heap.get_or_insert_default();
        heap.insert(key, value)
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        for el in self.stack.iter_mut() {
            if let Some((k, _)) = el {
                if k == key {
                    return el.take().map(|(_, v)| v);
                }
            }
        }

        self.heap.as_mut().and_then(|h| h.remove(key))
    }

    #[cfg(test)]
    fn get(&self, key: &K) -> Option<&V> {
        for (k, v) in self.stack.iter().filter_map(|v| v.as_ref()) {
            if k == key {
                return Some(v);
            }
        }

        self.heap.as_ref().and_then(|h| h.get(key))
    }

    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        for (k, v) in self.stack.iter_mut().filter_map(|v| v.as_mut()) {
            if k == key {
                return Some(v);
            }
        }

        self.heap.as_mut().and_then(|h| h.get_mut(key))
    }

    #[cfg(test)]
    fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        let a = self
            .stack
            .iter()
            .filter_map(|v| v.as_ref().map(|(k, v)| (k, v)));
        let b = self.heap.iter().flat_map(|h| h.iter());
        a.chain(b)
    }

    fn values(&self) -> impl Iterator<Item = &V> {
        let a = self.stack.iter().filter_map(|v| v.as_ref().map(|(_, v)| v));
        let b = self.heap.iter().flat_map(|h| h.values());
        a.chain(b)
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        let a = self
            .stack
            .iter_mut()
            .filter_map(|v| v.as_mut().map(|(k, v)| (&*k, v)));
        let b = self.heap.iter_mut().flat_map(|h| h.iter_mut());
        a.chain(b)
    }

    fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        let mut to_remove = [false; SIZE];
        for (i, el) in self.stack.iter_mut().enumerate() {
            if let Some((key, value)) = el {
                to_remove[i] = !f(key, value);
            }
        }
        for (i, to_remove) in to_remove.into_iter().enumerate() {
            if to_remove {
                self.stack[i] = None;
            }
        }

        if let Some(ref mut heap) = self.heap {
            heap.retain(f);
        }
    }

    fn clear(&mut self) {
        for el in self.stack.iter_mut() {
            *el = None;
        }
        self.heap = None;
    }
}

/// Helpers for benchmarking timer internals from outside the crate
#[cfg(feature = "bench")]
#[allow(unreachable_pub)]
pub mod bench_helpers {
    use super::*;
    use crate::Instant;

    /// Opaque wrapper around [`TimerTable`] for use in benchmarks
    #[derive(Clone)]
    pub struct BenchTimerTable(TimerTable);

    /// Creates a [`BenchTimerTable`] populated with `num_paths` paths, each with all path timers
    /// set at staggered offsets from `base`. Connection timers are also all set.
    pub fn populated_timer_table(base: Instant, num_paths: usize) -> BenchTimerTable {
        use std::time::Duration;

        let mut table = TimerTable::default();
        for (i, timer) in ConnTimer::VALUES.iter().enumerate() {
            table.set(
                Timer::Conn(*timer),
                base + Duration::from_millis((i as u64 + 1) * 10),
            );
        }
        for p in 0..num_paths {
            let path_id = PathId(p as u32);
            for (i, timer) in PathTimer::VALUES.iter().enumerate() {
                table.set(
                    Timer::PerPath(path_id, *timer),
                    base + Duration::from_millis((p as u64 * 100) + (i as u64 + 1) * 10),
                );
            }
        }
        BenchTimerTable(table)
    }

    /// Calls [`TimerTable::peek`]
    pub fn peek(table: &BenchTimerTable) -> Option<Instant> {
        table.0.peek()
    }

    /// Calls [`TimerTable::set`]
    pub fn set(table: &mut BenchTimerTable, path: u32, timer_idx: usize, time: Instant) {
        table.0.set(
            Timer::PerPath(PathId(path), PathTimer::VALUES[timer_idx]),
            time,
        );
    }

    /// Calls [`TimerTable::expire_before`]
    pub fn expire_before(table: &mut BenchTimerTable, now: Instant) {
        table.0.expire_before(now);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    // use crate::conn::qlog::QlogSink;

    use super::*;

    #[test]
    fn timer_table() {
        let mut timers = TimerTable::default();
        let sec = Duration::from_secs(1);
        let now = Instant::now() + Duration::from_secs(10);
        timers.set(Timer::Conn(ConnTimer::Idle), now - 3 * sec);
        timers.set(Timer::Conn(ConnTimer::Close), now - 2 * sec);

        assert_eq!(timers.peek(), Some(now - 3 * sec));
        assert_eq!(
            timers.expire_before(now),
            Some((Timer::Conn(ConnTimer::Idle), now - 3 * sec))
        );
        assert_eq!(
            timers.expire_before(now),
            Some((Timer::Conn(ConnTimer::Close), now - 2 * sec))
        );
        assert_eq!(timers.expire_before(now), None);
    }

    #[test]
    fn test_small_map() {
        let mut map = SmallMap::<usize, usize, 2>::default();

        // inserts only on the stack
        assert_eq!(map.insert(1, 1), None);
        assert!(map.heap.is_none());
        assert_eq!(map.insert(2, 2), None);
        assert!(map.heap.is_none());

        // replace on the stack
        assert_eq!(map.insert(1, 2), Some(1));

        assert_eq!(map.remove(&1), Some(2));
        assert_eq!(map.insert(3, 3), None);
        assert!(map.heap.is_none());

        // spill
        assert_eq!(map.insert(4, 4), None);
        assert!(map.heap.is_some());

        assert_eq!(
            map.iter()
                .map(|(&a, &b)| (a, b))
                .collect::<Vec<(usize, usize)>>(),
            vec![(3, 3), (2, 2), (4, 4)]
        );
        assert_eq!(
            map.iter()
                .map(|(a, b)| (*a, *b))
                .collect::<Vec<(usize, usize)>>(),
            map.iter_mut()
                .map(|(a, b)| (*a, *b))
                .collect::<Vec<(usize, usize)>>(),
        );

        assert_eq!(map.heap.as_ref().unwrap().len(), 1);

        for i in 0..10 {
            map.insert(10 + i, 10 + i);
        }
        assert_eq!(map.heap.as_ref().unwrap().len(), 11);
        map.retain(|k, _v| *k < 10);

        assert_eq!(map.heap.as_ref().unwrap().len(), 1);

        assert_eq!(
            map.iter()
                .map(|(&a, &b)| (a, b))
                .collect::<Vec<(usize, usize)>>(),
            vec![(3, 3), (2, 2), (4, 4)]
        );

        assert_eq!(
            map.iter()
                .map(|(a, b)| (*a, *b))
                .collect::<Vec<(usize, usize)>>(),
            map.iter_mut()
                .map(|(a, b)| (*a, *b))
                .collect::<Vec<(usize, usize)>>(),
        );

        map.clear();
        assert_eq!(map.iter().collect::<Vec<_>>(), Vec::new());
        assert!(map.heap.is_none());
    }
}
