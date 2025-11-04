use crate::{Instant, connection::PathId};
use rustc_hash::FxHashMap;

#[derive(Debug, Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash)]
pub(crate) enum Timer {
    /// When to send an ack-eliciting probe packet or declare unacked packets lost
    LossDetection(PathId),
    /// When to close the connection after no activity
    Idle,
    /// When the close timer expires, the connection has been gracefully terminated.
    Close,
    /// When keys are discarded because they should not be needed anymore
    KeyDiscard,
    /// When to give up on validating a new path to the peer
    PathValidation(PathId),
    /// When to send a `PING` frame to keep the connection alive
    KeepAlive,
    /// When pacing will allow us to send a packet
    Pacing, // TODO(@bastienvty): per-path?
    /// When to invalidate old CID and proactively push new one via NEW_CONNECTION_ID frame
    PushNewCid(PathId),
    /// When to send an immediate ACK if there are unacked ack-eliciting packets of the peer
    MaxAckDelay(PathId),
    /// When to confirm a suspected MTU black hole after the RTT-delay window
    BlackHoleDetection(PathId),
    /// When to remove all path state after receiving a PATH_ABANDON frame
    PathAbandon(PathId),
    /// When the peer failed to confirm the closure a path
    PathNotAbandon(PathId),
}

/// A table of data associated with each distinct kind of `Timer`
#[derive(Debug, Clone, Default)]
pub(crate) struct TimerTable {
    timers: FxHashMap<Timer, Instant>,
}

impl TimerTable {
    pub(super) fn set(&mut self, timer: Timer, time: Instant) {
        self.timers.insert(timer, time);
    }

    pub(super) fn get(&self, timer: Timer) -> Option<Instant> {
        self.timers.get(&timer).copied()
    }

    pub(super) fn stop(&mut self, timer: Timer) {
        self.timers.remove(&timer);
    }

    pub(super) fn reset(&mut self, timer: Timer, new_time: Instant) {
        self.timers
            .remove(&timer)
            .map(|_| self.timers.insert(timer, new_time));
    }

    pub(super) fn next_timeout(&self) -> Option<Instant> {
        self.timers.values().min().copied()
    }

    /// Clear all timers
    pub(super) fn clear(&mut self) {
        self.timers.clear();
    }

    pub(super) fn clear_path(&mut self, path_id: PathId) {
        self.timers
            .retain(|&t, _| !matches!(t, Timer::LossDetection(p) | Timer::PathValidation(p) | Timer::PushNewCid(p) | Timer::MaxAckDelay(p) | Timer::PathAbandon(p) | Timer::PathNotAbandon(p) if p == path_id));
    }
}

impl<'a> IntoIterator for &'a TimerTable {
    type Item = (&'a Timer, &'a Instant);
    type IntoIter = std::collections::hash_map::Iter<'a, Timer, Instant>;

    fn into_iter(self) -> Self::IntoIter {
        self.timers.iter()
    }
}
