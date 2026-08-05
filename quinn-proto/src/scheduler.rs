//! Logic for selecting which path to use for packet transmission

use std::{fmt::Debug, sync::Arc};

use crate::{Instant, PathId, PathsView};

mod ecf;
mod lower_rtt;
mod min_rtt;
mod pats;
mod random;
mod round_robin;

pub use ecf::{EcfScheduler, EcfSchedulerConfig};
pub use lower_rtt::{LowerRTTScheduler, LowerRTTSchedulerConfig};
pub use min_rtt::{MinRTTScheduler, MinRTTSchedulerConfig};
pub use pats::{PatsScheduler, PatsSchedulerConfig};
pub use random::{RandomScheduler, RandomSchedulerConfig};
pub use round_robin::{RoundRobinScheduler, RoundRobinSchedulerConfig};

/// Outcome of a scheduling decision
#[derive(Debug)]
pub enum ScheduleDecision {
    /// Build a batch on this path now
    Use(PathId),
    /// No candidate can send yet, let the connection derive the wake-up.
    /// The safe default for "nothing to send now".
    NoPath,
    /// No candidate may send yet, one becomes sendable at this instant
    Defer(Instant),
    /// Nothing is sendable until an external event such as an ACK or new data
    Blocked,
}

/// Common interface for packet schedulers
pub trait PacketScheduler: Send + Sync + Debug {
    /// Select a path for the next packet transmission
    ///
    /// Return [`ScheduleDecision::Use`] only for valid paths.
    /// Return [`ScheduleDecision::NoPath`] when nothing can send yet, unless the
    /// scheduler needs a specific [`ScheduleDecision::Defer`] or
    /// [`ScheduleDecision::Blocked`] wake-up.
    fn schedule(&mut self, view: &PathsView<'_>, now: Instant) -> ScheduleDecision;

    /// Report bytes written to the wire for a batch on `path_id`
    ///
    /// Reported for every transmit produced in the established phase.
    #[allow(unused_variables)]
    fn on_sent(&mut self, path_id: PathId, bytes: usize, now: Instant) {}

    /// A path has been opened and validated
    #[allow(unused_variables)]
    fn on_path_validated(&mut self, path_id: PathId) {}

    /// A path was closed permanently
    #[allow(unused_variables)]
    fn on_path_abandoned(&mut self, path_id: PathId) {}
}

/// Constructs packet schedulers on demand
pub trait PacketSchedulerFactory: Debug {
    /// Construct a fresh `PacketScheduler`
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler>;
}
