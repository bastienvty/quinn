//! Logic for selecting which path to use for packet transmission

use std::{fmt::Debug, sync::Arc, time::Instant};

use crate::{PathId, RttEstimator};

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
    /// No candidate may send yet, one becomes sendable at this instant
    Defer(Instant),
    /// Nothing is sendable until an external event such as an ACK or new data
    Blocked,
}

/// Per-path metrics for scheduling decisions
#[derive(Debug, Clone, Copy)]
pub struct SchedulerPathInfo<'a> {
    /// Unique identifier for this path
    pub path_id: PathId,
    /// RTT estimator with smoothed RTT and variance
    pub rtt: &'a RttEstimator,
    /// Current congestion window in bytes
    pub cwnd: u64,
    /// Bytes currently in flight on this path
    pub in_flight: u64,
    /// Current path MTU in bytes
    pub mtu: u64,
    /// Whether the path has available capacity and is not congested
    pub is_ready: bool,
    /// Additional path-specific data (stream and datagram)
    pub data: u64, // TODO(@bastienvty): &StreamsState and &DatagramState instead
}

/// Common interface for packet schedulers
pub trait PacketScheduler: Send + Sync + Debug {
    /// Select a path for the next packet transmission
    ///
    /// Returns `None` if no path is suitable (e.g., all congested).
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId>;
}

/// Constructs packet schedulers on demand
pub trait PacketSchedulerFactory: Debug {
    /// Construct a fresh `PacketScheduler`
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler>;
}
