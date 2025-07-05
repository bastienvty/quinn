//! Packet scheduling algorithms

use std::{fmt::Debug, sync::Arc};

use crate::{PathId, RttEstimator};

mod min_rtt;
mod random;
mod round_robin;

pub use min_rtt::{MinRTTScheduler, MinRTTSchedulerConfig};
pub use random::{RandomScheduler, RandomSchedulerConfig};
pub use round_robin::{RoundRobinScheduler, RoundRobinSchedulerConfig};

/// Common interface for different packet schedulers
pub trait PacketScheduler: Send + Sync + Debug {
    /// Schedule packets for each transmission-cycle
    fn schedule(&mut self, paths: Vec<(PathId, &RttEstimator)>) -> Result<PathId, ()>;
}

/// Constructs packet schedulers on demand
pub trait PacketSchedulerFactory: Debug {
    /// Construct a fresh `PacketScheduler`
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler>;
}
