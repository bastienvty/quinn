use crate::{
    PathId, RttEstimator,
    scheduler::{PacketScheduler, PacketSchedulerFactory},
};
use std::sync::Arc;

/// A packet scheduler that cycles through available paths in round-robin fashion.
///
/// This scheduler ensures fair distribution of packets across all available paths,
/// regardless of their performance characteristics.
#[derive(Debug)]
pub struct RoundRobinScheduler {
    last_path_index: usize,
}

impl RoundRobinScheduler {
    /// Create a new RoundRobinScheduler
    pub fn new() -> Self {
        Self { last_path_index: 0 }
    }
}

impl PacketScheduler for RoundRobinScheduler {
    fn schedule(&mut self, paths: Vec<(PathId, &RttEstimator)>) -> Result<PathId, ()> {
        if paths.is_empty() {
            return Err(());
        }

        self.last_path_index = (self.last_path_index + 1) % paths.len();
        Ok(paths[self.last_path_index].0)
    }
}

/// Factory for creating RoundRobinScheduler instances
#[derive(Debug)]
pub struct RoundRobinSchedulerConfig;

impl PacketSchedulerFactory for RoundRobinSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        Box::new(RoundRobinScheduler::new())
    }
}
