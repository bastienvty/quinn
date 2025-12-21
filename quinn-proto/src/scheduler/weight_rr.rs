use super::{PacketScheduler, PacketSchedulerFactory, SchedulerPathInfo};
use crate::{PathId, connection::StreamsState};
use std::sync::Arc;

// TODO(@bastienvty): Remove it, this is just a testing WDRR implementation
// to validate the HoL from RR with two heterogeneous paths.

/// Weighted Deficit Round Robin Scheduler
#[derive(Debug)]
pub struct WeightRRScheduler {
    counter: usize,
    /// Weights indexed by PathId value (e.g., [10, 1] means PathId(0) gets 10x, PathId(1) gets 1x)
    weights: Vec<usize>,
}

impl WeightRRScheduler {
    /// Create a new RoundRobinScheduler with default equal weights
    pub fn new() -> Self {
        Self {
            counter: 0,
            weights: vec![10, 1], // PathId(0) gets 10x, PathId(1) gets 1x
        }
    }

    /// Create with custom weights indexed by PathId
    pub fn with_weights(weights: Vec<usize>) -> Self {
        Self {
            counter: 0,
            weights,
        }
    }

    /// Get weight for a PathId (defaults to 1 if not specified)
    fn weight_for(&self, path_id: PathId) -> usize {
        let idx = path_id.0 as usize;
        self.weights.get(idx).copied().unwrap_or(1)
    }
}

impl PacketScheduler for WeightRRScheduler {
    fn schedule(&mut self, paths: &[SchedulerPathInfo], _streams: &StreamsState) -> Option<PathId> {
        if paths.is_empty() {
            return None;
        }

        // For single path, just return it
        if paths.len() == 1 {
            return Some(paths[0].path_id);
        }

        // Sort paths by PathId for consistent ordering
        let mut sorted_paths: Vec<_> = paths.iter().collect();
        sorted_paths.sort_by_key(|p| p.path_id);

        // Calculate total weight for available paths
        let total_weight: usize = sorted_paths
            .iter()
            .map(|p| self.weight_for(p.path_id))
            .sum();

        // Find which path this counter value maps to
        let slot = self.counter % total_weight;
        self.counter = self.counter.wrapping_add(1);

        let mut cumulative = 0;
        for p in &sorted_paths {
            let weight = self.weight_for(p.path_id);
            cumulative += weight;
            if slot < cumulative {
                return Some(p.path_id);
            }
        }

        // Fallback (shouldn't reach here)
        Some(sorted_paths[0].path_id)
    }
}

/// Factory for creating WeightRRScheduler instances
#[derive(Debug)]
pub struct WeightRRSchedulerConfig;

impl PacketSchedulerFactory for WeightRRSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        Box::new(WeightRRScheduler::new())
    }
}
