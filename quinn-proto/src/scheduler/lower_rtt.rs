use super::{PacketScheduler, PacketSchedulerFactory, SchedulerPathInfo};
use crate::{PathId, connection::StreamsState};
use std::sync::Arc;

/// A packet scheduler that selects the path with the minimum RTT.
///
/// This scheduler chooses the path with the lowest minimum RTT observed,
/// which typically provides the fastest packet delivery for latency-sensitive traffic.
/// Once a path is selected, it sticks with it until congestion occurs, then switches
/// to the next best min RTT path.
#[derive(Debug, Default)]
pub struct LowerRTTScheduler {
    current_path: Option<PathId>,
}

impl PacketScheduler for LowerRTTScheduler {
    fn schedule(&mut self, paths: &[SchedulerPathInfo], _streams: &StreamsState) -> Option<PathId> {
        // Check if current path is still valid and ready
        if let Some(current) = self.current_path {
            if let Some(path) = paths.iter().find(|p| p.path_id == current) {
                if path.is_ready {
                    return Some(current);
                }
            }
        }

        // Current path is congested or invalid, select new best min RTT path
        let best = paths
            .iter()
            .filter(|p| p.is_ready)
            .min_by_key(|p| p.rtt.get())?;

        self.current_path = Some(best.path_id);
        Some(best.path_id)
    }
}

/// Factory for creating LowerRTTScheduler instances
#[derive(Debug)]
pub struct LowerRTTSchedulerConfig;

impl PacketSchedulerFactory for LowerRTTSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        Box::new(LowerRTTScheduler::default())
    }
}
