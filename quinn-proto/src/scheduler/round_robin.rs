use super::{PacketScheduler, PacketSchedulerFactory, SchedulerPathInfo};
use crate::PathId;
use std::sync::Arc;

/// A packet scheduler that cycles through ready paths in round-robin fashion.
///
/// Returns the smallest ready [`PathId`] strictly greater than the previous one,
/// wrapping to the smallest ready [`PathId`] at end of cycle. Keying on [`PathId`]
/// (rather than on position in the candidate slice) keeps the rotation stable when
/// paths are added, abandoned, or filtered out between calls.
#[derive(Debug, Default)]
pub struct RoundRobinScheduler {
    last_path_id: Option<PathId>,
}

impl PacketScheduler for RoundRobinScheduler {
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId> {
        let ready = || paths.iter().filter(|p| p.is_ready);
        let next = match self.last_path_id {
            Some(last) => ready()
                .filter(|p| p.path_id > last)
                .min_by_key(|p| p.path_id)
                .or_else(|| ready().min_by_key(|p| p.path_id)),
            None => ready().min_by_key(|p| p.path_id),
        }?;
        self.last_path_id = Some(next.path_id);
        Some(next.path_id)
    }
}

/// Factory for creating RoundRobinScheduler instances
#[derive(Debug)]
pub struct RoundRobinSchedulerConfig;

impl PacketSchedulerFactory for RoundRobinSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        Box::new(RoundRobinScheduler::default())
    }
}
