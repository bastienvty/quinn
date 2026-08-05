use super::{PacketScheduler, PacketSchedulerFactory, PathsView, ScheduleDecision};
use crate::{Instant, PathId};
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
    fn schedule(&mut self, view: &PathsView<'_>, now: Instant) -> ScheduleDecision {
        let ready = || {
            view.iter()
                .filter(|p| p.is_sendable(now))
                .map(|p| p.path_id())
        };
        let next = match self.last_path_id {
            Some(last) => ready()
                .filter(|id| *id > last)
                .min()
                .or_else(|| ready().min()),
            None => ready().min(),
        };
        match next {
            Some(id) => {
                self.last_path_id = Some(id);
                ScheduleDecision::Use(id)
            }
            None => ScheduleDecision::NoPath,
        }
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
