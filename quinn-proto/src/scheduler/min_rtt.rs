use super::{PacketScheduler, PacketSchedulerFactory, PathsView, ScheduleDecision};
use crate::Instant;
use std::sync::Arc;

/// A packet scheduler that selects the sendable path with the lowest RTT
#[derive(Debug)]
pub struct MinRTTScheduler;

impl PacketScheduler for MinRTTScheduler {
    fn schedule(&mut self, view: &PathsView<'_>, now: Instant) -> ScheduleDecision {
        let best = view
            .iter()
            .filter(|p| p.is_sendable(now))
            .min_by_key(|p| p.rtt().get());
        match best {
            Some(p) => ScheduleDecision::Use(p.path_id()),
            None => ScheduleDecision::NoPath,
        }
    }
}

/// Factory for creating MinRTTScheduler instances
#[derive(Debug)]
pub struct MinRTTSchedulerConfig;

impl PacketSchedulerFactory for MinRTTSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        Box::new(MinRTTScheduler)
    }
}
