use super::{PacketScheduler, PacketSchedulerFactory, SchedulerPathInfo};
use crate::{PathId, connection::StreamsState};
use std::sync::Arc;

/// A packet scheduler that selects the path with the minimum RTT.
///
/// This scheduler chooses the path with the lowest minimum RTT observed among ready paths,
/// which typically provides the fastest packet delivery for latency-sensitive traffic.
#[derive(Debug)]
pub struct MinRTTScheduler;

impl PacketScheduler for MinRTTScheduler {
    fn schedule(&mut self, paths: &[SchedulerPathInfo], _streams: &StreamsState) -> Option<PathId> {
        paths
            .iter()
            .filter(|p| p.is_ready)
            .min_by_key(|p| p.rtt.get())
            .map(|p| p.path_id)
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
