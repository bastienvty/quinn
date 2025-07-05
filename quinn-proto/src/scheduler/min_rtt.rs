use crate::{
    PathId, RttEstimator,
    scheduler::{PacketScheduler, PacketSchedulerFactory},
};
use std::sync::Arc;

/// A packet scheduler that selects the path with the minimum RTT.
///
/// This scheduler chooses the path with the lowest minimum RTT observed,
/// which typically provides the fastest packet delivery for latency-sensitive traffic.
#[derive(Debug)]
pub struct MinRTTScheduler;

impl PacketScheduler for MinRTTScheduler {
    fn schedule(&mut self, paths: Vec<(PathId, &RttEstimator)>) -> Result<PathId, ()> {
        if paths.is_empty() {
            return Err(());
        }

        let selected_path = paths
            .into_iter()
            .min_by_key(|(_, rtt_estimator)| rtt_estimator.get())
            .map(|(path_id, _)| path_id)
            .unwrap(); // Safe because we already checked paths is not empty

        Ok(selected_path)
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
