use super::{PacketScheduler, PacketSchedulerFactory, PathsView, ScheduleDecision};
use crate::{Instant, PathId};
use std::sync::Arc;

/// A packet scheduler that prefers the path with the lowest RTT, with hysteresis.
///
/// Sticks with the current pick while it remains ready and reasonably competitive,
/// switching only when a ready candidate's smoothed RTT is at least 20% lower than
/// the current path's. This avoids flapping on small RTT fluctuations while still
/// migrating off a much slower path when a better one is available.
#[derive(Debug, Default)]
pub struct LowerRTTScheduler {
    current_path: Option<PathId>,
}

/// Switch off the current path only when a candidate's smoothed RTT is at most
/// this fraction of the current path's smoothed RTT.
const SWITCH_THRESHOLD: f32 = 0.8;

impl PacketScheduler for LowerRTTScheduler {
    fn schedule(&mut self, view: &PathsView<'_>, now: Instant) -> ScheduleDecision {
        let best = match view
            .iter()
            .filter(|p| p.is_sendable(now))
            .min_by_key(|p| p.rtt().get())
        {
            Some(p) => p,
            None => return ScheduleDecision::NoPath,
        };

        if let Some(current_id) = self.current_path {
            if let Some(current) = view.get(current_id) {
                if current.is_sendable(now)
                    && best.rtt().get().as_secs_f32()
                        > current.rtt().get().as_secs_f32() * SWITCH_THRESHOLD
                {
                    return ScheduleDecision::Use(current_id);
                }
            }
        }

        self.current_path = Some(best.path_id());
        ScheduleDecision::Use(best.path_id())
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
