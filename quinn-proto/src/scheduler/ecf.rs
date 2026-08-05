use super::{PacketScheduler, PacketSchedulerFactory, PathsView, ScheduleDecision};
use crate::Instant;
use std::sync::Arc;

/// Earliest Completion First (ECF) Scheduler
///
/// Attempts to minimize flow completion time by deciding whether to:
/// 1. Use a currently available (but slower) path.
/// 2. Wait for a faster path (currently congested) to become available.
#[derive(Debug)]
pub struct EcfScheduler {
    /// Hysteresis factor (beta in the paper), typically 0.25
    beta: f64,
    /// State tracking: are we currently "waiting" for the fast path?
    waiting_for_fast_path: bool,
}

impl EcfScheduler {
    fn new(beta: f64) -> Self {
        Self {
            beta,
            waiting_for_fast_path: false,
        }
    }
}

impl PacketScheduler for EcfScheduler {
    fn schedule(&mut self, view: &PathsView<'_>, now: Instant) -> ScheduleDecision {
        let mut fastest = None;
        let mut fastest_sendable = None;
        for p in view.iter() {
            let rtt = p.rtt().get();
            if fastest.map_or(true, |(best, _)| rtt < best) {
                fastest = Some((rtt, p));
            }
            if p.is_sendable(now) && fastest_sendable.map_or(true, |(best, _)| rtt < best) {
                fastest_sendable = Some((rtt, p));
            }
        }

        let x_f = match fastest {
            Some((_, p)) => p,
            None => return ScheduleDecision::Blocked,
        };
        let x_s = match fastest_sendable {
            Some((_, p)) => p,
            None => return ScheduleDecision::NoPath,
        };

        if x_f.path_id() == x_s.path_id() {
            self.waiting_for_fast_path = false;
            return ScheduleDecision::Use(x_f.path_id());
        }

        let k = x_s.backlog_bytes() as f64;

        let cwnd_f = x_f.cwnd() as f64;
        let rtt_f = x_f.rtt().get().as_secs_f64();
        let sigma_f = x_f.rtt().var().as_secs_f64();

        let cwnd_s = x_s.cwnd() as f64;
        let rtt_s = x_s.rtt().get().as_secs_f64();
        let sigma_s = x_s.rtt().var().as_secs_f64();

        let delta = sigma_f.max(sigma_s);
        let n = 1.0 + (k / cwnd_f.max(1.0));
        let lhs = n * rtt_f;
        let hysteresis = if self.waiting_for_fast_path {
            1.0 + self.beta
        } else {
            1.0
        };
        let rhs = hysteresis * (rtt_s + delta);

        if lhs < rhs {
            let time_on_slow = (k / cwnd_s.max(1.0)) * rtt_s;
            let time_wait_threshold = 2.0 * rtt_f + delta;
            if time_on_slow >= time_wait_threshold {
                // Worth waiting for the fast path, but only if it will actually
                // wake us
                if let Some(at) = x_f.pacer_ready_at(now) {
                    // Pacer-limited: re-drive at the token release
                    self.waiting_for_fast_path = true;
                    return ScheduleDecision::Defer(at);
                }
                if x_f.bytes_in_flight() > 0 {
                    // In-flight data: its next ACK or PTO re-drives transmission
                    self.waiting_for_fast_path = true;
                    return ScheduleDecision::Blocked;
                }
            }
        }

        self.waiting_for_fast_path = false;
        ScheduleDecision::Use(x_s.path_id())
    }
}

/// Configuration for ECF
#[derive(Debug)]
pub struct EcfSchedulerConfig {
    /// Hysteresis factor
    pub beta: f64,
}

impl Default for EcfSchedulerConfig {
    fn default() -> Self {
        Self { beta: 0.25 } // Default recommended by paper
    }
}

impl PacketSchedulerFactory for EcfSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        Box::new(EcfScheduler::new(self.beta))
    }
}
