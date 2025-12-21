use super::{PacketScheduler, PacketSchedulerFactory, SchedulerPathInfo};
use crate::{PathId, connection::StreamsState};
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
    fn schedule(&mut self, paths: &[SchedulerPathInfo], streams: &StreamsState) -> Option<PathId> {
        if paths.is_empty() {
            return None;
        }

        // Identify the Global Fastest Path (x_f) based on RTT.
        // We consider ALL paths, even those not currently ready (no CWND).
        let x_f = paths
            .iter()
            .min_by_key(|p| p.rtt.get())
            .expect("paths not empty");

        // Identify the Candidate Path (x_s).
        // This is the fastest path that is *currently ready* to send.
        let x_s_opt = paths
            .iter()
            .filter(|p| p.is_ready)
            .min_by_key(|p| p.rtt.get());

        // If no paths are ready, we effectively must wait.
        let x_s = match x_s_opt {
            Some(p) => p,
            None => return None,
        };

        // Optimization: If the global fastest path is ready, always use it.
        if x_f.path_id == x_s.path_id {
            self.waiting_for_fast_path = false;
            return Some(x_f.path_id);
        }

        // Apply ECF Logic (Algorithm 1)
        // We compare the estimated completion time of waiting for x_f vs using x_s now.

        let k = streams.pending_bytes() as f64;

        // Metrics for Fastest Path (x_f)
        let cwnd_f = x_f.cwnd as f64;
        let rtt_f = x_f.rtt.get().as_secs_f64();
        let sigma_f = x_f.rtt.var().as_secs_f64();

        // Metrics for Selected Candidate Path (x_s)
        let cwnd_s = x_s.cwnd as f64;
        let rtt_s = x_s.rtt.get().as_secs_f64();
        let sigma_s = x_s.rtt.var().as_secs_f64();

        // Delta for jitter compensation
        let delta = sigma_f.max(sigma_s);

        // Calculate 'n': The estimated number of RTTs to drain the queue on the fast path
        // The paper defines n = 1 + k / CWND_f
        let n = 1.0 + (k / cwnd_f.max(1.0)); // avoid div by zero

        // LHS: Estimated time if we wait for x_f
        // LHS = n * RTT_f
        let lhs = n * rtt_f;

        // RHS: Estimated time if we use x_s immediately
        // RHS = RTT_s + delta
        // Apply hysteresis if we decided to wait in the previous round
        let hysteresis = if self.waiting_for_fast_path {
            1.0 + self.beta
        } else {
            1.0
        };
        let rhs = hysteresis * (rtt_s + delta);

        // Inequality 1: Should we consider waiting?
        if lhs < rhs {
            // Inequality 2: Strict check to prevent stalling
            // Ensure that using the slow path is strictly worse than waiting significantly.
            // Check: (k / CWND_s) * RTT_s >= 2 * RTT_f + delta

            let time_on_slow = (k / cwnd_s.max(1.0)) * rtt_s;
            let time_wait_threshold = 2.0 * rtt_f + delta;

            if time_on_slow >= time_wait_threshold {
                // Decision: WAIT for the fast path.
                // We return None even though x_s is available.
                self.waiting_for_fast_path = true;
                return None;
            }
        }

        // Decision: Do NOT wait. Use the candidate path x_s.
        self.waiting_for_fast_path = false;
        Some(x_s.path_id)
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
