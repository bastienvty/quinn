use super::{PacketScheduler, PacketSchedulerFactory, PathsView, ScheduleDecision};
use crate::Instant;
use std::sync::Arc;
use std::time::Duration;

/// Packet Arrival Time Based Scheduler (PATS)
///
/// Allocates packets to the path with the earliest predicted arrival time.
/// Estimates arrival time by considering both the waiting time (due to congestion window)
/// and the transmission time (estimated as RTT/2).
///
/// See "PATS: A Packet-Arrival-Time based Scheduler For MPQUIC" (Gao et al., 2024).
#[derive(Debug)]
pub struct PatsScheduler;

impl PacketScheduler for PatsScheduler {
    fn schedule(&mut self, view: &PathsView<'_>, now: Instant) -> ScheduleDecision {
        // Predicted arrival time: transmission time (RTT/2) plus the wait for the
        // congestion window when a packet does not currently fit.
        let best = view.iter().min_by_key(|path| {
            let rtt = path.rtt().get();
            // TODO(@bastienvty): be careful if batching/GSO is used
            let fits = path.cwnd().saturating_sub(path.bytes_in_flight()) >= u64::from(path.mtu());
            let t_wait = if fits { Duration::ZERO } else { rtt };
            t_wait + rtt / 2
        });

        match best {
            // The earliest-arrival path is sendable: use it
            Some(path) if path.is_sendable(now) => ScheduleDecision::Use(path.path_id()),
            // The earliest-arrival path can't send yet, or there is none
            _ => ScheduleDecision::NoPath,
        }
    }
}

/// Configuration for PATS
#[derive(Debug, Default)]
pub struct PatsSchedulerConfig;

impl PacketSchedulerFactory for PatsSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        Box::new(PatsScheduler)
    }
}
