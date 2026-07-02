use super::{PacketScheduler, PacketSchedulerFactory, PathsView, ScheduleDecision};
use crate::{Instant, PathId};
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
        let mut best: Option<(Duration, PathId, bool)> = None;

        for path in view.iter() {
            let rtt = path.rtt().get();
            let transmission_time = rtt / 2;
            let packet_sendable = path.cwnd().saturating_sub(path.bytes_in_flight());
            // TODO(@bastienvty): be careful if batching/GSO is used
            let packet_unsent = u64::from(path.mtu());
            let t_wait = if packet_sendable >= packet_unsent {
                Duration::ZERO
            } else {
                rtt
            };
            let pat = t_wait + transmission_time;
            if best.map_or(true, |(min_pat, _, _)| pat < min_pat) {
                best = Some((pat, path.path_id(), path.is_sendable(now)));
            }
        }

        match best {
            // The earliest-arrival path is sendable: use it
            Some((_, id, true)) => ScheduleDecision::Use(id),
            // The earliest-arrival path is congestion-limited: wait for its ACKs
            // rather than sending on a later-arriving path
            Some((_, _, false)) => ScheduleDecision::Blocked,
            None => ScheduleDecision::Blocked,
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
