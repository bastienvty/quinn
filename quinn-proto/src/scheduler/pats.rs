use super::{PacketScheduler, PacketSchedulerFactory, SchedulerPathInfo};
use crate::{PathId, connection::StreamsState};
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
    fn schedule(&mut self, paths: &[SchedulerPathInfo], _streams: &StreamsState) -> Option<PathId> {
        if paths.is_empty() {
            return None;
        }

        let mut best_path_id = None;
        let mut min_pat = Duration::MAX;
        let mut best_path_is_ready = false;

        for path in paths {
            let transmission_time = path.rtt.get() / 2;

            // Formula 1: Calculate Sendable (Space available in window)
            // saturating_sub ensures we don't panic if in_flight > cwnd (transient state)
            let packet_sendable = path.cwnd.saturating_sub(path.in_flight);

            // Estimate size of the current packet (e.g., MTU)
            // TODO(@bastienvty): be careful if batching/GSO is used
            let packet_unsent = path.mtu;

            // Formula 2 & 3: Calculate T_wait
            let t_wait = if packet_sendable >= packet_unsent {
                // We have space for this packet
                Duration::ZERO
            } else {
                // No space, we must wait for at least 1 RTT to clear 1 MSS worth of space
                // ceil((Unsent - Sendable) / CWND) * RTT) -> roughly 1 RTT
                path.rtt.get()
            };

            // "Formula 4: PAT = T_wait + RTT/2"
            let pat = t_wait + transmission_time;

            if pat < min_pat {
                min_pat = pat;
                best_path_id = Some(path.path_id);
                best_path_is_ready = path.is_ready;
            }
        }

        // If the path with the earliest arrival time is currently ready, schedule on it.
        // If it is not ready (e.g. a fast path that is full), we return None to wait for it,
        // rather than sending on a slower path with a later arrival time.
        if let Some(id) = best_path_id {
            if best_path_is_ready {
                return Some(id);
            }
        }

        None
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
