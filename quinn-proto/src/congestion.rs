//! Logic for controlling the rate at which data is sent

use crate::connection::RttEstimator;
use crate::{Instant, PathId, RateSampler};
use std::any::Any;
use std::sync::Arc;
use std::time::Duration;

mod bbr;
mod cubic;
mod new_reno;

pub use bbr::{Bbr, BbrConfig};
pub use cubic::{Cubic, CubicConfig};
pub use new_reno::{NewReno, NewRenoConfig};

/// Common interface for different congestion controllers
pub trait Controller: Send + Sync {
    /// One or more packets were just sent
    #[allow(unused_variables)]
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {}

    /// Packet deliveries were confirmed
    ///
    /// `app_limited` indicates whether the connection was blocked on outgoing
    /// application data prior to receiving these acknowledgements.
    #[allow(unused_variables)]
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
    }

    /// Packets are acked in batches, all with the same `now` argument. This indicates one of those batches has completed.
    #[allow(unused_variables)]
    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
    }

    /// Packets were deemed lost or marked congested
    ///
    /// `in_persistent_congestion` indicates whether all packets sent within the persistent
    /// congestion threshold period ending when the most recent packet in this batch was sent were
    /// lost.
    /// `lost_bytes` indicates how many bytes were lost. This value will be 0 for ECN triggers.
    #[allow(unused_variables)]
    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
    }

    /// The known MTU for the current network path has been updated
    fn on_mtu_update(&mut self, new_mtu: u16);

    /// Number of ack-eliciting bytes that may be in flight
    fn window(&self) -> u64;

    /// Retrieve implementation-specific metrics used to populate `qlog` traces when they are enabled
    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: None,
        }
    }

    /// Duplicate the controller's state
    fn clone_box(&self) -> Box<dyn Controller>;

    /// Initial congestion window
    fn initial_window(&self) -> u64;

    /// Returns Self for use in down-casting to extract implementation details
    fn into_any(self: Box<Self>) -> Box<dyn Any>;

    /// Reference to this controller as [`Any`] for downcasting to the concrete type
    fn as_any(&self) -> &dyn Any;

    /// Returns true if the controller is handling pacing too
    fn handle_pacing(&self) -> bool {
        false
    }

    /// Return how long we need to wait before sending `bytes_to_send`
    ///
    /// If we can send a packet right away, this returns `None`. Otherwise, returns `Some(d)`,
    /// where `d` is the time before this function should be called again.
    #[allow(unused_variables)]
    fn pacing_delay(
        &mut self,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        now: Instant,
    ) -> Option<Instant> {
        None
    }

    /// Earliest time this controller's pacer would release `bytes_to_send`
    ///
    /// Read-only counterpart of [`Self::pacing_delay`]. Controllers that return
    /// `true` from [`Self::handle_pacing`] must implement this alongside
    /// `pacing_delay`, sharing the same math, so schedulers can observe pacing
    /// admission without consuming pacer state. Leaving the default makes the
    /// path look always-admittable to schedulers. `None` means no pacing delay
    /// applies.
    #[allow(unused_variables)]
    fn pacing_ready_at(
        &self,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        now: Instant,
    ) -> Option<Instant> {
        None
    }

    /// Monotonic counter of restart-after-idle events, 0 if untracked
    ///
    /// Controllers that reset pacing or window state when sending resumes after
    /// an idle period bump this counter. Schedulers diff it to reset stale rate
    /// filters.
    fn idle_restart_generation(&self) -> u64 {
        0
    }

    /// Record that a packet has been transmitted.
    #[allow(unused_variables)]
    fn pacing_on_transmit(
        &mut self,
        packet_length: u16,
        rate_sampler: &RateSampler,
        packet_number: u64,
    ) {
    }

    /// Packet deliveries were confirmed
    ///
    /// `app_limited` indicates whether the connection was blocked on outgoing
    /// application data prior to receiving these acknowledgements.
    ///
    /// `recv` is a time reference from the opposite peer (usually a delay from app start) in
    /// micros sec when the packet was received, None if no information for this packet was
    /// present in the ack frame
    #[allow(unused_variables)]
    fn on_ack_v2(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
        #[cfg(feature = "recv-ts")] recv: Option<u64>,
    ) {
        self.on_ack(now, sent, bytes, app_limited, rtt);
    }

    /// Called after on_end_acks when an ACK frame is received if:
    ///     - the ACK latest packet number is > last latest packet number
    ///     - the ACKed frames contain at least one ACK eliciting frame
    #[allow(unused_variables)]
    fn on_end_acks_v2(
        &mut self,
        now: Instant,
        rtt: Duration,
        delay: Duration,
        app_limited: bool,
        in_flight: u64,
        largest_packet_num_acked: Option<u64>,
        rate_sampler: &mut RateSampler,
    ) {
        self.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    /// Packets were deemed lost or marked congested
    ///
    /// `in_persistent_congestion` indicates whether all packets sent within the persistent
    /// congestion threshold period ending when the most recent packet in this batch was sent were
    /// lost.
    /// `lost_bytes` indicates how many bytes were lost. This value will be 0 for ECN triggers.
    fn on_congestion_event_v2(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
        _rate_sampler: &mut RateSampler,
    ) {
        self.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    /// Get the pacing rate for stats
    fn pacing_rate(&self, rtt: Duration) -> u64 {
        (self.window() as f64 / rtt.as_secs_f64()) as u64
    }
}

/// Common congestion controller metrics
#[derive(Default)]
#[non_exhaustive]
pub struct ControllerMetrics {
    /// Congestion window (bytes)
    pub congestion_window: u64,
    /// Slow start threshold (bytes)
    pub ssthresh: Option<u64>,
    /// Pacing rate (bits/s)
    pub pacing_rate: Option<u64>,
}

/// Constructs controllers on demand
///
/// Implementors must override exactly one of [`build`] or
/// [`build_for_path`]. [`build`] is retained for backwards compatibility.
/// New implementations should prefer [`build_for_path`].
///
/// [`build`]: Self::build
/// [`build_for_path`]: Self::build_for_path
pub trait ControllerFactory {
    /// Construct a fresh `Controller`
    ///
    /// Kept for backwards compatibility. New implementations should override
    /// [`build_for_path`](Self::build_for_path) instead.
    #[allow(unused_variables)]
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        panic!("build or build_for_path must be implemented");
    }

    /// Construct a fresh `Controller` for a specific path ID
    ///
    /// The default implementation delegates to [`build`](Self::build), ignoring `path_id`.
    #[allow(unused_variables)]
    fn build_for_path(
        self: Arc<Self>,
        now: Instant,
        current_mtu: u16,
        path_id: PathId,
    ) -> Box<dyn Controller> {
        self.build(now, current_mtu)
    }
}

const BASE_DATAGRAM_SIZE: u64 = 1200;
