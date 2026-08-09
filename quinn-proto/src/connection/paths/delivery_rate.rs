//! Implementation of the delivery rate samples from the BBR spec

use crate::RttEstimator;
use crate::connection::spaces::SentPacket;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub(in crate::connection) struct PacketState {
    /// The total number of bytes considered as delivered when the packet was sent.
    delivered: u64,

    /// The time when the delivered value was last updated when the packet was sent.
    delivered_time: Instant,

    /// If packets are in flight, then this holds the send time of the last packet that was most
    /// recently marked as delivered. Else, if the connection was recently idle, then this holds
    /// the sent time of most recently sent packet
    first_sent_time: Instant,

    /// Whether the connection was app-limited when the packet was sent
    is_app_limited: bool,

    /// The number of bytes in flight when this packet was sent (including this one).
    tx_in_flight: u64,

    /// Amount of lost bytes for the connection when this packet was sent
    lost: u64,
    // RFC uses a field send_time which is redundant with spaces::SentPacket::time_sent
}

#[derive(Debug, Clone)]
struct DeliveryState {
    /// The total number of bytes considered as delivered
    delivered: u64,

    /// The time when the delivered value was last updated
    delivered_time: Instant,

    /// If packets are in flight, then this holds the send time of the packet that was
    /// most recently marked as delivered. Else, if the path was recently idle,
    /// then this holds the send time of most recently sent packet.
    first_sent_time: Instant,

    /// The index of the last transmitted packet marked as application-limited, `None` otherwise.
    app_limited: Option<u64>,

    /// The total amount of data lost on this path
    lost: u64,
}

/// Delivery rate sampler for BBR congestion control
///
/// Tracks the delivery rate of data by monitoring packet acknowledgments and computing
/// the rate at which data is being successfully delivered to the receiver.
///
/// This implementation follows the BBR specification for delivery rate sampling as described in
/// [RFC draft-ietf-ccwg-bbr-04](https://www.ietf.org/archive/id/draft-ietf-ccwg-bbr-04.html#name-delivery-rate-samples).
///
/// # Path-Specific Tracking
///
/// In multipath configurations, each path has its own `RateSampler` instance (stored in
/// [`PathData`](crate::connection::PathData)). The sampler maintains path-specific state about delivered bytes, timing
/// information, and application limitations to compute an accurate delivery rate that
/// reflects the capacity of that specific path.
#[derive(Debug, Clone)]
pub struct RateSampler {
    /// Path-specific state tracking delivered bytes and timing
    state: DeliveryState,
    /// The estimated delivery rate in bytes per second
    delivery_rate: u64,
    /// The packet number of the last packet that was acknowledged
    last_packet_number: Option<u64>,
    /// The total delivered bytes at the time the last acknowledged packet was sent
    prior_delivered: u64,
    /// The number of bytes in flight when the last acknowledged packet was sent
    tx_in_flight: u64,
    /// The time when delivered was last updated for the last acknowledged packet
    prior_time: Instant,
    /// Whether the path was app-limited when the last acknowledged packet was sent
    is_app_limited: bool,
    /// Time elapsed between first_sent_time and the send time of the last acknowledged packet
    send_elapsed: Duration,
    /// Time elapsed between delivered_time and the acknowledgment of the last packet
    ack_elapsed: Duration,
    /// The amount of data lost between transmission and acknowledgment of the last packet
    lost: u64,
    /// Packet-timed round trip counter
    round: u64,
    /// Total delivered bytes that close the current round when a later-sent packet is acked
    next_round_delivered: u64,
}

impl RateSampler {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            state: DeliveryState {
                delivered: 0,
                delivered_time: now,
                first_sent_time: now,
                app_limited: None,
                lost: 0,
            },
            delivery_rate: 0,
            last_packet_number: None,
            prior_delivered: 0,
            tx_in_flight: 0,
            prior_time: now,
            is_app_limited: true,
            send_elapsed: Default::default(),
            ack_elapsed: Default::default(),
            lost: 0,
            round: 0,
            next_round_delivered: 0,
        }
    }

    pub(in crate::connection) fn new_packet_state(
        &mut self,
        now: Instant,
        in_flight: u64,
        size: u64,
    ) -> PacketState {
        if in_flight == 0 {
            self.state.first_sent_time = now;
            self.state.delivered_time = now;
        }

        PacketState {
            first_sent_time: self.state.first_sent_time,
            delivered_time: self.state.delivered_time,
            delivered: self.state.delivered,
            is_app_limited: self.state.app_limited.is_some(),
            tx_in_flight: in_flight + size,
            lost: self.state.lost,
        }
    }

    /// Set the bytes sent from last_packet_number as app limited
    pub(in crate::connection) fn on_app_limited(&mut self, last_packet_number: u64) {
        self.state.app_limited = Some(last_packet_number);
    }

    pub(in crate::connection) fn update(
        &mut self,
        now: Instant,
        packet_number: u64,
        acked_packet: &SentPacket,
    ) {
        self.state.delivered += acked_packet.size as u64;
        self.state.delivered_time = now;

        if acked_packet.rate_sampler_state.delivered >= self.next_round_delivered {
            self.round += 1;
            self.next_round_delivered = self.state.delivered;
        }

        let packet_state = &acked_packet.rate_sampler_state;

        if self
            .last_packet_number
            .map(|x| packet_number > x)
            .unwrap_or(true)
        {
            self.last_packet_number = Some(packet_number);
            self.prior_delivered = packet_state.delivered;
            self.prior_time = packet_state.delivered_time;
            self.is_app_limited = packet_state.is_app_limited;
            self.send_elapsed = acked_packet
                .time_sent
                .duration_since(packet_state.first_sent_time);
            self.ack_elapsed = self
                .state
                .delivered_time
                .duration_since(packet_state.delivered_time);
            self.state.first_sent_time = acked_packet.time_sent;
            self.tx_in_flight = packet_state.tx_in_flight;
            self.lost = self.state.lost - packet_state.lost;
        }
    }

    pub(in crate::connection) fn on_packet_lost(&mut self, _pkt_id: u64, info: &SentPacket) {
        if info.size == 0 {
            return;
        }

        self.tx_in_flight = info.rate_sampler_state.tx_in_flight;
        self.lost = self.state.lost - info.rate_sampler_state.lost;
        self.state.lost += info.size as u64;
        self.is_app_limited = info.rate_sampler_state.is_app_limited;
    }

    pub(in crate::connection) fn generate(&mut self, rtt: &RttEstimator) {
        match (self.state.app_limited, self.last_packet_number) {
            (Some(last_app_limited_pkt), Some(pkt_number)) => {
                if pkt_number > last_app_limited_pkt {
                    self.state.app_limited = None;
                }
            }
            (_, None) => {
                // No data available yet
                return;
            }
            _ => {}
        }

        let interval = self.send_elapsed.max(self.ack_elapsed);
        let delivered = self.round_delivered();

        // Not enough data to calculate delivery rate
        if interval < rtt.min() {
            return;
        }

        if interval != Duration::ZERO {
            self.delivery_rate = (delivered as f64 / interval.as_secs_f64()) as u64;
        }
    }

    /// The latest value of the estimated delivery rate
    pub fn delivery_rate(&self) -> u64 {
        self.delivery_rate
    }

    /// Whether the most recently acknowledged packet was sent during an app-limited window.
    pub fn is_app_limited(&self) -> bool {
        self.is_app_limited
    }

    /// Get the delivered value of the last packet acked
    pub fn prior_delivered(&self) -> u64 {
        self.prior_delivered
    }

    /// Get the total number of bytes delivered so far by the connection
    pub fn total_delivered(&self) -> u64 {
        self.state.delivered
    }

    /// Get the total number of bytes lost so far by the connection
    pub fn total_lost(&self) -> u64 {
        self.state.lost
    }

    /// The amount of bytes delivered by this round of ack
    pub fn round_delivered(&self) -> u64 {
        self.state.delivered - self.prior_delivered
    }

    /// Packet-timed round trip counter
    ///
    /// Advances when an acked packet was sent after the previous round's data
    /// had already been delivered. Schedulers diff this to run per-round logic.
    pub fn round(&self) -> u64 {
        self.round
    }

    /// The volume of data that was declared lost between the transmission and acknowledgment
    /// of the packet that has just been ACKed (the most recently sent packet among packets
    /// ACKed by the ACK that was just received).
    pub fn round_lost(&self) -> u64 {
        self.lost
    }

    /// The amount of inflight data at the time of the transmission of the packet that has just
    /// been ACKed (the most recently sent packet among packets ACKed by the ACK that was
    /// just received).
    pub fn tx_in_flight(&self) -> u64 {
        self.tx_in_flight
    }
}
