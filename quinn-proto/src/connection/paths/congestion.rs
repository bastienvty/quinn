use std::{
    cmp,
    ops::{Deref, DerefMut},
};

use super::{PathId, delivery_rate::RateSampler};
use crate::{
    Duration, Instant, PathConfig, TIMER_GRANULARITY, congestion, connection::pacing::Pacer,
};

#[cfg(feature = "qlog")]
use qlog::events::quic::MetricsUpdated;

/// Abstraction layer for congestion control algorithms that optionally support pacing
pub(crate) enum CongestionType {
    Basic {
        cca: Box<dyn congestion::Controller>,
        pacer: Pacer,
    },
    Pacing(Box<dyn congestion::Controller>),
}

impl Deref for CongestionType {
    type Target = Box<dyn congestion::Controller>;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Basic { cca, .. } => cca,
            Self::Pacing(cca) => cca,
        }
    }
}

impl DerefMut for CongestionType {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Basic { cca, .. } => cca,
            Self::Pacing(cca) => cca,
        }
    }
}

impl CongestionType {
    pub(super) fn new(config: &PathConfig, now: Instant, path_id: PathId) -> Self {
        let congestion = config.congestion_controller_factory.clone().build_for_path(
            now,
            config.get_initial_mtu(),
            path_id,
        );

        if congestion.handle_pacing() {
            Self::Pacing(congestion)
        } else {
            Self::Basic {
                pacer: Pacer::new(
                    config.initial_rtt,
                    congestion.initial_window(),
                    config.get_initial_mtu(),
                    now,
                ),
                cca: congestion,
            }
        }
    }

    pub(crate) fn on_transmit(
        &mut self,
        packet_length: u16,
        rate_sampler: &RateSampler,
        packet_number: u64,
    ) {
        match self {
            Self::Basic { pacer, .. } => pacer.on_transmit(packet_length),

            Self::Pacing(cca) => cca.pacing_on_transmit(packet_length, rate_sampler, packet_number),
        }
    }

    pub(crate) fn delay(
        &mut self,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        now: Instant,
    ) -> Option<Instant> {
        match self {
            Self::Basic { pacer, cca } => {
                pacer.delay(smoothed_rtt, bytes_to_send, mtu, cca.window(), now)
            }

            Self::Pacing(cca) => cca.pacing_delay(smoothed_rtt, bytes_to_send, mtu, now),
        }
    }

    pub(crate) fn ready_at(
        &self,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        now: Instant,
    ) -> Option<Instant> {
        match self {
            Self::Basic { pacer, cca } => {
                pacer.ready_at(smoothed_rtt, bytes_to_send, mtu, cca.window(), now)
            }
            Self::Pacing(cca) => cca.pacing_ready_at(smoothed_rtt, bytes_to_send, mtu, now),
        }
    }

    pub(crate) fn controller(&self) -> &dyn congestion::Controller {
        match self {
            Self::Basic { cca, .. } => &**cca,
            Self::Pacing(cca) => &**cca,
        }
    }

    pub(super) fn duplicate(&self, smoothed_rtt: Duration, mtu: u16, now: Instant) -> Self {
        match self {
            Self::Basic { cca, .. } => Self::Basic {
                pacer: Pacer::new(smoothed_rtt, cca.window(), mtu, now),
                cca: cca.clone_box(),
            },
            Self::Pacing(cca) => Self::Pacing(cca.clone_box()),
        }
    }
}

/// Congestion metrics as described in [`recovery_metrics_updated`].
///
/// [`recovery_metrics_updated`]: https://datatracker.ietf.org/doc/html/draft-ietf-quic-qlog-quic-events.html#name-recovery_metrics_updated
#[cfg(feature = "qlog")]
#[derive(Default, Clone, PartialEq)]
#[non_exhaustive]
pub(super) struct RecoveryMetrics {
    pub min_rtt: Option<Duration>,
    pub smoothed_rtt: Option<Duration>,
    pub latest_rtt: Option<Duration>,
    pub rtt_variance: Option<Duration>,
    pub pto_count: Option<u32>,
    pub bytes_in_flight: Option<u64>,
    pub packets_in_flight: Option<u64>,
    pub congestion_window: Option<u64>,
    pub ssthresh: Option<u64>,
    pub pacing_rate: Option<u64>,
}

#[cfg(feature = "qlog")]
impl RecoveryMetrics {
    /// Retain only values that have been updated since the last snapshot.
    fn retain_updated(&self, previous: &Self) -> Self {
        macro_rules! keep_if_changed {
            ($name:ident) => {
                if previous.$name == self.$name {
                    None
                } else {
                    self.$name
                }
            };
        }

        Self {
            min_rtt: keep_if_changed!(min_rtt),
            smoothed_rtt: keep_if_changed!(smoothed_rtt),
            latest_rtt: keep_if_changed!(latest_rtt),
            rtt_variance: keep_if_changed!(rtt_variance),
            pto_count: keep_if_changed!(pto_count),
            bytes_in_flight: keep_if_changed!(bytes_in_flight),
            packets_in_flight: keep_if_changed!(packets_in_flight),
            congestion_window: keep_if_changed!(congestion_window),
            ssthresh: keep_if_changed!(ssthresh),
            pacing_rate: keep_if_changed!(pacing_rate),
        }
    }

    /// Emit a `MetricsUpdated` event containing only updated values
    pub(super) fn to_qlog_event(&self, previous: &Self) -> Option<MetricsUpdated> {
        let updated = self.retain_updated(previous);

        if updated == Self::default() {
            return None;
        }

        Some(MetricsUpdated {
            min_rtt: updated.min_rtt.map(|rtt| rtt.as_secs_f32()),
            smoothed_rtt: updated.smoothed_rtt.map(|rtt| rtt.as_secs_f32()),
            latest_rtt: updated.latest_rtt.map(|rtt| rtt.as_secs_f32()),
            rtt_variance: updated.rtt_variance.map(|rtt| rtt.as_secs_f32()),
            pto_count: updated
                .pto_count
                .map(|count| count.try_into().unwrap_or(u16::MAX)),
            bytes_in_flight: updated.bytes_in_flight,
            packets_in_flight: updated.packets_in_flight,
            congestion_window: updated.congestion_window,
            ssthresh: updated.ssthresh,
            pacing_rate: updated.pacing_rate,
        })
    }
}

/// RTT estimation for a particular network path
#[derive(Copy, Clone, Debug)]
pub struct RttEstimator {
    /// The most recent RTT measurement made when receiving an ack for a previously unacked packet
    pub(super) latest: Duration,
    /// The smoothed RTT of the connection, computed as described in RFC6298
    pub(super) smoothed: Option<Duration>,
    /// The RTT variance, computed as described in RFC6298
    pub(super) var: Duration,
    /// The minimum RTT seen in the connection, ignoring ack delay.
    pub(super) min: Duration,
}

impl RttEstimator {
    pub(super) fn new(initial_rtt: Duration) -> Self {
        Self {
            latest: initial_rtt,
            smoothed: None,
            var: initial_rtt / 2,
            min: initial_rtt,
        }
    }

    /// The current best RTT estimation.
    pub fn get(&self) -> Duration {
        self.smoothed.unwrap_or(self.latest)
    }

    /// The lastest raw RTT.
    pub fn latest(&self) -> Duration {
        self.latest
    }

    /// The RTT variance.
    pub fn var(&self) -> Duration {
        self.var
    }

    /// Conservative estimate of RTT
    ///
    /// Takes the maximum of smoothed and latest RTT, as recommended
    /// in 6.1.2 of the recovery spec (draft 29).
    pub fn conservative(&self) -> Duration {
        self.get().max(self.latest)
    }

    /// Minimum RTT registered so far for this estimator.
    pub fn min(&self) -> Duration {
        self.min
    }

    // PTO computed as described in RFC9002#6.2.1
    pub(crate) fn pto_base(&self) -> Duration {
        self.get() + cmp::max(4 * self.var, TIMER_GRANULARITY)
    }

    pub(crate) fn update(&mut self, ack_delay: Duration, rtt: Duration) {
        self.latest = rtt;
        // min_rtt ignores ack delay.
        self.min = cmp::min(self.min, self.latest);
        // Based on RFC6298.
        if let Some(smoothed) = self.smoothed {
            let adjusted_rtt = if self.min + ack_delay <= self.latest {
                self.latest - ack_delay
            } else {
                self.latest
            };
            let var_sample = if smoothed > adjusted_rtt {
                smoothed - adjusted_rtt
            } else {
                adjusted_rtt - smoothed
            };
            self.var = (3 * self.var + var_sample) / 4;
            self.smoothed = Some((7 * smoothed + adjusted_rtt) / 8);
        } else {
            self.smoothed = Some(self.latest);
            self.var = self.latest / 2;
            self.min = self.latest;
        }
    }
}
