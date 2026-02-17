use std::ops::{Deref, DerefMut};
use std::{cmp, net::SocketAddr};

use thiserror::Error;
use tracing::trace;

use super::{
    delivery_rate,
    mtud::MtuDiscovery,
    pacing::Pacer,
    spaces::{PacketSpace, SentPacket},
};
use crate::{
    ConnectionError, ConnectionId, Duration, FourTuple, Instant, PathStats, RateSampler,
    TIMER_GRANULARITY, TransportConfig, TransportErrorCode, VarInt, coding, congestion,
    frame::PathStatus, packet::Epoch,
};

#[cfg(feature = "qlog")]
use qlog::events::quic::MetricsUpdated;

#[cfg(feature = "recv-ts")]
use crate::connection::ack_recv_timestamp::AckTimestampBuilder;

/// Abstraction layer for congestion control algorithms that optionally support pacing
pub(super) enum CongestionType {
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
    fn new(config: &TransportConfig, now: Instant, path_id: PathId) -> Self {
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
    pub(super) fn on_transmit(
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

    pub(super) fn delay(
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

    fn duplicate(&self, smoothed_rtt: Duration, mtu: u16, now: Instant) -> Self {
        match self {
            Self::Basic { cca, .. } => Self::Basic {
                pacer: Pacer::new(smoothed_rtt, cca.window(), mtu, now),
                cca: cca.clone_box(),
            },
            Self::Pacing(cca) => Self::Pacing(cca.clone_box()),
        }
    }
}
/// A unique identifier for a network path.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PathId(pub u32);

impl PathId {
    /// The minimum value for a PathId
    pub const MIN: Self = Self(0);
    /// The maximum value for a PathId
    pub const MAX: Self = Self(u32::MAX);
    /// Initial PathId, the only one used if MPQUIC is not enabled.
    pub const INITIAL: Self = Self(0);

    pub(crate) const fn new(id: u32) -> Self {
        Self(id)
    }

    pub(crate) fn size(self) -> usize {
        VarInt::size(self.0.into())
    }

    pub(crate) fn saturating_add(self, rhs: impl Into<Self>) -> Self {
        let rhs = rhs.into();
        let inner = self.0.saturating_add(rhs.0);
        Self(inner)
    }
}

impl std::fmt::Display for PathId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl coding::Codec for PathId {
    fn decode<B: bytes::Buf>(buf: &mut B) -> coding::Result<Self> {
        // https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath#section-2.1-5
        let val = VarInt::decode(buf)?;
        let raw = u32::try_from(val.0).map_err(|_| coding::UnexpectedEnd)?;
        Ok(Self(raw))
    }

    fn encode<B: bytes::BufMut>(&self, buf: &mut B) {
        VarInt::from_u32(self.0).encode(buf);
    }
}

impl From<u32> for PathId {
    fn from(id: u32) -> Self {
        Self::new(id)
    }
}

impl From<PathId> for u32 {
    fn from(path_id: PathId) -> Self {
        path_id.0
    }
}

pub(super) struct PathState {
    pub(super) data: PathData,
    pub(super) prev: Option<(ConnectionId, PathData)>,
}

impl PathState {
    /// Update counters to account for a packet becoming acknowledged, lost, or abandoned
    pub(super) fn remove_in_flight(&mut self, packet: &SentPacket) {
        // Visit known paths from newest to oldest to find the one `pn` was sent on
        for data in [&mut self.data]
            .into_iter()
            .chain(self.prev.as_mut().map(|(_, data)| data))
        {
            if data.remove_in_flight(packet) {
                return;
            }
        }
    }
}

/// Description of a particular network path
pub(super) struct PathData {
    pub(super) addresses: FourTuple,
    pub(super) rtt: RttEstimator,
    /// Whether we're enabling ECN on outgoing packets
    pub(super) sending_ecn: bool,
    /// Congestion controller state
    pub(super) congestion: CongestionType,
    pub(super) challenge: Option<u64>,
    pub(super) challenge_pending: bool,
    /// Whether we're certain the peer can both send and receive on this address
    ///
    /// Initially equal to `use_stateless_retry` for servers, and becomes false again on every
    /// migration. Always true for clients.
    pub(super) validated: bool,
    /// Total size of all UDP datagrams sent on this path
    pub(super) total_sent: u64,
    /// Total size of all UDP datagrams received on this path
    pub(super) total_recvd: u64,
    /// The state of the MTU discovery process
    pub(super) mtud: MtuDiscovery,
    /// Packet number of the first packet sent after an RTT sample was collected on this path
    ///
    /// Used in persistent congestion determination.
    pub(super) first_packet_after_rtt_sample: Option<(Epoch, u64)>,
    pub(super) in_flight: InFlight,
    //
    // Queued non-retransmittable 1-RTT data
    //
    /// Responses to PATH_CHALLENGE frames
    pub(super) path_responses: PathResponses,
    //
    // Loss Detection
    //
    /// The number of times a PTO has been sent without receiving an ack.
    pub(super) pto_count: u32,
    pub(super) path_status: PathStatusState,
    /// Number of the first packet sent on this path
    ///
    /// Used to determine whether a packet was sent on an earlier path. Insufficient to determine if
    /// a packet was sent on a later path.
    first_packet: Option<u64>,

    /// Snapshot of the qlog recovery metrics
    #[cfg(feature = "qlog")]
    recovery_metrics: RecoveryMetrics,

    /// Tag uniquely identifying a path in a connection
    generation: u64,

    /// Rate sampler for the path to help cca
    pub(crate) rate_sampler: delivery_rate::RateSampler,

    #[cfg(feature = "recv-ts")]
    pub(crate) ack_timestamp_builder: Option<AckTimestampBuilder>,
    /// Whether the path is currently congested
    pub(super) congested: bool,
}

impl PathData {
    pub(super) fn new(
        addresses: FourTuple,
        allow_mtud: bool,
        peer_max_udp_payload_size: Option<u16>,
        generation: u64,
        now: Instant,
        config: &TransportConfig,
        path_id: PathId,
    ) -> Self {
        Self {
            addresses,
            rtt: RttEstimator::new(config.initial_rtt),
            // TODO(@bastienvty): make this configurable and true by default
            sending_ecn: true,
            congestion: CongestionType::new(config, now, path_id),
            challenge: None,
            challenge_pending: false,
            validated: false,
            total_sent: 0,
            total_recvd: 0,
            mtud: config
                .mtu_discovery_config
                .as_ref()
                .filter(|_| allow_mtud)
                .map_or(
                    MtuDiscovery::disabled(config.get_initial_mtu(), config.min_mtu),
                    |mtud_config| {
                        MtuDiscovery::new(
                            config.get_initial_mtu(),
                            config.min_mtu,
                            peer_max_udp_payload_size,
                            mtud_config.clone(),
                        )
                    },
                ),
            first_packet_after_rtt_sample: None,
            in_flight: InFlight::new(),
            path_responses: PathResponses::default(),
            pto_count: 0,
            path_status: PathStatusState::default(),
            first_packet: None,
            #[cfg(feature = "qlog")]
            recovery_metrics: RecoveryMetrics::default(),
            generation,
            rate_sampler: delivery_rate::RateSampler::new(now),
            // TODO(@bastienvty): will always be None for other than initial path
            #[cfg(feature = "recv-ts")]
            ack_timestamp_builder: None,
            congested: false,
        }
    }

    pub(super) fn from_previous(
        remote: SocketAddr,
        prev: &Self,
        generation: u64,
        now: Instant,
    ) -> Self {
        let smoothed_rtt = prev.rtt.get();
        Self {
            addresses: FourTuple {
                remote,
                local: prev.addresses.local,
            },
            rtt: prev.rtt,
            sending_ecn: prev.sending_ecn,
            congestion: prev
                .congestion
                .duplicate(smoothed_rtt, prev.current_mtu(), now),
            challenge: None,
            challenge_pending: false,
            validated: false,
            total_sent: 0,
            total_recvd: 0,
            mtud: prev.mtud.clone(),
            first_packet_after_rtt_sample: prev.first_packet_after_rtt_sample,
            in_flight: InFlight::new(),
            path_responses: PathResponses::default(),
            pto_count: 0,
            path_status: prev.path_status.clone(),
            first_packet: None,
            #[cfg(feature = "qlog")]
            recovery_metrics: prev.recovery_metrics.clone(),
            generation,
            rate_sampler: prev.rate_sampler.clone(),
            #[cfg(feature = "recv-ts")]
            ack_timestamp_builder: prev.ack_timestamp_builder.clone(),
            congested: prev.congested,
        }
    }

    /// Resets RTT, congestion control and MTU states.
    ///
    /// This is useful when it is known the underlying path has changed.
    pub(super) fn reset(&mut self, now: Instant, config: &TransportConfig, path_id: PathId) {
        self.rtt = RttEstimator::new(config.initial_rtt);
        self.congestion = CongestionType::new(config, now, path_id);
        self.mtud.reset(config.get_initial_mtu(), config.min_mtu);
    }

    /// Indicates whether we're a server that hasn't validated the peer's address and hasn't
    /// received enough data from the peer to permit sending `bytes_to_send` additional bytes
    pub(super) fn anti_amplification_blocked(&self, bytes_to_send: u64) -> bool {
        !self.validated && self.total_recvd * 3 < self.total_sent + bytes_to_send
    }

    /// Returns the path's current MTU
    pub(super) fn current_mtu(&self) -> u16 {
        self.mtud.current_mtu()
    }

    /// Account for transmission of `packet` with number `pn` in `space`
    pub(super) fn sent(
        &mut self,
        pn: u64,
        packet: SentPacket,
        space: &mut PacketSpace,
        path_id: PathId,
    ) {
        if let Some(pns) = space.pns_mut(path_id) {
            self.in_flight.insert(&packet);
            if self.first_packet.is_none() {
                self.first_packet = Some(pn);
            }
            if let Some(forgotten) = pns.sent(pn, packet) {
                self.remove_in_flight(&forgotten);
            }
        }
    }

    /// Remove `packet` with number `pn` from this path's congestion control counters, or return
    /// `false` if `pn` was sent before this path was established.
    pub(super) fn remove_in_flight(&mut self, packet: &SentPacket) -> bool {
        if packet.path_generation != self.generation {
            return false;
        }
        self.in_flight.remove(packet);
        true
    }

    #[cfg(feature = "qlog")]
    pub(super) fn qlog_recovery_metrics(&mut self, pto_count: u32) -> Option<MetricsUpdated> {
        let controller_metrics = self.congestion.metrics();

        let metrics = RecoveryMetrics {
            min_rtt: Some(self.rtt.min),
            smoothed_rtt: Some(self.rtt.get()),
            latest_rtt: Some(self.rtt.latest),
            rtt_variance: Some(self.rtt.var),
            pto_count: Some(pto_count),
            bytes_in_flight: Some(self.in_flight.bytes),
            packets_in_flight: Some(self.in_flight.ack_eliciting),

            congestion_window: Some(controller_metrics.congestion_window),
            ssthresh: controller_metrics.ssthresh,
            pacing_rate: controller_metrics.pacing_rate,
        };

        let event = metrics.to_qlog_event(&self.recovery_metrics);
        self.recovery_metrics = metrics;
        event
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }
}

/// Congestion metrics as described in [`recovery_metrics_updated`].
///
/// [`recovery_metrics_updated`]: https://datatracker.ietf.org/doc/html/draft-ietf-quic-qlog-quic-events.html#name-recovery_metrics_updated
#[cfg(feature = "qlog")]
#[derive(Default, Clone, PartialEq)]
#[non_exhaustive]
struct RecoveryMetrics {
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
    fn to_qlog_event(&self, previous: &Self) -> Option<MetricsUpdated> {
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
    latest: Duration,
    /// The smoothed RTT of the connection, computed as described in RFC6298
    smoothed: Option<Duration>,
    /// The RTT variance, computed as described in RFC6298
    var: Duration,
    /// The minimum RTT seen in the connection, ignoring ack delay.
    min: Duration,
}

impl RttEstimator {
    fn new(initial_rtt: Duration) -> Self {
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

#[derive(Default)]
pub(crate) struct PathResponses {
    pending: Vec<PathResponse>,
}

impl PathResponses {
    pub(crate) fn push(&mut self, packet: u64, token: u64, remote: SocketAddr) {
        /// Arbitrary permissive limit to prevent abuse
        const MAX_PATH_RESPONSES: usize = 16;
        let response = PathResponse {
            packet,
            token,
            remote,
        };
        let existing = self.pending.iter_mut().find(|x| x.remote == remote);
        if let Some(existing) = existing {
            // Update a queued response
            if existing.packet <= packet {
                *existing = response;
            }
            return;
        }
        if self.pending.len() < MAX_PATH_RESPONSES {
            self.pending.push(response);
        } else {
            // We don't expect to ever hit this with well-behaved peers, so we don't bother dropping
            // older challenges.
            trace!("ignoring excessive PATH_CHALLENGE");
        }
    }

    pub(crate) fn pop_off_path(&mut self, remote: SocketAddr) -> Option<(u64, SocketAddr)> {
        let response = *self.pending.last()?;
        if response.remote == remote {
            // We don't bother searching further because we expect that the on-path response will
            // get drained in the immediate future by a call to `pop_on_path`
            return None;
        }
        self.pending.pop();
        Some((response.token, response.remote))
    }

    pub(crate) fn pop_on_path(&mut self, remote: SocketAddr) -> Option<u64> {
        let response = *self.pending.last()?;
        if response.remote != remote {
            // We don't bother searching further because we expect that the off-path response will
            // get drained in the immediate future by a call to `pop_off_path`
            return None;
        }
        self.pending.pop();
        Some(response.token)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

#[derive(Copy, Clone)]
struct PathResponse {
    /// The packet number the corresponding PATH_CHALLENGE was received in
    packet: u64,
    /// The token of the corresponding PATH_CHALLENGE
    token: u64,
    /// The address the corresponding PATH_CHALLENGE was received from
    remote: SocketAddr,
}

/// Summary statistics of packets that have been sent on a particular path, but which have not yet
/// been acked or deemed lost
pub(super) struct InFlight {
    /// Sum of the sizes of all sent packets considered "in flight" by congestion control
    ///
    /// The size does not include IP or UDP overhead. Packets only containing ACK frames do not
    /// count towards this to ensure congestion control does not impede congestion feedback.
    pub(super) bytes: u64,
    /// Number of packets in flight containing frames other than ACK and PADDING
    ///
    /// This can be 0 even when bytes is not 0 because PADDING frames cause a packet to be
    /// considered "in flight" by congestion control. However, if this is nonzero, bytes will always
    /// also be nonzero.
    pub(super) ack_eliciting: u64,
}

impl InFlight {
    fn new() -> Self {
        Self {
            bytes: 0,
            ack_eliciting: 0,
        }
    }

    fn insert(&mut self, packet: &SentPacket) {
        self.bytes += u64::from(packet.size);
        self.ack_eliciting += u64::from(packet.ack_eliciting);
    }

    /// Update counters to account for a packet becoming acknowledged, lost, or abandoned
    fn remove(&mut self, packet: &SentPacket) {
        self.bytes -= u64::from(packet.size);
        self.ack_eliciting -= u64::from(packet.ack_eliciting);
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct PathStatusState {
    /// The local status
    local_status: PathStatusType,
    /// The status set by the peer with the last sequence number
    rem_status: Option<(u64, PathStatusType)>,
    /// Local sequence number, for both PATH_AVAIALABLE and PATH_BACKUP
    ///
    /// This is the number of the next path status frame to be sent.
    next_seq: u64,
}

impl PathStatusState {
    pub(super) fn remote_status(&self) -> Option<PathStatusType> {
        self.rem_status.map(|(_, status)| status)
    }

    pub(super) fn set_remote_status(
        &mut self,
        seq: u64,
        status: PathStatusType,
    ) -> Result<(), PathError> {
        if let Some((last_seq, _)) = self.rem_status {
            // Subsequent frames must have increasing sequence numbers
            if last_seq >= seq {
                return Err(PathError::InvalidSequenceNumber);
            }
        }
        self.rem_status = Some((seq, status));
        Ok(())
    }

    pub(super) fn local_status(&self) -> PathStatusType {
        self.local_status
    }

    pub(super) fn set_local_status(&mut self, status: PathStatusType) -> PathStatusType {
        std::mem::replace(&mut self.local_status, status)
    }

    pub(super) fn next_sequence(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        seq
    }

    pub(super) fn effective_status(&self) -> PathStatusType {
        match (self.local_status, self.rem_status) {
            (PathStatusType::Available, _) => PathStatusType::Available,
            (PathStatusType::Backup, Some((_, PathStatusType::Available))) => {
                PathStatusType::Available
            }
            (PathStatusType::Backup, _) => PathStatusType::Backup,
        }
    }
}

/// The status of a path
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub enum PathStatusType {
    /// Paths marked with as available will be used when scheduling packets
    ///
    /// If multiple paths are available, packets will be scheduled on whichever has
    /// capacity.
    #[default]
    Available,
    /// Paths marked as backup will only be used if there are no available paths
    ///
    /// If the max_idle_timeout is specified the path will be kept alive so that it does not
    /// expire.
    Backup,
}

impl PathStatusType {
    pub(super) fn to_frame(&self, path_id: PathId, sequence: u64) -> PathStatus {
        let status = crate::frame::Status {
            path_id,
            path_status_sequence: sequence,
        };
        match self {
            Self::Available => PathStatus::Available(status),
            Self::Backup => PathStatus::Backup(status),
        }
    }
}

/// Application events about paths
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathEvent {
    /// CIDs for a path have been received and the path can now be used
    ///
    /// This event is emitted when the first CID for a path is received from the peer,
    /// indicating that the path is ready to be opened.
    Issued {
        /// Which path has been issued
        id: PathId,
    },
    /// Server received a path opening request from a client
    Opened {
        /// Which path has been opened
        id: PathId,
        /// The local address on which the path has been opened
        addr: SocketAddr,
    },
    /// A new path has been opened
    Validated {
        /// Which path is now open
        id: PathId,
    },
    /// A path has been closed
    Closed {
        /// Which path has been closed
        id: PathId,
        /// Error code supplied by the peer
        error_code: TransportErrorCode,
    },
    /// Path was closed locally
    LocallyClosed {
        /// Path for which the error occurred
        id: PathId,
        /// The error that occurred
        error: PathError,
    },
    /// All remaining state for a path has been removed
    ///
    /// The [`PathEvent::Closed`] would have been emitted for this path earlier.
    Abandoned {
        /// Which path had its state dropped
        id: PathId,
        /// The final path stats, they are no longer available via [`Connection::stats`]
        ///
        /// [`Connection::stats`]: super::Connection::stats
        path_stats: PathStats,
    },
    /// The remote changed the status of the path
    ///
    /// The local status is not changed because of this event. It is up to the application
    /// to update the local status, which is used for packet scheduling, when the remote
    /// changes the status.
    RemoteStatus {
        /// Path which has changed status
        id: PathId,
        /// The new status set by the remote
        status: PathStatusType,
    },
    /// The peer tried to open a new path but was blocked because the max path ID
    /// supported by the endpoint was reached
    ///
    /// This event is only emitted on the server side, as only clients can open new paths.
    Blocked {
        /// The current max path ID supported by the endpoint
        max_path_id: PathId,
    },
    /// Path has been migrated
    Migrated {
        /// The previous address from which the path has been migrated
        prev_addr: SocketAddr,
        /// The new address to which the path has been migrated
        addr: SocketAddr,
    },
}

/// Errors that might trigger a path being closed
#[derive(Error, Debug, PartialEq, Eq, Clone)]
pub enum PathError {
    /// The extension was not negotiated with the peer
    #[error("multipath not negotiated")]
    MultipathNotNegotiated,
    /// PATH_STATUS frame has invalid sequence number
    #[error("invalid sequence number")]
    InvalidSequenceNumber,
    /// Paths can only be opened client-side
    #[error("server not allowed")]
    ServerNotAllowed,
    /// Current limits do not allow us to open more paths
    #[error("max path ID reached")]
    MaxPathIdReached(MaxPathIdError),
    /// No remote CIDs avaiable to open a new path
    #[error("no remote CIDs available")]
    RemoteCidsExhausted,
    /// The path validation failed
    #[error("validation failed")]
    ValidationFailed,
    /// The path closure failed
    #[error("abandon failed")]
    AbandonFailed,
    /// The connection was closed while trying to open a path
    #[error("connection lost")]
    ConnectionLost(#[from] ConnectionError),
    /// An I/O error occurred
    #[error("I/O error")]
    Io,
    /// The path does not exist or was closed
    #[error("not found")]
    NotFound,
}

/// Errors triggered when the max path ID is reached
///
/// Indicates whether the local, remote or both max path IDs were reached.
#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum MaxPathIdError {
    /// The local max path ID was reached
    #[error("local max path ID reached")]
    Local,
    /// The remote max path ID was reached
    #[error("remote max path ID reached")]
    Remote,
    /// Both max path IDs were reached
    #[error("both max path IDs reached")]
    Both,
}

impl MaxPathIdError {
    pub(crate) fn compare(path_id: PathId, local_max: PathId, rem_max: PathId) -> Self {
        if path_id > local_max && path_id > rem_max {
            Self::Both
        } else if path_id > local_max {
            Self::Local
        } else {
            debug_assert!(path_id > rem_max);
            Self::Remote
        }
    }
}

/// Errors triggered when abandoning a path
#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum ClosePathError {
    /// The path is already closed or was never opened
    #[error("path already closed")]
    AlreadyClosed,
    /// This is the last path, which can not be abandoned
    #[error("last path")]
    LastPath,
}
