use std::{fmt, net::SocketAddr};

use super::{
    PathError, PathId,
    congestion::{CongestionType, RttEstimator},
    delivery_rate::RateSampler,
    mtud::MtuDiscovery,
};
use crate::{
    FourTuple, Instant, PathConfig,
    connection::{PacketNumberSpace, SentPacket, Side},
    frame::{PathStatus, Status},
    packet::Space,
};

#[cfg(feature = "qlog")]
use super::congestion::RecoveryMetrics;
#[cfg(feature = "recv-ts")]
use crate::connection::ack_recv_timestamp::AckTimestampBuilder;
#[cfg(feature = "qlog")]
use qlog::events::quic::MetricsUpdated;

/// Whether a path has been fully initialised with network-level data
///
/// A path always starts in the [`Pending`] state when it has received its
/// initial CIDs but has not yet been opened and validated. The number of paths
/// depends on the current negotiated maximum path IDs.
pub(crate) enum PathDataState {
    /// The path has been allocated but has no network-level data yet.
    Pending,
    /// The path is fully initialised and ready for use.
    Active(PathData),
}

impl PathDataState {
    /// Returns the [`PathData`] if the path is active, or `None` if it is still pending.
    pub(crate) fn active(&self) -> Option<&PathData> {
        match self {
            Self::Pending => None,
            Self::Active(data) => Some(data),
        }
    }

    /// Returns a mutable reference to the [`PathData`] if the path is active, or `None`
    /// if it is still pending.
    pub(crate) fn active_mut(&mut self) -> Option<&mut PathData> {
        match self {
            Self::Pending => None,
            Self::Active(data) => Some(data),
        }
    }
}

impl fmt::Debug for PathDataState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending => write!(f, "Pending"),
            Self::Active(_) => write!(f, "Active"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FailCause {
    LocalLinkDown,
    RemoteUnreachable,
}

/// How usable a path is, from initial address validation through to abandonment
///
/// This layers two concerns. [`Self::Validating`] reflects QUIC address validation and the
/// anti-amplification limit it imposes. The remaining states track path health for failover
/// once the path is usable.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Liveness {
    /// The peer's address is not yet validated
    ///
    /// Held under the 3x anti-amplification limit until a sent PATH_CHALLENGE is answered by a
    /// matching PATH_RESPONSE, which advances it to [`Self::Usable`].
    Validating,
    /// Validated and carrying traffic normally
    Usable,
    /// Still forwarding traffic, but showing signs of trouble that make it a poor primary choice
    ///
    /// A degraded path remains eligible to send, but failover prefers a healthier path when one
    /// is available.
    Degraded,
    /// No longer passing traffic
    ///
    /// Retained so it can recover, but failover routes away from it until it does.
    Failed { cause: FailCause },
    /// Closed and no longer part of the connection, pending removal
    Abandoned,
}

impl Liveness {
    fn validating(&self) -> bool {
        matches!(self, Self::Validating)
    }

    fn eligible(&self) -> bool {
        matches!(self, Self::Usable | Self::Degraded)
    }

    fn failed(&self) -> bool {
        matches!(self, Self::Failed { .. })
    }
}

/// Description of a particular network path
pub(crate) struct PathData {
    pub(crate) addresses: FourTuple,
    pub(crate) rtt: RttEstimator,
    pub(crate) dscp: Option<u8>,
    /// Whether we're enabling ECN on outgoing packets
    pub(crate) sending_ecn: bool,
    /// Congestion controller state
    pub(crate) congestion: CongestionType,
    /// Signals that the application cannot supply enough data to fill this path's congestion window.
    ///
    /// The RFC writes:
    /// > When bytes in flight is smaller than the congestion window and sending is not pacing limited,
    /// > the congestion window is underutilized. This can happen due to insufficient application data
    /// > or flow control limits. When this occurs, the congestion window SHOULD NOT be increased in
    /// > either slow start or congestion avoidance.
    ///
    /// (RFC9002, section 7.8)
    ///
    /// I.e. when app_limited is true, the congestion controller doesn't increase the congestion window.
    pub(crate) app_limited: bool,
    pub(crate) challenge: Option<u64>,
    pub(crate) challenge_pending: bool,
    /// Current usability of this path, from address validation through to abandonment
    liveness: Liveness,
    /// Total size of all UDP datagrams sent on this path
    pub(crate) total_sent: u64,
    /// Total size of all UDP datagrams received on this path
    pub(crate) total_recvd: u64,
    /// The state of the MTU discovery process
    pub(crate) mtud: MtuDiscovery,
    /// Packet number of the first packet sent after an RTT sample was collected on this path
    ///
    /// Used in persistent congestion determination.
    pub(crate) first_packet_after_rtt_sample: Option<(Space, u64)>,
    pub(crate) in_flight: InFlight,
    //
    // Queued non-retransmittable 1-RTT data
    //
    /// Responses to PATH_CHALLENGE frames
    pub(crate) path_responses: PathResponses,
    //
    // Loss Detection
    //
    /// The number of times a PTO has been sent without receiving an ack.
    pub(crate) pto_count: u32,
    pub(crate) path_status: PathStatusState,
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
    pub(crate) rate_sampler: RateSampler,

    #[cfg(feature = "recv-ts")]
    pub(crate) ack_timestamp_builder: Option<AckTimestampBuilder>,
    /// Whether the path is currently congested
    pub(crate) congested: bool,
    pub(crate) config: PathConfig,
}

impl PathData {
    pub(crate) fn new(
        addresses: FourTuple,
        allow_mtud: bool,
        peer_max_udp_payload_size: Option<u16>,
        generation: u64,
        now: Instant,
        config: PathConfig,
        path_id: PathId,
    ) -> Self {
        Self {
            addresses,
            rtt: RttEstimator::new(config.initial_rtt),
            dscp: None,
            // TODO(@bastienvty): make this configurable and true by default
            sending_ecn: true,
            congestion: CongestionType::new(&config, now, path_id),
            app_limited: false,
            challenge: None,
            challenge_pending: false,
            liveness: Liveness::Validating,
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
            rate_sampler: RateSampler::new(now),
            #[cfg(feature = "recv-ts")]
            ack_timestamp_builder: None,
            congested: false,
            config,
        }
    }

    pub(crate) fn from_previous(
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
            dscp: prev.dscp,
            sending_ecn: prev.sending_ecn,
            congestion: prev
                .congestion
                .duplicate(smoothed_rtt, prev.current_mtu(), now),
            app_limited: false,
            challenge: None,
            challenge_pending: false,
            liveness: Liveness::Validating,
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
            config: prev.config.clone(),
        }
    }

    /// Resets RTT, congestion control and MTU states.
    ///
    /// This is useful when it is known the underlying path has changed.
    pub(crate) fn reset(&mut self, now: Instant, path_id: PathId) {
        self.rtt = RttEstimator::new(self.config.initial_rtt);
        self.congestion = CongestionType::new(&self.config, now, path_id);
        self.mtud
            .reset(self.config.get_initial_mtu(), self.config.min_mtu);
    }

    /// Indicates whether we're a server that hasn't validated the peer's address and hasn't
    /// received enough data from the peer to permit sending `bytes_to_send` additional bytes
    pub(crate) fn anti_amplification_blocked(&self, bytes_to_send: u64) -> bool {
        matches!(self.liveness, Liveness::Validating)
            && self.total_recvd * 3 < self.total_sent + bytes_to_send
    }

    /// Returns the path's current MTU
    pub(crate) fn current_mtu(&self) -> u16 {
        self.mtud.current_mtu()
    }

    /// Account for transmission of `packet` with number `pn` in `space`
    pub(crate) fn sent(&mut self, pn: u64, packet: SentPacket, pns: &mut PacketNumberSpace) {
        self.in_flight.insert(&packet);
        if self.first_packet.is_none() {
            self.first_packet = Some(pn);
        }
        if let Some(forgotten) = pns.sent(pn, packet) {
            self.remove_in_flight(&forgotten);
        }
    }

    /// Remove `packet` with number `pn` from this path's congestion control counters, or return
    /// `false` if `pn` was sent before this path was established.
    pub(crate) fn remove_in_flight(&mut self, packet: &SentPacket) -> bool {
        if packet.path_generation != self.generation {
            return false;
        }
        self.in_flight.remove(packet);
        true
    }

    #[cfg(feature = "qlog")]
    pub(crate) fn qlog_recovery_metrics(&mut self, pto_count: u32) -> Option<MetricsUpdated> {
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

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn validate(&mut self) -> bool {
        if matches!(self.liveness, Liveness::Validating) {
            self.liveness = Liveness::Usable;
            return true;
        }
        false
    }

    pub(crate) fn is_validated(&self) -> bool {
        !self.liveness.validating() && self.is_usable()
    }

    pub(crate) fn abandon(&mut self) {
        self.liveness = Liveness::Abandoned;
    }

    pub(crate) fn is_usable(&self) -> bool {
        !matches!(
            self.liveness,
            Liveness::Failed {
                cause: FailCause::LocalLinkDown
            } | Liveness::Abandoned
        )
    }

    pub(crate) fn is_abandoned(&self) -> bool {
        matches!(self.liveness, Liveness::Abandoned)
    }

    /// Fail the path over because its local link went down, keeping its identity for recovery
    ///
    /// A path that has not been validated, or is already abandoned, is left alone. Any other path
    /// moves to [`Liveness::Failed`] with [`FailCause::LocalLinkDown`], replacing a prior failure
    /// cause so recovery waits for the link rather than for the network. Returns whether the path
    /// should now be parked, so the caller can route selection away from it and quiet its timers.
    pub(crate) fn local_link_down(&mut self) -> bool {
        if !self.is_validated() {
            return false;
        }
        self.liveness = Liveness::Failed {
            cause: FailCause::LocalLinkDown,
        };
        true
    }

    /// Fail the path because the peer has gone unreachable, keeping its identity for recovery
    ///
    /// Both the idle timeout and repeated probe misses land here: the path moves to
    /// [`Liveness::Failed`] with [`FailCause::RemoteUnreachable`], so a later acknowledgement can
    /// recover it through [`Self::recover_unreachable`]. Only a path still eligible to carry
    /// traffic is failed, leaving an unvalidated, already failed, or abandoned path alone. Returns
    /// whether the path just became ineligible, so the caller can route selection away from it.
    pub(crate) fn fail_unreachable(&mut self) -> bool {
        if !self.liveness.eligible() {
            return false;
        }
        self.liveness = Liveness::Failed {
            cause: FailCause::RemoteUnreachable,
        };
        true
    }

    /// Recover a path failed as unreachable once an acknowledgement proves the peer is back
    ///
    /// Only reverses [`FailCause::RemoteUnreachable`], returning the path to [`Liveness::Usable`].
    /// A path failed for any other reason is left alone. Returns whether the path just became
    /// eligible again.
    pub(crate) fn recover_unreachable(&mut self) -> bool {
        if matches!(
            self.liveness,
            Liveness::Failed {
                cause: FailCause::RemoteUnreachable
            }
        ) {
            self.liveness = Liveness::Usable;
            return true;
        }
        false
    }

    /// Recover a locally-downed path once its link is back, returning it to service directly
    ///
    /// Only reverses [`FailCause::LocalLinkDown`]. The path was validated before it went down, so
    /// it returns straight to [`Liveness::Usable`] with no re-validation. A path failed for any
    /// other reason is left for the usual detection to recover, since a local link event says
    /// nothing about the network beyond the first hop. Returns whether the path was revived.
    pub(crate) fn local_link_up(&mut self) -> bool {
        if matches!(
            self.liveness,
            Liveness::Failed {
                cause: FailCause::LocalLinkDown
            }
        ) {
            self.liveness = Liveness::Usable;
            return true;
        }
        false
    }

    pub(crate) fn is_backup(&self, side: Side) -> bool {
        self.path_status.effective_status(side) == PathStatusType::Backup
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
            tracing::trace!("ignoring excessive PATH_CHALLENGE");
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
pub(crate) struct InFlight {
    /// Sum of the sizes of all sent packets considered "in flight" by congestion control
    ///
    /// The size does not include IP or UDP overhead. Packets only containing ACK frames do not
    /// count towards this to ensure congestion control does not impede congestion feedback.
    pub(crate) bytes: u64,
    /// Number of packets in flight containing frames other than ACK and PADDING
    ///
    /// This can be 0 even when bytes is not 0 because PADDING frames cause a packet to be
    /// considered "in flight" by congestion control. However, if this is nonzero, bytes will always
    /// also be nonzero.
    pub(crate) ack_eliciting: u64,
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
pub(crate) struct PathStatusState {
    /// The local status
    local_status: PathStatusType,
    /// The status set by the peer with the last sequence number
    remote_status: Option<(u64, PathStatusType)>,
    /// Local sequence number, for both PATH_AVAIALABLE and PATH_BACKUP
    ///
    /// This is the number of the next path status frame to be sent.
    next_seq: u64,
}

impl PathStatusState {
    pub(crate) fn remote_status(&self) -> Option<PathStatusType> {
        self.remote_status.map(|(_, status)| status)
    }

    pub(crate) fn set_remote_status(
        &mut self,
        seq: u64,
        status: PathStatusType,
    ) -> Result<(), PathError> {
        if let Some((last_seq, _)) = self.remote_status {
            // Subsequent frames must have increasing sequence numbers
            if last_seq >= seq {
                return Err(PathError::InvalidSequenceNumber);
            }
        }
        self.remote_status = Some((seq, status));
        Ok(())
    }

    pub(crate) fn local_status(&self) -> PathStatusType {
        self.local_status
    }

    pub(crate) fn set_local_status(&mut self, status: PathStatusType) -> PathStatusType {
        std::mem::replace(&mut self.local_status, status)
    }

    pub(crate) fn next_sequence(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        seq
    }

    /// Path status that governs scheduling, resolved for the given [`Side`]
    ///
    /// In multipath QUIC the client owns each path's status. A client therefore reports its own
    /// local status, while a server reports the [`PathStatusType`] the client last advertised in a
    /// path status frame, falling back to the local default until one arrives.
    pub(crate) fn effective_status(&self, side: Side) -> PathStatusType {
        match side {
            Side::Client => self.local_status,
            Side::Server => self.remote_status().unwrap_or(self.local_status),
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
    pub(crate) fn to_frame(&self, path_id: PathId, sequence: u64) -> PathStatus {
        let status = Status {
            path_id,
            path_status_sequence: sequence,
        };
        match self {
            Self::Available => PathStatus::Available(status),
            Self::Backup => PathStatus::Backup(status),
        }
    }
}
