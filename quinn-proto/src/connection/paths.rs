use rand::Rng;
use std::{
    cmp, fmt, io,
    iter::once,
    mem,
    net::SocketAddr,
    ops::{Deref, DerefMut},
};

use either::Either;
use thiserror::Error;
use tracing::trace;

use super::{
    ArrayRangeSet, ConnectionError, PathStats, RateSampler, Side, delivery_rate,
    mtud::MtuDiscovery,
    pacing::Pacer,
    spaces::{PacketNumberSpace, PacketSpace, SentPacket},
};
use crate::{
    ConnectionId, Duration, FourTuple, Instant, PathConfig, TIMER_GRANULARITY, TransportErrorCode,
    VarInt,
    cid_queue::CidQueue,
    coding, congestion,
    connection::timer::{TimerTable, TrafficTimer},
    frame::{PathStatus, Status},
    packet::Epoch,
    token::ResetToken,
};

#[cfg(feature = "qlog")]
use qlog::events::quic::MetricsUpdated;

#[cfg(feature = "recv-ts")]
use crate::connection::ack_recv_timestamp::AckTimestampBuilder;
use crate::connection::cid_state::CidState;

/// Access to a single active path of a connection
///
/// Obtained from [`Connection::path`], which fails while the path is not, or is no
/// longer, active. A `Path` is proof that the path is active for as long as it is held:
/// it borrows the connection exclusively, so the path cannot be invalidated under it.
///
/// [`Connection::path`]: crate::Connection::path
pub struct Path<'a> {
    pub(super) id: PathId,
    pub(super) state: &'a mut PathState,
    pub(super) space: &'a mut PacketSpace,
    pub(super) timers: &'a mut TimerTable,
}

impl<'a> Path<'a> {
    /// Returns the current [`PathStatusType`] of the path
    pub fn status(&self) -> PathStatusType {
        self.data().path_status.local_status()
    }

    /// Sets the current [`PathStatusType`] of the path, returning the previous status
    ///
    /// Should never be called if multipath is not enabled.
    pub fn set_status(&mut self, now: Instant, status: PathStatusType) -> PathStatusType {
        use PathStatusType::*;
        let prev_status = self.data_mut().path_status.set_local_status(status);
        self.space.pending.path_status_updates.insert(self.id);
        match (prev_status, status) {
            (Available, Backup) => self.timers.stop_traffic(self.id),
            (Backup, Available) => {
                self.timers.set_or_stop(
                    (self.id, TrafficTimer::KeepAlive),
                    self.data().config.keep_alive_interval.map(|ka| now + ka),
                );
                self.timers.set_or_stop(
                    (self.id, TrafficTimer::Idle),
                    self.data().config.max_idle_timeout.map(|it| now + it),
                );
                self.timers.set_or_stop(
                    (self.id, TrafficTimer::MtuProbe),
                    self.data().mtud.next_probe_at(now),
                );
                self.timers.set_or_stop(
                    (self.id, TrafficTimer::BlackHoleDetection),
                    self.data().mtud.black_hole_detection_timeout(),
                );
            }
            _ => {}
        }
        prev_status
    }

    /// Returns the current remote [`PathStatusType`] of the path
    pub fn remote_status(&self) -> Option<PathStatusType> {
        self.data().path_status.remote_status()
    }

    /// The [`PathConfig`] currently in effect for this path
    pub fn config(&self) -> &PathConfig {
        &self.data().config
    }

    /// Queue a PING frame for transmission on this path
    pub fn ping(&mut self) {
        self.state.pns_mut(Epoch::Data).ping_pending = true;
    }

    /// Returns the DSCP value of the path
    pub fn dscp(&self) -> Option<u8> {
        self.data().dscp
    }

    /// Sets the DSCP value of the path
    pub fn set_dscp(&mut self, dscp: u8) {
        self.data_mut().dscp.replace(dscp);
    }

    /// The peer's UDP address for the path
    pub fn remote_address(&self) -> SocketAddr {
        self.data().addresses.remote
    }

    /// The local UDP address used by the path
    pub fn local_address(&self) -> SocketAddr {
        self.data().addresses.local
    }

    /// Sets the local address of a path
    ///
    /// The caller is responsible for ensuring that `local` is a valid address on the host (e.g. by
    /// binding a UDP socket to it first).
    pub fn set_local_address(&mut self, local: SocketAddr) {
        self.data_mut().addresses.local = local;
    }

    /// Current best estimate of this path's latency (round-trip time)
    pub fn rtt(&self) -> Duration {
        self.data().rtt.get()
    }

    /// Current state of this path's congestion controller, for debugging purposes
    pub fn congestion_state(&self) -> &dyn congestion::Controller {
        self.data().congestion.as_ref()
    }

    /// Returns statistics for this path
    pub fn stats(&self) -> PathStats {
        self.state.stats
    }

    /// Resets path-specific settings.
    ///
    /// This will force-reset several subsystems related to a specific network path.
    /// Currently this is the congestion controller, round-trip estimator, and the MTU
    /// discovery.
    ///
    /// This is useful when it is known the underlying network path has changed and the old
    /// state of these subsystems is no longer valid or optimal. In this case it might be
    /// faster or reduce loss to settle on optimal values by restarting from the initial
    /// configuration in the [`TransportConfig`].
    pub fn reset(&mut self, now: Instant) {
        let id = self.id;
        self.data_mut().reset(now, id);
    }

    // The unwraps are safe: `Connection::path` only constructs `Path` for active paths
    fn data(&self) -> &PathData {
        self.state.data.active().unwrap()
    }

    fn data_mut(&mut self) -> &mut PathData {
        self.state.data.active_mut().unwrap()
    }
}

/// A unique identifier for a network path.
///
/// `PathId` values cannot be constructed directly. They are obtained from the API, e.g. via
/// [`PathId::INITIAL`], [`Connection::iter_paths()`], or path-related events.
///
/// [`Connection::iter_paths()`]: crate::Connection::iter_paths
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct PathId(pub(crate) u32);

impl PathId {
    /// Initial PathId, the only one used if MPQUIC is not enabled.
    pub const INITIAL: Self = Self(0);
    /// The maximum value for a PathId
    #[cfg(test)]
    pub(crate) const MAX: Self = Self(u32::MAX);

    pub(crate) fn size(self) -> usize {
        VarInt::size(self.0.into())
    }

    /// Get the next [`PathId`], or `None` if already at [`u32::MAX`]
    pub(crate) fn next(&self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}

impl std::fmt::Display for PathId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Manual `Hash` impl that writes exactly one integer value, satisfying the
/// [`IdentityHashable`](identity_hash::IdentityHashable) contract. This allows `PathId` to be
/// used as a key in [`IntMap`](identity_hash::IntMap), where the raw `u32` is used directly as
/// the hash (no hashing computation).
impl std::hash::Hash for PathId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u32(self.0);
    }
}

impl identity_hash::IdentityHashable for PathId {}

impl coding::Encodable for PathId {
    fn encode<B: bytes::BufMut>(&self, buf: &mut B) {
        VarInt::from_u32(self.0).encode(buf);
    }
}

impl coding::Decodable for PathId {
    fn decode<B: bytes::Buf>(buf: &mut B) -> coding::Result<Self> {
        // https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath#section-2.1-5
        let val = VarInt::decode(buf)?;
        let raw = u32::try_from(val.0).map_err(|_| coding::UnexpectedEnd)?;
        Ok(Self(raw))
    }
}

impl From<PathId> for u32 {
    fn from(path_id: PathId) -> Self {
        path_id.0
    }
}

/// State associated with a single logical path in a QUIC connection.
///
/// Each path tracks its own connection ID pair, packet number spaces and
/// network-level data. There is one `PathState` per entry in [`PathMap`].
pub(super) struct PathState {
    /// State of locally generated connection IDs for this path
    pub(super) local_cid: CidState,
    /// Queue of remote connection IDs available for use on this path
    pub(super) rem_cid: CidQueue,
    /// Packet number space(s) active on this path
    space: PathSpace,
    /// Network-level state of this path
    pub(super) data: PathDataState,
    /// Previous path data retained during a connection migration
    pub(super) prev: Option<(ConnectionId, PathData)>,
    /// Whether the most recently received packet had an ECN codepoint set for this path
    pub(super) receiving_ecn: bool,
    /// Whether this path's idle timer should be reset the next time an ack-eliciting packet is sent on it
    ///
    /// Set when a packet is received and processed on this path, then taken when the next
    /// ack-eliciting packet is sent, so the timer restarts at most once per received packet.
    pub(super) permit_idle_reset: bool,
    /// Incremented every time we see a new path
    ///
    /// Stored separately from `path.generation` to account for aborted migrations
    pub(super) migration_counter: u64,
    /// Reset tokens per-path for stateless reset detection
    ///
    /// Only one token is stored per path ID as only one active CID is supported per path.
    /// As soon as a new CID becomes active through rotation or retirement, the previously used
    /// CID is automatically retired.
    stateless_reset_token: Option<ResetToken>,
    pub(super) stats: PathStats,
}

impl PathState {
    pub(super) fn new(
        local_cid: CidState,
        rem_cid: CidQueue,
        space: PathSpace,
        data: Option<PathData>,
    ) -> Self {
        Self {
            local_cid,
            rem_cid,
            space,
            data: match data {
                Some(data) => PathDataState::Active(data),
                None => PathDataState::Pending,
            },
            prev: None,
            receiving_ecn: false,
            permit_idle_reset: true,
            migration_counter: 0,
            stateless_reset_token: None,
            stats: PathStats::default(),
        }
    }

    /// Update counters to account for a packet becoming acknowledged, lost, or abandoned
    pub(super) fn remove_in_flight(&mut self, packet: &SentPacket) {
        // Visit known paths from newest to oldest to find the one `pn` was sent on
        if let PathDataState::Active(data) = &mut self.data {
            if data.remove_in_flight(packet) {
                return;
            }
        }
        if let Some((_, prev_data)) = &mut self.prev {
            prev_data.remove_in_flight(packet);
        }
    }

    /// Returns the [`PacketNumberSpace`] for the given epoch.
    pub(super) fn pns(&self, epoch: Epoch) -> &PacketNumberSpace {
        self.space.pns(epoch)
    }

    /// Returns a mutable reference to the [`PacketNumberSpace`] for the given epoch.
    pub(super) fn pns_mut(&mut self, epoch: Epoch) -> &mut PacketNumberSpace {
        self.space.pns_mut(epoch)
    }

    /// Returns the [`PathData`] if the path is active, or `None` if it is still pending.
    pub(super) fn data_and_pns_mut(
        &mut self,
        epoch: Epoch,
    ) -> (Option<&mut PathData>, &mut PacketNumberSpace) {
        (self.data.active_mut(), self.space.pns_mut(epoch))
    }

    /// Transitions the path space when an epoch's keys are discarded.
    pub(super) fn discard_space(&mut self, epoch: Epoch) {
        self.space.discard(epoch);
    }

    /// Resets the Initial packet number space after receiving a Retry packet.
    pub(super) fn retry(&mut self, now: Instant, rng: &mut (impl Rng + ?Sized)) {
        self.space.retry(now, rng);
    }

    /// Iterates over the epochs that have distinct packet number spaces for this path.
    pub(super) fn iter_spaces(&self) -> impl Iterator<Item = Epoch> {
        self.space.live_epochs().iter().copied()
    }

    /// Returns `true` if this path has been fully initialised with network-level data.
    pub(super) fn is_active(&self) -> bool {
        matches!(self.data, PathDataState::Active(_))
    }

    /// Increment the migration counter and return the new value
    pub(super) fn new_migration(&mut self) -> u64 {
        self.migration_counter = self.migration_counter.wrapping_add(1);
        self.migration_counter
    }

    /// Returns the stateless reset token for this path, if any.
    pub(super) fn token(&self) -> Option<ResetToken> {
        self.stateless_reset_token
    }

    /// Sets the stateless reset token for this path, replacing any previously stored token.
    pub(super) fn new_token(&mut self, token: ResetToken) {
        self.stateless_reset_token.replace(token);
    }
}

impl fmt::Debug for PathState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PathState")
            .field("data", &self.data)
            .finish_non_exhaustive()
    }
}

/// The three packet number spaces active during the QUIC handshake.
///
/// Boxed inside [`PathSpace::Handshaking`] so that the enum is the size of a single
/// [`PacketNumberSpace`] in the common steady state rather than three.
pub(super) struct HandshakeSpace {
    /// Packet number space for Initial packets.
    initial: PacketNumberSpace,
    /// Packet number space for Handshake packets.
    handshake: PacketNumberSpace,
    /// Packet number space for 1-RTT (Data) packets.
    data: PacketNumberSpace,
}

/// The packet number spaces for a path, reflecting which QUIC epochs are still active.
///
/// Starts as [`PathSpace::Handshaking`] and transitions to [`PathSpace::Data`] once the
/// handshake completes and the Handshake epoch is discarded (see [`PathSpace::discard`]).
pub(super) enum PathSpace {
    /// All three packet number spaces are live (Initial, Handshake, 1-RTT).
    Handshaking(Box<HandshakeSpace>),
    /// Only the 1-RTT packet number space remains, after handshake completion.
    Data(PacketNumberSpace),
    /// Transient placeholder used inside [`PathSpace::discard`]; never observable outside it.
    Discarding,
}

impl PathSpace {
    /// Creates a new `PathSpace` for the given starting epoch.
    ///
    /// Paths beginning at [`Epoch::Initial`] or [`Epoch::Handshake`] start in the
    /// [`PathSpace::Handshaking`] variant. Paths beginning directly at [`Epoch::Data`]
    /// (e.g. paths created after the handshake) start in [`PathSpace::Data`].
    pub(super) fn new(now: Instant, epoch: Epoch, rng: &mut (impl Rng + ?Sized)) -> Self {
        match epoch {
            Epoch::Initial | Epoch::Handshake => Self::Handshaking(Box::new(HandshakeSpace {
                initial: PacketNumberSpace::new(now, Epoch::Initial, rng),
                handshake: PacketNumberSpace::new(now, Epoch::Handshake, rng),
                data: PacketNumberSpace::new(now, Epoch::Data, rng),
            })),
            Epoch::Data => Self::Data(PacketNumberSpace::new(now, Epoch::Data, rng)),
        }
    }

    #[cfg(test)]
    pub(super) fn new_deterministic(now: Instant, epoch: Epoch) -> Self {
        match epoch {
            Epoch::Initial | Epoch::Handshake => Self::Handshaking(Box::new(HandshakeSpace {
                initial: PacketNumberSpace::new_deterministic(now, Epoch::Initial),
                handshake: PacketNumberSpace::new_deterministic(now, Epoch::Handshake),
                data: PacketNumberSpace::new_deterministic(now, Epoch::Data),
            })),
            Epoch::Data => Self::Data(PacketNumberSpace::new_deterministic(now, Epoch::Data)),
        }
    }

    /// Returns the [`PacketNumberSpace`] for the given epoch.
    ///
    /// Panics (via `unreachable!`) if called on [`PathSpace::Discarding`], which should
    /// never be observable outside of [`PathSpace::discard`].
    fn pns(&self, epoch: Epoch) -> &PacketNumberSpace {
        match self {
            Self::Handshaking(s) => match epoch {
                Epoch::Initial => &s.initial,
                Epoch::Handshake => &s.handshake,
                Epoch::Data => &s.data,
            },
            Self::Data(s) => s,
            Self::Discarding => unreachable!("path space already discarded"),
        }
    }

    /// Returns a mutable reference to the [`PacketNumberSpace`] for the given epoch.
    ///
    /// Panics (via `unreachable!`) if called on [`PathSpace::Discarding`], which should
    /// never be observable outside of [`PathSpace::discard`].
    fn pns_mut(&mut self, epoch: Epoch) -> &mut PacketNumberSpace {
        match self {
            Self::Handshaking(s) => match epoch {
                Epoch::Initial => &mut s.initial,
                Epoch::Handshake => &mut s.handshake,
                Epoch::Data => &mut s.data,
            },
            Self::Data(s) => s,
            Self::Discarding => unreachable!("path space already discarded"),
        }
    }

    /// Returns the epochs that have distinct packet number spaces for this path.
    ///
    /// A [`PathSpace::Data`] path has a single [`PacketNumberSpace`] shared across all epochs.
    /// Iterating over all three epochs would cause Initial and Handshake to alias the same PNS,
    /// producing spurious PTO and loss-time results. This method returns only the epochs that
    /// correspond to a genuinely distinct PNS entry.
    fn live_epochs(&self) -> &'static [Epoch] {
        match self {
            Self::Handshaking(_) => &[Epoch::Initial, Epoch::Handshake, Epoch::Data],
            Self::Data(_) => &[Epoch::Data],
            Self::Discarding => &[],
        }
    }

    /// Transitions the path space when an epoch's keys are discarded.
    ///
    /// Only [`Epoch::Handshake`] causes a structural change: the path moves from
    /// [`PathSpace::Handshaking`] to [`PathSpace::Data`], dropping the Initial and
    /// Handshake packet number spaces and retaining only the 1-RTT space.
    ///
    /// Discarding [`Epoch::Initial`] does not change the variant; the caller is
    /// responsible for clearing in-flight state in the Initial [`PacketNumberSpace`]
    /// before calling this. [`Epoch::Data`] is never discarded.
    ///
    /// This is a no-op if the path is already in [`PathSpace::Data`] (e.g. the epoch
    /// was already discarded).
    fn discard(&mut self, epoch: Epoch) {
        if epoch == Epoch::Handshake {
            if matches!(self, Self::Handshaking(_)) {
                let old = mem::replace(self, Self::Discarding);
                let Self::Handshaking(s) = old else {
                    unreachable!()
                };
                *self = Self::Data(s.data);
            }
        }
    }

    /// Resets the Initial packet number space after receiving a Retry packet.
    ///
    /// Preserves `next_packet_number` so that packet numbers already sent in the
    /// original Initial flight are not reused, as required by RFC 9000 §17.2.5.
    fn retry(&mut self, now: Instant, rng: &mut (impl Rng + ?Sized)) {
        if let Self::Handshaking(s) = self {
            let next_pn = s.initial.next_packet_number;
            s.initial = PacketNumberSpace::new(now, Epoch::Initial, rng);
            s.initial.next_packet_number = next_pn;
        }
    }
}

/// Whether a path has been fully initialised with network-level data.
///
/// A path always starts in the [`Pending`] state when it has received its
/// initial CIDs but has not yet been opened and validated. The number of paths
/// depends on the current negotiated maximum path IDs.
pub(super) enum PathDataState {
    /// The path has been allocated but has no network-level data yet.
    Pending,
    /// The path is fully initialised and ready for use.
    Active(PathData),
}

impl PathDataState {
    /// Returns the [`PathData`] if the path is active, or `None` if it is still pending.
    pub(super) fn active(&self) -> Option<&PathData> {
        match self {
            Self::Pending => None,
            Self::Active(data) => Some(data),
        }
    }

    /// Returns a mutable reference to the [`PathData`] if the path is active, or `None`
    /// if it is still pending.
    pub(super) fn active_mut(&mut self) -> Option<&mut PathData> {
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
pub(super) struct PathData {
    pub(super) addresses: FourTuple,
    pub(super) rtt: RttEstimator,
    pub(super) dscp: Option<u8>,
    /// Whether we're enabling ECN on outgoing packets
    pub(super) sending_ecn: bool,
    /// Congestion controller state
    pub(super) congestion: CongestionType,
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
    pub(super) app_limited: bool,
    pub(super) challenge: Option<u64>,
    pub(super) challenge_pending: bool,
    /// Current usability of this path, from address validation through to abandonment
    liveness: Liveness,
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
    pub(super) config: PathConfig,
}

impl PathData {
    pub(super) fn new(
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
            rate_sampler: delivery_rate::RateSampler::new(now),
            #[cfg(feature = "recv-ts")]
            ack_timestamp_builder: None,
            congested: false,
            config,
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
    pub(super) fn reset(&mut self, now: Instant, path_id: PathId) {
        self.rtt = RttEstimator::new(self.config.initial_rtt);
        self.congestion = CongestionType::new(&self.config, now, path_id);
        self.mtud
            .reset(self.config.get_initial_mtu(), self.config.min_mtu);
    }

    /// Indicates whether we're a server that hasn't validated the peer's address and hasn't
    /// received enough data from the peer to permit sending `bytes_to_send` additional bytes
    pub(super) fn anti_amplification_blocked(&self, bytes_to_send: u64) -> bool {
        matches!(self.liveness, Liveness::Validating)
            && self.total_recvd * 3 < self.total_sent + bytes_to_send
    }

    /// Returns the path's current MTU
    pub(super) fn current_mtu(&self) -> u16 {
        self.mtud.current_mtu()
    }

    /// Account for transmission of `packet` with number `pn` in `space`
    pub(super) fn sent(&mut self, pn: u64, packet: SentPacket, pns: &mut PacketNumberSpace) {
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

    pub(super) fn validate(&mut self) -> bool {
        if matches!(self.liveness, Liveness::Validating) {
            self.liveness = Liveness::Usable;
            return true;
        }
        false
    }

    pub(super) fn is_validated(&self) -> bool {
        !self.liveness.validating() && self.is_usable()
    }

    pub(super) fn abandon(&mut self) {
        self.liveness = Liveness::Abandoned;
    }

    pub(super) fn is_usable(&self) -> bool {
        !matches!(
            self.liveness,
            Liveness::Failed {
                cause: FailCause::LocalLinkDown
            } | Liveness::Abandoned
        )
    }

    pub(super) fn is_abandoned(&self) -> bool {
        matches!(self.liveness, Liveness::Abandoned)
    }

    /// Fail the path over because its local link went down, keeping its identity for recovery
    ///
    /// A path that has not been validated, or is already abandoned, is left alone. Any other path
    /// moves to [`Liveness::Failed`] with [`FailCause::LocalLinkDown`], replacing a prior failure
    /// cause so recovery waits for the link rather than for the network. Returns whether the path
    /// should now be parked, so the caller can route selection away from it and quiet its timers.
    pub(super) fn local_link_down(&mut self) -> bool {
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
    pub(super) fn fail_unreachable(&mut self) -> bool {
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
    pub(super) fn recover_unreachable(&mut self) -> bool {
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
    pub(super) fn local_link_up(&mut self) -> bool {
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

    pub(super) fn is_backup(&self, side: Side) -> bool {
        self.path_status.effective_status(side) == PathStatusType::Backup
    }
}

pub(super) enum PathMap<T> {
    Single(T),
    Multi { inner: Vec<Option<T>>, len: usize },
}

impl<T: Default> Default for PathMap<T> {
    fn default() -> Self {
        Self::Single(T::default())
    }
}

impl<T> PathMap<T> {
    pub(super) fn new(max_path_id: PathId) -> Self {
        Self::Multi {
            inner: Vec::with_capacity(max_path_id.0 as usize + 1),
            len: 0,
        }
    }

    pub(super) fn get(&self, id: PathId) -> Option<&T> {
        match self {
            Self::Single(value) => {
                if id == PathId::INITIAL {
                    Some(value)
                } else {
                    None
                }
            }
            Self::Multi { inner, .. } => inner.get(id.0 as usize)?.as_ref(),
        }
    }

    pub(super) fn get_mut(&mut self, id: PathId) -> Option<&mut T> {
        match self {
            Self::Single(value) => {
                if id == PathId::INITIAL {
                    Some(value)
                } else {
                    None
                }
            }
            Self::Multi { inner, .. } => inner.get_mut(id.0 as usize)?.as_mut(),
        }
    }

    pub(super) fn reserve(&mut self, max_path_id: PathId) {
        if let Self::Multi { inner, .. } = self {
            inner.reserve_exact(max_path_id.0 as usize + 1 - inner.len());
        }
    }

    pub(super) fn insert(&mut self, id: PathId, value: T) {
        if let Self::Multi { inner, len } = self {
            let idx = id.0 as usize;
            if idx >= inner.len() {
                inner.resize_with(idx + 1, || None);
            }
            if inner[idx].is_none() {
                *len += 1;
            }
            inner[idx] = Some(value);
        }
    }

    pub(super) fn remove(&mut self, id: PathId) -> Option<T> {
        if let Self::Multi { inner, len } = self {
            let idx = id.0 as usize;
            if idx >= inner.len() {
                return None;
            }
            let removed = inner[idx].take();
            if removed.is_some() {
                *len -= 1;
            }
            removed
        } else {
            None
        }
    }

    pub(super) fn contains_key(&self, id: PathId) -> bool {
        self.get(id).is_some()
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = PathId> + '_ {
        match self {
            Self::Single(_) => Either::Left(once(PathId::INITIAL)),
            Self::Multi { inner, .. } => Either::Right(
                inner
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, value)| value.as_ref().map(|_| PathId(idx as u32))),
            ),
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (PathId, &T)> {
        match self {
            Self::Single(t) => Either::Left(once((PathId::INITIAL, t))),
            Self::Multi { inner, .. } => Either::Right(
                inner
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, value)| value.as_ref().map(|v| (PathId(idx as u32), v))),
            ),
        }
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = (PathId, &mut T)> {
        match self {
            Self::Single(t) => Either::Left(once((PathId::INITIAL, t))),
            Self::Multi { inner, .. } => Either::Right(
                inner
                    .iter_mut()
                    .enumerate()
                    .filter_map(|(idx, value)| value.as_mut().map(|v| (PathId(idx as u32), v))),
            ),
        }
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &T> {
        match self {
            Self::Single(t) => Either::Left(once(t)),
            Self::Multi { inner, .. } => Either::Right(inner.iter().filter_map(|v| v.as_ref())),
        }
    }

    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        match self {
            Self::Single(t) => Either::Left(once(t)),
            Self::Multi { inner, .. } => Either::Right(inner.iter_mut().filter_map(|v| v.as_mut())),
        }
    }

    pub(super) fn first(&self) -> Option<(PathId, &T)> {
        self.iter().next()
    }

    pub(super) fn promote(&mut self, max_path_id: PathId) {
        if let Self::Single(_) = self {
            let Self::Single(value) = mem::replace(
                self,
                Self::Multi {
                    inner: Vec::with_capacity(max_path_id.0 as usize + 1),
                    len: 0,
                },
            ) else {
                return;
            };
            if let Self::Multi { inner, len } = self {
                inner.push(Some(value));
                *len = 1;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Multi { len, .. } => *len,
        }
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<T> FromIterator<(PathId, T)> for PathMap<T> {
    fn from_iter<I: IntoIterator<Item = (PathId, T)>>(iter: I) -> Self {
        let mut map = Self::new(PathId::INITIAL);
        for (id, value) in iter {
            map.insert(id, value);
        }
        map
    }
}

impl<T: fmt::Debug> fmt::Debug for PathMap<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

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
    fn new(config: &PathConfig, now: Instant, path_id: PathId) -> Self {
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

    pub(super) fn ready_at(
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

    pub(super) fn controller(&self) -> &dyn congestion::Controller {
        match self {
            Self::Basic { cca, .. } => &**cca,
            Self::Pacing(cca) => &**cca,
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
    remote_status: Option<(u64, PathStatusType)>,
    /// Local sequence number, for both PATH_AVAIALABLE and PATH_BACKUP
    ///
    /// This is the number of the next path status frame to be sent.
    next_seq: u64,
}

impl PathStatusState {
    pub(super) fn remote_status(&self) -> Option<PathStatusType> {
        self.remote_status.map(|(_, status)| status)
    }

    pub(super) fn set_remote_status(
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

    /// Path status that governs scheduling, resolved for the given [`Side`]
    ///
    /// In multipath QUIC the client owns each path's status. A client therefore reports its own
    /// local status, while a server reports the [`PathStatusType`] the client last advertised in a
    /// path status frame, falling back to the local default until one arrives.
    pub(super) fn effective_status(&self, side: Side) -> PathStatusType {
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
    pub(super) fn to_frame(&self, path_id: PathId, sequence: u64) -> PathStatus {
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

/// The set of abandoned paths.
///
/// Implementation based on ArrayRangeSet to share more code. The memory space is
/// proportional to the number of concurrently open paths allowed. So does not grow
/// unbounded.
#[derive(Debug, Default)]
pub(super) struct AbandonedPaths(ArrayRangeSet<ABANDONED_PATH_INLINE_RANGES, u32>);

/// Size of the stack-allocated array in the [`ArrayRangeSet`].
///
/// A range is 2 u32's, so this is 16 * (4 + 4) = 128 bytes. A good size for inline data,
/// with plenty of ranges for common multipath use.
const ABANDONED_PATH_INLINE_RANGES: usize = 16;

impl AbandonedPaths {
    /// The number of abandoned paths.
    #[cfg(test)]
    pub(super) fn len(&self) -> u32 {
        self.0.elts_count()
    }

    /// The largest abandoned path.
    #[cfg(test)]
    pub(super) fn max(&self) -> Option<PathId> {
        self.0.max().map(PathId)
    }

    /// Whether the path is already abandoned.
    pub(super) fn contains(&self, val: &PathId) -> bool {
        self.0.contains(val.0)
    }

    /// Adds another abandoned path.
    pub(super) fn insert(&mut self, val: PathId) {
        self.0.insert_one(val.0);
    }
}

/// Application events about paths
#[derive(Debug, PartialEq, Eq, Clone)]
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
        path_stats: Box<PathStats>,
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
    /// No packet was received on this path within its configured `max_idle_timeout`
    ///
    /// The connection itself is unaffected. The application decides whether to fail over, for
    /// example by demoting the path to backup or closing it.
    IdleTimeout {
        /// The path that went idle
        id: PathId,
    },
    /// A path was failed because the peer became unreachable on it
    ///
    /// Raised once the path goes quiet under probing, from an idle timeout or repeated PTOs, so
    /// selection routes away from it. A later acknowledgement recovers the path silently.
    Unreachable {
        /// The path that became unreachable
        id: PathId,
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
    #[error("I/O error: {0:?}")]
    Io(io::ErrorKind),
    /// The path does not exist or was closed
    #[error("not found")]
    NotFound,
    /// The path is pending validation, or has not yet begin its opening
    #[error("pending")]
    Pending,
    /// The peer has disabled active migration to its handshake address
    #[error("active migration disabled")]
    ActiveMigrationDisabled,
    /// The handshake has not been confirmed yet
    #[error("handshake unconfirmed")]
    HandshakeUnconfirmed,
    /// The [`PathId`] space has been exhausted ([`u32::MAX`] reached)
    #[error("maximum number of paths reached")]
    MaxPaths,
    /// The path was closed or is in the process of being closed
    #[error(transparent)]
    Close(#[from] ClosePathError),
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

#[test]
fn abandoned_paths() {
    let mut t = AbandonedPaths::default();

    t.insert(PathId(0));
    t.insert(PathId(1));
    assert_eq!(t.len(), 2);
    assert_eq!(t.0.len(), 1); // 2 elements compacted into one range
    assert!(t.contains(&PathId(0)));
    assert!(t.contains(&PathId(1)));
    assert!(!t.contains(&PathId(2)));
    assert!(!t.contains(&PathId(3)));
    assert_eq!(t.max(), Some(PathId(1)));

    t.insert(PathId(3));
    assert_eq!(t.len(), 3);
    assert_eq!(t.0.len(), 2); // 3 elements compacted into 2 ranges
    assert!(t.contains(&PathId(0)));
    assert!(t.contains(&PathId(1)));
    assert!(!t.contains(&PathId(2)));
    assert!(t.contains(&PathId(3)));
    assert_eq!(t.max(), Some(PathId(3)));

    t.insert(PathId(2));
    assert_eq!(t.len(), 4);
    assert_eq!(t.0.len(), 1); // 4 elements compacted into 1 range
    assert!(t.contains(&PathId(0)));
    assert!(t.contains(&PathId(1)));
    assert!(t.contains(&PathId(2)));
    assert!(t.contains(&PathId(3)));
    assert_eq!(t.max(), Some(PathId(3)));
}
